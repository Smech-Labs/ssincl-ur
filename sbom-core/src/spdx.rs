//! SPDX 2.3, JSON serialization.
//!
//! 2.3 rather than 3.0 because it is what procurement asks for and what every
//! scanner in the field reads today.
//!
//! Two rules run through this file. Unresolved information is emitted as an
//! explicit `NOASSERTION`, never omitted and never guessed -- the CISA 2026
//! elements replaced "known unknowns" with *explicitly identifying* unknown
//! information, and an absent field says nothing at all. And every
//! `LicenseRef-` a component names is declared in
//! `hasExtractedLicensingInfos`, because a document that references one it
//! never defines is not valid SPDX.

use serde_json::{json, Value};

use crate::{Document, Generation};

pub fn render(doc: &Document) -> String {
    let subject_id = doc.subject_element_id();
    let mut packages: Vec<Value> = Vec::with_capacity(doc.components.len() + 1);
    let mut relationships: Vec<Value> = Vec::new();

    packages.push(json!({
        "SPDXID": subject_id,
        "name": doc.name,
        "versionInfo": "NOASSERTION",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
        "supplier": "Organization: Ur Project",
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "comment": format!(
            "the {} this document describes; its licence is the union of its components', \
             which are enumerated rather than reduced to one expression",
            doc.subject.kind()
        ),
    }));
    relationships.push(json!({
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": subject_id,
    }));

    for c in &doc.components {
        let id = c.element_id();
        let mut pkg = json!({
            "SPDXID": id,
            "name": c.token(),
            "versionInfo": c.vr(),
            // The payload is content-addressed in a repo whose base URL is
            // not a property of the package, so the honest answer is the
            // digest below plus NOASSERTION here.
            "downloadLocation": "NOASSERTION",
            // No file list: a composed system holds six figures of files, and
            // the manifest that has them is one fetch away from anyone
            // holding this document. Omitting the claim is why there is no
            // packageVerificationCode.
            "filesAnalyzed": false,
            "supplier": "Organization: Ur Project",
            // The Ur Project distributes it; who wrote it upstream is not a
            // field any manifest carries today.
            "originator": "NOASSERTION",
            "licenseDeclared": if c.license.trim().is_empty() { "NOASSERTION" } else { &c.license },
            // Declared is the recipe's statement. Concluding is an act of
            // review this tool has not performed and must not claim.
            "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "checksums": [{ "algorithm": "SHA256", "checksumValue": c.payload_sha256 }],
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": c.purl(),
            }],
        });
        let obj = pkg.as_object_mut().expect("object");
        if !c.description.is_empty() {
            obj.insert("description".into(), json!(c.description));
        }
        if !c.homepage.is_empty() {
            obj.insert("homepage".into(), json!(c.homepage));
        }
        packages.push(pkg);

        relationships.push(json!({
            "spdxElementId": subject_id,
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": id,
        }));
        for dep in c.depends_on.iter().filter_map(|&d| doc.components.get(d)) {
            relationships.push(json!({
                "spdxElementId": id,
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": dep.element_id(),
            }));
        }
    }

    // Every LicenseRef- named above, defined here. The text is genuinely not
    // available -- an unmatched license is exactly why the id is a ref in the
    // first place -- so the extracted text says so rather than inventing one.
    let extracted: Vec<Value> = doc
        .license_refs()
        .into_iter()
        .map(|id| {
            json!({
                "licenseId": id,
                "extractedText": "NOASSERTION",
                "comment": "declared by the recipe as a custom licence; the build matched no \
                            licence file, so no text is available to extract",
            })
        })
        .collect();

    let mut root = json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": doc.name,
        "documentNamespace": format!(
            "https://ur.foo-projects.org/spdx/{}/{}",
            doc.subject.kind(),
            doc.content_hash()
        ),
        "creationInfo": {
            "created": crate::rfc3339(doc.created),
            "creators": [
                format!("Tool: {}-{}", doc.tool.name, doc.tool.version),
                "Organization: Ur Project",
            ],
            "comment": generation_comment(doc.generation),
        },
        "packages": packages,
        "relationships": relationships,
    });
    if !extracted.is_empty() {
        root.as_object_mut()
            .expect("object")
            .insert("hasExtractedLicensingInfos".into(), Value::Array(extracted));
    }
    serde_json::to_string_pretty(&root).expect("json")
}

fn generation_comment(g: Generation) -> String {
    format!("generation context: {}", g.describe())
}

#[cfg(test)]
mod tests {
    use crate::tests::{component, document};
    use crate::Subject;

    fn parse(doc: &crate::Document) -> serde_json::Value {
        serde_json::from_str(&super::render(doc)).expect("valid json")
    }

    #[test]
    fn the_document_describes_the_subject_which_contains_the_components() {
        let mut doc = document(vec![component("a", "bin"), component("b", "lib")]);
        doc.canonicalize();
        let v = parse(&doc);
        assert_eq!(v["spdxVersion"], "SPDX-2.3");
        assert_eq!(v["dataLicense"], "CC0-1.0");
        let rels = v["relationships"].as_array().unwrap();
        assert_eq!(rels[0]["relationshipType"], "DESCRIBES");
        assert_eq!(rels[0]["relatedSpdxElement"], "SPDXRef-Subject");
        assert_eq!(rels.iter().filter(|r| r["relationshipType"] == "CONTAINS").count(), 2);
        // The subject is a package too, so the component count is one higher.
        assert_eq!(v["packages"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn a_dependency_edge_becomes_a_relationship() {
        let mut a = component("a", "bin");
        a.depends_on = vec![1];
        let mut doc = document(vec![a, component("b", "lib")]);
        doc.canonicalize();
        let v = parse(&doc);
        let dep: Vec<_> = v["relationships"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["relationshipType"] == "DEPENDS_ON")
            .collect();
        assert_eq!(dep.len(), 1);
        assert_eq!(dep[0]["spdxElementId"], doc.components[0].element_id());
        assert_eq!(dep[0]["relatedSpdxElement"], doc.components[1].element_id());
        assert!(doc.components[1].element_id().starts_with("SPDXRef-Package-b-lib-1.0-2-x86-64-"));
    }

    #[test]
    fn what_is_not_known_is_said_rather_than_left_out() {
        let doc = document(vec![component("a", "bin")]);
        let v = parse(&doc);
        let p = &v["packages"][1];
        assert_eq!(p["downloadLocation"], "NOASSERTION");
        assert_eq!(p["originator"], "NOASSERTION");
        // Declared is the recipe's claim; concluded would be this tool's, and
        // it has not reviewed anything.
        assert_eq!(p["licenseDeclared"], "MIT");
        assert_eq!(p["licenseConcluded"], "NOASSERTION");
        assert_eq!(p["copyrightText"], "NOASSERTION");
        // filesAnalyzed false is what makes the absent verification code legal.
        assert_eq!(p["filesAnalyzed"], false);
        assert!(p.get("packageVerificationCode").is_none());
    }

    #[test]
    fn a_license_ref_is_declared_or_the_document_is_invalid() {
        let mut c = component("a", "bin");
        c.license = "MIT AND LicenseRef-vendor".into();
        let v = parse(&document(vec![c]));
        let e = v["hasExtractedLicensingInfos"].as_array().unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0]["licenseId"], "LicenseRef-vendor");
        assert_eq!(e[0]["extractedText"], "NOASSERTION");
    }

    #[test]
    fn an_empty_license_is_declared_as_noassertion() {
        let mut c = component("a", "bin");
        c.license = " ".into();
        let v = parse(&document(vec![c]));
        assert_eq!(v["packages"][1]["licenseDeclared"], "NOASSERTION");
    }

    #[test]
    fn a_document_naming_no_ref_omits_the_section_entirely() {
        let v = parse(&document(vec![component("a", "bin")]));
        assert!(v.get("hasExtractedLicensingInfos").is_none());
    }

    #[test]
    fn the_namespace_is_the_content_hash_not_a_draw() {
        let doc = document(vec![component("a", "bin")]);
        let ns = parse(&doc)["documentNamespace"].as_str().unwrap().to_string();
        assert!(ns.ends_with(&doc.content_hash()), "{ns}");
        assert_eq!(parse(&doc)["documentNamespace"].as_str().unwrap(), ns);
    }

    #[test]
    fn the_creator_names_the_tool_and_the_generation_context() {
        let doc = document(vec![component("a", "bin")]);
        let v = parse(&doc);
        assert_eq!(v["creationInfo"]["creators"][0], "Tool: pkg-0.0.0");
        assert_eq!(v["creationInfo"]["created"], "1970-01-01T00:00:00Z");
        let c = v["creationInfo"]["comment"].as_str().unwrap();
        assert!(c.contains("projected from the signed pkg-meta"), "{c}");
        assert!(c.contains("no component was inferred by scanning"), "{c}");
    }

    #[test]
    fn the_subject_says_what_kind_of_thing_it_is() {
        let mut doc = document(vec![component("a", "bin")]);
        doc.subject = Subject::Composition { kind: "oci".into() };
        let v = parse(&doc);
        assert!(v["packages"][0]["comment"].as_str().unwrap().contains("the oci this document"));
        assert!(v["documentNamespace"].as_str().unwrap().contains("/oci/"));
    }

    #[test]
    fn optional_metadata_appears_only_when_the_recipe_set_it() {
        let mut c = component("a", "bin");
        c.description = "a thing".into();
        c.homepage = "https://example.invalid/".into();
        let v = parse(&document(vec![c]));
        assert_eq!(v["packages"][1]["description"], "a thing");
        assert_eq!(v["packages"][1]["homepage"], "https://example.invalid/");
        let bare = parse(&document(vec![component("a", "bin")]));
        assert!(bare["packages"][1].get("description").is_none());
        assert!(bare["packages"][1].get("homepage").is_none());
    }
}
