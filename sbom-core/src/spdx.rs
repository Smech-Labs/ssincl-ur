//! SPDX 2.3 JSON: unknowns are explicit NOASSERTION, and every LicenseRef- named is declared.

use serde_json::{json, Value};

use crate::Document;

const SUBJECT_ID: &str = "SPDXRef-Subject";

pub fn render(doc: &Document) -> String {
    let mut packages: Vec<Value> = Vec::with_capacity(doc.components.len() + 1);
    let mut relationships: Vec<Value> = Vec::new();

    let mut subject = json!({
        "SPDXID": SUBJECT_ID,
        "name": doc.subject_name(),
        // SPDX 2.3 has no document version; a subject with no release carries the SBOM's.
        "versionInfo": doc
            .release
            .clone()
            .or_else(|| doc.version.map(|v| v.to_string()))
            .unwrap_or_else(|| "NOASSERTION".to_string()),
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
        "supplier": doc
            .supplier
            .as_ref()
            .map_or_else(|| "NOASSERTION".to_string(), |s| format!("Organization: {s}")),
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "comment": format!(
            "the {} this document describes; its licence is the union of its components', \
             which are enumerated rather than reduced to one expression",
            doc.subject.kind()
        ),
    });
    if doc.title.is_some() {
        subject.as_object_mut().expect("object").insert("packageFileName".into(), json!(doc.name));
    }
    packages.push(subject);
    relationships.push(json!({
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": SUBJECT_ID,
    }));

    for c in &doc.components {
        let id = c.element_id();
        let mut pkg = json!({
            "SPDXID": id,
            "name": c.token(),
            "versionInfo": c.vr(),
            // The repo base URL is not a property of the package; the checksum is the anchor.
            "downloadLocation": "NOASSERTION",
            // No file list, which is what makes the absent packageVerificationCode legal.
            "filesAnalyzed": false,
            // The repo that vouches for the signing key: its publisher's name, else its URL.
            "supplier": match (&c.supplier_name, &c.supplier) {
                (Some(name), Some(_)) => format!("Organization: {name}"),
                (None, Some(url)) => format!("Organization: {url}"),
                (_, None) => "NOASSERTION".to_string(),
            },
            // The upstream is named by its homepage; no manifest carries its name.
            "originator": if c.homepage.is_empty() {
                "NOASSERTION".to_string()
            } else {
                format!("Organization: {}", c.homepage)
            },
            "licenseDeclared": if c.license.trim().is_empty() { "NOASSERTION" } else { &c.license },
            // Concluding is a review this tool has not performed.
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
        // SPDX 2.3 has no supplier URL, and a name alone is a claim; the held domain goes here.
        let comment = match (c.signer.is_empty(), &c.supplier_name, &c.supplier) {
            (true, _, _) => None,
            (false, Some(_), Some(url)) => {
                Some(format!("signed by ed25519 key {}, enrolled by {url}", c.signer))
            }
            (false, _, _) => Some(format!("signed by ed25519 key {}", c.signer)),
        };
        if let Some(comment) = comment {
            obj.insert("comment".into(), json!(comment));
        }
        if let Some(a) = &c.attestation {
            // The escalation pointer: the signed record a rebuild starts from.
            obj["externalRefs"].as_array_mut().expect("array").push(json!({
                "referenceCategory": "OTHER",
                "referenceType": "ur-provenance",
                "referenceLocator": a
                    .record_url
                    .clone()
                    .unwrap_or_else(|| format!("sha256:{}", a.record_sha256)),
                "comment": format!("signed provenance record, sha256 {}", a.record_sha256),
            }));
            relationships.push(json!({
                "spdxElementId": a.tool_id(),
                "relationshipType": "BUILD_TOOL_OF",
                "relatedSpdxElement": id,
            }));
        }
        packages.push(pkg);

        relationships.push(json!({
            "spdxElementId": SUBJECT_ID,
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

    // One package per distinct builder; not CONTAINed, since it is not in the subject.
    let mut tools: std::collections::BTreeMap<String, &crate::Attestation> = Default::default();
    for a in doc.components.iter().filter_map(|c| c.attestation.as_ref()) {
        tools.entry(a.tool_id()).or_insert(a);
    }
    for (id, a) in tools {
        packages.push(json!({
            "SPDXID": id,
            "name": a.builder,
            "versionInfo": a.builder_version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": false,
            "primaryPackagePurpose": "APPLICATION",
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "comment": "the builder a component's signed provenance record names; \
                        not part of the subject",
        }));
    }

    // An unmatched license is why the id is a ref, so there is no text to extract.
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
        "name": doc.subject_name(),
        "documentNamespace": format!(
            "https://ur.foo-projects.org/spdx/{}/{}",
            doc.subject.kind(),
            doc.content_hash()
        ),
        "creationInfo": {
            "created": crate::rfc3339(doc.created),
            "creators": std::iter::once(format!("Tool: {}-{}", doc.tool.name, doc.tool.version))
                .chain(doc.author_name().map(|a| format!("Organization: {a}")))
                .collect::<Vec<_>>(),
            "comment": creation_comment(doc),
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

fn creation_comment(doc: &Document) -> String {
    let mut c = format!("generation context: {}", doc.generation.describe());
    if let Some(v) = doc.version {
        c.push_str(&format!("; sbom version: {v}"));
    }
    if let Some(k) = doc.signing_key() {
        c.push_str(&format!("; signed by {k}"));
    }
    c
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
        // Concluded would be this tool's claim, and it has reviewed nothing.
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
        assert_eq!(v["creationInfo"]["creators"], serde_json::json!(["Tool: pkg-0.0.0"]));
        let mut signed = doc.clone();
        signed.author = Some("5e".repeat(32));
        let v = parse(&signed);
        assert_eq!(v["creationInfo"]["creators"][1], format!("Organization: ed25519:{}", "5e".repeat(32)));
        assert_ne!(v["documentNamespace"], parse(&doc)["documentNamespace"]);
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
    fn one_builder_is_one_tool_package_and_the_build_tool_of_each_component() {
        let att = |v: &str| crate::Attestation {
            builder: "dispatch".into(),
            builder_version: v.into(),
            record_sha256: "ee".repeat(32),
            record_url: None,
        };
        let mut a = component("a", "bin");
        a.attestation = Some(att("0.0.119"));
        let mut b = component("b", "bin");
        b.attestation = Some(att("0.0.119"));
        let mut c = component("c", "bin");
        c.attestation = Some(att("0.0.68"));
        let v = parse(&document(vec![a, b, c, component("d", "bin")]));
        let tools: Vec<_> = v["packages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["SPDXID"].as_str().unwrap().starts_with("SPDXRef-Tool-"))
            .collect();
        assert_eq!(tools.len(), 2);
        let edges: Vec<_> = v["relationships"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["relationshipType"] == "BUILD_TOOL_OF")
            .collect();
        assert_eq!(edges.len(), 3, "d has no record, so no builder");
        // A tool is not in the subject: nothing CONTAINS it.
        assert!(!v["relationships"].as_array().unwrap().iter().any(|r| {
            r["relationshipType"] == "CONTAINS"
                && r["relatedSpdxElement"].as_str().unwrap().starts_with("SPDXRef-Tool-")
        }));
        let p = v["packages"].as_array().unwrap().iter().find(|p| p["name"] == "a/bin").unwrap();
        let r = p["externalRefs"].as_array().unwrap().iter().find(|r| r["referenceType"] == "ur-provenance").unwrap();
        assert_eq!(r["referenceLocator"], format!("sha256:{}", "ee".repeat(32)));
    }

    #[test]
    fn optional_metadata_appears_only_when_the_recipe_set_it() {
        let mut c = component("a", "bin");
        c.description = "a thing".into();
        c.homepage = "https://example.invalid/".into();
        let v = parse(&document(vec![c]));
        assert_eq!(v["packages"][1]["description"], "a thing");
        assert_eq!(v["packages"][1]["homepage"], "https://example.invalid/");
        assert_eq!(v["packages"][1]["originator"], "Organization: https://example.invalid/");
        let bare = parse(&document(vec![component("a", "bin")]));
        assert!(bare["packages"][1].get("description").is_none());
        assert!(bare["packages"][1].get("homepage").is_none());
        assert_eq!(bare["packages"][1]["originator"], "NOASSERTION");
    }

    #[test]
    fn a_named_supplier_is_the_organization_and_its_url_stays_in_the_comment() {
        let mut c = component("a", "bin");
        c.signer = "5e".repeat(32);
        c.supplier = Some("https://repo.example.invalid/Common".into());
        c.supplier_name = Some("The Example Project".into());
        let v = parse(&document(vec![c]));
        let p = &v["packages"][1];
        assert_eq!(p["supplier"], "Organization: The Example Project");
        assert_eq!(
            p["comment"],
            format!("signed by ed25519 key {}, enrolled by https://repo.example.invalid/Common", "5e".repeat(32))
        );
    }

    #[test]
    fn a_name_without_a_vouching_repo_is_no_supplier() {
        let mut c = component("a", "bin");
        c.supplier_name = Some("The Example Project".into());
        assert_eq!(parse(&document(vec![c]))["packages"][1]["supplier"], "NOASSERTION");
    }
}
