//! CycloneDX 1.6 JSON. Every bom-ref is the component's purl, unique by its subpkg qualifier.

use serde_json::{json, Value};

use crate::Document;

pub fn render(doc: &Document) -> String {
    let subject_ref = "ur:subject";
    let components: Vec<Value> = doc
        .components
        .iter()
        .map(|c| {
            let mut v = json!({
                "type": "library",
                "bom-ref": c.purl(),
                "name": c.token(),
                "version": c.vr(),
                "purl": c.purl(),
                "hashes": [{ "alg": "SHA-256", "content": c.payload_sha256 }],
                "properties": [
                    { "name": "ur:subpkg", "value": c.subpkg },
                    { "name": "ur:arch", "value": c.arch },
                    { "name": "ur:payload-size", "value": c.payload_size.to_string() },
                ],
            });
            let obj = v.as_object_mut().expect("object");
            if !c.license.trim().is_empty() {
                obj.insert("licenses".into(), json!([{ "expression": c.license }]));
            }
            if !c.description.is_empty() {
                obj.insert("description".into(), json!(c.description));
            }
            if let Some(url) = &c.supplier {
                let mut sup = json!({ "url": [url] });
                if let Some(name) = &c.supplier_name {
                    sup["name"] = json!(name);
                }
                obj.insert("supplier".into(), sup);
            }
            if !c.signer.is_empty() {
                obj["properties"]
                    .as_array_mut()
                    .expect("array")
                    .push(json!({ "name": "ur:signer", "value": c.signer }));
            }
            if let Some(a) = &c.attestation {
                let props = obj["properties"].as_array_mut().expect("array");
                props.push(json!({ "name": "ur:builder", "value": a.builder }));
                props.push(json!({ "name": "ur:builder-version", "value": a.builder_version }));
                props.push(json!({ "name": "ur:provenance-sha256", "value": a.record_sha256 }));
            }
            let mut refs: Vec<Value> = Vec::new();
            if !c.homepage.is_empty() {
                obj.insert("manufacturer".into(), json!({ "url": [c.homepage] }));
                refs.push(json!({ "type": "website", "url": c.homepage }));
            }
            if let Some((a, url)) = c.attestation.as_ref().and_then(|a| Some((a, a.record_url.as_ref()?))) {
                refs.push(json!({
                    "type": "attestation",
                    "url": url,
                    "hashes": [{ "alg": "SHA-256", "content": a.record_sha256 }],
                }));
            }
            if !refs.is_empty() {
                obj.insert("externalReferences".into(), Value::Array(refs));
            }
            v
        })
        .collect();

    // An empty dependsOn is a claim of no dependencies, so every component gets a row.
    let mut dependencies: Vec<Value> = vec![json!({
        "ref": subject_ref,
        "dependsOn": doc.components.iter().map(|c| c.purl()).collect::<Vec<_>>(),
    })];
    for c in &doc.components {
        dependencies.push(json!({
            "ref": c.purl(),
            "dependsOn": c
                .depends_on
                .iter()
                .filter_map(|&d| doc.components.get(d))
                .map(|dep| dep.purl())
                .collect::<Vec<_>>(),
        }));
    }

    let mut root = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{}", crate::uuid_from_hash(&doc.content_hash())),
        // A new serialNumber starts at 1; a re-render of the same set later in
        // the subject's history keeps the serial and carries the newer revision.
        "version": doc.version.unwrap_or(1),
        "metadata": {
            "timestamp": crate::rfc3339(doc.created),
            "tools": {
                "components": [{
                    "type": "application",
                    "name": doc.tool.name,
                    "version": doc.tool.version,
                }],
            },
            "component": {
                "type": doc.subject.cdx_type(),
                "bom-ref": subject_ref,
                "name": doc.subject_name(),
            },
            "properties": [
                { "name": "ur:generation", "value": doc.generation.describe() },
                { "name": "ur:subject", "value": doc.subject.kind() },
                { "name": "ur:content-hash", "value": doc.content_hash() },
            ],
        },
        "components": components,
        "dependencies": dependencies,
    });
    let meta = root["metadata"].as_object_mut().expect("object");
    if let Some(a) = doc.author_name() {
        meta.insert("authors".into(), json!([{ "name": a }]));
    }
    if let Some(s) = &doc.supplier {
        meta.insert("supplier".into(), json!({ "name": s }));
        meta["component"]["supplier"] = json!({ "name": s });
    }
    if let Some(r) = &doc.release {
        meta["component"]["version"] = json!(r);
    }
    let props = meta["properties"].as_array_mut().expect("array");
    if doc.title.is_some() {
        props.push(json!({ "name": "ur:artifact", "value": doc.name }));
    }
    if let Some(k) = doc.signing_key() {
        props.push(json!({ "name": "ur:signing-key", "value": k }));
    }
    serde_json::to_string_pretty(&root).expect("json")
}

#[cfg(test)]
mod tests {
    use crate::tests::{component, document};
    use crate::Subject;

    fn parse(doc: &crate::Document) -> serde_json::Value {
        serde_json::from_str(&super::render(doc)).expect("valid json")
    }

    #[test]
    fn the_envelope_names_the_spec_and_the_subject() {
        let doc = document(vec![component("a", "bin")]);
        let v = parse(&doc);
        assert_eq!(v["bomFormat"], "CycloneDX");
        assert_eq!(v["specVersion"], "1.6");
        assert_eq!(v["metadata"]["component"]["type"], "operating-system");
        assert_eq!(v["metadata"]["component"]["name"], "test");
        assert_eq!(v["metadata"]["timestamp"], "1970-01-01T00:00:00Z");
        assert_eq!(v["metadata"]["tools"]["components"][0]["name"], "pkg");
    }

    #[test]
    fn a_composed_oci_is_a_container_and_an_image_is_not() {
        let mut doc = document(vec![component("a", "bin")]);
        doc.subject = Subject::Composition { kind: "oci".into() };
        assert_eq!(parse(&doc)["metadata"]["component"]["type"], "container");
        doc.subject = Subject::Composition { kind: "slice".into() };
        assert_eq!(parse(&doc)["metadata"]["component"]["type"], "operating-system");
    }

    #[test]
    fn the_serial_number_is_derived_from_the_content() {
        let doc = document(vec![component("a", "bin")]);
        let s = parse(&doc)["serialNumber"].as_str().unwrap().to_string();
        assert!(s.starts_with("urn:uuid:"), "{s}");
        assert_eq!(parse(&doc)["serialNumber"].as_str().unwrap(), s);
        // A different component set is a different document.
        let other = document(vec![component("b", "bin")]);
        assert_ne!(parse(&other)["serialNumber"].as_str().unwrap(), s);
    }

    #[test]
    fn a_component_carries_its_purl_as_its_own_reference() {
        let doc = document(vec![component("openssl", "lib")]);
        let v = parse(&doc);
        let c = &v["components"][0];
        assert_eq!(c["name"], "openssl/lib");
        assert_eq!(c["version"], "1.0-2");
        assert_eq!(c["purl"], "pkg:rpm/ur/openssl@1.0-2?arch=x86_64&subpkg=lib");
        assert_eq!(c["bom-ref"], c["purl"]);
        assert_eq!(c["licenses"][0]["expression"], "MIT");
        assert_eq!(c["hashes"][0]["alg"], "SHA-256");
    }

    #[test]
    fn every_component_gets_a_dependency_row_even_with_no_edges() {
        let mut a = component("a", "bin");
        a.depends_on = vec![1];
        let mut doc = document(vec![a, component("b", "lib")]);
        doc.canonicalize();
        let v = parse(&doc);
        let deps = v["dependencies"].as_array().unwrap();
        // The subject plus one row per component.
        assert_eq!(deps.len(), 3);
        assert_eq!(deps[0]["ref"], "ur:subject");
        assert_eq!(deps[0]["dependsOn"].as_array().unwrap().len(), 2);
        let a_row = deps.iter().find(|d| d["ref"].as_str().unwrap().contains("/a@")).unwrap();
        assert_eq!(a_row["dependsOn"][0].as_str().unwrap(), doc.components[1].purl());
        let b_row = deps.iter().find(|d| d["ref"].as_str().unwrap().contains("/b@")).unwrap();
        // Empty, not absent: "nothing" is a claim, silence is not.
        assert_eq!(b_row["dependsOn"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn an_empty_license_omits_the_licenses_array() {
        let mut c = component("a", "bin");
        c.license = String::new();
        let v = parse(&document(vec![c]));
        assert!(v["components"][0].get("licenses").is_none());
    }

    #[test]
    fn optional_metadata_appears_only_when_the_recipe_set_it() {
        let mut c = component("a", "bin");
        c.description = "a thing".into();
        c.homepage = "https://example.invalid/".into();
        let v = parse(&document(vec![c]));
        assert_eq!(v["components"][0]["description"], "a thing");
        assert_eq!(v["components"][0]["externalReferences"][0]["type"], "website");
        assert_eq!(v["components"][0]["externalReferences"][0]["url"], "https://example.invalid/");
        // The upstream that made it: no name is recorded, its homepage is.
        assert_eq!(v["components"][0]["manufacturer"]["url"][0], "https://example.invalid/");
        let bare = parse(&document(vec![component("a", "bin")]));
        assert!(bare["components"][0].get("manufacturer").is_none());
        assert!(bare["components"][0].get("description").is_none());
        assert!(bare["components"][0].get("externalReferences").is_none());
    }

    #[test]
    fn the_supplier_is_the_repo_that_vouches_for_the_signer() {
        let mut c = component("a", "bin");
        c.signer = "5e".repeat(32);
        c.supplier = Some("https://repo.example.invalid/Common".into());
        let v = parse(&document(vec![c]));
        let comp = &v["components"][0];
        assert_eq!(comp["supplier"]["url"][0], "https://repo.example.invalid/Common");
        assert!(comp["properties"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "ur:signer" && p["value"] == "5e".repeat(32)));
        assert!(comp.get("publisher").is_none(), "no name anyone could claim");
        let bare = parse(&document(vec![component("a", "bin")]));
        assert!(bare["components"][0].get("supplier").is_none());
        assert!(comp["supplier"].get("name").is_none());
    }

    #[test]
    fn a_named_supplier_carries_its_name_beside_its_url() {
        let mut c = component("a", "bin");
        c.supplier = Some("https://repo.example.invalid/Common".into());
        c.supplier_name = Some("The Example Project".into());
        let v = parse(&document(vec![c]));
        let sup = &v["components"][0]["supplier"];
        assert_eq!(sup["name"], "The Example Project");
        assert_eq!(sup["url"][0], "https://repo.example.invalid/Common");
    }

    #[test]
    fn an_attested_component_names_its_builder_and_points_at_its_record() {
        let mut c = component("a", "bin");
        c.attestation = Some(crate::Attestation {
            builder: "dispatch".into(),
            builder_version: "0.0.119".into(),
            record_sha256: "ee".repeat(32),
            record_url: Some("https://repo.example.invalid/provenance/ee/ee/x".into()),
        });
        let v = parse(&document(vec![c.clone()]));
        let comp = &v["components"][0];
        let prop = |n: &str| {
            comp["properties"].as_array().unwrap().iter().find(|p| p["name"] == n).unwrap()["value"].clone()
        };
        assert_eq!(prop("ur:builder"), "dispatch");
        assert_eq!(prop("ur:builder-version"), "0.0.119");
        let r = &comp["externalReferences"][0];
        assert_eq!(r["type"], "attestation");
        assert_eq!(r["hashes"][0]["content"], "ee".repeat(32));
        // No published URL: the hash is still stated, the reference is not invented.
        c.attestation.as_mut().unwrap().record_url = None;
        let v = parse(&document(vec![c]));
        assert!(v["components"][0].get("externalReferences").is_none());
    }

    #[test]
    fn a_signed_document_names_its_key_as_author_and_an_unsigned_one_nobody() {
        let mut doc = document(vec![component("a", "bin")]);
        let v = parse(&doc);
        assert!(v["metadata"].get("authors").is_none());
        assert!(v["metadata"].get("supplier").is_none());
        doc.author = Some("5e".repeat(32));
        let v = parse(&doc);
        assert_eq!(v["metadata"]["authors"][0]["name"], format!("ed25519:{}", "5e".repeat(32)));
    }

    #[test]
    fn the_generation_context_rides_in_metadata_properties() {
        let doc = document(vec![component("a", "bin")]);
        let v = parse(&doc);
        let props = v["metadata"]["properties"].as_array().unwrap();
        let g = props.iter().find(|p| p["name"] == "ur:generation").unwrap();
        assert!(g["value"].as_str().unwrap().contains("projected from the signed pkg-meta"));
        let h = props.iter().find(|p| p["name"] == "ur:content-hash").unwrap();
        assert_eq!(h["value"], doc.content_hash());
    }
}
