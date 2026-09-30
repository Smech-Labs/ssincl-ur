//! What a rendered document has to hold, and that it holds it identically
//! every time.

use sbom_core::{Component, Document, Format, Generation, Subject, Tool};

fn component(name: &str, subpkg: &str, license: &str) -> Component {
    Component {
        name: name.into(),
        subpkg: subpkg.into(),
        version: "3.5.7".into(),
        release: 4,
        arch: "x86_64".into(),
        payload_sha256: "cd".repeat(32),
        payload_size: 4096,
        license: license.into(),
        description: String::new(),
        homepage: String::new(),
        depends_on: Vec::new(),
    }
}

fn doc() -> Document {
    let mut openssl = component("openssl", "bin", "Apache-2.0");
    openssl.depends_on = vec![2];
    let mut d = Document {
        subject: Subject::Composition { kind: "slice".into() },
        name: "test-image".into(),
        created: 1_700_000_000,
        tool: Tool { name: "pkg".into(), version: "0.0.38".into() },
        generation: Generation::FromManifests,
        components: vec![
            openssl,
            component("tzdata", "data", "LicenseRef-public-domain"),
            component("zlib", "lib", "Zlib"),
        ],
    };
    d.canonicalize();
    d
}

/// The point of the content-derived identifier and the caller-supplied clock:
/// recomposing the same closure produces the same document, byte for byte.
#[test]
fn a_document_renders_identically_every_time() {
    for format in [Format::Spdx, Format::CycloneDx] {
        let a = format.render(&doc());
        let b = format.render(&doc());
        assert_eq!(a, b, "{format:?} did not reproduce");
    }
}

/// Collection order is the caller's -- a state walk, a resolved closure, a
/// map iteration -- and none of it may reach the rendered bytes.
#[test]
fn collection_order_does_not_reach_the_document() {
    let mut reversed = doc();
    reversed.components.reverse();
    // The edge indices moved with the reversal, so fix them the way a caller
    // would not have to: canonicalize is what makes this safe.
    reversed = {
        let mut d = doc();
        d.components.rotate_left(1);
        // Re-point the one edge at wherever zlib landed.
        let zlib = d.components.iter().position(|c| c.name == "zlib").unwrap();
        for c in &mut d.components {
            if c.name == "openssl" {
                c.depends_on = vec![zlib];
            }
        }
        d.canonicalize();
        d
    };
    for format in [Format::Spdx, Format::CycloneDx] {
        assert_eq!(format.render(&doc()), format.render(&reversed), "{format:?}");
    }
}

#[test]
fn spdx_carries_the_minimum_elements() {
    let v: serde_json::Value = serde_json::from_str(&Format::Spdx.render(&doc())).unwrap();
    // Author, timestamp, format and version: the document-level four.
    assert_eq!(v["spdxVersion"], "SPDX-2.3");
    assert!(v["creationInfo"]["creators"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c.as_str().unwrap().starts_with("Tool: pkg-")));
    assert_eq!(v["creationInfo"]["created"], "2023-11-14T22:13:20Z");
    // Supplier, name, version, unique identifier, hash + algorithm, licence:
    // the per-component six.
    let pkgs = v["packages"].as_array().unwrap();
    let p = pkgs.iter().find(|p| p["name"] == "zlib/lib").expect("zlib present");
    assert_eq!(p["supplier"], "Organization: Ur Project");
    assert_eq!(p["versionInfo"], "3.5.7-4");
    assert_eq!(p["licenseDeclared"], "Zlib");
    assert_eq!(p["checksums"][0]["algorithm"], "SHA256");
    assert_eq!(p["checksums"][0]["checksumValue"], "cd".repeat(32));
    assert_eq!(p["externalRefs"][0]["referenceType"], "purl");
    assert_eq!(
        p["externalRefs"][0]["referenceLocator"],
        "pkg:rpm/ur/zlib@3.5.7-4?arch=x86_64&subpkg=lib"
    );
    // Dependency relationship: the element the 2021 minimum already required.
    assert!(v["relationships"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["relationshipType"] == "DEPENDS_ON"));
}

#[test]
fn cyclonedx_carries_the_same_facts() {
    let v: serde_json::Value = serde_json::from_str(&Format::CycloneDx.render(&doc())).unwrap();
    assert_eq!(v["specVersion"], "1.6");
    assert_eq!(v["metadata"]["timestamp"], "2023-11-14T22:13:20Z");
    let c = v["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "zlib/lib")
        .expect("zlib present");
    assert_eq!(c["version"], "3.5.7-4");
    assert_eq!(c["licenses"][0]["expression"], "Zlib");
    assert_eq!(c["hashes"][0]["content"], "cd".repeat(32));
    assert_eq!(c["purl"], "pkg:rpm/ur/zlib@3.5.7-4?arch=x86_64&subpkg=lib");
}

/// Both formats describe the same set; a component in one and not the other
/// would mean the shared model was not actually shared.
#[test]
fn the_two_formats_agree_on_the_component_set() {
    let d = doc();
    let spdx: serde_json::Value = serde_json::from_str(&Format::Spdx.render(&d)).unwrap();
    let cdx: serde_json::Value = serde_json::from_str(&Format::CycloneDx.render(&d)).unwrap();
    let mut from_spdx: Vec<String> = spdx["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["externalRefs"][0]["referenceLocator"].as_str())
        .map(str::to_string)
        .collect();
    let mut from_cdx: Vec<String> = cdx["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["purl"].as_str().unwrap().to_string())
        .collect();
    from_spdx.sort();
    from_cdx.sort();
    assert_eq!(from_spdx, from_cdx);
    assert_eq!(from_cdx.len(), 3);
}

/// An unidentifiable licence must reach the document as a declared ref rather
/// than vanishing from it -- the one thing sbom.md is explicit about.
#[test]
fn an_unidentified_licence_survives_into_both_documents() {
    let d = doc();
    let spdx: serde_json::Value = serde_json::from_str(&Format::Spdx.render(&d)).unwrap();
    assert_eq!(
        spdx["hasExtractedLicensingInfos"][0]["licenseId"],
        "LicenseRef-public-domain"
    );
    let cdx: serde_json::Value = serde_json::from_str(&Format::CycloneDx.render(&d)).unwrap();
    assert!(cdx["components"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["licenses"][0]["expression"] == "LicenseRef-public-domain"));
}

#[test]
fn an_out_of_range_or_self_edge_is_dropped_not_a_panic() {
    let mut d = doc();
    d.components[0].depends_on = vec![99, 0, 1];
    for format in [Format::Spdx, Format::CycloneDx] {
        let v: serde_json::Value = serde_json::from_str(&format.render(&d)).unwrap();
        assert!(v.is_object(), "{format:?}");
    }
    d.canonicalize();
    assert_eq!(d.components[0].depends_on, vec![1]);
    let spdx: serde_json::Value = serde_json::from_str(&Format::Spdx.render(&d)).unwrap();
    let ids: Vec<&str> = spdx["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["SPDXID"].as_str().unwrap())
        .collect();
    for r in spdx["relationships"].as_array().unwrap() {
        assert!(ids.contains(&r["relatedSpdxElement"].as_str().unwrap()), "{r}");
    }
    let cdx: serde_json::Value = serde_json::from_str(&Format::CycloneDx.render(&d)).unwrap();
    let row = &cdx["dependencies"][1];
    assert_eq!(row["dependsOn"].as_array().unwrap().len(), 1);
}

#[test]
fn spdx_ids_stay_unique_and_edges_resolve_when_names_sanitize_alike() {
    let mut a = component("a_b", "bin", "MIT");
    a.depends_on = vec![1];
    let mut d = Document {
        components: vec![
            a,
            component("a-b", "bin", "MIT"),
            component("foo-lib", "data", "MIT"),
            component("foo", "lib-data", "MIT"),
        ],
        ..doc()
    };
    d.canonicalize();
    let v: serde_json::Value = serde_json::from_str(&Format::Spdx.render(&d)).unwrap();
    let pkgs = v["packages"].as_array().unwrap();
    let mut ids: Vec<&str> = pkgs.iter().map(|p| p["SPDXID"].as_str().unwrap()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), pkgs.len());
    let id_of = |name: &str| {
        pkgs.iter().find(|p| p["name"] == name).unwrap()["SPDXID"].as_str().unwrap().to_string()
    };
    let dep = v["relationships"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["relationshipType"] == "DEPENDS_ON")
        .unwrap();
    assert_eq!(dep["spdxElementId"], id_of("a_b/bin").as_str());
    assert_eq!(dep["relatedSpdxElement"], id_of("a-b/bin").as_str());
}
