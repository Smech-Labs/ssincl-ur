//! What a rendered document holds, and that it holds it identically every time.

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
        signer: String::new(),
        supplier: None,
        supplier_name: None,
        attestation: None,
        depends_on: Vec::new(),
    }
}

fn doc() -> Document {
    let mut openssl = component("openssl", "bin", "Apache-2.0");
    openssl.depends_on = vec![2];
    let mut zlib = component("zlib", "lib", "Zlib");
    zlib.signer = "5e".repeat(32);
    zlib.supplier = Some("https://repo.example.invalid/Common".into());
    zlib.attestation = Some(sbom_core::Attestation {
        builder: "dispatch".into(),
        builder_version: "0.0.119".into(),
        record_sha256: "ee".repeat(32),
        record_url: Some("https://repo.example.invalid/Common/provenance/ee/ee/x".into()),
    });
    let mut d = Document {
        subject: Subject::Composition { kind: "slice".into() },
        name: "test-image".into(),
        created: 1_700_000_000,
        tool: Tool { name: "pkg".into(), version: "0.0.38".into() },
        generation: Generation::FromManifests,
        version: None,
        author: None,
        title: None,
        release: None,
        supplier: None,
        components: vec![
            openssl,
            component("tzdata", "data", "LicenseRef-public-domain"),
            zlib,
        ],
    };
    d.canonicalize();
    d
}

/// Recomposing the same closure renders the same bytes.
#[test]
fn a_document_renders_identically_every_time() {
    for format in [Format::Spdx, Format::CycloneDx] {
        let a = format.render(&doc());
        let b = format.render(&doc());
        assert_eq!(a, b, "{format:?} did not reproduce");
    }
}

fn five() -> Document {
    let mut d = doc();
    let mut acl = component("acl", "lib", "LGPL-2.1-or-later");
    acl.depends_on = vec![2];
    d.components.push(acl);
    d.components.push(component("zstd", "bin", "BSD-3-Clause"));
    d.components[0].depends_on = vec![2, 3];
    d.components[4].depends_on = vec![3, 2, 0];
    d
}

fn permuted(d: &Document, perm: &[usize]) -> Document {
    let mut pos = vec![0; perm.len()];
    for (new, &old) in perm.iter().enumerate() {
        pos[old] = new;
    }
    let mut out = d.clone();
    out.components = perm
        .iter()
        .map(|&old| {
            let mut c = d.components[old].clone();
            c.depends_on = c.depends_on.iter().rev().map(|&e| pos[e]).collect();
            c
        })
        .collect();
    out
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    for p in permutations(n - 1) {
        for i in 0..=p.len() {
            let mut q = p.clone();
            q.insert(i, n - 1);
            out.push(q);
        }
    }
    out
}

/// Collection order is the caller's and must not reach the rendered bytes.
#[test]
fn collection_order_does_not_reach_the_document() {
    let mut base = five();
    base.canonicalize();
    let expected: Vec<String> =
        [Format::Spdx, Format::CycloneDx].iter().map(|f| f.render(&base)).collect();
    let perms = permutations(base.components.len());
    assert_eq!(perms.len(), 120);
    for perm in perms {
        let mut d = permuted(&base, &perm);
        d.canonicalize();
        for (format, want) in [Format::Spdx, Format::CycloneDx].iter().zip(&expected) {
            assert_eq!(&format.render(&d), want, "{format:?} {perm:?}");
        }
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
    // The per-component six: supplier, name, version, id, hash, licence.
    let pkgs = v["packages"].as_array().unwrap();
    let p = pkgs.iter().find(|p| p["name"] == "zlib/lib").expect("zlib present");
    assert_eq!(p["supplier"], "Organization: https://repo.example.invalid/Common");
    assert_eq!(p["comment"], format!("signed by ed25519 key {}", "5e".repeat(32)));
    // A key no configured repo vouches for is no supplier anyone can name.
    let tz = pkgs.iter().find(|p| p["name"] == "tzdata/data").expect("tzdata present");
    assert_eq!(tz["supplier"], "NOASSERTION");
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

/// A component in one format and not the other would mean the model was not shared.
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

/// An unidentifiable licence reaches both documents as a declared ref.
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

#[test]
fn rendered_bytes_match_the_checked_in_goldens() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    for (format, file) in [(Format::Spdx, "doc.spdx.json"), (Format::CycloneDx, "doc.cdx.json")] {
        let got = format.render(&five_canonical());
        let path = dir.join(file);
        if std::env::var_os("SBOM_BLESS").is_some() {
            std::fs::write(&path, &got).unwrap();
        }
        let want = std::fs::read_to_string(&path).unwrap();
        assert_eq!(got, want, "{file} drifted; rerun with SBOM_BLESS=1 if deliberate");
    }
}

fn five_canonical() -> Document {
    let mut d = five();
    d.components[1].description = "time zone data".into();
    d.components[1].homepage = "https://example.invalid/tz".into();
    d.title = Some("Example test-image".into());
    d.release = Some("2026.11.3".into());
    d.supplier = Some("The Example Project".into());
    d.author = Some("5e".repeat(32));
    d.canonicalize();
    d
}
