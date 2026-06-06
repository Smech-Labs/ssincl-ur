use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Deserialize, Debug)]
struct Index {
    #[serde(default, rename = "vector")]
    vectors: Vec<Vector>,
}

#[derive(Deserialize, Debug)]
struct Vector {
    file: String,
    #[allow(dead_code)]
    description: String,
    expect: String,
    #[serde(default)]
    canonical_check: Option<String>,
    #[serde(default)]
    canonical_sha256: Option<String>,
    #[serde(default)]
    error_kind: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    property: Option<String>,
}

fn corpus_root() -> PathBuf {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    crate_dir
        .parent()
        .expect("crate has a parent (workspace root)")
        .join("test-corpus")
        .join("manifests")
}

fn load_index(category: &str) -> Index {
    let path = corpus_root().join(category).join("index.toml");
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    toml::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "parse {}: {e}; expected schema [[vector]] file=... description=... expect=...",
            path.display()
        )
    })
}

fn fixture_files(category: &str) -> Vec<String> {
    let dir = corpus_root().join(category);
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir).unwrap_or_else(|e| panic!("read dir {}: {e}", dir.display())) {
        let entry = entry.expect("entry");
        let path = entry.path();
        let name = match path.file_name().and_then(|s| s.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };
        if name == "index.toml" || name == "README.md" {
            continue;
        }
        out.push(name);
    }
    out.sort();
    out
}

fn read_fixture(category: &str, file: &str) -> Vec<u8> {
    let path = corpus_root().join(category).join(file);
    fs::read(&path).unwrap_or_else(|e| panic!("read fixture {}: {e}", path.display()))
}

#[test]
fn corpus_index_covers_every_fixture() {
    for category in ["canonical", "happy", "malformed"] {
        let index = load_index(category);
        let listed: Vec<&str> = index.vectors.iter().map(|v| v.file.as_str()).collect();
        for file in fixture_files(category) {
            assert!(
                listed.contains(&file.as_str()),
                "fixture {category}/{file} not listed in {category}/index.toml"
            );
        }
        for vec in &index.vectors {
            let path = corpus_root().join(category).join(&vec.file);
            assert!(
                path.exists(),
                "{category}/index.toml lists {} but no such file exists",
                vec.file
            );
        }
    }
}

#[test]
fn corpus_happy_parses_and_round_trips() {
    let index = load_index("happy");
    for vec in &index.vectors {
        assert_eq!(vec.expect, "ok", "happy vectors must expect ok");
        let bytes = read_fixture("happy", &vec.file);
        let manifest = pkg_format::parse(&bytes)
            .unwrap_or_else(|e| panic!("happy/{}: parse failed: {e}", vec.file));
        let written = pkg_format::write(&manifest);
        let reparsed = pkg_format::parse(&written)
            .unwrap_or_else(|e| panic!("happy/{}: write -> parse failed: {e}", vec.file));
        assert_eq!(
            manifest, reparsed,
            "happy/{}: round-trip changed the manifest",
            vec.file
        );
        let written2 = pkg_format::write(&reparsed);
        assert_eq!(
            written, written2,
            "happy/{}: write is not idempotent",
            vec.file
        );
        let _ = (&vec.notes, &vec.error_kind, &vec.property, &vec.canonical_check);
    }
}

#[test]
fn corpus_canonical_round_trips_and_canonical_idempotent() {
    use sha2::{Digest, Sha256};

    let index = load_index("canonical");
    for vec in &index.vectors {
        assert_eq!(vec.expect, "ok", "canonical vectors must expect ok");
        let bytes = read_fixture("canonical", &vec.file);
        let manifest = pkg_format::parse(&bytes)
            .unwrap_or_else(|e| panic!("canonical/{}: parse failed: {e}", vec.file));
        let canon1 = pkg_format::canonical_bytes(&manifest);
        let manifest2 = pkg_format::parse(&canon1)
            .unwrap_or_else(|e| panic!("canonical/{}: parse(canonical) failed: {e}", vec.file));
        assert_eq!(
            manifest, manifest2,
            "canonical/{}: canonicalization changed the manifest semantically",
            vec.file
        );
        let canon2 = pkg_format::canonical_bytes(&manifest2);
        assert_eq!(
            canon1, canon2,
            "canonical/{}: canonical_bytes is not idempotent",
            vec.file
        );

        match (vec.canonical_check.as_deref(), &vec.canonical_sha256) {
            (Some("pending"), _) | (None, _) => {
                panic!(
                    "canonical/{}: canonical_check must name a property and pin canonical_sha256",
                    vec.file
                );
            }
            (Some(_), None) => {
                panic!(
                    "canonical/{}: canonical_check is set but canonical_sha256 is missing",
                    vec.file
                );
            }
            (Some(_), Some(expected)) => {
                let actual = format!("{:x}", Sha256::digest(&canon1));
                assert_eq!(
                    &actual, expected,
                    "canonical/{}: canonical_bytes hash mismatch (expected {expected}, got {actual})",
                    vec.file
                );
            }
        }
    }
}

#[test]
fn corpus_malformed_rejected() {
    let index = load_index("malformed");
    for vec in &index.vectors {
        assert_eq!(vec.expect, "error", "malformed vectors must expect error");
        let bytes = read_fixture("malformed", &vec.file);
        let result = pkg_format::parse(&bytes);
        match result {
            Err(e) => {
                let msg = e.to_string();
                if let Some(kind) = expected_substring(vec.error_kind.as_deref()) {
                    assert!(
                        msg.contains(kind),
                        "malformed/{} (kind={:?}): error {msg:?} did not mention {kind:?}",
                        vec.file,
                        vec.error_kind
                    );
                }
            }
            Ok(_) => panic!("malformed/{}: expected parse to fail", vec.file),
        }
    }
}

fn expected_substring(kind: Option<&str>) -> Option<&'static str> {
    match kind? {
        "empty-input" => Some("missing"),
        "syntax" => Some("TOML"),
        "missing-required-field" => Some("missing"),
        "bad-mode-format" => Some("mode"),
        "symlink-with-sha" => Some("unknown field"),
        "symlink-missing-target" => Some("missing"),
        "unknown-arch" => Some("arch"),
        "type-mismatch" => Some("TOML"),
        "duplicate-file-path" => Some("duplicate"),
        "bad-spdx" => Some("spdx"),
        "negative-size" => Some("TOML"),
        "unknown-field" => Some("unknown field"),
        "bad-hash-length" => Some("sha256"),
        "unknown-signature-algo" => Some("ed25519"),
        "unknown-payload-algo" => Some("tar.zst"),
        "relative-path" => Some("path"),
        "bad-utf8" => Some("UTF-8"),
        "bad-signature-hex-length" => Some("expected"),
        "bad-signature-hex-chars" => Some("lowercase hex"),
        "bad-meta-field" => Some("meta field"),
        _ => None,
    }
}
