//! Runs every vector under `../test-corpus/signatures/<category>/index.toml`
//! through `verify_bytes`, asserting the outcome the index declares.

use std::fs;
use std::path::{Path, PathBuf};

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-corpus/signatures")
}

/// Verify one vector; any decode failure counts as a rejection.
fn verifies(pubkey_hex: &str, msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pubkey) = pkg_sign::decode_pubkey(pubkey_hex) else {
        return false;
    };
    let Ok(sig) = <[u8; 64]>::try_from(sig) else {
        return false;
    };
    pkg_sign::verify_bytes(&pubkey, msg, &pkg_sign::Signature::from_bytes(sig)).is_ok()
}

fn run(category: &str) -> usize {
    let dir = corpus().join(category);
    let index: toml::Table = fs::read_to_string(dir.join("index.toml")).unwrap().parse().unwrap();
    let vectors = index["vector"].as_array().unwrap();
    for v in vectors {
        let field = |k: &str| v[k].as_str().unwrap();
        let msg = fs::read(dir.join(field("message_file"))).unwrap();
        let sig = fs::read(dir.join(field("signature_file"))).unwrap();
        let want = match field("expect") {
            "ok" => true,
            "reject" => false,
            other => panic!("{category}/{}: unknown expect {other:?}", field("file")),
        };
        assert_eq!(
            verifies(field("pubkey"), &msg, &sig),
            want,
            "{category}/{}: {}",
            field("file"),
            field("description")
        );
    }
    vectors.len()
}

#[test]
fn rfc8032_vectors_verify() {
    assert_eq!(run("valid"), 4);
}

#[test]
fn tampered_vectors_are_refused() {
    assert_eq!(run("tampered"), 10);
}

#[test]
fn wrong_key_vectors_are_refused() {
    assert_eq!(run("wrong-key"), 6);
}
