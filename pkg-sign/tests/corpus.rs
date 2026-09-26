//! Runs every vector under `../test-corpus/signatures/<category>/index.toml`
//! through `verify_bytes`, asserting the outcome the index declares.

use std::fs;
use std::path::{Path, PathBuf};

use pkg_sign::Error;

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-corpus/signatures")
}

fn check(pubkey_hex: &str, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let pubkey = pkg_sign::decode_pubkey(pubkey_hex).expect("corpus pubkey decodes");
    let sig = pkg_sign::Signature::from_hex(&hex::encode(sig))?;
    pkg_sign::verify_bytes(&pubkey, msg, &sig)
}

fn run(category: &str) -> usize {
    let dir = corpus().join(category);
    let index: toml::Table = fs::read_to_string(dir.join("index.toml")).unwrap().parse().unwrap();
    let vectors = index["vector"].as_array().unwrap();
    for v in vectors {
        let field = |k: &str| v[k].as_str().unwrap();
        let msg = fs::read(dir.join(field("message_file"))).unwrap();
        let sig = fs::read(dir.join(field("signature_file"))).unwrap();
        let got = check(field("pubkey"), &msg, &sig);
        let ok = match (field("expect"), v.get("mutation").and_then(|m| m.as_str())) {
            ("ok", _) => got.is_ok(),
            ("reject", Some("sig-truncated")) => matches!(got, Err(Error::InvalidSignatureLength)),
            ("reject", _) => matches!(got, Err(Error::VerificationFailed)),
            (other, _) => panic!("{category}/{}: unknown expect {other:?}", field("file")),
        };
        assert!(ok, "{category}/{}: {}: got {got:?}", field("file"), field("description"));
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
