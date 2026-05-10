use std::path::PathBuf;

use serde::Deserialize;
use sha2::{Digest, Sha256};

fn corpus_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest.parent().unwrap().join("test-corpus").join("payloads")
}

#[derive(Deserialize)]
struct IndexFile {
    vector: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    file: String,
    sha256: String,
    #[serde(default)]
    size: Option<u64>,
}

fn load_index(category: &str) -> (PathBuf, IndexFile) {
    let dir = corpus_root().join(category);
    let idx_text = std::fs::read_to_string(dir.join("index.toml")).unwrap();
    let idx: IndexFile = toml::from_str(&idx_text).unwrap();
    (dir, idx)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

#[test]
fn happy_payloads_have_declared_sha256_and_decompress() {
    let (dir, idx) = load_index("happy");
    for v in idx.vector {
        let bytes = std::fs::read(dir.join(&v.file)).unwrap();
        assert_eq!(sha256_hex(&bytes), v.sha256, "outer sha mismatch for {}", v.file);
        if let Some(size) = v.size {
            assert_eq!(bytes.len() as u64, size, "outer size mismatch for {}", v.file);
        }
        let mut decompressed: Vec<u8> = Vec::new();
        let mut decoder = zstd::stream::read::Decoder::new(&bytes[..]).unwrap();
        std::io::copy(&mut decoder, &mut decompressed).unwrap();
        // tar end-of-archive is 1024 zero bytes; full-block-padded archives are larger
        assert!(decompressed.len() % 512 == 0, "tar not block-aligned for {}", v.file);
    }
}

#[test]
fn tampered_payloads_match_their_declared_sha() {
    let (dir, idx) = load_index("tampered");
    for v in idx.vector {
        let bytes = std::fs::read(dir.join(&v.file)).unwrap();
        assert_eq!(sha256_hex(&bytes), v.sha256, "outer sha mismatch for {}", v.file);
    }
}

#[test]
fn truncated_payloads_match_their_declared_sha() {
    let (dir, idx) = load_index("truncated");
    for v in idx.vector {
        let bytes = std::fs::read(dir.join(&v.file)).unwrap();
        assert_eq!(sha256_hex(&bytes), v.sha256, "outer sha mismatch for {}", v.file);
    }
}
