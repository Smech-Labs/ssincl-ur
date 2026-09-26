mod common;

use std::path::{Path, PathBuf};

use common::{directory, make_manifest, regular, symlink};
use pkg_format::{FileEntry, Manifest};
use pkg_payload::{Error, open};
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
    expect: String,
    #[serde(default)]
    fails_at: Option<String>,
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

// The corpus manifests under test-corpus/manifests/ describe other
// payloads, so each vector's manifest is spelled out here.
fn happy_manifest(file: &str, bytes: &[u8]) -> Manifest {
    let files = match file {
        "01-empty.tar.zst" => vec![],
        "02-single-file.tar.zst" => vec![
            directory("/usr", 0o755),
            directory("/usr/bin", 0o755),
            regular("/usr/bin/hello", 0o755, b"hello world"),
        ],
        "03-multi-file-symlink.tar.zst" => vec![
            directory("/usr", 0o755),
            directory("/usr/bin", 0o755),
            regular("/usr/bin/foo", 0o755, b"binary bytes"),
            directory("/usr/lib64", 0o755),
            symlink("/usr/lib64/libfoo.so.2", "libfoo.so.2.4.1"),
            regular("/usr/lib64/libfoo.so.2.4.1", 0o644, b"library bytes"),
        ],
        other => panic!("no manifest for happy vector {other}"),
    };
    let mut m = make_manifest(files);
    m.payload.size = bytes.len() as u64;
    m.payload.sha256 = sha256_hex(bytes);
    m
}

fn non_dirs(p: &Path) -> usize {
    std::fs::read_dir(p)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() { non_dirs(&e.path()) } else { 1 }
        })
        .sum()
}

#[test]
fn happy_vectors_verify_and_extract() {
    let (dir, idx) = load_index("happy");
    for v in idx.vector {
        assert_eq!(v.expect, "ok");
        let bytes = std::fs::read(dir.join(&v.file)).unwrap();
        let manifest = happy_manifest(&v.file, &bytes);
        open(&bytes[..], &manifest).verify_only().unwrap_or_else(|e| panic!("{}: {e}", v.file));
        let dest = tempfile::tempdir().unwrap();
        open(&bytes[..], &manifest)
            .extract_to(dest.path())
            .unwrap_or_else(|e| panic!("{}: {e}", v.file));
        for fe in &manifest.files {
            if let FileEntry::Regular(r) = fe {
                let got = std::fs::read(dest.path().join(&r.path[1..])).unwrap();
                assert_eq!(sha256_hex(&got), r.sha256, "{}: {}", v.file, r.path);
            }
        }
    }
}

fn fails_where_declared(fails_at: &str, e: &Error) -> bool {
    let outer = matches!(
        e,
        Error::OuterSha256Mismatch { .. }
            | Error::OuterSizeMismatch { .. }
            | Error::OuterSizeExceeded { .. }
    );
    match fails_at {
        "outer-sha-or-zstd-decode" => outer || matches!(e, Error::Io(_)),
        "zstd-magic-check" | "zstd-frame-incomplete" | "empty-input" => matches!(e, Error::Io(_)),
        "per-file-sha256" => outer || matches!(e, Error::Sha256Mismatch { .. }),
        // tar treats a clean EOF as the end, so only the outer binding
        // catches a missing end-of-archive marker.
        "tar-eof-marker-missing" => outer,
        other => panic!("unknown fails_at {other}"),
    }
}

#[test]
fn reject_vectors_fail_against_the_manifest_a_victim_holds() {
    let (hdir, hidx) = load_index("happy");
    let v02 = hidx.vector.iter().find(|v| v.file.starts_with("02-")).unwrap();
    let victim = happy_manifest(&v02.file, &std::fs::read(hdir.join(&v02.file)).unwrap());
    for cat in ["tampered", "truncated"] {
        let (dir, idx) = load_index(cat);
        for v in idx.vector {
            assert_eq!(v.expect, "reject");
            let fails_at = v.fails_at.as_deref().unwrap();
            let bytes = std::fs::read(dir.join(&v.file)).unwrap();
            let e = open(&bytes[..], &victim).verify_only().unwrap_err();
            assert!(fails_where_declared(fails_at, &e), "{cat}/{}: {e:?}", v.file);
            let dest = tempfile::tempdir().unwrap();
            let e = open(&bytes[..], &victim).extract_to(dest.path()).unwrap_err();
            assert!(fails_where_declared(fails_at, &e), "{cat}/{}: {e:?}", v.file);
            assert_eq!(non_dirs(dest.path()), 0, "{cat}/{} left files behind", v.file);
        }
    }
}

#[test]
fn content_mutation_fails_the_per_file_check_even_with_its_outer_hash_bound() {
    let (dir, _) = load_index("tampered");
    let bytes = std::fs::read(dir.join("03-content-mutation.tar.zst")).unwrap();
    let manifest = happy_manifest("02-single-file.tar.zst", &bytes);
    let dest = tempfile::tempdir().unwrap();
    let e = open(&bytes[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(e, Error::Sha256Mismatch { ref path, .. } if path == "/usr/bin/hello"), "{e:?}");
    assert_eq!(non_dirs(dest.path()), 0);
}
