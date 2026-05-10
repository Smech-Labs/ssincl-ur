//! verify_target: TargetFile entry vs the actual blob bytes.
//!
//! This is the bottom-half hash check that pkg-tuf does on behalf of
//! consumers (pkg-install) once a Targets envelope has chain-verified. The
//! relevant attack class is "served bytes don't match what Targets declared",
//! whether by length or by per-algorithm hash.

use std::collections::BTreeMap;

use pkg_tuf::{Error, TargetFile, verify_target};
use sha2::Digest;

fn target_with(length: u64, sha256_hex: &str) -> TargetFile {
    let mut hashes = BTreeMap::new();
    hashes.insert("sha256".to_string(), sha256_hex.to_string());
    TargetFile { length, hashes }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(bytes))
}

#[test]
fn matching_length_and_hash_passes() {
    let blob = b"hello, urlinux\n";
    let t = target_with(blob.len() as u64, &sha256_hex(blob));
    verify_target(&t, blob).unwrap();
}

#[test]
fn length_mismatch_is_caught_before_hash() {
    let blob = b"shorter";
    let t = target_with(1024, &sha256_hex(blob));
    let err = verify_target(&t, blob).unwrap_err();
    match err {
        Error::TargetLengthMismatch { expected: 1024, got: 7 } => {}
        other => panic!("expected length mismatch, got {other:?}"),
    }
}

#[test]
fn hash_mismatch_with_correct_length_is_caught() {
    let blob = b"hello, urlinux\n";
    let t = target_with(
        blob.len() as u64,
        "9999999999999999999999999999999999999999999999999999999999999999",
    );
    let err = verify_target(&t, blob).unwrap_err();
    match err {
        Error::TargetHashMismatch { algorithm } if algorithm == "sha256" => {}
        other => panic!("expected hash mismatch, got {other:?}"),
    }
}

#[test]
fn unsupported_hash_algorithm_is_surfaced() {
    let blob = b"abc";
    let mut hashes = BTreeMap::new();
    hashes.insert("blake2b-512".to_string(), "deadbeef".to_string());
    let t = TargetFile {
        length: blob.len() as u64,
        hashes,
    };
    let err = verify_target(&t, blob).unwrap_err();
    match err {
        Error::UnsupportedHashAlgorithm(name) if name == "blake2b-512" => {}
        other => panic!("expected unsupported algorithm, got {other:?}"),
    }
}

#[test]
fn empty_hashes_map_passes_when_length_matches() {
    // The hashes map is BTreeMap; an empty map is a degenerate case but the
    // semantic is "no per-algorithm checks, just length." We accept it for
    // forward compatibility with future TargetFile shapes (e.g. a target
    // that's trustable purely by signed length and out-of-band attestation).
    // If callers want to require at least one hash, that's policy on top.
    let blob = b"abcd";
    let t = TargetFile {
        length: blob.len() as u64,
        hashes: BTreeMap::new(),
    };
    verify_target(&t, blob).unwrap();
}

#[test]
fn multiple_hashes_all_must_match() {
    let blob = b"abc";
    let mut hashes = BTreeMap::new();
    hashes.insert("sha256".to_string(), sha256_hex(blob));
    hashes.insert(
        "blake2b-512".to_string(),
        "deadbeef".to_string(),
    );
    let t = TargetFile {
        length: blob.len() as u64,
        hashes,
    };
    // Iteration order over BTreeMap is sorted; "blake2b-512" comes before
    // "sha256" lexicographically, so the unknown-algorithm error trips
    // first. Either rejection is fine for the security property; we just
    // pin the deterministic order so this test isn't flaky.
    let err = verify_target(&t, blob).unwrap_err();
    match err {
        Error::UnsupportedHashAlgorithm(name) if name == "blake2b-512" => {}
        other => panic!("expected unsupported algorithm first, got {other:?}"),
    }
}
