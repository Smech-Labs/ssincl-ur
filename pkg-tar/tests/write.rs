use std::collections::{BTreeMap, HashMap};
use std::io::{Cursor, Read};

use pkg_format::{
    Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef, Signature,
};
use pkg_tar::{Closure, Error, Sha256, TufSnapshot, write_bundle};
use pkg_tuf::{Sig, Signed, Snapshot as TufRoleSnapshot, Targets, Timestamp};
use sha2::{Digest, Sha256 as Sha256Hasher};

fn sha256_of(bytes: &[u8]) -> [u8; 32] {
    let d = Sha256Hasher::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn manifest_for_blob(blob: &[u8]) -> Manifest {
    let key = sha256_of(blob);
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: "hello".into(),
            subpkg: "bin".into(),
            version: "1.0.0".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: hex::encode(key),
            size: blob.len() as u64,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable::default(),
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: vec![],
        },
        files: vec![],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn valid_snapshot() -> TufSnapshot {
    let expires = "2099-01-01T00:00:00Z".to_string();
    let targets_signed = Signed {
        signed: Targets::new(1, expires.clone()),
        signatures: Vec::<Sig>::new(),
    };
    let snapshot_signed = Signed {
        signed: TufRoleSnapshot::new(1, expires.clone()),
        signatures: Vec::<Sig>::new(),
    };
    let timestamp_signed = Signed {
        signed: Timestamp::new(1, expires),
        signatures: Vec::<Sig>::new(),
    };
    TufSnapshot {
        targets: targets_signed.to_json_bytes().unwrap(),
        snapshot: snapshot_signed.to_json_bytes().unwrap(),
        timestamp: timestamp_signed.to_json_bytes().unwrap(),
    }
}

fn good_closure() -> (Closure, Vec<u8>) {
    let blob = b"hello-payload-bytes".to_vec();
    let m = manifest_for_blob(&blob);
    let key = sha256_of(&blob);
    let mut data_blobs: HashMap<Sha256, Vec<u8>> = HashMap::new();
    data_blobs.insert(key, blob.clone());
    (
        Closure {
            manifests: vec![m],
            data_blobs,
        },
        blob,
    )
}

fn read_tar_zst_entries(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(bytes)).unwrap();
    let mut archive = tar::Archive::new(decoder);
    let mut out = BTreeMap::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().into_owned();
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).unwrap();
        out.insert(path, buf);
    }
    out
}

#[test]
fn roundtrip_one_manifest_one_blob() {
    let (closure, blob) = good_closure();
    let snap = valid_snapshot();
    let mut out = Vec::new();
    write_bundle(&closure, &snap, &mut out).unwrap();

    let entries = read_tar_zst_entries(&out);
    let key_hex = hex::encode(sha256_of(&blob));
    let expected_blob_path = format!("data/{}/{}/{}", &key_hex[..2], &key_hex[2..4], key_hex);
    let expected_manifest_path = "pkgs/hello/bin/1.0.0/1/x86_64/pkg-meta".to_string();

    assert_eq!(
        entries.get(&expected_blob_path).map(|v| v.as_slice()),
        Some(blob.as_slice())
    );
    assert_eq!(
        entries.get(&expected_manifest_path),
        Some(&pkg_format::canonical_bytes(&closure.manifests[0]))
    );
    assert!(entries.contains_key("metadata/targets.json"));
    assert!(entries.contains_key("metadata/snapshot.json"));
    assert!(entries.contains_key("metadata/timestamp.json"));
    assert_eq!(entries.len(), 5);
}

#[test]
fn locale_modifier_subpkg_is_path_safe_encoded() {
    // A logical subpkg like `lang/en@boldquot` must land on the
    // repo_layout::encode_subpkg_path form (`@` -> `\x40`) so the
    // bundle extracts into the same on-disk layout the rest of the
    // system (dispatcher / repo-server / pkg-cli) publishes. The
    // raw `@` form would make pkg-tar's "extracts straight into a
    // fresh repo directory" claim false for any locale-modifier
    // subpackage.
    let blob = b"locale-payload".to_vec();
    let mut m = manifest_for_blob(&blob);
    m.package.subpkg = "lang/en@boldquot".into();
    let key = sha256_of(&blob);
    let mut data_blobs: HashMap<Sha256, Vec<u8>> = HashMap::new();
    data_blobs.insert(key, blob.clone());
    let closure = Closure {
        manifests: vec![m],
        data_blobs,
    };
    let snap = valid_snapshot();
    let mut out = Vec::new();
    write_bundle(&closure, &snap, &mut out).unwrap();

    let entries = read_tar_zst_entries(&out);
    let encoded = r"pkgs/hello/lang/en\x40boldquot/1.0.0/1/x86_64/pkg-meta";
    let raw = "pkgs/hello/lang/en@boldquot/1.0.0/1/x86_64/pkg-meta";
    assert!(entries.contains_key(encoded), "expected encoded subpkg path");
    assert!(!entries.contains_key(raw), "raw `@` subpkg path must not leak");
}

#[test]
fn entry_order_is_sorted_by_path() {
    let (closure, _) = good_closure();
    let snap = valid_snapshot();
    let mut out = Vec::new();
    write_bundle(&closure, &snap, &mut out).unwrap();

    let decoder = zstd::stream::read::Decoder::new(Cursor::new(&out[..])).unwrap();
    let mut archive = tar::Archive::new(decoder);
    let paths: Vec<String> = archive
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
        .collect();
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted, "tar entries must be emitted in sorted order");
}

#[test]
fn deterministic_output_byte_identical_across_writes() {
    let (closure, _) = good_closure();
    let snap = valid_snapshot();
    let mut a = Vec::new();
    let mut b = Vec::new();
    write_bundle(&closure, &snap, &mut a).unwrap();
    write_bundle(&closure, &snap, &mut b).unwrap();
    assert_eq!(a, b, "two writes of the same closure must be byte-identical");
}

#[test]
fn invalid_payload_sha256_hex_rejected() {
    let (mut closure, _) = good_closure();
    closure.manifests[0].payload.sha256 = "not-hex".into();
    let snap = valid_snapshot();
    let mut out = Vec::new();
    match write_bundle(&closure, &snap, &mut out) {
        Err(Error::InvalidPayloadSha256Hex { value }) => assert_eq!(value, "not-hex"),
        other => panic!("unexpected: {other:?}"),
    }
    assert!(out.is_empty(), "no bytes emitted on validation error");
}

#[test]
fn uppercase_hex_payload_sha256_rejected() {
    // Regression: pre-fix, decode_payload_sha256 used
    // `is_ascii_hexdigit()` which accepts both upper- and lowercase
    // hex. The data/<sha>/... blob_path layout always uses lowercase
    // (hex::encode emits lowercase); the manifest, however, is
    // written verbatim into the tar via pkg_format::canonical_bytes.
    // So an uppercase-hex manifest sha used to slip past validation
    // and the bundle ended up internally inconsistent: a lowercase
    // blob path referenced by an uppercase manifest hex string.
    // Reject uppercase up front so both representations agree.
    let (mut closure, _) = good_closure();
    let mixed_case = "AABBCCDDEEFF00112233445566778899aabbccddeeff00112233445566778899";
    closure.manifests[0].payload.sha256 = mixed_case.to_string();
    let snap = valid_snapshot();
    let mut out = Vec::new();
    match write_bundle(&closure, &snap, &mut out) {
        Err(Error::InvalidPayloadSha256Hex { value }) => assert_eq!(value, mixed_case),
        other => panic!("uppercase hex should be rejected, got {other:?}"),
    }
    assert!(out.is_empty(), "no bytes emitted on validation error");
}

#[test]
fn wrong_length_but_all_hex_payload_sha256_rejected_cleanly() {
    // 62 hex chars decode to 31 bytes; if the length-vs-hex guard's
    // `||` were weakened to `&&`, the early `Err` path would be
    // skipped and the subsequent `copy_from_slice([0u8; 32], &31bytes)`
    // would panic. Asserting a clean `InvalidPayloadSha256Hex` error
    // here kills that mutant.
    let (mut closure, _) = good_closure();
    closure.manifests[0].payload.sha256 = "ab".repeat(31);
    let snap = valid_snapshot();
    let mut out = Vec::new();
    match write_bundle(&closure, &snap, &mut out) {
        Err(Error::InvalidPayloadSha256Hex { value }) => assert_eq!(value, "ab".repeat(31)),
        other => panic!("unexpected: {other:?}"),
    }
    assert!(out.is_empty());
}

#[test]
fn missing_blob_rejected() {
    let (mut closure, _) = good_closure();
    closure.data_blobs.clear();
    let snap = valid_snapshot();
    let mut out = Vec::new();
    match write_bundle(&closure, &snap, &mut out) {
        Err(Error::MissingBlob { sha256_hex }) => {
            assert_eq!(sha256_hex, closure.manifests[0].payload.sha256);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(out.is_empty());
}

#[test]
fn blob_hash_mismatch_rejected() {
    let (mut closure, blob) = good_closure();
    let key = sha256_of(&blob);
    closure.data_blobs.insert(key, b"tampered".to_vec());
    closure.manifests[0].payload.size = b"tampered".len() as u64;
    let snap = valid_snapshot();
    let mut out = Vec::new();
    match write_bundle(&closure, &snap, &mut out) {
        Err(Error::BlobHashMismatch { key_hex, actual_hex }) => {
            assert_eq!(key_hex, hex::encode(key));
            assert_eq!(actual_hex, hex::encode(sha256_of(b"tampered")));
            assert_ne!(key_hex, actual_hex);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(out.is_empty());
}

#[test]
fn orphan_blob_in_data_blobs_rejected() {
    // Regression: pre-fix, validate_closure checked
    // manifest -> data_blobs but not the reverse. A
    // closure constructor that over-included (e.g., a graph-walker
    // shipping a whole repo's blob set) would silently emit the
    // extras into the tar, and a hostile constructor could smuggle
    // arbitrary bytes into the self-verifying bundle through them.
    // Add a blob whose key is NOT referenced by any manifest and
    // assert OrphanBlob fires before the bundle is emitted.
    let (mut closure, _) = good_closure();
    let stranger_bytes = b"definitely not in any manifest".to_vec();
    let stranger_key = sha256_of(&stranger_bytes);
    closure.data_blobs.insert(stranger_key, stranger_bytes);
    let snap = valid_snapshot();
    let mut out = Vec::new();
    match write_bundle(&closure, &snap, &mut out) {
        Err(Error::OrphanBlob { sha256_hex }) => {
            assert_eq!(sha256_hex, hex::encode(stranger_key));
        }
        other => panic!("expected OrphanBlob, got {other:?}"),
    }
    assert!(out.is_empty(), "no bytes emitted on validation error");
}

#[test]
fn blob_size_mismatch_rejected() {
    let (mut closure, blob) = good_closure();
    closure.manifests[0].payload.size = (blob.len() as u64) + 1;
    let snap = valid_snapshot();
    let mut out = Vec::new();
    match write_bundle(&closure, &snap, &mut out) {
        Err(Error::BlobSizeMismatch {
            sha256_hex,
            expected,
            actual,
        }) => {
            assert_eq!(sha256_hex, closure.manifests[0].payload.sha256);
            assert_eq!(expected, blob.len() as u64 + 1);
            assert_eq!(actual, blob.len() as u64);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(out.is_empty());
}

#[test]
fn invalid_tuf_targets_rejected() {
    let (closure, _) = good_closure();
    let mut snap = valid_snapshot();
    snap.targets = b"not-json".to_vec();
    let mut out = Vec::new();
    match write_bundle(&closure, &snap, &mut out) {
        Err(Error::InvalidTufEnvelope { role, .. }) => assert_eq!(role, "targets"),
        other => panic!("unexpected: {other:?}"),
    }
    assert!(out.is_empty());
}

#[test]
fn invalid_tuf_snapshot_rejected() {
    let (closure, _) = good_closure();
    let mut snap = valid_snapshot();
    snap.snapshot = b"not-json".to_vec();
    let mut out = Vec::new();
    match write_bundle(&closure, &snap, &mut out) {
        Err(Error::InvalidTufEnvelope { role, .. }) => assert_eq!(role, "snapshot"),
        other => panic!("unexpected: {other:?}"),
    }
    assert!(out.is_empty());
}

#[test]
fn invalid_tuf_timestamp_rejected() {
    let (closure, _) = good_closure();
    let mut snap = valid_snapshot();
    snap.timestamp = b"not-json".to_vec();
    let mut out = Vec::new();
    match write_bundle(&closure, &snap, &mut out) {
        Err(Error::InvalidTufEnvelope { role, .. }) => assert_eq!(role, "timestamp"),
        other => panic!("unexpected: {other:?}"),
    }
    assert!(out.is_empty());
}

#[test]
fn closure_validation_runs_before_snapshot_validation() {
    // Both layers fail. The writer must surface the closure layer first
    // so callers see the most-actionable error (their own closure is
    // typically easier to fix than the TUF snapshot from upstream).
    let (mut closure, _) = good_closure();
    closure.manifests[0].payload.sha256 = "not-hex".into();
    let mut snap = valid_snapshot();
    snap.targets = b"not-json".to_vec();
    let mut out = Vec::new();
    match write_bundle(&closure, &snap, &mut out) {
        Err(Error::InvalidPayloadSha256Hex { .. }) => (),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn empty_closure_with_valid_snapshot_emits_metadata_only() {
    let closure = Closure {
        manifests: vec![],
        data_blobs: HashMap::new(),
    };
    let snap = valid_snapshot();
    let mut out = Vec::new();
    write_bundle(&closure, &snap, &mut out).unwrap();
    let entries = read_tar_zst_entries(&out);
    assert_eq!(entries.len(), 3);
    assert!(entries.contains_key("metadata/targets.json"));
    assert!(entries.contains_key("metadata/snapshot.json"));
    assert!(entries.contains_key("metadata/timestamp.json"));
}

#[test]
fn data_blobs_paths_use_two_level_shard() {
    let (closure, blob) = good_closure();
    let snap = valid_snapshot();
    let mut out = Vec::new();
    write_bundle(&closure, &snap, &mut out).unwrap();
    let entries = read_tar_zst_entries(&out);
    let key_hex = hex::encode(sha256_of(&blob));
    let path = format!("data/{}/{}/{}", &key_hex[..2], &key_hex[2..4], key_hex);
    assert!(
        entries.contains_key(&path),
        "blob must live at the two-level-sharded path; entries = {:?}",
        entries.keys().collect::<Vec<_>>()
    );
}

#[test]
fn pkg_meta_path_over_100_bytes_is_emitted() {
    let blob = b"long-name-payload".to_vec();
    let mut m = manifest_for_blob(&blob);
    m.package.name = "a".repeat(80);
    m.package.subpkg = "lang/en@boldquot".into();
    let key = sha256_of(&blob);
    let mut data_blobs: HashMap<Sha256, Vec<u8>> = HashMap::new();
    data_blobs.insert(key, blob);
    let closure = Closure {
        manifests: vec![m.clone()],
        data_blobs,
    };
    let mut out = Vec::new();
    write_bundle(&closure, &valid_snapshot(), &mut out).unwrap();

    let entries = read_tar_zst_entries(&out);
    let meta_path = entries
        .keys()
        .find(|p| p.starts_with("pkgs/"))
        .expect("pkg-meta entry");
    assert!(meta_path.len() > 100, "{meta_path}");
    assert!(meta_path.starts_with(&format!("pkgs/{}/", m.package.name)));
    assert_eq!(entries[meta_path], pkg_format::canonical_bytes(&m));
}

#[test]
fn empty_closure_round_trips_as_metadata_only() {
    let closure = Closure { manifests: vec![], data_blobs: HashMap::new() };
    let mut out = Vec::new();
    write_bundle(&closure, &valid_snapshot(), &mut out).unwrap();
    let back = pkg_tar::read_bundle(std::io::Cursor::new(&out)).unwrap().into_closure();
    assert!(back.manifests.is_empty());
    assert!(back.data_blobs.is_empty());
}

struct FlushFails(Vec<u8>);

impl std::io::Write for FlushFails {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("flush failed"))
    }
}

#[test]
fn final_flush_error_fails_the_write() {
    let (closure, _) = good_closure();
    let err = write_bundle(&closure, &valid_snapshot(), FlushFails(Vec::new())).unwrap_err();
    assert!(matches!(err, Error::Io(ref e) if e.to_string() == "flush failed"), "{err:?}");
}
