use std::collections::HashMap;
use std::io::Cursor;

use pkg_format::{
    Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef, Signature,
};
use pkg_tar::{
    BundleReader, Closure, Error, MAX_ENTRIES, MAX_ENTRY_BYTES, MAX_TOTAL_BYTES, MAX_ZSTD_WINDOW_LOG, ReadOptions,
    Sha256, TufSnapshot, read_bundle, read_bundle_with, write_bundle,
};
use pkg_tuf::{Sig, Signed, Snapshot as TufRoleSnapshot, Targets, Timestamp};
use sha2::{Digest, Sha256 as Sha256Hasher};
use tempfile::TempDir;

// ---------- fixtures ----------

fn sha256_of(bytes: &[u8]) -> [u8; 32] {
    let d = Sha256Hasher::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn manifest_for_blob(name: &str, blob: &[u8]) -> Manifest {
    let key = sha256_of(blob);
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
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
    TufSnapshot {
        targets: Signed {
            signed: Targets::new(1, expires.clone()),
            signatures: Vec::<Sig>::new(),
        }
        .to_json_bytes()
        .unwrap(),
        snapshot: Signed {
            signed: TufRoleSnapshot::new(1, expires.clone()),
            signatures: Vec::<Sig>::new(),
        }
        .to_json_bytes()
        .unwrap(),
        timestamp: Signed {
            signed: Timestamp::new(1, expires),
            signatures: Vec::<Sig>::new(),
        }
        .to_json_bytes()
        .unwrap(),
    }
}

fn good_bundle_bytes() -> (Vec<u8>, Manifest, Vec<u8>) {
    let blob = b"hello-payload-bytes".to_vec();
    let m = manifest_for_blob("hello", &blob);
    let key = sha256_of(&blob);
    let mut data_blobs: HashMap<Sha256, Vec<u8>> = HashMap::new();
    data_blobs.insert(key, blob.clone());
    let closure = Closure {
        manifests: vec![m.clone()],
        data_blobs,
    };
    let snap = valid_snapshot();
    let mut out = Vec::new();
    write_bundle(&closure, &snap, &mut out).unwrap();
    (out, m, blob)
}

// Low-level builder that bypasses write_bundle's validation -- used to
// inject surgical defects (unknown paths, duplicate entries, bad blob
// paths, tampered bytes) that write_bundle itself would refuse to emit.
fn build_tar_zst(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let encoder = zstd::stream::write::Encoder::new(&mut out, 0).unwrap();
        let mut builder = tar::Builder::new(encoder);
        for (path, bytes) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_size(bytes.len() as u64);
            header.set_mtime(0);
            header.set_uid(0);
            header.set_gid(0);
            header.set_username("").ok();
            header.set_groupname("").ok();
            header.set_path(path).unwrap();
            header.set_cksum();
            builder.append(&header, *bytes).unwrap();
        }
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap();
    }
    out
}

fn blob_path(key: &[u8; 32]) -> String {
    let hex_str = hex::encode(key);
    format!("data/{}/{}/{}", &hex_str[..2], &hex_str[2..4], hex_str)
}

fn manifest_path(m: &Manifest) -> String {
    format!(
        "pkgs/{}/{}/{}/{}/{}/pkg-meta",
        m.package.name, m.package.subpkg, m.package.version, m.package.release, m.package.arch
    )
}

// ---------- roundtrip + accessors ----------

#[test]
fn roundtrip_one_manifest_one_blob() {
    let (bytes, m, blob) = good_bundle_bytes();
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    assert_eq!(reader.manifests().len(), 1);
    assert_eq!(reader.manifests()[0].package.name, m.package.name);
    let key = sha256_of(&blob);
    let closure = reader.closure();
    assert_eq!(closure.data_blobs.get(&key).map(|v| v.as_slice()), Some(blob.as_slice()));
}

#[test]
fn into_closure_hands_over_what_was_written() {
    let (bytes, m, blob) = good_bundle_bytes();
    let closure = read_bundle(Cursor::new(&bytes)).unwrap().into_closure();
    assert_eq!(closure.manifests.len(), 1);
    assert_eq!(pkg_format::canonical_bytes(&closure.manifests[0]), pkg_format::canonical_bytes(&m));
    assert_eq!(closure.data_blobs.len(), 1);
    assert_eq!(closure.data_blobs.get(&sha256_of(&blob)), Some(&blob));
}

#[test]
fn bundle_reader_method_signatures_locked() {
    let _manifests: for<'a> fn(&'a BundleReader) -> &'a [Manifest] = BundleReader::manifests;
    let _extract: fn(&BundleReader, &std::path::Path) -> Result<(), Error> =
        BundleReader::extract_to_repo;
}

#[test]
fn manifests_order_is_deterministic() {
    // Build a closure with two manifests; reader should expose them in
    // canonical-path-sorted order.
    let blob_a = b"a-payload".to_vec();
    let blob_b = b"b-payload".to_vec();
    let m_a = manifest_for_blob("bbb", &blob_a); // path: pkgs/bbb/...
    let m_b = manifest_for_blob("aaa", &blob_b); // path: pkgs/aaa/...
    let mut data_blobs: HashMap<Sha256, Vec<u8>> = HashMap::new();
    data_blobs.insert(sha256_of(&blob_a), blob_a);
    data_blobs.insert(sha256_of(&blob_b), blob_b);
    let closure = Closure {
        manifests: vec![m_a, m_b],
        data_blobs,
    };
    let snap = valid_snapshot();
    let mut bytes = Vec::new();
    write_bundle(&closure, &snap, &mut bytes).unwrap();

    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let names: Vec<&str> = reader
        .manifests()
        .iter()
        .map(|m| m.package.name.as_str())
        .collect();
    assert_eq!(names, vec!["aaa", "bbb"]);
}

#[test]
fn tuf_snapshot_accessor_returns_bundled_bytes() {
    let (bytes, _, _) = good_bundle_bytes();
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let snap = reader.tuf_snapshot();
    assert!(!snap.targets.is_empty());
    assert!(!snap.snapshot.is_empty());
    assert!(!snap.timestamp.is_empty());
}

// ---------- extract_to_repo ----------

#[test]
fn extract_creates_canonical_layout() {
    let (bytes, m, blob) = good_bundle_bytes();
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let tmp = TempDir::new().unwrap();
    reader.extract_to_repo(tmp.path()).unwrap();

    let pkg_meta = tmp.path().join(manifest_path(&m));
    assert!(pkg_meta.is_file(), "pkg-meta missing at {pkg_meta:?}");
    let actual_manifest = std::fs::read(&pkg_meta).unwrap();
    assert_eq!(actual_manifest, pkg_format::canonical_bytes(&m));

    let blob_file = tmp.path().join(blob_path(&sha256_of(&blob)));
    assert_eq!(std::fs::read(&blob_file).unwrap(), blob);

    for name in ["targets.json", "snapshot.json", "timestamp.json"] {
        let p = tmp.path().join("metadata").join(name);
        assert!(p.is_file(), "metadata/{name} missing at {p:?}");
    }
}

#[test]
fn extract_is_replayable_against_idempotent_dest() {
    let (bytes, _, _) = good_bundle_bytes();
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let tmp = TempDir::new().unwrap();
    reader.extract_to_repo(tmp.path()).unwrap();

    // Second extract over the same dest must succeed (atomic rename
    // overwrites prior contents).
    let reader2 = read_bundle(Cursor::new(&bytes)).unwrap();
    reader2.extract_to_repo(tmp.path()).unwrap();
}

#[test]
fn extract_commits_blobs_in_key_order() {
    let blobs: Vec<Vec<u8>> = (0..16).map(|i| format!("blob-{i}").into_bytes()).collect();
    let manifests: Vec<Manifest> =
        blobs.iter().enumerate().map(|(i, b)| manifest_for_blob(&format!("p{i}"), b)).collect();
    let data_blobs: HashMap<Sha256, Vec<u8>> = blobs.iter().map(|b| (sha256_of(b), b.clone())).collect();
    let closure = Closure { manifests: manifests.clone(), data_blobs };
    let mut bundle = Vec::new();
    write_bundle(&closure, &valid_snapshot(), &mut bundle).unwrap();

    let last = blobs.iter().map(|b| sha256_of(b)).max().unwrap();
    let dest = TempDir::new().unwrap();
    std::fs::create_dir_all(dest.path().join(blob_path(&last)).join("occupied")).unwrap();

    let reader = read_bundle(Cursor::new(&bundle)).unwrap();
    match reader.extract_to_repo(dest.path()) {
        Err(Error::ExtractCommitFailed { committed_count, .. }) => {
            assert_eq!(committed_count, manifests.len() + blobs.len() - 1);
        }
        other => panic!("expected ExtractCommitFailed, got {other:?}"),
    }
}

#[test]
fn extract_io_failure_names_the_path() {
    use std::os::unix::fs::PermissionsExt;
    let (bytes, _, _) = good_bundle_bytes();
    let dest = TempDir::new().unwrap();
    let pkgs = dest.path().join("pkgs");
    std::fs::create_dir(&pkgs).unwrap();
    std::fs::set_permissions(&pkgs, std::fs::Permissions::from_mode(0o555)).unwrap();
    if std::fs::create_dir(pkgs.join("probe")).is_ok() {
        return; // root ignores the mode
    }
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let err = reader.extract_to_repo(dest.path()).unwrap_err();
    std::fs::set_permissions(&pkgs, std::fs::Permissions::from_mode(0o755)).unwrap();
    match err {
        Error::IoAt { op, path, .. } => {
            assert_eq!(op, "create_dir_all");
            assert!(path.starts_with(&pkgs), "{path:?} not under {pkgs:?}");
        }
        other => panic!("expected IoAt, got {other:?}"),
    }
}

#[test]
fn extract_write_failure_names_the_tmp() {
    use std::os::unix::fs::PermissionsExt;
    let (bytes, _, _) = good_bundle_bytes();
    let dest = TempDir::new().unwrap();
    let metadata = dest.path().join("metadata");
    std::fs::create_dir(&metadata).unwrap();
    std::fs::set_permissions(&metadata, std::fs::Permissions::from_mode(0o555)).unwrap();
    if std::fs::write(metadata.join("probe"), b"").is_ok() {
        return; // root ignores the mode
    }
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let err = reader.extract_to_repo(dest.path()).unwrap_err();
    std::fs::set_permissions(&metadata, std::fs::Permissions::from_mode(0o755)).unwrap();
    match err {
        Error::IoAt { op, path, .. } => {
            assert_eq!(op, "write");
            assert_eq!(path.parent(), Some(metadata.as_path()));
        }
        other => panic!("expected IoAt, got {other:?}"),
    }
}

#[test]
fn extract_leaves_no_tmp_files_behind_on_success() {
    let (bytes, _, _) = good_bundle_bytes();
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let tmp = TempDir::new().unwrap();
    reader.extract_to_repo(tmp.path()).unwrap();

    let stragglers: Vec<_> = walkdir(tmp.path())
        .into_iter()
        .filter(|p| p.to_string_lossy().contains(".pkgtar-tmp."))
        .collect();
    assert!(stragglers.is_empty(), "tmp stragglers: {stragglers:?}");
}

// Writes each entry's path straight into the header name field so a
// `..` component survives; tar::Header::set_path refuses one.
fn build_tar_zst_raw_paths(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let encoder = zstd::stream::write::Encoder::new(&mut out, 0).unwrap();
        let mut builder = tar::Builder::new(encoder);
        for (path, bytes) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_size(bytes.len() as u64);
            header.set_mtime(0);
            let name = &mut header.as_old_mut().name;
            assert!(path.len() < name.len());
            name[..path.len()].copy_from_slice(path.as_bytes());
            header.set_cksum();
            builder.append(&header, *bytes).unwrap();
        }
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap();
    }
    out
}

#[test]
fn extract_rejects_manifest_name_traversal() {
    // The pkg-meta sits at the tar path its own manifest derives, so
    // read_bundle's path check passes; extract_to_repo must still
    // refuse to let dest.join(rel) escape into the parent directory.
    let snap = valid_snapshot();
    let blob = b"hostile-payload".to_vec();
    let mut m = manifest_for_blob("hello", &blob);
    m.package.name = "..".into();
    let meta_bytes = pkg_format::canonical_bytes(&m);
    let meta_path = manifest_path(&m);
    let tar_bytes = build_tar_zst_raw_paths(&[
        (meta_path.as_str(), &meta_bytes),
        (blob_path(&sha256_of(&blob)).as_str(), &blob),
        ("metadata/targets.json", &snap.targets),
        ("metadata/snapshot.json", &snap.snapshot),
        ("metadata/timestamp.json", &snap.timestamp),
    ]);
    let reader = read_bundle(Cursor::new(&tar_bytes)).unwrap();
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("dest");
    match reader.extract_to_repo(&dir) {
        Err(Error::UnsafeExtractPath { rel }) => {
            assert!(rel.contains(".."), "rel was {rel}");
        }
        other => panic!("unexpected: {other:?}"),
    }
    // Nothing escaped dest: the sibling "bin" dir the traversal aimed
    // at must not exist.
    let escaped = tmp.path().join("bin");
    assert!(!escaped.exists(), "extraction escaped dest to {escaped:?}");
}

#[test]
fn pkg_meta_at_foreign_tar_path_rejected() {
    let snap = valid_snapshot();
    let blob = b"hostile-payload".to_vec();
    let mut m = manifest_for_blob("hello", &blob);
    m.package.name = "..".into();
    let meta_bytes = pkg_format::canonical_bytes(&m);
    let innocuous = "pkgs/hello/bin/1.0.0/1/x86_64/pkg-meta";
    let tar_bytes = build_tar_zst(&[
        (innocuous, &meta_bytes),
        (blob_path(&sha256_of(&blob)).as_str(), &blob),
        ("metadata/targets.json", &snap.targets),
        ("metadata/snapshot.json", &snap.snapshot),
        ("metadata/timestamp.json", &snap.timestamp),
    ]);
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::ManifestPathMismatch { path, expected }) => {
            assert_eq!(path, innocuous);
            assert_eq!(expected, manifest_path(&m));
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn same_nvra_at_two_tar_paths_rejected() {
    let snap = valid_snapshot();
    let blob = b"hello".to_vec();
    let m = manifest_for_blob("hello", &blob);
    let meta_bytes = pkg_format::canonical_bytes(&m);
    let canonical = manifest_path(&m);
    let decoy = "pkgs/other/bin/1.0.0/1/x86_64/pkg-meta";
    let tar_bytes = build_tar_zst(&[
        (canonical.as_str(), &meta_bytes),
        (decoy, &meta_bytes),
        (blob_path(&sha256_of(&blob)).as_str(), &blob),
        ("metadata/targets.json", &snap.targets),
        ("metadata/snapshot.json", &snap.snapshot),
        ("metadata/timestamp.json", &snap.timestamp),
    ]);
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::ManifestPathMismatch { path, expected }) => {
            assert_eq!(path, decoy);
            assert_eq!(expected, canonical);
        }
        other => panic!("unexpected: {other:?}"),
    }
}

fn walkdir(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&p) else { continue };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path.clone());
            }
            out.push(path);
        }
    }
    out
}

// ---------- tampering: per-layer detection ----------

#[test]
fn tamper_blob_bytes_yields_blob_path_hash_mismatch() {
    let (bytes, _, blob) = good_bundle_bytes();
    let key = sha256_of(&blob);
    // Build a fresh tar.zst that contains everything good EXCEPT the
    // blob bytes are flipped. Path still claims the original hash.
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let snap = reader.tuf_snapshot().clone();
    let m = reader.manifests()[0].clone();
    let manifest_bytes = pkg_format::canonical_bytes(&m);
    let p_blob = blob_path(&key);
    let p_meta = manifest_path(&m);
    let tampered_blob = b"TAMPERED-BYTES-OF-MATCHING-LENGTH-X".to_vec();
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        (p_meta, manifest_bytes),
        (p_blob, tampered_blob[..blob.len()].to_vec()),
        ("metadata/targets.json".into(), snap.targets),
        ("metadata/snapshot.json".into(), snap.snapshot),
        ("metadata/timestamp.json".into(), snap.timestamp),
    ];
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    let tar_bytes = build_tar_zst(&refs);

    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::BlobPathHashMismatch { path, .. }) => {
            assert!(path.starts_with("data/"));
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn tamper_manifest_toml_yields_manifest_parse_error() {
    let (bytes, m, blob) = good_bundle_bytes();
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let snap = reader.tuf_snapshot().clone();
    let p_blob = blob_path(&sha256_of(&blob));
    let p_meta = manifest_path(&m);
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        (p_meta.clone(), b"not valid toml".to_vec()),
        (p_blob, blob),
        ("metadata/targets.json".into(), snap.targets),
        ("metadata/snapshot.json".into(), snap.snapshot),
        ("metadata/timestamp.json".into(), snap.timestamp),
    ];
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    let tar_bytes = build_tar_zst(&refs);

    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::ManifestParse { path, .. }) => assert_eq!(path, p_meta),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn tamper_targets_json_yields_invalid_tuf_envelope() {
    let (bytes, m, blob) = good_bundle_bytes();
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let snap = reader.tuf_snapshot().clone();
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        (manifest_path(&m), pkg_format::canonical_bytes(&m)),
        (blob_path(&sha256_of(&blob)), blob),
        ("metadata/targets.json".into(), b"not-json".to_vec()),
        ("metadata/snapshot.json".into(), snap.snapshot),
        ("metadata/timestamp.json".into(), snap.timestamp),
    ];
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    let tar_bytes = build_tar_zst(&refs);

    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::InvalidTufEnvelope { role, .. }) => assert_eq!(role, "targets"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn tamper_snapshot_json_yields_invalid_tuf_envelope() {
    let (bytes, m, blob) = good_bundle_bytes();
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let snap = reader.tuf_snapshot().clone();
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        (manifest_path(&m), pkg_format::canonical_bytes(&m)),
        (blob_path(&sha256_of(&blob)), blob),
        ("metadata/targets.json".into(), snap.targets),
        ("metadata/snapshot.json".into(), b"not-json".to_vec()),
        ("metadata/timestamp.json".into(), snap.timestamp),
    ];
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    let tar_bytes = build_tar_zst(&refs);

    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::InvalidTufEnvelope { role, .. }) => assert_eq!(role, "snapshot"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn tamper_timestamp_json_yields_invalid_tuf_envelope() {
    let (bytes, m, blob) = good_bundle_bytes();
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let snap = reader.tuf_snapshot().clone();
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        (manifest_path(&m), pkg_format::canonical_bytes(&m)),
        (blob_path(&sha256_of(&blob)), blob),
        ("metadata/targets.json".into(), snap.targets),
        ("metadata/snapshot.json".into(), snap.snapshot),
        ("metadata/timestamp.json".into(), b"not-json".to_vec()),
    ];
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    let tar_bytes = build_tar_zst(&refs);

    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::InvalidTufEnvelope { role, .. }) => assert_eq!(role, "timestamp"),
        other => panic!("unexpected: {other:?}"),
    }
}

// ---------- structural errors ----------

#[test]
fn missing_targets_metadata_rejected() {
    let (bytes, m, blob) = good_bundle_bytes();
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let snap = reader.tuf_snapshot().clone();
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        (manifest_path(&m), pkg_format::canonical_bytes(&m)),
        (blob_path(&sha256_of(&blob)), blob),
        ("metadata/snapshot.json".into(), snap.snapshot),
        ("metadata/timestamp.json".into(), snap.timestamp),
    ];
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    let tar_bytes = build_tar_zst(&refs);

    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::MissingMetadataFile { name }) => assert_eq!(name, "targets.json"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn missing_snapshot_metadata_rejected() {
    let (bytes, m, blob) = good_bundle_bytes();
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let snap = reader.tuf_snapshot().clone();
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        (manifest_path(&m), pkg_format::canonical_bytes(&m)),
        (blob_path(&sha256_of(&blob)), blob),
        ("metadata/targets.json".into(), snap.targets),
        ("metadata/timestamp.json".into(), snap.timestamp),
    ];
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    let tar_bytes = build_tar_zst(&refs);

    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::MissingMetadataFile { name }) => assert_eq!(name, "snapshot.json"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn missing_timestamp_metadata_rejected() {
    let (bytes, m, blob) = good_bundle_bytes();
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let snap = reader.tuf_snapshot().clone();
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        (manifest_path(&m), pkg_format::canonical_bytes(&m)),
        (blob_path(&sha256_of(&blob)), blob),
        ("metadata/targets.json".into(), snap.targets),
        ("metadata/snapshot.json".into(), snap.snapshot),
    ];
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    let tar_bytes = build_tar_zst(&refs);

    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::MissingMetadataFile { name }) => assert_eq!(name, "timestamp.json"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn unknown_entry_path_rejected() {
    let tar_bytes = build_tar_zst(&[("README.txt", b"hello")]);
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::UnknownTarEntry { path }) => assert_eq!(path, "README.txt"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn pkgs_path_not_ending_in_pkg_meta_rejected() {
    let tar_bytes = build_tar_zst(&[("pkgs/hello/bin/1/1/x86_64/extra-file", b"hello")]);
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::UnknownTarEntry { path }) => {
            assert_eq!(path, "pkgs/hello/bin/1/1/x86_64/extra-file");
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn duplicate_metadata_entry_rejected() {
    let snap = valid_snapshot();
    let tar_bytes = build_tar_zst(&[
        ("metadata/targets.json", &snap.targets),
        ("metadata/targets.json", &snap.targets),
        ("metadata/snapshot.json", &snap.snapshot),
        ("metadata/timestamp.json", &snap.timestamp),
    ]);
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::DuplicateTarEntry { path }) => assert_eq!(path, "metadata/targets.json"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn bad_blob_path_rejected() {
    // Three-component but wrong sizes (1-char shards instead of 2).
    let blob = b"x".to_vec();
    let tar_bytes = build_tar_zst(&[("data/a/b/cdef", &blob)]);
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::BadBlobPath { path }) => assert_eq!(path, "data/a/b/cdef"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn blob_path_too_few_components_rejected() {
    let blob = b"x".to_vec();
    let tar_bytes = build_tar_zst(&[("data/abcdef", &blob)]);
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::BadBlobPath { path }) => assert_eq!(path, "data/abcdef"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn blob_path_shard_mismatch_rejected() {
    // Right component count and sizes, but the full sha doesn't begin
    // with the shard prefix.
    let blob = b"x".to_vec();
    let full = "1".repeat(64);
    let path = format!("data/ab/cd/{full}");
    let tar_bytes = build_tar_zst(&[(path.as_str(), &blob)]);
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::BadBlobPath { path: p }) => assert_eq!(p, path),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn blob_path_uppercase_hex_rejected() {
    // 2/2/64 shape, prefix matches, but full has uppercase. Catalog
    // says lowercase hex only.
    let blob = b"x".to_vec();
    let full = "AB".to_string() + &"a".repeat(62);
    let path = format!("data/AB/aa/{full}");
    let tar_bytes = build_tar_zst(&[(path.as_str(), &blob)]);
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::BadBlobPath { path: p }) => assert_eq!(p, path),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn blob_path_first_shard_wrong_length_rejected() {
    // First shard is 3 chars; second is 2; full is 64 hex chars
    // matching the prefix. Reaches the length guard's first `||`
    // (a.len()!=2 || b.len()!=2); the OR distinguishes single-side
    // failures from joint failures.
    let blob = b"x".to_vec();
    let full = "abc".to_string() + &"a".repeat(61);
    let path = format!("data/abc/aa/{full}");
    let tar_bytes = build_tar_zst(&[(path.as_str(), &blob)]);
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::BadBlobPath { path: p }) => assert_eq!(p, path),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn blob_path_second_shard_wrong_length_rejected() {
    // First shard 2 chars; second 3; full 64 hex chars matching.
    // Targets the second `||` in the length guard.
    let blob = b"x".to_vec();
    // full must start with "ab" and full[2..].starts_with("cde")
    let full = "abcde".to_string() + &"a".repeat(59);
    let path = format!("data/ab/cde/{full}");
    let tar_bytes = build_tar_zst(&[(path.as_str(), &blob)]);
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::BadBlobPath { path: p }) => assert_eq!(p, path),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn blob_path_second_shard_prefix_mismatch_rejected() {
    // 2/2/64 shape, full starts with `ab` so first starts_with check
    // passes, but second shard ("zz") does not match full[2..4]
    // ("cd"). Targets the `||` between the two starts_with checks.
    let blob = b"x".to_vec();
    let full = "abcd".to_string() + &"a".repeat(60);
    let path = format!("data/ab/zz/{full}");
    let tar_bytes = build_tar_zst(&[(path.as_str(), &blob)]);
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::BadBlobPath { path: p }) => assert_eq!(p, path),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn duplicate_pkg_meta_entry_rejected() {
    let snap = valid_snapshot();
    let blob = b"hello".to_vec();
    let m = manifest_for_blob("hello", &blob);
    let meta_bytes = pkg_format::canonical_bytes(&m);
    let p = manifest_path(&m);
    let tar_bytes = build_tar_zst(&[
        (p.as_str(), &meta_bytes),
        (p.as_str(), &meta_bytes),
        (blob_path(&sha256_of(&blob)).as_str(), &blob),
        ("metadata/targets.json", &snap.targets),
        ("metadata/snapshot.json", &snap.snapshot),
        ("metadata/timestamp.json", &snap.timestamp),
    ]);
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::DuplicateTarEntry { path }) => assert_eq!(path, p),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn duplicate_blob_entry_rejected() {
    let snap = valid_snapshot();
    let blob = b"hello".to_vec();
    let key = sha256_of(&blob);
    let bp = blob_path(&key);
    let tar_bytes = build_tar_zst(&[
        (bp.as_str(), &blob),
        (bp.as_str(), &blob),
        ("metadata/targets.json", &snap.targets),
        ("metadata/snapshot.json", &snap.snapshot),
        ("metadata/timestamp.json", &snap.timestamp),
    ]);
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::DuplicateTarEntry { path }) => assert_eq!(path, bp),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn truncated_bundle_yields_io_error() {
    let (bytes, _, _) = good_bundle_bytes();
    let truncated = &bytes[..bytes.len() / 2];
    match read_bundle(Cursor::new(truncated)) {
        Err(Error::Io(_)) => (),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn manifest_referencing_missing_blob_rejected() {
    // Build a "good shape" bundle, but include a manifest whose
    // payload.sha256 points at a blob that isn't in the bundle.
    let snap = valid_snapshot();
    let absent_blob = b"absent".to_vec();
    let m = manifest_for_blob("ghost", &absent_blob);
    let entries: Vec<(String, Vec<u8>)> = vec![
        (manifest_path(&m), pkg_format::canonical_bytes(&m)),
        ("metadata/targets.json".into(), snap.targets),
        ("metadata/snapshot.json".into(), snap.snapshot),
        ("metadata/timestamp.json".into(), snap.timestamp),
    ];
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    let tar_bytes = build_tar_zst(&refs);

    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::MissingBlob { sha256_hex }) => {
            assert_eq!(sha256_hex, m.payload.sha256);
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn orphan_blob_rejected() {
    let (bytes, m, blob) = good_bundle_bytes();
    let snap = read_bundle(Cursor::new(&bytes)).unwrap().tuf_snapshot().clone();
    let extras: [&[u8]; 2] = [b"smuggled-one", b"smuggled-two"];
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        (manifest_path(&m), pkg_format::canonical_bytes(&m)),
        (blob_path(&sha256_of(&blob)), blob),
        ("metadata/targets.json".into(), snap.targets),
        ("metadata/snapshot.json".into(), snap.snapshot),
        ("metadata/timestamp.json".into(), snap.timestamp),
    ];
    for extra in extras {
        entries.push((blob_path(&sha256_of(extra)), extra.to_vec()));
    }
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    let expected = extras.iter().map(|e| hex::encode(sha256_of(e))).min().unwrap();
    match read_bundle(Cursor::new(build_tar_zst(&refs))) {
        Err(Error::OrphanBlob { sha256_hex }) => assert_eq!(sha256_hex, expected),
        other => panic!("expected OrphanBlob, got {other:?}"),
    }
}

#[test]
fn manifest_payload_size_lying_rejected() {
    // Manifest claims a different size than the blob's actual length.
    let blob = b"hello-payload-bytes".to_vec();
    let mut m = manifest_for_blob("size-liar", &blob);
    m.payload.size = (blob.len() as u64) + 99;
    let key = sha256_of(&blob);
    let snap = valid_snapshot();
    let entries: Vec<(String, Vec<u8>)> = vec![
        (manifest_path(&m), pkg_format::canonical_bytes(&m)),
        (blob_path(&key), blob.clone()),
        ("metadata/targets.json".into(), snap.targets),
        ("metadata/snapshot.json".into(), snap.snapshot),
        ("metadata/timestamp.json".into(), snap.timestamp),
    ];
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    let tar_bytes = build_tar_zst(&refs);

    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::BlobSizeMismatch { expected, actual, .. }) => {
            assert_eq!(expected, blob.len() as u64 + 99);
            assert_eq!(actual, blob.len() as u64);
        }
        other => panic!("unexpected: {other:?}"),
    }
}

// ---------- DoS-bounds regressions (FIXME P1 #6) ----------
//
// Pre-fix, read_bundle had no caps on entry size, entry count, or
// the zstd window log; a hostile bundle could OOM the receiver
// before any verification ran. The defaults exposed via
// ReadOptions::default() are sized for real bundles and refuse the
// obvious DoS shapes. Each test uses tight ReadOptions to keep the
// fixture small while exercising the same code path the defaults
// would protect against multi-GiB inputs.

/// Builds a zstd-compressed tar whose first entry declares a huge
/// `size` in its tar header but actually ships short content. Used
/// to exercise the per-entry pre-flight check without producing a
/// real-multi-GB fixture on disk.
fn build_tar_with_oversized_header_claim(claimed_size: u64) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let encoder = zstd::stream::write::Encoder::new(&mut out, 0).unwrap();
        let mut builder = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        // The lie: declare claimed_size, but the body is the empty
        // slice. EntryTooLarge fires on the *declared* value, before
        // any body bytes get allocated.
        header.set_size(claimed_size);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_path("metadata/targets.json").unwrap();
        header.set_cksum();
        // We have to ship the bytes the header declares -- tar's
        // builder enforces it -- so use a zeroed buffer. zstd
        // compresses the run of zeros to ~1KB even for a 16 MiB
        // declared size, keeping the fixture cheap.
        let zeros = vec![0u8; claimed_size as usize];
        builder.append(&header, zeros.as_slice()).unwrap();
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap();
    }
    out
}

#[test]
fn entry_larger_than_max_entry_bytes_is_rejected() {
    // 16 MiB declared, cap at 1 MiB -- entry rejected before
    // categorize_entry would normally see it.
    let bundle = build_tar_with_oversized_header_claim(16 * 1024 * 1024);
    let opts = ReadOptions {
        max_entry_bytes: 1024 * 1024,
        ..ReadOptions::defaults()
    };
    match read_bundle_with(Cursor::new(bundle), &opts) {
        Err(Error::EntryTooLarge { path, declared, max }) => {
            assert_eq!(path, "metadata/targets.json");
            assert_eq!(declared, 16 * 1024 * 1024);
            assert_eq!(max, 1024 * 1024);
        }
        other => panic!("expected EntryTooLarge, got {other:?}"),
    }
}

// A PAX `size` record overrides the ustar header's size field; the caps
// must see the size tar will actually read, not the raw header value.
fn build_tar_with_pax_size_override(pax_size: u64) -> Vec<u8> {
    let record = format!("size={pax_size}\n");
    let mut len = record.len() + 2;
    if format!("{len} {record}").len() != len {
        len += 1;
    }
    let body = format!("{len} {record}");
    assert_eq!(body.len(), len);

    let mut raw = Vec::new();
    let mut pax = tar::Header::new_ustar();
    pax.set_entry_type(tar::EntryType::XHeader);
    pax.set_path("PaxHeader").unwrap();
    pax.set_mode(0o644);
    pax.set_size(body.len() as u64);
    pax.set_cksum();
    raw.extend_from_slice(pax.as_bytes());
    raw.extend_from_slice(body.as_bytes());
    raw.resize(raw.len().next_multiple_of(512), 0);

    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_path("metadata/targets.json").unwrap();
    header.set_mode(0o644);
    header.set_size(0);
    header.set_cksum();
    raw.extend_from_slice(header.as_bytes());
    raw.extend_from_slice(&[0u8; 1024]);
    zstd::encode_all(raw.as_slice(), 0).unwrap()
}

#[test]
fn pax_size_override_trips_the_entry_cap() {
    let bundle = build_tar_with_pax_size_override(100_000_000);
    let opts = ReadOptions { max_entry_bytes: 1000, ..ReadOptions::defaults() };
    match read_bundle_with(Cursor::new(bundle), &opts) {
        Err(Error::EntryTooLarge { declared, .. }) => assert_eq!(declared, 100_000_000),
        other => panic!("expected EntryTooLarge, got {other:?}"),
    }
}

#[test]
fn pax_size_override_trips_the_total_cap() {
    let bundle = build_tar_with_pax_size_override(100_000_000);
    let opts = ReadOptions { max_total_bytes: 1000, ..ReadOptions::defaults() };
    assert!(
        matches!(
            read_bundle_with(Cursor::new(bundle), &opts),
            Err(Error::TotalBytesExceeded { .. })
        ),
        "a PAX size past max_total_bytes must be refused before the read"
    );
}

// tar reads a GNU long-name body itself, before read_bundle sees the
// entry, so none of the per-entry caps apply to it.
fn build_tar_with_gnu_long_name(name_len: usize) -> Vec<u8> {
    let mut raw = Vec::new();
    let mut long = tar::Header::new_gnu();
    long.set_entry_type(tar::EntryType::GNULongName);
    long.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
    long.set_mode(0o644);
    long.set_size(name_len as u64);
    long.set_cksum();
    raw.extend_from_slice(long.as_bytes());
    raw.resize(raw.len() + name_len, b'a');
    raw.resize(raw.len().next_multiple_of(512), 0);

    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_path("placeholder").unwrap();
    header.set_mode(0o644);
    header.set_size(0);
    header.set_cksum();
    raw.extend_from_slice(header.as_bytes());
    raw.extend_from_slice(&[0u8; 1024]);
    zstd::encode_all(raw.as_slice(), 0).unwrap()
}

#[test]
fn gnu_long_name_past_the_stream_budget_is_refused() {
    let bundle = build_tar_with_gnu_long_name(1024 * 1024);
    let opts = ReadOptions {
        max_entry_bytes: 1024,
        max_total_bytes: 4096,
        max_entries: 8,
        ..ReadOptions::defaults()
    };
    assert!(
        matches!(read_bundle_with(Cursor::new(bundle), &opts), Err(Error::StreamTooLarge { .. })),
        "a long-name body past max_total_bytes plus framing must be refused"
    );
}

#[test]
fn gnu_long_name_over_the_path_limit_is_refused() {
    let bundle = build_tar_with_gnu_long_name(5000);
    match read_bundle(Cursor::new(bundle)) {
        Err(Error::PathTooLong { len, max }) => {
            assert_eq!(len, 5000);
            assert_eq!(max, 4096);
        }
        other => panic!("expected PathTooLong, got {other:?}"),
    }
}

// With max_total_bytes 0 and one entry the budget is 2 * 6656 bytes; a
// long-name header, its body and the entry header must fit it exactly.
#[test]
fn stream_budget_is_exact_at_the_boundary() {
    let opts = ReadOptions { max_total_bytes: 0, max_entries: 1, ..ReadOptions::defaults() };
    let at = build_tar_with_gnu_long_name(2 * 6656 - 2 * 512);
    assert!(
        matches!(read_bundle_with(Cursor::new(at), &opts), Err(Error::PathTooLong { .. })),
        "a stream of exactly the budget must reach the entry"
    );
    let over = build_tar_with_gnu_long_name(2 * 6656 - 2 * 512 + 1);
    assert!(
        matches!(read_bundle_with(Cursor::new(over), &opts), Err(Error::StreamTooLarge { .. })),
        "one block past the budget must be refused"
    );
}

#[test]
fn path_limit_is_exact_at_the_boundary() {
    let at = build_tar_with_gnu_long_name(4096);
    assert!(
        matches!(read_bundle(Cursor::new(at)), Err(Error::UnknownTarEntry { .. })),
        "a 4096-byte path passes the length check"
    );
    let over = build_tar_with_gnu_long_name(4097);
    assert!(matches!(read_bundle(Cursor::new(over)), Err(Error::PathTooLong { .. })));
}

#[test]
fn total_declared_bytes_exceeding_cap_is_rejected() {
    // Three legit-shaped metadata entries of 4 KiB each = 12 KiB.
    // Cap the total at 10 KiB so the third entry's pre-flight
    // pushes total past 10 KiB and trips TotalBytesExceeded before
    // categorize_entry runs.
    let names = [
        "metadata/targets.json",
        "metadata/snapshot.json",
        "metadata/timestamp.json",
    ];
    let mut out = Vec::new();
    {
        let encoder = zstd::stream::write::Encoder::new(&mut out, 0).unwrap();
        let mut builder = tar::Builder::new(encoder);
        for name in names {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_size(4096);
            header.set_path(name).unwrap();
            header.set_cksum();
            let zeros = vec![0u8; 4096];
            builder.append(&header, zeros.as_slice()).unwrap();
        }
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap();
    }
    let opts = ReadOptions {
        max_entry_bytes: 8 * 1024,
        max_total_bytes: 10 * 1024,
        ..ReadOptions::defaults()
    };
    match read_bundle_with(Cursor::new(out), &opts) {
        Err(Error::TotalBytesExceeded { path, max }) => {
            assert_eq!(path, "metadata/timestamp.json");
            assert_eq!(max, 10 * 1024);
        }
        other => panic!("expected TotalBytesExceeded, got {other:?}"),
    }
}

#[test]
fn entry_count_exceeding_cap_is_rejected() {
    // Three accepted-shape entries + one extra. Cap at 3. The
    // first three enter categorize_entry normally; the fourth
    // trips TooManyEntries before its path is even inspected.
    let names = [
        "metadata/targets.json",
        "metadata/snapshot.json",
        "metadata/timestamp.json",
        "metadata/unrelated", // unreachable past the cap
    ];
    let mut out = Vec::new();
    {
        let encoder = zstd::stream::write::Encoder::new(&mut out, 0).unwrap();
        let mut builder = tar::Builder::new(encoder);
        for name in names {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_size(1);
            header.set_path(name).unwrap();
            header.set_cksum();
            builder.append(&header, &b"x"[..]).unwrap();
        }
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap();
    }
    let opts = ReadOptions {
        max_entries: 3,
        ..ReadOptions::defaults()
    };
    match read_bundle_with(Cursor::new(out), &opts) {
        Err(Error::TooManyEntries { max }) => assert_eq!(max, 3),
        other => panic!("expected TooManyEntries, got {other:?}"),
    }
}

#[test]
fn default_caps_pass_a_good_bundle_unchanged() {
    // The defaults must not bounce a real bundle. read_bundle
    // (which uses ReadOptions::default() internally) is already
    // exercised by roundtrip_one_manifest_one_blob; this is a
    // belt-and-suspenders check that read_bundle_with with explicit
    // defaults behaves identically.
    let (bundle, _m, _blob) = good_bundle_bytes();
    let reader = read_bundle_with(Cursor::new(bundle), &ReadOptions::default())
        .expect("good bundle must parse under default caps");
    assert_eq!(reader.manifests().len(), 1);
}

#[test]
fn default_cap_constants_are_advertised_for_cli_surfacing() {
    // The module-level constants are pub so CLI tools can include
    // them in --help output without re-declaring the numbers. Pin
    // them here so any future tightening is visible at review
    // time -- the constants are part of the public surface.
    assert_eq!(MAX_ENTRY_BYTES, 8 * 1024 * 1024 * 1024);
    assert_eq!(MAX_TOTAL_BYTES, 64 * 1024 * 1024 * 1024);
    assert_eq!(MAX_ENTRIES, 1_048_576);
    assert_eq!(MAX_ZSTD_WINDOW_LOG, 27);
    let d = ReadOptions::default();
    assert_eq!(d.max_entry_bytes, MAX_ENTRY_BYTES);
    assert_eq!(d.max_total_bytes, MAX_TOTAL_BYTES);
    assert_eq!(d.max_entries, MAX_ENTRIES);
    assert_eq!(d.zstd_window_log_max, MAX_ZSTD_WINDOW_LOG);
}

// ---------- DoS-cap boundary exactness ----------
//
// The tests above pin "comfortably over the cap is rejected". They do
// NOT pin the boundary operator: with caps set well clear of the real
// values, `>` survives mutation to `>=` or `==`. These pin each cap at
// the bundle's own measured value -- exactly-at must PASS, one below
// must trip the cap -- which is the pair that kills the off-by-one
// mutants on the three comparisons in read_bundle_with.

/// Decode a real bundle's tar.zst and report its (entry count, largest
/// declared entry size, total declared bytes) -- the exact quantities
/// the three caps compare against, measured the same way read_bundle
/// measures them (tar order, header().size()).
fn measure_bundle(bundle: &[u8]) -> (u64, u64, u64) {
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(bundle)).unwrap();
    let mut archive = tar::Archive::new(decoder);
    let (mut count, mut max_size, mut total) = (0u64, 0u64, 0u64);
    for entry in archive.entries().unwrap() {
        let size = entry.unwrap().header().size().unwrap();
        count += 1;
        max_size = max_size.max(size);
        total += size;
    }
    (count, max_size, total)
}

#[test]
fn entry_count_cap_is_exact_at_the_boundary() {
    let (bundle, _, _) = good_bundle_bytes();
    let (count, _, _) = measure_bundle(&bundle);

    let at = ReadOptions { max_entries: count, ..ReadOptions::defaults() };
    read_bundle_with(Cursor::new(&bundle), &at)
        .expect("a bundle with exactly max_entries entries must pass");

    let below = ReadOptions { max_entries: count - 1, ..ReadOptions::defaults() };
    assert!(
        matches!(read_bundle_with(Cursor::new(&bundle), &below), Err(Error::TooManyEntries { .. })),
        "max_entries = count-1 must trip TooManyEntries"
    );
}

#[test]
fn entry_size_cap_is_exact_at_the_boundary() {
    let (bundle, _, _) = good_bundle_bytes();
    let (_, max_size, _) = measure_bundle(&bundle);

    let at = ReadOptions { max_entry_bytes: max_size, ..ReadOptions::defaults() };
    read_bundle_with(Cursor::new(&bundle), &at)
        .expect("an entry of exactly max_entry_bytes must pass");

    let below = ReadOptions { max_entry_bytes: max_size - 1, ..ReadOptions::defaults() };
    assert!(
        matches!(read_bundle_with(Cursor::new(&bundle), &below), Err(Error::EntryTooLarge { .. })),
        "max_entry_bytes = max_size-1 must trip EntryTooLarge"
    );
}

#[test]
fn total_bytes_cap_is_exact_at_the_boundary() {
    let (bundle, _, _) = good_bundle_bytes();
    let (_, _, total) = measure_bundle(&bundle);

    let at = ReadOptions { max_total_bytes: total, ..ReadOptions::defaults() };
    read_bundle_with(Cursor::new(&bundle), &at)
        .expect("cumulative size exactly at max_total_bytes must pass");

    let below = ReadOptions { max_total_bytes: total - 1, ..ReadOptions::defaults() };
    assert!(
        matches!(
            read_bundle_with(Cursor::new(&bundle), &below),
            Err(Error::TotalBytesExceeded { .. })
        ),
        "max_total_bytes = total-1 must trip TotalBytesExceeded"
    );
}

#[test]
fn stream_budget_admits_a_bundle_at_all_three_caps() {
    let (bundle, _, _) = good_bundle_bytes();
    let (count, max_size, total) = measure_bundle(&bundle);
    let tight = ReadOptions {
        max_entries: count,
        max_entry_bytes: max_size,
        max_total_bytes: total,
        ..ReadOptions::defaults()
    };
    read_bundle_with(Cursor::new(&bundle), &tight)
        .expect("header framing must fit the stream budget at the tightest caps");
}

// The window cap is the only thing between a hostile frame header and a
// multi-hundred-MiB decoder allocation; pin that it is applied.
#[test]
fn zstd_window_above_the_cap_is_refused() {
    let (bundle, _, _) = good_bundle_bytes();
    let tar_bytes = zstd::decode_all(Cursor::new(&bundle)).unwrap();
    let mut padded = tar_bytes.clone();
    padded.resize(tar_bytes.len() + (1 << 24), 0);
    let mut framed = Vec::new();
    {
        let mut enc = zstd::stream::write::Encoder::new(&mut framed, 3).unwrap();
        enc.window_log(24).unwrap();
        std::io::Write::write_all(&mut enc, &padded).unwrap();
        enc.finish().unwrap();
    }

    let low = ReadOptions { zstd_window_log_max: 23, ..ReadOptions::defaults() };
    assert!(
        matches!(read_bundle_with(Cursor::new(&framed), &low), Err(Error::Io(_))),
        "a windowLog-24 frame must be refused under a cap of 23"
    );
    let at = ReadOptions { zstd_window_log_max: 24, ..ReadOptions::defaults() };
    read_bundle_with(Cursor::new(&framed), &at).expect("a cap equal to the frame's window must pass");
}

// ---------- present-but-empty role -> MissingMetadataFile ----------
//
// The missing_*_metadata_rejected tests above OMIT the role entry
// entirely, which hits read.rs's own presence check. A role that is
// PRESENT but zero-length instead routes through
// validate_snapshot -> pkg_tuf::MissingRoleBytes -> the common.rs
// metadata_name_for_role mapper, whose role->filename arms had no
// test asserting the exact name (mutating the mapper to return ""
// or "xyzzy" survived). These pin every arm by name.

fn bundle_with_empty_role(empty_path: &str) -> Vec<u8> {
    let (bytes, m, blob) = good_bundle_bytes();
    let reader = read_bundle(Cursor::new(&bytes)).unwrap();
    let snap = reader.tuf_snapshot().clone();
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        (manifest_path(&m), pkg_format::canonical_bytes(&m)),
        (blob_path(&sha256_of(&blob)), blob),
        ("metadata/targets.json".into(), snap.targets),
        ("metadata/snapshot.json".into(), snap.snapshot),
        ("metadata/timestamp.json".into(), snap.timestamp),
    ];
    for (path, body) in entries.iter_mut() {
        if path == empty_path {
            body.clear();
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    build_tar_zst(&refs)
}

#[test]
fn empty_targets_role_maps_to_targets_json_name() {
    let tar_bytes = bundle_with_empty_role("metadata/targets.json");
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::MissingMetadataFile { name }) => assert_eq!(name, "targets.json"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn empty_snapshot_role_maps_to_snapshot_json_name() {
    let tar_bytes = bundle_with_empty_role("metadata/snapshot.json");
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::MissingMetadataFile { name }) => assert_eq!(name, "snapshot.json"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn empty_timestamp_role_maps_to_timestamp_json_name() {
    let tar_bytes = bundle_with_empty_role("metadata/timestamp.json");
    match read_bundle(Cursor::new(&tar_bytes)) {
        Err(Error::MissingMetadataFile { name }) => assert_eq!(name, "timestamp.json"),
        other => panic!("unexpected: {other:?}"),
    }
}
