mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use common::MapStore;
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_install::{Error, Goal, PackageSpec};
use pkg_resolve::{PackageId, RepoIndex};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn manifest_with_one_file(name: &str, version: &str, abs_path: &str, content: &[u8]) -> Manifest {
    Manifest {
        package: PackageHeader {
            name: name.into(),
            subpkg: "main".into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: vec![],
        },
        files: vec![FileEntry::Regular(RegularFile {
            path: abs_path.into(),
            mode: 0o755,
            sha256: sha256_hex(content),
            size: content.len() as u64,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

/// Build a real .pkg-data payload from a manifest + a single file's
/// bytes. Returns (manifest with finalized payload outer sha/size,
/// payload bytes).
fn build_payload(mut manifest: Manifest, abs_path: &str, content: &[u8]) -> (Manifest, Vec<u8>) {
    let staging = tempdir().unwrap();
    let rel = abs_path.trim_start_matches('/');
    let staged = staging.path().join(rel);
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();

    let mut buf: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
    manifest.payload.size = buf.len() as u64;
    manifest.payload.sha256 = sha256_hex(&buf);
    (manifest, buf)
}

fn dirs_for_engine() -> (tempfile::TempDir, tempfile::TempDir, tempfile::TempDir) {
    (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap())
}

#[test]
fn install_extracts_files_to_rootfs_and_commits_state() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let content = b"#!/bin/sh\necho hello\n";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );

    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);

    let repo = RepoIndex::from_manifests([manifest.clone()]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "hello", "main",
        )))])
        .unwrap();
    let result = engine.apply(plan).unwrap();

    // File landed at rootfs with the correct mode + content.
    let extracted_path = rootfs.path().join("usr/bin/hello");
    assert_eq!(std::fs::read(&extracted_path).unwrap(), content);
    let mode = std::fs::metadata(&extracted_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o755);

    // Metadata committed: state_root/installed/hello/main/manifest.toml exists.
    let installed_meta = state_root
        .path()
        .join("installed/hello/main/manifest.toml");
    assert!(installed_meta.exists(), "manifest not committed to state");

    // TxResult shape: one install, no removes/triggers/restart.
    assert_eq!(result.installed.len(), 1);
    assert_eq!(result.installed[0].name, "hello");
    assert_eq!(result.installed[0].subpkg, "main");
    assert!(result.removed.is_empty());
    assert!(result.triggers_run.is_empty());
    assert!(result.needs_restart.is_empty());
}

#[test]
fn install_aborts_when_store_lacks_payload() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    // Build the payload but DO NOT register it with the store.
    let content = b"oops";
    let (manifest, _payload_bytes) = build_payload(
        manifest_with_one_file("ghost", "1.0.0", "/usr/bin/ghost", content),
        "/usr/bin/ghost",
        content,
    );
    let expected_sha = manifest.payload.sha256.clone();

    let store = MapStore::new();
    let repo = RepoIndex::from_manifests([manifest]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "ghost", "main",
        )))])
        .unwrap();
    let err = engine.apply(plan).unwrap_err();
    match err {
        Error::Store { sha256, .. } => assert_eq!(sha256, expected_sha),
        other => panic!("expected Error::Store, got {other:?}"),
    }

    // No metadata committed -- state directory still virgin.
    assert!(
        !state_root
            .path()
            .join("installed/ghost/main/manifest.toml")
            .exists()
    );
}

#[test]
fn install_aborts_when_payload_bytes_tampered() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let content = b"sane";
    let (manifest, mut payload_bytes) = build_payload(
        manifest_with_one_file("flip", "1.0.0", "/usr/bin/flip", content),
        "/usr/bin/flip",
        content,
    );
    // Flip a byte deep in the payload (past the zstd magic).
    let mid = payload_bytes.len() / 2;
    payload_bytes[mid] ^= 0xff;

    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);

    let repo = RepoIndex::from_manifests([manifest]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "flip", "main",
        )))])
        .unwrap();
    let err = engine.apply(plan).unwrap_err();
    assert!(matches!(err, Error::Payload { .. }), "got {err:?}");
    // No metadata committed.
    assert!(
        !state_root
            .path()
            .join("installed/flip/main/manifest.toml")
            .exists()
    );
}

#[test]
fn apply_refuses_remove_until_implemented() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    install_into_state(state_root.path(), manifest_with_one_file("x", "1.0.0", "/x", b""));

    let repo = RepoIndex::new();
    let store = MapStore::new();
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Remove(PackageId::new("x", "main"))])
        .unwrap();
    let err = engine.apply(plan).unwrap_err();
    assert!(matches!(err, Error::RemoveNotYetImplemented(1)));
}

fn install_into_state(state_root: &Path, m: Manifest) {
    let mut state = pkg_state::open(state_root).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();
}
