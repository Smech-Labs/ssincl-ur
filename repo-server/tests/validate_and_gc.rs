//! Integration tests for `Repo::validate` and `Repo::gc`.
//!
//! Build a canonical-layout repo on disk with controllable
//! blob mtimes, then exercise the read-only validator and the
//! orphan sweeper.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use filetime::FileTime;
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use repo_server::Repo;
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn fixture_manifest(name: &str, version: &str, payload_sha: &str, payload_size: u64) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: payload_sha.into(),
            size: payload_size,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: Vec::new(),
        },
        files: vec![FileEntry::Regular(RegularFile {
            path: format!("/usr/share/{name}/marker"),
            mode: 0o644,
            sha256: "11".repeat(32),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn write_pkg_meta(root: &Path, m: &Manifest) -> PathBuf {
    let dir = root
        .join("pkgs")
        .join(&m.package.name)
        .join(&m.package.subpkg)
        .join(&m.package.version)
        .join(m.package.release.to_string())
        .join(&m.package.arch);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("pkg-meta");
    std::fs::write(&p, pkg_format::canonical_bytes(m)).unwrap();
    p
}

fn write_data_blob(root: &Path, sha: &str, bytes: &[u8]) -> PathBuf {
    let dir = root.join("data").join(&sha[..2]).join(&sha[2..4]);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(sha);
    std::fs::write(&p, bytes).unwrap();
    p
}

fn set_mtime_seconds_ago(path: &Path, secs: u64) {
    let target = SystemTime::now() - Duration::from_secs(secs);
    filetime::set_file_mtime(path, FileTime::from_system_time(target)).unwrap();
}

#[test]
fn validate_clean_repo_reports_no_issues() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let payload = b"clean-payload";
    let sha = sha256_hex(payload);
    write_pkg_meta(root, &fixture_manifest("libclean", "1.0.0", &sha, payload.len() as u64));
    write_data_blob(root, &sha, payload);

    let repo = Repo::open(root).unwrap();
    let report = repo.validate().unwrap();
    assert_eq!(report.manifests, 1);
    assert_eq!(report.referenced_blobs, 1);
    assert_eq!(report.blobs_on_disk, 1);
    assert!(report.missing_blobs.is_empty(), "{:?}", report.missing_blobs);
    assert!(report.orphan_blobs.is_empty(), "{:?}", report.orphan_blobs);
}

#[test]
fn validate_flags_missing_data_blob() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let payload = b"missing-payload";
    let sha = sha256_hex(payload);
    write_pkg_meta(root, &fixture_manifest("libnoblob", "1.0.0", &sha, payload.len() as u64));
    // No write_data_blob -- the referenced sha has no backing file.

    let repo = Repo::open(root).unwrap();
    let report = repo.validate().unwrap();
    assert_eq!(report.manifests, 1);
    assert_eq!(report.blobs_on_disk, 0);
    assert_eq!(report.missing_blobs.len(), 1);
    assert_eq!(report.missing_blobs[0].sha256, sha);
    assert!(report.orphan_blobs.is_empty());
}

#[test]
fn validate_flags_orphan_blob() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let orphan_bytes = b"unreferenced";
    let sha = sha256_hex(orphan_bytes);
    write_data_blob(root, &sha, orphan_bytes);

    let repo = Repo::open(root).unwrap();
    let report = repo.validate().unwrap();
    assert_eq!(report.manifests, 0);
    assert_eq!(report.blobs_on_disk, 1);
    assert_eq!(report.orphan_blobs.len(), 1);
    assert_eq!(report.orphan_blobs[0].sha256, sha);
    assert!(report.missing_blobs.is_empty());
}

#[test]
fn validate_dedups_referenced_blobs_across_packages() {
    // Two manifests referencing the same payload sha share one
    // data/ blob; referenced_blobs should be 1, not 2.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let payload = b"shared-payload";
    let sha = sha256_hex(payload);
    write_pkg_meta(root, &fixture_manifest("libone", "1.0.0", &sha, payload.len() as u64));
    write_pkg_meta(root, &fixture_manifest("libtwo", "1.0.0", &sha, payload.len() as u64));
    write_data_blob(root, &sha, payload);

    let report = Repo::open(root).unwrap().validate().unwrap();
    assert_eq!(report.manifests, 2);
    assert_eq!(report.referenced_blobs, 1);
    assert_eq!(report.blobs_on_disk, 1);
    assert!(report.missing_blobs.is_empty());
    assert!(report.orphan_blobs.is_empty());
}

#[test]
fn validate_surfaces_manifest_parse_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let dir = root.join("pkgs/bad/bin/1.0.0/1/x86_64");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("pkg-meta"), b"not a valid manifest").unwrap();

    let err = Repo::open(root).unwrap().validate().unwrap_err();
    match err {
        repo_server::Error::Manifest { path, .. } => {
            assert!(path.ends_with("pkg-meta"), "{}", path.display());
        }
        other => panic!("expected Manifest error, got {other:?}"),
    }
}

#[test]
fn validate_tolerates_missing_pkgs_and_data_subdirs() {
    let tmp = tempfile::tempdir().unwrap();
    let report = Repo::open(tmp.path()).unwrap().validate().unwrap();
    assert_eq!(report.manifests, 0);
    assert_eq!(report.blobs_on_disk, 0);
    assert!(report.orphan_blobs.is_empty());
    assert!(report.missing_blobs.is_empty());
}

#[test]
fn open_rejects_missing_root() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("nope");
    let err = Repo::open(&missing).unwrap_err();
    assert!(matches!(err, repo_server::Error::RootMissing { .. }));
}

#[test]
fn gc_keeps_referenced_blobs_no_matter_how_old() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let payload = b"keep-me";
    let sha = sha256_hex(payload);
    write_pkg_meta(root, &fixture_manifest("libkeep", "1.0.0", &sha, payload.len() as u64));
    let blob_path = write_data_blob(root, &sha, payload);
    set_mtime_seconds_ago(&blob_path, 60 * 60 * 24 * 365); // 1 year ago

    let stats = Repo::open(root).unwrap().gc(Duration::from_secs(0)).unwrap();
    assert_eq!(stats.deleted, 0);
    assert_eq!(stats.kept_recent, 0);
    assert!(blob_path.exists());
}

#[test]
fn gc_sweeps_orphan_blobs_older_than_min_age() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let bytes = b"orphan-old";
    let sha = sha256_hex(bytes);
    let blob_path = write_data_blob(root, &sha, bytes);
    set_mtime_seconds_ago(&blob_path, 60 * 60); // 1 hour ago

    let stats =
        Repo::open(root).unwrap().gc(Duration::from_secs(60)).unwrap(); // 1 min window
    assert_eq!(stats.deleted, 1);
    assert_eq!(stats.kept_recent, 0);
    assert_eq!(stats.bytes_freed, bytes.len() as u64);
    assert!(!blob_path.exists());
}

#[test]
fn gc_keeps_recent_orphan_blobs_within_min_age() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let bytes = b"orphan-fresh";
    let sha = sha256_hex(bytes);
    let blob_path = write_data_blob(root, &sha, bytes);
    // mtime is "now" by default. Use a generous min_age window.

    let stats =
        Repo::open(root).unwrap().gc(Duration::from_secs(60 * 60 * 24)).unwrap();
    assert_eq!(stats.deleted, 0);
    assert_eq!(stats.kept_recent, 1);
    assert!(blob_path.exists());
}

#[test]
fn gc_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let bytes = b"orphan-twice";
    let sha = sha256_hex(bytes);
    let blob_path = write_data_blob(root, &sha, bytes);
    set_mtime_seconds_ago(&blob_path, 60 * 60);

    let repo = Repo::open(root).unwrap();
    let first = repo.gc(Duration::from_secs(60)).unwrap();
    assert_eq!(first.deleted, 1);

    // Second pass: no orphans left, no-op.
    let second = repo.gc(Duration::from_secs(60)).unwrap();
    assert_eq!(second.deleted, 0);
    assert_eq!(second.kept_recent, 0);
    assert_eq!(second.bytes_freed, 0);
}

#[test]
fn gc_skips_data_dir_entries_outside_canonical_shape() {
    // A stray file directly under data/ (not data/aa/bb/<64hex>)
    // must not be swept by gc -- it isn't a canonical blob and
    // could be a maintenance tool's marker / log / lockfile.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("data")).unwrap();
    std::fs::write(root.join("data/.tool-marker"), b"marker").unwrap();

    let stats = Repo::open(root).unwrap().gc(Duration::from_secs(0)).unwrap();
    assert_eq!(stats.deleted, 0);
    assert!(root.join("data/.tool-marker").exists());
}
