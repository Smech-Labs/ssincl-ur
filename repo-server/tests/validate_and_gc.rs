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

fn write_provenance_blob(root: &Path, bytes: &[u8]) -> (String, PathBuf) {
    let sha = sha256_hex(bytes);
    let dir = root.join("provenance").join(&sha[..2]).join(&sha[2..4]);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(&sha);
    std::fs::write(&p, bytes).unwrap();
    (sha, p)
}

fn fixture_record(input_payload_sha: &str) -> pkg_format::provenance::Record {
    use pkg_format::provenance::*;
    Record {
        buildroot: Header {
            kind: KIND.into(),
            schema: SCHEMA,
            build_id: "b".into(),
            registry: "r".into(),
            registry_sha: "s".into(),
            buildroot_repo: "br".into(),
            source_date_epoch: 1,
            published: 0,
            env_fingerprint: "e".into(),
            winning_probe: "make".into(),
            builder: "ur".into(),
            builder_version: "v0-test".into(),
            probe_policy_sha256: String::new(),
        },
        recipe: RecipeSection {
            name: "z".into(),
            version: "1".into(),
            release: 1,
            source_sha256: "x".into(),
            recipe_bundle_sha256: None,
        },
        input: vec![InputRef {
            repo: "br".into(),
            name: "gcc".into(),
            subpkg: "bin".into(),
            version: "1".into(),
            release: 1,
            arch: "x86_64".into(),
            payload_sha256: input_payload_sha.into(),
            manifest_sha256: "m".into(),
            file_count: 1,
            origin: "build_dep".into(),
        }],
        output: vec![OutputRef {
            name: "z".into(),
            subpkg: "bin".into(),
            version: "1".into(),
            release: 1,
            arch: "x86_64".into(),
            payload_sha256: "out".into(),
        }],
        sources: Vec::new(),
        license_ref: Vec::new(),
        signature: None,
    }
}

#[test]
fn record_input_roots_a_local_payload_so_gc_keeps_it() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    // A published package + its payload.
    let payload = b"pkg-payload";
    let psha = sha256_hex(payload);
    let meta = write_pkg_meta(root, &fixture_manifest("libz", "1.0.0", &psha, payload.len() as u64));
    write_data_blob(root, &psha, payload);

    // A second data blob referenced by NO manifest -- a build input (overlay
    // dep) that only a provenance record points at. Old enough to reap.
    let input_payload = b"input-payload";
    let isha = sha256_hex(input_payload);
    let input_blob = write_data_blob(root, &isha, input_payload);
    set_mtime_seconds_ago(&input_blob, 100_000);

    // The record (rooting the input payload) + its stub beside the pkg-meta.
    let (rsha, rec_blob) = write_provenance_blob(root, &fixture_record(&isha).signed_bytes());
    set_mtime_seconds_ago(&rec_blob, 100_000);
    std::fs::write(
        meta.with_file_name("provenance.toml"),
        pkg_format::provenance::stub_bytes("b", &format!("sha256:{rsha}")),
    )
    .unwrap();

    let repo = Repo::open(root).unwrap();
    let report = repo.validate().unwrap();
    assert!(
        report.orphan_blobs.iter().all(|o| o.sha256 != isha),
        "the input payload must be rooted by the record, not orphaned: {:?}",
        report.orphan_blobs
    );
    assert_eq!(report.provenance_records, 1);
    assert_eq!(report.referenced_records, 1);
    assert!(report.orphan_records.is_empty(), "{:?}", report.orphan_records);

    // gc with a zero window: nothing reproduction-load-bearing is reaped.
    let stats = repo.gc(Duration::from_secs(0)).unwrap();
    assert_eq!(stats.deleted, 0, "record + rooted input must survive gc");
    assert!(input_blob.is_file(), "input payload survived gc");
    assert!(rec_blob.is_file(), "record blob survived gc");
}

#[test]
fn record_without_a_stub_is_a_provenance_orphan_and_gc_reaps_it() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let payload = b"p";
    let psha = sha256_hex(payload);
    write_pkg_meta(root, &fixture_manifest("libz", "1.0.0", &psha, payload.len() as u64));
    write_data_blob(root, &psha, payload);

    // A record blob with NO stub pointing at it.
    let (rsha, rec_blob) = write_provenance_blob(root, &fixture_record("deadbeef").signed_bytes());
    set_mtime_seconds_ago(&rec_blob, 100_000);

    let repo = Repo::open(root).unwrap();
    let report = repo.validate().unwrap();
    assert_eq!(report.orphan_records.len(), 1, "an unreferenced record is an orphan");
    assert_eq!(report.orphan_records[0].sha256, rsha);

    let stats = repo.gc(Duration::from_secs(0)).unwrap();
    assert!(stats.deleted >= 1);
    assert!(!rec_blob.exists(), "orphan record reaped by gc");
}

#[test]
fn malformed_record_is_reported_not_fatal() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let psha = sha256_hex(b"p");
    write_pkg_meta(root, &fixture_manifest("libz", "1.0.0", &psha, 1));
    write_data_blob(root, &psha, b"p");
    // Syntactically invalid TOML at a valid sharded provenance path.
    let (_sha, _p) = write_provenance_blob(root, b"[unterminated table");

    let repo = Repo::open(root).unwrap();
    // validate must NOT fail on a malformed record (unlike a bad pkg-meta).
    let report = repo.validate().unwrap();
    assert_eq!(report.malformed_records.len(), 1);
    assert_eq!(report.provenance_records, 0, "a malformed record is not counted as parsed");
}

#[test]
fn dangling_stub_reports_a_missing_record() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let psha = sha256_hex(b"p");
    let meta = write_pkg_meta(root, &fixture_manifest("libz", "1.0.0", &psha, 1));
    write_data_blob(root, &psha, b"p");
    // Stub points at a record sha with no blob in provenance/.
    let ghost = "ab".repeat(32);
    std::fs::write(
        meta.with_file_name("provenance.toml"),
        pkg_format::provenance::stub_bytes("b", &format!("sha256:{ghost}")),
    )
    .unwrap();

    let report = Repo::open(root).unwrap().validate().unwrap();
    assert_eq!(report.missing_records.len(), 1, "dangling stub -> missing record");
    assert_eq!(report.missing_records[0].record_sha, ghost);
}

#[test]
fn record_output_with_no_pkg_meta_is_a_missing_output() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let psha = sha256_hex(b"p");
    let meta = write_pkg_meta(root, &fixture_manifest("libz", "1.0.0", &psha, 1));
    write_data_blob(root, &psha, b"p");
    // fixture_record claims output "z/bin/1/1/x86_64"; the only published
    // pkg-meta is "libz/bin/1.0.0/1/x86_64" -> the output is unmatched.
    let (rsha, _) = write_provenance_blob(root, &fixture_record("deadbeef").signed_bytes());
    std::fs::write(
        meta.with_file_name("provenance.toml"),
        pkg_format::provenance::stub_bytes("b", &format!("sha256:{rsha}")),
    )
    .unwrap();

    let report = Repo::open(root).unwrap().validate().unwrap();
    assert_eq!(report.missing_outputs.len(), 1, "record output has no matching pkg-meta");
    assert_eq!(report.missing_outputs[0].output, "z/bin/1/1/x86_64");
}

#[test]
fn input_locality_breakdown_counts_local_vs_external() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let psha = sha256_hex(b"p");
    write_pkg_meta(root, &fixture_manifest("libz", "1.0.0", &psha, 1));
    write_data_blob(root, &psha, b"p");

    // A local input payload present in data/, plus a cross-repo input absent.
    let local_input = b"local-input";
    let lsha = sha256_hex(local_input);
    write_data_blob(root, &lsha, local_input);
    let mut rec = fixture_record(&lsha); // input[0] resolves locally
    rec.input.push(pkg_format::provenance::InputRef {
        repo: "bootstrap-stage3".into(),
        name: "glibc".into(),
        subpkg: "lib".into(),
        version: "2".into(),
        release: 1,
        arch: "x86_64".into(),
        payload_sha256: "cafebabe".into(), // not in this repo's data/
        manifest_sha256: "m".into(),
        file_count: 1,
        origin: "floor".into(),
    });
    write_provenance_blob(root, &rec.signed_bytes());

    let report = Repo::open(root).unwrap().validate().unwrap();
    assert_eq!(report.record_inputs_total, 2);
    assert_eq!(
        report.record_inputs_present_locally, 1,
        "one input local, one cross-repo"
    );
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

fn write_source_blob(root: &Path, bytes: &[u8]) -> (String, PathBuf) {
    let sha = sha256_hex(bytes);
    let dir = root.join("sources").join(&sha[..2]).join(&sha[2..4]);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(&sha);
    std::fs::write(&p, bytes).unwrap();
    (sha, p)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn provenance_blob_path(root: &Path, rsha: &str) -> PathBuf {
    root.join("provenance")
        .join(&rsha[..2])
        .join(&rsha[2..4])
        .join(rsha)
}

/// A schema-3 record pinning one source (with a package `spdx` license and a
/// wall-clock `published` epoch), plus a stub beside its output pkg-meta so the
/// record is not born a provenance-orphan. Returns (record sha, output pkg-meta
/// path) -- remove the sibling `provenance.toml` to simulate retraction.
fn publish_record_pinning_source(
    root: &Path,
    source_sha: &str,
    spdx: &str,
    published: u64,
) -> (String, PathBuf) {
    let payload = b"pkg-payload-src";
    let psha = sha256_hex(payload);
    let meta = write_pkg_meta(root, &fixture_manifest("libz", "1.0.0", &psha, payload.len() as u64));
    write_data_blob(root, &psha, payload);
    let mut rec = fixture_record("deadbeef");
    rec.buildroot.published = published;
    rec.sources = vec![pkg_format::provenance::SourceEntry {
        name: "main".into(),
        sha256: source_sha.into(),
        spdx: spdx.into(),
        verified_by: String::new(),
        key_fpr: String::new(),
        sig_created: None,
    }];
    let (rsha, _rec_blob) = write_provenance_blob(root, &rec.signed_bytes());
    std::fs::write(
        meta.with_file_name("provenance.toml"),
        pkg_format::provenance::stub_bytes("b", &format!("sha256:{rsha}")),
    )
    .unwrap();
    (rsha, meta)
}

#[test]
fn record_roots_a_source_blob_and_gc_keeps_it_but_reaps_an_unpinned_one() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    // A source archive the record pins -> rooted, must survive gc.
    let src_bytes = b"upstream-tarball";
    let (ssha, src_blob) = write_source_blob(root, src_bytes);
    set_mtime_seconds_ago(&src_blob, 100_000);
    publish_record_pinning_source(root, &ssha, "GPL-3.0-only", now_secs());

    // A second source blob NO record pins -> orphan, old enough to reap.
    let orphan_bytes = b"orphan-source";
    let (osha, orphan_blob) = write_source_blob(root, orphan_bytes);
    set_mtime_seconds_ago(&orphan_blob, 100_000);

    let repo = Repo::open(root).unwrap();
    let report = repo.validate().unwrap();
    assert_eq!(report.source_blobs, 2);
    assert_eq!(report.referenced_sources, 1, "one pinned source");
    assert!(report.missing_sources.is_empty(), "{:?}", report.missing_sources);
    assert_eq!(report.orphan_sources.len(), 1);
    assert_eq!(report.orphan_sources[0].sha256, osha);

    let stats = repo.gc(Duration::from_secs(0)).unwrap();
    assert!(src_blob.is_file(), "pinned source survived gc");
    assert!(!orphan_blob.exists(), "unpinned source reaped by gc");
    assert!(stats.deleted >= 1);
}

#[test]
fn record_pinning_an_absent_source_reports_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    // Pin a source whose blob was never published.
    let absent = "ab".repeat(32);
    publish_record_pinning_source(root, &absent, "GPL-3.0-only", now_secs());

    let report = Repo::open(root).unwrap().validate().unwrap();
    assert_eq!(report.source_blobs, 0);
    assert_eq!(report.missing_sources.len(), 1);
    assert_eq!(report.missing_sources[0].sha256, absent);
}

#[test]
fn stubless_copyleft_record_holds_its_source_within_the_long_window() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (ssha, src_blob) = write_source_blob(root, b"gpl-src");
    set_mtime_seconds_ago(&src_blob, 100_000);
    // Copyleft, published ~7 months ago; then retracted (stub removed).
    let (rsha, meta) =
        publish_record_pinning_source(root, &ssha, "GPL-3.0-only", now_secs() - 210 * 86_400);
    std::fs::remove_file(meta.with_file_name("provenance.toml")).unwrap();
    let rec_blob = provenance_blob_path(root, &rsha);
    set_mtime_seconds_ago(&rec_blob, 100_000);

    let repo = Repo::open(root).unwrap();
    // Default windows: copyleft = 2y. 7 months < 2y -> record held, source kept.
    let stats = repo.gc(Duration::from_secs(0)).unwrap();
    assert!(rec_blob.is_file(), "copyleft record held within the 2y window");
    assert!(src_blob.is_file(), "source held while its record holds it");
    assert!(stats.kept_recent >= 1);
    // Reported as a stub-less orphan_record, but not reaped.
    assert_eq!(repo.validate().unwrap().orphan_records.len(), 1);
}

#[test]
fn stubless_copyleft_record_past_2y_reaps_and_source_follows() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (ssha, src_blob) = write_source_blob(root, b"old-gpl-src");
    set_mtime_seconds_ago(&src_blob, 100_000);
    // Copyleft, published 3 years ago -> window elapsed.
    let (rsha, meta) =
        publish_record_pinning_source(root, &ssha, "GPL-3.0-only", now_secs() - 3 * 365 * 86_400);
    std::fs::remove_file(meta.with_file_name("provenance.toml")).unwrap();
    let rec_blob = provenance_blob_path(root, &rsha);
    set_mtime_seconds_ago(&rec_blob, 100_000);

    let repo = Repo::open(root).unwrap();
    // Pass 1: record past window -> reaped. The source was still rooted at this
    // pass's validate(), so it survives pass 1.
    let s1 = repo.gc(Duration::from_secs(0)).unwrap();
    assert!(!rec_blob.exists(), "copyleft record past 2y reaped");
    assert!(s1.deleted >= 1);
    // Pass 2: source now unrooted -> orphan -> reaped.
    let s2 = repo.gc(Duration::from_secs(0)).unwrap();
    assert!(!src_blob.exists(), "source reaped once its last record is gone");
    assert!(s2.deleted >= 1);
}

#[test]
fn stubless_non_copyleft_record_reaps_after_the_short_window() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (ssha, _src_blob) = write_source_blob(root, b"mit-src");
    // Permissive, published ~7 months ago -> other window (6mo) elapsed.
    let (rsha, meta) =
        publish_record_pinning_source(root, &ssha, "MIT", now_secs() - 210 * 86_400);
    std::fs::remove_file(meta.with_file_name("provenance.toml")).unwrap();
    let rec_blob = provenance_blob_path(root, &rsha);
    set_mtime_seconds_ago(&rec_blob, 100_000);

    let s1 = Repo::open(root).unwrap().gc(Duration::from_secs(0)).unwrap();
    assert!(!rec_blob.exists(), "non-copyleft record past 6mo reaped");
    assert!(s1.deleted >= 1);
}
