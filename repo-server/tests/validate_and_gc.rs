//! Integration tests for `Repo::validate` and `Repo::gc`.
//!
//! Build a canonical-layout repo on disk with controllable
//! blob mtimes, then exercise the read-only validator and the
//! orphan sweeper.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use filetime::FileTime;
use pkg_format::Manifest;
use common::sha256_hex;
use repo_server::Repo;

mod common;

fn fixture_manifest(name: &str, version: &str, payload_sha: &str, payload_size: u64) -> Manifest {
    common::manifest(name, "bin", version, payload_sha, payload_size)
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

/// Write a blob into one of the record-rooted auxiliary stores.
fn write_aux_blob(root: &Path, store: &str, bytes: &[u8]) -> (String, PathBuf) {
    let sha = sha256_hex(bytes);
    let dir = root.join(store).join(&sha[..2]).join(&sha[2..4]);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(&sha);
    std::fs::write(&p, bytes).unwrap();
    (sha, p)
}

fn aux<'a>(
    report: &'a repo_server::ValidateReport,
    store: &str,
) -> &'a repo_server::AuxStoreReport {
    report
        .aux_stores
        .iter()
        .find(|a| a.store == store)
        .unwrap_or_else(|| panic!("no report for {store}"))
}

/// Publish one record with a stub, so it is not itself a provenance orphan.
fn publish_record(root: &Path, rec: &pkg_format::provenance::Record) -> PathBuf {
    let payload = b"pkg-payload";
    let psha = sha256_hex(payload);
    let meta = write_pkg_meta(root, &fixture_manifest("libz", "1.0.0", &psha, payload.len() as u64));
    write_data_blob(root, &psha, payload);
    let (rsha, blob) = write_provenance_blob(root, &rec.signed_bytes());
    std::fs::write(
        meta.with_file_name("provenance.toml"),
        pkg_format::provenance::stub_bytes("b", &format!("sha256:{rsha}")),
    )
    .unwrap();
    blob
}

/// A pinned policy is rooted by the record and survives gc; an unpinned blob in
/// the same store is an orphan and reaps on the short window. This is the whole
/// point of the sweep: before it, neither ever reaped.
#[test]
fn a_pinned_policy_is_rooted_and_an_unpinned_one_reaps() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let pinned = b"schema_version = 1\norder = []\n[tuning]\njobs = 9\n";
    let (pinned_sha, pinned_path) = write_aux_blob(root, "policies", pinned);
    let (stale_sha, stale_path) = write_aux_blob(root, "policies", b"schema_version = 1\n");
    set_mtime_seconds_ago(&pinned_path, 100_000);
    set_mtime_seconds_ago(&stale_path, 100_000);

    let mut rec = fixture_record("in");
    rec.buildroot.probe_policy_sha256 = pinned_sha.clone();
    publish_record(root, &rec);

    let repo = Repo::open(root).unwrap();
    let report = repo.validate().unwrap();
    let a = aux(&report, "policies");
    assert_eq!(a.blobs, 2);
    assert_eq!(a.referenced, 1);
    assert!(a.missing.is_empty(), "{:?}", a.missing);
    assert_eq!(a.orphans.len(), 1);
    assert_eq!(a.orphans[0].sha256, stale_sha);

    repo.gc(Duration::from_secs(0)).unwrap();
    assert!(pinned_path.is_file(), "a record still pins this policy");
    assert!(!stale_path.exists(), "an unpinned policy reaps");
}

/// An empty `probe_policy_sha256` means "built on the compiled-in default". It
/// must not become a root, and must not be reported as a dangling pin.
#[test]
fn a_builtin_policy_build_roots_nothing_and_reports_no_gap() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (_, stale) = write_aux_blob(root, "policies", b"schema_version = 1\n");
    set_mtime_seconds_ago(&stale, 100_000);

    let rec = fixture_record("in"); // probe_policy_sha256 is empty
    publish_record(root, &rec);

    let repo = Repo::open(root).unwrap();
    let report = repo.validate().unwrap();
    let a = aux(&report, "policies");
    assert_eq!(a.referenced, 0, "an empty pin is not a root");
    assert!(a.missing.is_empty(), "an empty pin is not a dangling reference");
    assert_eq!(a.orphans.len(), 1);
}

/// A record pinning a policy whose blob is gone is exactly the dangling
/// reference the store exists to prevent -- `pkg provenance rebuild` fails on
/// it, so validate must surface it rather than staying quiet.
#[test]
fn a_pinned_policy_with_no_blob_is_reported_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut rec = fixture_record("in");
    rec.buildroot.probe_policy_sha256 = "ab".repeat(32);
    publish_record(root, &rec);

    let repo = Repo::open(root).unwrap();
    let report = repo.validate().unwrap();
    let a = aux(&report, "policies");
    assert_eq!(a.blobs, 0);
    assert_eq!(a.missing.len(), 1);
    assert_eq!(a.missing[0].sha256, "ab".repeat(32));
}

/// The same sweep covers the two stores that were unswept before this landed.
#[test]
fn recipe_bundles_and_license_refs_sweep_on_the_same_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let (bundle_sha, bundle_path) = write_aux_blob(root, "recipes", b"recipe-bundle-tar");
    let (lic_sha, lic_path) = write_aux_blob(root, "license-refs", b"GPL text");
    let (_, stale_bundle) = write_aux_blob(root, "recipes", b"old-bundle");
    for p in [&bundle_path, &lic_path, &stale_bundle] {
        set_mtime_seconds_ago(p, 100_000);
    }

    let mut rec = fixture_record("in");
    rec.recipe.recipe_bundle_sha256 = Some(bundle_sha);
    rec.license_ref = vec![pkg_format::provenance::LicenseRef {
        spdx: "GPL-2.0-only".into(),
        sha256: lic_sha,
    }];
    publish_record(root, &rec);

    let repo = Repo::open(root).unwrap();
    let report = repo.validate().unwrap();
    assert_eq!(aux(&report, "recipes").orphans.len(), 1);
    assert_eq!(aux(&report, "license-refs").orphans.len(), 0);
    assert_eq!(aux(&report, "license-refs").referenced, 1);

    repo.gc(Duration::from_secs(0)).unwrap();
    assert!(bundle_path.is_file(), "the pinned recipe bundle survives");
    assert!(lic_path.is_file(), "the pinned license text survives");
    assert!(!stale_bundle.exists(), "an unpinned recipe bundle reaps");
}

/// A repo that never published to these stores has no directories, which is
/// not an error.
#[test]
fn absent_aux_store_directories_report_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let report = repo.validate().unwrap();
    assert_eq!(report.aux_stores.len(), 3);
    for a in &report.aux_stores {
        assert_eq!(a.blobs, 0, "{}", a.store);
        assert!(a.orphans.is_empty(), "{}", a.store);
        assert!(a.missing.is_empty(), "{}", a.store);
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

// An unreadable record roots nothing, so its copyleft source looked orphaned
// and reaped on the short window.
#[test]
fn gc_refuses_while_a_record_is_unreadable_and_the_source_survives() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (ssha, src_blob) = write_source_blob(root, b"gpl-src");
    set_mtime_seconds_ago(&src_blob, 100_000);
    let (rsha, _) = publish_record_pinning_source(root, &ssha, "GPL-3.0-only", now_secs());
    std::fs::write(provenance_blob_path(root, &rsha), [0xff, 0xfe, 0x00]).unwrap();

    let repo = Repo::open(root).unwrap();
    assert_eq!(repo.validate().unwrap().malformed_records.len(), 1);
    let err = repo.gc(Duration::ZERO).unwrap_err();
    assert!(matches!(err, repo_server::Error::GcRefused { .. }), "{err:?}");
    assert!(src_blob.is_file(), "a source an unreadable record pins was reaped");
}

// An unreadable stub made its record look unreferenced.
#[test]
fn gc_refuses_while_a_stub_is_unreadable_and_the_record_survives() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let rec_blob = publish_record(root, &fixture_record("in"));
    set_mtime_seconds_ago(&rec_blob, 100_000);
    let stub = walk_stubs(root);
    std::fs::write(&stub, b"not = [a stub").unwrap();

    let repo = Repo::open(root).unwrap();
    let report = repo.validate().unwrap();
    assert_eq!(report.malformed_stubs, vec![stub]);
    assert!(repo.gc(Duration::ZERO).is_err());
    assert!(rec_blob.is_file(), "a record behind an unreadable stub was reaped");
}

fn walk_stubs(root: &Path) -> PathBuf {
    let mut stack = vec![root.join("pkgs")];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().is_some_and(|n| n == "provenance.toml") {
                return p;
            }
        }
    }
    panic!("no stub under {}", root.display());
}

// A legacy record pins its source only through [recipe].source_sha256.
#[test]
fn a_primary_source_sha_alone_roots_its_source() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (ssha, src_blob) = write_source_blob(root, b"legacy-tarball");
    set_mtime_seconds_ago(&src_blob, 100_000);
    let mut rec = fixture_record("in");
    rec.recipe.source_sha256 = ssha;
    publish_record(root, &rec);

    let repo = Repo::open(root).unwrap();
    let report = repo.validate().unwrap();
    assert_eq!(report.referenced_sources, 1);
    assert!(report.orphan_sources.is_empty(), "{:?}", report.orphan_sources);
    assert!(report.missing_sources.is_empty(), "{:?}", report.missing_sources);
    repo.gc(Duration::ZERO).unwrap();
    assert!(src_blob.is_file());
}

fn retracted_record(root: &Path, spdx: &str, published: u64) -> (PathBuf, PathBuf) {
    let (ssha, src_blob) = write_source_blob(root, format!("src-{spdx}-{published}").as_bytes());
    set_mtime_seconds_ago(&src_blob, 100_000);
    let (rsha, meta) = publish_record_pinning_source(root, &ssha, spdx, published);
    std::fs::remove_file(meta.with_file_name("provenance.toml")).unwrap();
    let rec_blob = provenance_blob_path(root, &rsha);
    set_mtime_seconds_ago(&rec_blob, 100_000);
    (rec_blob, src_blob)
}

#[test]
fn a_non_copyleft_record_inside_its_window_holds_its_source() {
    let tmp = tempfile::tempdir().unwrap();
    let (rec_blob, src_blob) = retracted_record(tmp.path(), "MIT", now_secs() - 90 * 86_400);
    let repo = Repo::open(tmp.path()).unwrap();
    for _ in 0..2 {
        let stats = repo.gc(Duration::ZERO).unwrap();
        assert!(stats.kept_recent >= 1);
    }
    assert!(rec_blob.is_file() && src_blob.is_file());
}

// published = 0 anchors the window on the record blob's mtime.
#[test]
fn an_unset_published_time_falls_back_to_the_record_mtime() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (recent, _) = retracted_record(root, "GPL-3.0-only", 0);
    set_mtime_seconds_ago(&recent, 30 * 86_400);
    let repo = Repo::open(root).unwrap();
    repo.gc(Duration::ZERO).unwrap();
    assert!(recent.is_file(), "held: 30 days into a 2-year window");

    set_mtime_seconds_ago(&recent, 3 * 365 * 86_400);
    repo.gc(Duration::ZERO).unwrap();
    assert!(!recent.exists(), "reaped: 3 years is past the window");
}

#[test]
fn explicit_retention_windows_are_honoured() {
    let tmp = tempfile::tempdir().unwrap();
    let (gpl, _) = retracted_record(tmp.path(), "GPL-3.0-only", now_secs() - 210 * 86_400);
    let (mixed, _) =
        retracted_record(tmp.path(), "MIT AND GPL-2.0-only", now_secs() - 210 * 86_400);
    let repo = Repo::open(tmp.path()).unwrap();
    repo.gc(Duration::ZERO).unwrap();
    assert!(mixed.is_file(), "a mixed expression is copyleft");

    let day = Duration::from_secs(86_400);
    repo.gc_with_source_retention(Duration::ZERO, day, day).unwrap();
    assert!(!gpl.exists() && !mixed.exists(), "a 1-day window reaps a 7-month record");
}

#[test]
fn gc_plan_counts_exactly_what_gc_then_deletes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let old = write_data_blob(root, &sha256_hex(b"old"), b"old");
    set_mtime_seconds_ago(&old, 2 * 86_400);
    write_data_blob(root, &sha256_hex(b"young"), b"young");
    let (held, _) = retracted_record(root, "GPL-3.0-only", now_secs() - 30 * 86_400);
    let (gone, _) = retracted_record(root, "MIT", now_secs() - 3 * 365 * 86_400);
    let repo = Repo::open(root).unwrap();

    let plan = repo.gc_plan(Duration::from_secs(86_400)).unwrap();
    let store = |name: &str| plan.iter().find(|s| s.store == name).unwrap().clone();
    assert_eq!((store("data").reap, store("data").young, store("data").reap_bytes), (1, 1, 3));
    assert_eq!((store("provenance").reap, store("provenance").held), (1, 1));
    assert!(old.is_file() && gone.is_file(), "a plan deletes nothing");

    let stats = repo.gc(Duration::from_secs(86_400)).unwrap();
    assert_eq!(stats.deleted, plan.iter().map(|s| s.reap).sum::<usize>());
    assert_eq!(stats.bytes_freed, plan.iter().map(|s| s.reap_bytes).sum::<u64>());
    assert_eq!(stats.kept_recent, plan.iter().map(|s| s.young + s.held).sum::<usize>());
    assert!(!old.exists() && !gone.exists() && held.is_file());
}
