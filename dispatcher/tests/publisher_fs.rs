//! Integration tests for [`FilesystemPublisher`]: end-to-end disk
//! layout, content-addressed and name-addressed immutability,
//! atomicity (no leftover .tmp files on success), run-record
//! serialisation, error paths.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use dispatcher::{
    ArtifactRef, BuildMode, Error, FilesystemPublisher, Job, JobKind, JobState, LiveRunRecordSink,
    PublishItem,
    PublishOutcome, RegistryName, Run, RunId, RunRecord, RunSummary, StageRepoName,
    StageRepoConfig, StageRepoPublisher, Topology, Trigger, retract_package_nvra,
};

fn publisher_with(name: &str, root: &PathBuf) -> FilesystemPublisher {
    FilesystemPublisher::new([(name.to_string(), root.clone())])
}

fn sample_payload() -> Vec<u8> {
    b"PAYLOAD-BYTES-v1".to_vec()
}

/// A stable on-disk file holding `sample_payload()`, written once.
/// `PublishItem` now references its payload by path.
fn sample_payload_file() -> PathBuf {
    use std::sync::OnceLock;
    static P: OnceLock<PathBuf> = OnceLock::new();
    P.get_or_init(|| {
        let p = std::env::temp_dir()
            .join(format!("ur-pubfs-sample-{}.pkg-data", std::process::id()));
        fs::write(&p, sample_payload()).unwrap();
        p
    })
    .clone()
}

/// SHA-256 of `sample_payload()` precomputed below; tests reuse so
/// the fixture sha is stable across runs.
const SAMPLE_PAYLOAD_SHA: &str = "a4504217b439e8e7ffa02674edec3d4ecc779290689dbdf2ca92afb6b5c4b01a";

fn sample_artifact(name: &str, subpkg: &str, ver: &str, rel: u64) -> ArtifactRef {
    ArtifactRef {
        name: name.into(),
        subpkg: subpkg.into(),
        version: ver.into(),
        release: rel,
        arch: "x86_64".into(),
        sha256: SAMPLE_PAYLOAD_SHA.into(),
    }
}

/// Canonical manifest bytes for the coordinates; `tag` names its one file,
/// so two tags at one path are two different manifests.
fn manifest(name: &str, subpkg: &str, ver: &str, rel: u64, tag: &[u8]) -> Vec<u8> {
    use pkg_format::{FileEntry, Manifest, PackageHeader, PayloadRef, RegularFile};
    let m = Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: subpkg.into(),
            version: ver.into(),
            release: rel.try_into().unwrap(),
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: SAMPLE_PAYLOAD_SHA.into(),
            size: sample_payload().len() as u64,
        },
        deps: Default::default(),
        multi_installable: pkg_format::MultiInstallable { enabled: false },
        drops: Default::default(),
        license: pkg_format::License { spdx: "MIT".into(), files: Vec::new() },
        files: vec![FileEntry::Regular(RegularFile {
            path: format!("/usr/share/{name}/{}", String::from_utf8_lossy(tag)),
            mode: 0o644,
            sha256: "11".repeat(32),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })],
        signature: pkg_format::Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    };
    pkg_format::canonical_bytes(&m)
}

fn item(name: &str, subpkg: &str, ver: &str, rel: u64, tag: &[u8]) -> PublishItem {
    PublishItem {
        manifest_bytes: manifest(name, subpkg, ver, rel, tag),
        payload_path: sample_payload_file(),
        artifact: sample_artifact(name, subpkg, ver, rel),
    }
}

#[test]
fn sample_payload_sha_constant_is_correct() {
    // Sanity-check the precomputed constant once; subsequent tests
    // rely on it.
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(sample_payload());
    let computed = hex::encode(h.finalize());
    assert_eq!(computed, SAMPLE_PAYLOAD_SHA);
}

#[test]
fn publish_layer_writes_data_and_pkg_meta() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = publisher_with("test", &root);
    let it = item("m4", "bin", "1.4.21", 1, b"---manifest---");

    let outcome = p
        .publish_layer(
            &StageRepoName::from("test"),
            &[it.clone()],
            &RunId::from("R1"),
        )
        .expect("publish");
    assert_eq!(outcome, PublishOutcome::Committed { artefacts: 1 });

    // Data blob at data/<first2>/<next2>/<sha>.
    let data_path = root
        .join("data")
        .join(&SAMPLE_PAYLOAD_SHA[..2])
        .join(&SAMPLE_PAYLOAD_SHA[2..4])
        .join(SAMPLE_PAYLOAD_SHA);
    assert!(data_path.exists(), "data blob missing: {data_path:?}");
    assert_eq!(fs::read(&data_path).unwrap(), sample_payload());

    // pkg-meta at pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta.
    let pkg_meta = root
        .join("pkgs")
        .join("m4")
        .join("bin")
        .join("1.4.21")
        .join("1")
        .join("x86_64")
        .join("pkg-meta");
    assert!(pkg_meta.exists());
    assert_eq!(fs::read(&pkg_meta).unwrap(), it.manifest_bytes);
}

#[test]
fn publish_layer_unknown_stage_repo_errors() {
    let dir = tempfile::tempdir().unwrap();
    let p = publisher_with("known", &dir.path().to_path_buf());
    let err = p
        .publish_layer(
            &StageRepoName::from("missing"),
            &[item("m4", "bin", "1.0", 1, b"x")],
            &RunId::from("R1"),
        )
        .expect_err("unknown repo");
    assert!(
        matches!(&err, Error::StageRepoUnknown(s) if s == "missing"),
        "{err:?}"
    );
}

#[test]
fn publish_layer_empty_returns_noop() {
    let dir = tempfile::tempdir().unwrap();
    let p = publisher_with("test", &dir.path().to_path_buf());
    let outcome = p
        .publish_layer(&StageRepoName::from("test"), &[], &RunId::from("R1"))
        .expect("publish");
    assert_eq!(outcome, PublishOutcome::NoOp);
}

#[test]
fn payload_sha_mismatch_errors() {
    let dir = tempfile::tempdir().unwrap();
    let p = publisher_with("test", &dir.path().to_path_buf());
    let mut it = item("m4", "bin", "1.0", 1, b"x");
    it.artifact.sha256 = "0".repeat(64); // mismatch with payload's real sha
    let err = p
        .publish_layer(
            &StageRepoName::from("test"),
            &[it],
            &RunId::from("R1"),
        )
        .expect_err("sha mismatch");
    assert!(
        matches!(&err, Error::Publish { message } if message.contains("sha mismatch")),
        "{err:?}"
    );
}

#[test]
fn republish_same_content_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = publisher_with("test", &root);
    let it = item("m4", "bin", "1.0", 1, b"manifest-v1");

    let first = p
        .publish_layer(
            &StageRepoName::from("test"),
            &[it.clone()],
            &RunId::from("R1"),
        )
        .expect("publish 1");
    let second = p
        .publish_layer(
            &StageRepoName::from("test"),
            &[it.clone()],
            &RunId::from("R1"),
        )
        .expect("publish 2");
    assert_eq!(first, PublishOutcome::Committed { artefacts: 1 });
    assert_eq!(second, PublishOutcome::Committed { artefacts: 1 });

    // Manifest content unchanged.
    let pkg_meta = root
        .join("pkgs/m4/bin/1.0/1/x86_64/pkg-meta");
    assert_eq!(fs::read(&pkg_meta).unwrap(), manifest("m4", "bin", "1.0", 1, b"manifest-v1"));
}

#[test]
fn republish_different_manifest_at_same_path_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = publisher_with("test", &root);
    let v1 = item("m4", "bin", "1.0", 1, b"first");
    let v2 = item("m4", "bin", "1.0", 1, b"different");

    p.publish_layer(&StageRepoName::from("test"), &[v1], &RunId::from("R1"))
        .unwrap();
    let outcome = p
        .publish_layer(&StageRepoName::from("test"), &[v2], &RunId::from("R1"))
        .unwrap();
    match outcome {
        PublishOutcome::Rejected { reason } => {
            assert!(
                reason.contains("path-immutability") && reason.contains("bump release"),
                "{reason}"
            );
        }
        other => panic!("expected Rejected, got {other:?}"),
    }
    // Original content preserved.
    let pkg_meta = root.join("pkgs/m4/bin/1.0/1/x86_64/pkg-meta");
    assert_eq!(fs::read(&pkg_meta).unwrap(), manifest("m4", "bin", "1.0", 1, b"first"));
}

#[test]
fn rejected_layer_does_not_partially_apply() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = publisher_with("test", &root);

    // Land a baseline manifest at name=m4 rel=1.
    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("m4", "bin", "1.0", 1, b"original")],
        &RunId::from("R0"),
    )
    .unwrap();

    // New layer has a good item (make) and a bad item (m4 with
    // different manifest at the same path).
    let make_v1 = item("make", "bin", "4.4.1", 1, b"make-manifest");
    let m4_v2 = item("m4", "bin", "1.0", 1, b"different");
    let outcome = p
        .publish_layer(
            &StageRepoName::from("test"),
            &[make_v1, m4_v2],
            &RunId::from("R1"),
        )
        .unwrap();
    assert!(matches!(outcome, PublishOutcome::Rejected { .. }));

    // The good item must NOT have landed: pre-pass detected the
    // collision before any pass-2/pass-3 writes.
    let make_path = root.join("pkgs/make/bin/4.4.1/1/x86_64/pkg-meta");
    assert!(
        !make_path.exists(),
        "good item must not be written when layer is Rejected"
    );
}

#[test]
fn from_stage_repo_configs_builds_publisher() {
    use dispatcher::StageRepoConfig;
    let dir = tempfile::tempdir().unwrap();
    let cfg = vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
        name: "alpha".into(),
        root: dir.path().join("alpha"),
        url: None,
        trust_root_path: dir.path().join("alpha/metadata/1.root.json"),
        retention_days: 30,
        kind: dispatcher::StageRepoKind::Native,
        signing_key_seed_hex: None,
        realizes: None, primary: false,    buildroot_repo: None,     ..Default::default() }];
    let p = FilesystemPublisher::from_stage_repo_configs(&cfg);
    let err = p
        .publish_layer(
            &StageRepoName::from("beta"),
            &[],
            &RunId::from("R1"),
        )
        .expect_err("unknown repo");
    assert!(matches!(err, Error::StageRepoUnknown(_)), "{err:?}");
    // The configured repo accepts an empty publish.
    let outcome = p
        .publish_layer(
            &StageRepoName::from("alpha"),
            &[],
            &RunId::from("R1"),
        )
        .unwrap();
    assert_eq!(outcome, PublishOutcome::NoOp);
}

#[test]
fn data_blob_dedup_across_subpkgs_with_same_payload() {
    // Two subpackages of the same recipe-version share a payload sha
    // (e.g., empty doc subpackages). The data blob should be written
    // once; the second publish path lookup finds the existing blob
    // and skips the write but still records both pkg-metas.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = publisher_with("test", &root);

    let a = item("m4", "bin", "1.0", 1, b"manifest-A");
    let b = item("m4", "doc", "1.0", 1, b"manifest-B");
    let outcome = p
        .publish_layer(
            &StageRepoName::from("test"),
            &[a, b],
            &RunId::from("R1"),
        )
        .unwrap();
    assert_eq!(outcome, PublishOutcome::Committed { artefacts: 2 });
    let data_path = root
        .join("data")
        .join(&SAMPLE_PAYLOAD_SHA[..2])
        .join(&SAMPLE_PAYLOAD_SHA[2..4])
        .join(SAMPLE_PAYLOAD_SHA);
    assert!(data_path.exists());
    assert!(root.join("pkgs/m4/bin/1.0/1/x86_64/pkg-meta").exists());
    assert!(root.join("pkgs/m4/doc/1.0/1/x86_64/pkg-meta").exists());
}

#[test]
fn write_run_record_persists_toml_under_runs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = publisher_with("test", &root);

    let record = RunRecord {
        run: Run {
            id: RunId::from("01J6RUN"),
            trigger: Trigger::Scheduled,
            mode: BuildMode::Release,
            kind: JobKind::Build,
            registry: RegistryName::from("native"),
            registry_sha: "deadbeef".into(),
            stage_repo: StageRepoName::from("test"),
            started_at: "2026-05-16T00:00:00Z".into(),
            finished_at: Some("2026-05-16T00:30:00Z".into()),
            summary: RunSummary {
                recipes_total: 1,
                recipes_ok: 1,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: None,
        },
        jobs: vec![Job {
            id: dispatcher::JobId::from("J1"),
            run_id: RunId::from("01J6RUN"),
            recipe: dispatcher::RecipeName::from("m4"),
            kind: JobKind::Build,
            state: JobState::Succeeded,
            started_at: Some("t1".into()),
            finished_at: Some("t2".into()),
            duration_s: Some(42),
            artifacts: vec![],
            log_path: None,
            failure_kind: None,
            version: String::new(),
            release: 0,
            check: None,
        }],
    };
    p.write_run_record(&StageRepoName::from("test"), &record)
        .expect("write");

    let path = root.join("runs/01J6RUN/manifest.toml");
    assert!(path.exists());
    let text = fs::read_to_string(&path).unwrap();
    // Sanity-check a few load-bearing fields appear.
    assert!(text.contains("id = \"01J6RUN\""), "{text}");
    assert!(text.contains("registry_sha = \"deadbeef\""), "{text}");
    assert!(text.contains("recipes_ok = 1"), "{text}");
    assert!(!text.contains("layer"), "{text}");
}

#[test]
fn write_run_record_unknown_stage_repo_errors() {
    let dir = tempfile::tempdir().unwrap();
    let p = publisher_with("test", &dir.path().to_path_buf());
    let record = RunRecord {
        run: Run {
            id: RunId::from("R1"),
            trigger: Trigger::Scheduled,
            mode: BuildMode::Release,
            kind: JobKind::Build,
            registry: RegistryName::from("x"),
            registry_sha: "x".into(),
            stage_repo: StageRepoName::from("nope"),
            started_at: "t".into(),
            finished_at: None,
            summary: RunSummary {
                recipes_total: 0,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: None,
        },
        jobs: vec![],
    };
    let err = p
        .write_run_record(&StageRepoName::from("missing"), &record)
        .expect_err("unknown repo");
    assert!(matches!(err, Error::StageRepoUnknown(_)), "{err:?}");
}

// -- TUF roll-forward ---------------------------------------------

/// Read a repo's `archive.json` (the full pkg-meta history under the split).
fn archive(root: &std::path::Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(root.join("metadata/archive.json")).unwrap()).unwrap()
}

fn make_signer(seed: u8) -> pkg_tuf::Signer {
    let priv_bytes = [seed; 32];
    let privkey = pkg_sign::PrivateKey::from_bytes(priv_bytes);
    pkg_tuf::Signer::new(privkey).expect("signer")
}

#[test]
fn publish_layer_without_tuf_signer_does_not_write_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = publisher_with("test", &root);
    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("m4", "bin", "1.0", 1, b"manifest")],
        &RunId::from("R1"),
    )
    .unwrap();
    // With no signer, no metadata directory.
    assert!(!root.join("metadata").exists());
}

#[test]
fn publish_layer_with_tuf_signer_writes_three_role_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));

    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("m4", "bin", "1.0", 1, b"manifest-v1")],
        &RunId::from("R1"),
    )
    .unwrap();

    let meta = root.join("metadata");
    assert!(meta.join("targets.json").exists(), "targets missing");
    assert!(meta.join("snapshot.json").exists(), "snapshot missing");
    assert!(meta.join("timestamp.json").exists(), "timestamp missing");
}

#[test]
fn tuf_targets_contains_pkgs_path_with_sha256() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));
    let it = item("m4", "bin", "1.0", 1, b"manifest-v1");
    p.publish_layer(
        &StageRepoName::from("test"),
        &[it.clone()],
        &RunId::from("R1"),
    )
    .unwrap();

    // Unpinned publish -> the target lands in the archive (history), not the
    // current targets.json.
    let doc = archive(&root);
    let entry = &doc["targets"]["pkgs/m4/bin/1.0/1/x86_64/pkg-meta"];
    assert_eq!(entry["length"].as_u64(), Some(it.manifest_bytes.len() as u64));
    assert!(entry["hashes"]["sha256"].is_string());
}

#[test]
fn tuf_versions_increment_across_publishes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));

    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("m4", "bin", "1.0", 1, b"manifest-a")],
        &RunId::from("R1"),
    )
    .unwrap();
    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("make", "bin", "4.4.1", 1, b"manifest-b")],
        &RunId::from("R2"),
    )
    .unwrap();

    let targets_bytes = fs::read(root.join("metadata/targets.json")).unwrap();
    let targets: pkg_tuf::Signed<pkg_tuf::Targets> =
        pkg_tuf::Signed::parse(&targets_bytes).unwrap();
    assert_eq!(targets.signed.version, 2);
    // Both unpinned publishes are in the archive (history), not targets.json.
    let arch = archive(&root);
    assert_eq!(
        arch["targets"]
            .as_object()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with("pkgs/"))
            .count(),
        2
    );

    let snap_bytes = fs::read(root.join("metadata/snapshot.json")).unwrap();
    let snapshot: pkg_tuf::Signed<pkg_tuf::Snapshot> =
        pkg_tuf::Signed::parse(&snap_bytes).unwrap();
    assert_eq!(snapshot.signed.version, 2);
    let m = snapshot.signed.meta.get("targets.json").expect("meta");
    assert_eq!(m.version, 2);

    let ts_bytes = fs::read(root.join("metadata/timestamp.json")).unwrap();
    let timestamp: pkg_tuf::Signed<pkg_tuf::Timestamp> =
        pkg_tuf::Signed::parse(&ts_bytes).unwrap();
    assert_eq!(timestamp.signed.version, 2);
    let m = timestamp.signed.meta.get("snapshot.json").expect("meta");
    assert_eq!(m.version, 2);
}

#[test]
fn tuf_snapshot_pins_targets_hash() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));
    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("m4", "bin", "1.0", 1, b"manifest")],
        &RunId::from("R1"),
    )
    .unwrap();

    let targets_bytes = fs::read(root.join("metadata/targets.json")).unwrap();
    let snapshot_bytes = fs::read(root.join("metadata/snapshot.json")).unwrap();
    let snap: pkg_tuf::Signed<pkg_tuf::Snapshot> =
        pkg_tuf::Signed::parse(&snapshot_bytes).unwrap();
    let m = snap.signed.meta.get("targets.json").unwrap();

    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(&targets_bytes);
    let expected = hex::encode(h.finalize());

    let claimed = m.hashes.as_ref().unwrap().get("sha256").unwrap();
    assert_eq!(claimed, &expected);
    assert_eq!(m.length, Some(targets_bytes.len() as u64));
}

#[test]
fn tuf_signatures_verify_with_pkg_tuf_root() {
    // Build a Root that declares the test signer's key as the
    // signer for targets/snapshot/timestamp; verify_role on each
    // published envelope returns 1 (one valid signature, meeting
    // threshold 1).
    let signer = make_signer(7);
    let dir = tempfile::tempdir().unwrap();
    let root_dir = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([("test".to_string(), root_dir.clone())])
        .with_tuf_signer("test", make_signer(7));
    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("m4", "bin", "1.0", 1, b"manifest")],
        &RunId::from("R1"),
    )
    .unwrap();

    let mut tuf_root = pkg_tuf::Root::new(1, "2099-01-01T00:00:00Z".to_string());
    for role in [
        pkg_tuf::RoleName::Targets,
        pkg_tuf::RoleName::Snapshot,
        pkg_tuf::RoleName::Timestamp,
    ] {
        pkg_tuf::enroll(&mut tuf_root, role, &signer).expect("enroll");
    }

    let targets_bytes = fs::read(root_dir.join("metadata/targets.json")).unwrap();
    let snapshot_bytes = fs::read(root_dir.join("metadata/snapshot.json")).unwrap();
    let timestamp_bytes = fs::read(root_dir.join("metadata/timestamp.json")).unwrap();

    let signed_targets: pkg_tuf::Signed<pkg_tuf::Targets> =
        pkg_tuf::Signed::parse(&targets_bytes).unwrap();
    let signed_snapshot: pkg_tuf::Signed<pkg_tuf::Snapshot> =
        pkg_tuf::Signed::parse(&snapshot_bytes).unwrap();
    let signed_timestamp: pkg_tuf::Signed<pkg_tuf::Timestamp> =
        pkg_tuf::Signed::parse(&timestamp_bytes).unwrap();

    assert_eq!(pkg_tuf::verify_role(&tuf_root, &signed_targets).unwrap(), 1);
    assert_eq!(pkg_tuf::verify_role(&tuf_root, &signed_snapshot).unwrap(), 1);
    assert_eq!(pkg_tuf::verify_role(&tuf_root, &signed_timestamp).unwrap(), 1);
}

#[test]
fn root_json_bootstrapped_on_first_publish() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));

    let meta = root.join("metadata");
    assert!(!meta.join("1.root.json").exists());

    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("m4", "bin", "1.0", 1, b"manifest")],
        &RunId::from("R1"),
    )
    .unwrap();

    let root_path = meta.join("1.root.json");
    assert!(root_path.exists(), "root.json missing");

    let bytes = fs::read(&root_path).unwrap();
    let signed: pkg_tuf::Signed<pkg_tuf::Root> = pkg_tuf::Signed::parse(&bytes).unwrap();
    // The Root enrolls the signer for all four roles.
    assert_eq!(signed.signed.roles.len(), 4);
    assert!(signed.signed.roles.contains_key("root"));
    assert!(signed.signed.roles.contains_key("targets"));
    assert!(signed.signed.roles.contains_key("snapshot"));
    assert!(signed.signed.roles.contains_key("timestamp"));
}

#[test]
fn root_json_self_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));
    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("m4", "bin", "1.0", 1, b"manifest")],
        &RunId::from("R1"),
    )
    .unwrap();

    let bytes = fs::read(root.join("metadata/1.root.json")).unwrap();
    // pkg_tuf::verify_root validates spec_version + threshold +
    // signatures against the root's own embedded keys (self-trust).
    let parsed = pkg_tuf::verify_root(&bytes, None).expect("self-verifies");
    assert_eq!(parsed.version, 1);
}

#[test]
fn root_json_idempotent_across_publishes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));
    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("m4", "bin", "1.0", 1, b"a")],
        &RunId::from("R1"),
    )
    .unwrap();
    let bytes_after_first = fs::read(root.join("metadata/1.root.json")).unwrap();
    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("make", "bin", "4.4.1", 1, b"b")],
        &RunId::from("R2"),
    )
    .unwrap();
    let bytes_after_second = fs::read(root.join("metadata/1.root.json")).unwrap();
    assert_eq!(
        bytes_after_first, bytes_after_second,
        "root.json must not change after bootstrap"
    );
}

#[test]
fn with_tuf_signers_from_configs_attaches_when_seed_present() {
    use dispatcher::StageRepoConfig;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let configs = vec![
        StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: "with-key".into(),
            root: root.join("with-key"),
            url: None,
            trust_root_path: root.join("with-key/metadata/1.root.json"),
            retention_days: 30,
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: Some("11".repeat(32)),
            realizes: None, primary: false,        buildroot_repo: None,         ..Default::default() },
            StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: "without-key".into(),
            root: root.join("without-key"),
            url: None,
            trust_root_path: root.join("without-key/metadata/1.root.json"),
            retention_days: 30,
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: None, primary: false,        buildroot_repo: None,         ..Default::default() },
            ];
    let p = FilesystemPublisher::new(
        configs
            .iter()
            .map(|c| (c.name.clone(), c.root.clone())),
    )
    .with_tuf_signers_from_configs(&configs)
    .expect("attach");

    p.publish_layer(
        &StageRepoName::from("with-key"),
        &[item("m4", "bin", "1.0", 1, b"x")],
        &RunId::from("R1"),
    )
    .unwrap();
    p.publish_layer(
        &StageRepoName::from("without-key"),
        &[item("m4", "bin", "1.0", 1, b"x")],
        &RunId::from("R1"),
    )
    .unwrap();

    assert!(
        root.join("with-key/metadata/1.root.json").exists(),
        "with-key should have TUF metadata"
    );
    assert!(
        !root.join("without-key/metadata").exists(),
        "without-key should have no metadata"
    );
}

#[test]
fn with_tuf_signers_from_configs_rejects_invalid_seed() {
    use dispatcher::StageRepoConfig;
    let dir = tempfile::tempdir().unwrap();
    let configs = vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
        name: "bad".into(),
        root: dir.path().to_path_buf(),
        url: None,
        trust_root_path: dir.path().join("metadata/1.root.json"),
        retention_days: 30,
        kind: dispatcher::StageRepoKind::Native,
        signing_key_seed_hex: Some("not-hex".into()),
        realizes: None, primary: false,    buildroot_repo: None,     ..Default::default() }];
    let err = FilesystemPublisher::new([("bad".to_string(), dir.path().to_path_buf())])
        .with_tuf_signers_from_configs(&configs)
        .expect_err("bad hex");
    assert!(matches!(err, Error::ConfigInvalid { .. }), "{err:?}");
}

#[test]
fn signer_from_seed_hex_validates_length() {
    use dispatcher::signer_from_seed_hex;
    match signer_from_seed_hex(&"ab".repeat(16)) {
        Err(Error::ConfigInvalid { .. }) => {}
        Err(other) => panic!("wrong error variant: {other:?}"),
        Ok(_) => panic!("16-byte seed should be rejected"),
    }
    // Valid 32-byte seed should construct OK.
    assert!(signer_from_seed_hex(&"00".repeat(32)).is_ok());
}

#[test]
fn no_tmp_files_remain_after_successful_publish() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = publisher_with("test", &root);
    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("m4", "bin", "1.0", 1, b"manifest")],
        &RunId::from("R1"),
    )
    .unwrap();

    // Walk the stage repo and assert no .tmp.* leftover files.
    fn walk(dir: &std::path::Path, found: &mut Vec<PathBuf>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, found);
                } else if p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.contains(".tmp."))
                    .unwrap_or(false)
                {
                    found.push(p);
                }
            }
        }
    }
    let mut tmps = Vec::new();
    walk(&root, &mut tmps);
    assert!(tmps.is_empty(), "leftover tmp files: {tmps:?}");
}

// -- Retract ------------------------------------------------------

/// Publish three subpkgs of foo-1.0-1 plus one unrelated bar-2.0-1
/// pkg-meta. Retracting `foo/1.0-1/x86_64` should remove every foo
/// subpkg's pkg-meta + target entry while leaving bar untouched.
#[test]
fn retract_drops_every_subpkg_at_nvra_and_re_rolls_tuf() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let signer = make_signer(11);
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(11));

    // Publish foo (main + doc + lang/fr) and bar (main) at the same release.
    let foo_main = item("foo", "bin", "1.0", 1, b"foo-main");
    let foo_doc = item("foo", "doc", "1.0", 1, b"foo-doc");
    let foo_lang_fr = item("foo", "lang/fr", "1.0", 1, b"foo-lang-fr");
    let bar_main = item("bar", "bin", "2.0", 1, b"bar-main");
    p.publish_layer(
        &StageRepoName::from("test"),
        &[foo_main, foo_doc, foo_lang_fr, bar_main],
        &RunId::from("R1"),
    )
    .expect("publish");

    // All four pkg-meta files on disk.
    let foo_main_p = root.join("pkgs/foo/bin/1.0/1/x86_64/pkg-meta");
    let foo_doc_p = root.join("pkgs/foo/doc/1.0/1/x86_64/pkg-meta");
    let foo_lang_p = root.join("pkgs/foo/lang/fr/1.0/1/x86_64/pkg-meta");
    let bar_main_p = root.join("pkgs/bar/bin/2.0/1/x86_64/pkg-meta");
    assert!(foo_main_p.exists());
    assert!(foo_doc_p.exists());
    assert!(foo_lang_p.exists());
    assert!(bar_main_p.exists());

    let outcome = retract_package_nvra(&root, &signer, "foo", "1.0", 1, "x86_64")
        .expect("retract");
    assert_eq!(outcome.removed_target_keys.len(), 3);
    assert_eq!(outcome.removed_files.len(), 3);

    // Foo pkg-meta files gone; bar pkg-meta untouched.
    assert!(!foo_main_p.exists(), "foo main pkg-meta should be gone");
    assert!(!foo_doc_p.exists(), "foo doc pkg-meta should be gone");
    assert!(!foo_lang_p.exists(), "foo lang/fr pkg-meta should be gone");
    assert!(bar_main_p.exists(), "bar main pkg-meta must survive");

    // The archive (history) should mirror disk: no foo entries, bar still listed.
    let arch = archive(&root);
    let akeys = arch["targets"].as_object().unwrap();
    for key in akeys.keys() {
        assert!(
            !key.starts_with("pkgs/foo/"),
            "foo target key survived retract: {key}",
        );
    }
    assert!(
        akeys.contains_key("pkgs/bar/bin/2.0/1/x86_64/pkg-meta"),
        "bar target key was removed by mistake",
    );

    // Snapshot + timestamp re-rolled (versions strictly greater than
    // 1 since the publish was version 1 and retract bumped to 2).
    let snap_bytes = fs::read(root.join("metadata/snapshot.json")).unwrap();
    let snap: pkg_tuf::Signed<pkg_tuf::Snapshot> = pkg_tuf::Signed::parse(&snap_bytes).unwrap();
    assert!(snap.signed.version > 1);
    let ts_bytes = fs::read(root.join("metadata/timestamp.json")).unwrap();
    let ts: pkg_tuf::Signed<pkg_tuf::Timestamp> = pkg_tuf::Signed::parse(&ts_bytes).unwrap();
    assert!(ts.signed.version > 1);
}

#[test]
fn retract_errors_when_targets_json_missing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let signer = make_signer(13);
    let err = retract_package_nvra(&root, &signer, "foo", "1.0", 1, "x86_64")
        .expect_err("no targets.json -> error");
    let msg = format!("{err}");
    assert!(msg.contains("targets.json"), "got: {msg}");
}

#[test]
fn retract_errors_when_no_matching_targets() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let signer = make_signer(13);
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(13));
    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("foo", "bin", "1.0", 1, b"manifest")],
        &RunId::from("R1"),
    )
    .unwrap();
    // Wrong version -> nothing matches.
    let err = retract_package_nvra(&root, &signer, "foo", "9.9", 1, "x86_64")
        .expect_err("no matches -> error");
    let msg = format!("{err}");
    assert!(msg.contains("no targets matching"), "got: {msg}");
}

#[test]
fn retract_then_republish_same_nvra_succeeds() {
    // Path-immutability check was the original motivation: after
    // retract removes a pkg-meta + drops its TUF target, publishing
    // the same n-v-r-arch again must succeed (different bytes are
    // fine; identical bytes also fine).
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let signer = make_signer(17);
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(17));

    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("foo", "bin", "1.0", 1, b"manifest-a")],
        &RunId::from("R1"),
    )
    .unwrap();
    retract_package_nvra(&root, &signer, "foo", "1.0", 1, "x86_64")
        .expect("retract");
    let outcome = p
        .publish_layer(
            &StageRepoName::from("test"),
            &[item("foo", "bin", "1.0", 1, b"manifest-b-different")],
            &RunId::from("R1"),
        )
        .expect("republish after retract");
    assert_eq!(outcome, PublishOutcome::Committed { artefacts: 1 });
}

// -- provisional pins ---------------------------------------------

fn pin_map(entries: &[(&str, &str, u32)]) -> BTreeMap<String, (String, u32)> {
    entries
        .iter()
        .map(|(n, v, r)| ((*n).to_string(), ((*v).to_string(), *r)))
        .collect()
}

#[test]
fn publish_provisional_pins_writes_pointer_and_targets_it() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));

    // Both names must be BUILT for the built-ness gate to advertise them.
    p.publish_layer(
        &StageRepoName::from("test"),
        &[
            item("acl", "bin", "2.3.2", 7, b"acl-manifest"),
            item("attr", "bin", "2.5.2", 3, b"attr-manifest"),
        ],
        &RunId::from("R1"),
    )
    .unwrap();
    p.publish_provisional_pins(
        &StageRepoName::from("test"),
        &pin_map(&[("acl", "2.3.2", 7), ("attr", "2.5.2", 3)]),
        &pin_map(&[("acl", "2.3.2", 7), ("attr", "2.5.2", 3)]),
    )
    .unwrap();

    let pins_path = root.join(repo_server::PROVISIONAL_PINS_FILE);
    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(&pins_path).unwrap()).unwrap();
    assert_eq!(doc["pins"]["acl"]["version"].as_str(), Some("2.3.2"));
    assert_eq!(doc["pins"]["acl"]["release"].as_u64(), Some(7));
    assert_eq!(doc["pins"]["attr"]["release"].as_u64(), Some(3));

    // Hash-pinned as a TUF target, keyed by its metadata/-relative path.
    let bytes = fs::read(root.join("metadata/targets.json")).unwrap();
    let signed: pkg_tuf::Signed<pkg_tuf::Targets> = pkg_tuf::Signed::parse(&bytes).unwrap();
    assert!(
        signed
            .signed
            .targets
            .get(repo_server::PROVISIONAL_PINS_FILE)
            .is_some()
    );
}

/// A repo node with an optional stream, floored on `floor`.
fn streamed(name: &str, root: &std::path::Path, stream: Option<&str>, floor: Option<&str>)
-> dispatcher::StageRepoConfig {
    dispatcher::StageRepoConfig {
        name: name.into(),
        root: root.join(name),
        trust_root_path: root.join(name).join("metadata/1.root.json"),
        stream: stream.map(Into::into),
        buildroot_repo: floor.map(Into::into),
        ..Default::default()
    }
}

fn edges_of(cfgs: &[dispatcher::StageRepoConfig], repo: &str) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([(repo.to_string(), root.clone())])
        .with_floor_chain_edges(cfgs)
        .with_tuf_signer(repo, make_signer(9));
    p.publish_layer(
        &StageRepoName::from(repo),
        &[item("acl", "bin", "2.3.2", 7, b"acl-manifest")],
        &RunId::from("R1"),
    )
    .unwrap();
    p.publish_provisional_pins(
        &StageRepoName::from(repo),
        &pin_map(&[("acl", "2.3.2", 7)]),
        &pin_map(&[("acl", "2.3.2", 7)]),
    )
        .unwrap();
    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(repo_server::PROVISIONAL_PINS_FILE)).unwrap())
            .unwrap();
    doc.get("consumes")
        .and_then(|c| c.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

// The buildroot generation a stream is rooted at is shared infrastructure with
// no stream of its own, and no client can fetch it. Publishing it as an edge
// hands every consumer a name it must then discard -- which is what happens
// today.
#[test]
fn a_streamless_floor_is_not_published_as_an_edge() {
    let dir = tempfile::tempdir().unwrap();
    let cfgs = vec![
        streamed("Sandcastle-Common", dir.path(), Some("Sandcastle"), Some("Sandcastle-Base")),
        streamed("Sandcastle-Base", dir.path(), Some("Sandcastle"), Some("Buildroot-3.2")),
        streamed("Buildroot-3.2", dir.path(), None, None),
    ];
    assert_eq!(edges_of(&cfgs, "Sandcastle-Common"), vec!["Sandcastle-Base".to_string()]);
    assert!(edges_of(&cfgs, "Sandcastle-Base").is_empty());
}

// A repo whose only floor is filtered out must CLEAR its edge, not keep the
// one on disk. An empty chain and an unknown repo are different answers: the
// pins file preserves the on-disk edge when told None, so recording only
// non-empty chains left a filtered floor advertised forever.
#[test]
fn a_repo_whose_only_floor_is_filtered_clears_its_stale_edge() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let cfgs = vec![
        streamed("Sandcastle-Base", dir.path(), Some("Sandcastle"), Some("Buildroot-4.5")),
        streamed("Buildroot-4.5", dir.path(), None, None),
    ];
    let p = FilesystemPublisher::new([("Sandcastle-Base".to_string(), root.clone())])
        .with_floor_chain_edges(&cfgs)
        .with_tuf_signer("Sandcastle-Base", make_signer(9));
    p.publish_layer(
        &StageRepoName::from("Sandcastle-Base"),
        &[item("acl", "bin", "2.3.2", 7, b"acl-manifest")],
        &RunId::from("R1"),
    )
    .unwrap();

    // Roll once with a stale edge already on disk, as a pre-migration repo has.
    let repo = repo_server::Repo::open(&root).unwrap();
    let mut stale = repo_server::PinSet {
        consumes: Some(vec!["Buildroot-4.5".to_string()]),
        ..Default::default()
    };
    stale.current.insert(
        "acl".to_string(),
        repo_server::Nvr { version: "2.3.2".into(), release: 7 },
    );
    repo.publish_layer(&[], Some(&stale), Some(&make_signer(9))).unwrap();
    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(repo_server::PROVISIONAL_PINS_FILE)).unwrap())
            .unwrap();
    assert_eq!(doc["consumes"][0].as_str(), Some("Buildroot-4.5"), "stale edge staged");

    // The publisher's roll must drop it, not preserve it.
    p.publish_provisional_pins(
        &StageRepoName::from("Sandcastle-Base"),
        &pin_map(&[("acl", "2.3.2", 7)]),
        &pin_map(&[("acl", "2.3.2", 7)]),
    )
    .unwrap();
    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(repo_server::PROVISIONAL_PINS_FILE)).unwrap())
            .unwrap();
    assert!(doc.get("consumes").is_none(), "stale edge must be cleared, got {doc}");
}

// Every topology in existence today sets no stream, so every floor is
// stream-less and matches its consumer. The published edge must be exactly
// what it was.
#[test]
fn a_topology_with_no_streams_publishes_the_whole_chain_as_before() {
    let dir = tempfile::tempdir().unwrap();
    let cfgs = vec![
        streamed("Common", dir.path(), None, Some("Base")),
        streamed("Base", dir.path(), None, Some("Buildroot-3.2")),
        streamed("Buildroot-3.2", dir.path(), None, None),
    ];
    assert_eq!(
        edges_of(&cfgs, "Common"),
        vec!["Base".to_string(), "Buildroot-3.2".to_string()]
    );
}

// The second gate behind validate_topology. Even handed a chain that should
// never have been drawn, the publisher must not sign a cross-stream edge --
// a client prefers an attested edge over its own configuration.
#[test]
fn a_cross_stream_floor_is_never_published_as_an_edge() {
    let dir = tempfile::tempdir().unwrap();
    let cfgs = vec![
        streamed("Khufu-Common", dir.path(), Some("Khufu"), Some("Sandcastle-Base")),
        streamed("Sandcastle-Base", dir.path(), Some("Sandcastle"), None),
    ];
    assert!(edges_of(&cfgs, "Khufu-Common").is_empty());
}

// Identity comes from a signature-verified file, so a consumer never has to
// infer it from a URL path segment.
#[test]
fn the_repo_publishes_its_own_stream_and_name() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let cfgs = vec![streamed("Sandcastle-Base", dir.path(), Some("Sandcastle"), None)];
    let p = FilesystemPublisher::new([("Sandcastle-Base".to_string(), root.clone())])
        .with_floor_chain_edges(&cfgs)
        .with_tuf_signer("Sandcastle-Base", make_signer(9));
    p.publish_layer(
        &StageRepoName::from("Sandcastle-Base"),
        &[item("acl", "bin", "2.3.2", 7, b"acl-manifest")],
        &RunId::from("R1"),
    )
    .unwrap();
    p.publish_provisional_pins(
        &StageRepoName::from("Sandcastle-Base"),
        &pin_map(&[("acl", "2.3.2", 7)]),
        &pin_map(&[("acl", "2.3.2", 7)]),
    )
    .unwrap();

    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(repo_server::PROVISIONAL_PINS_FILE)).unwrap())
            .unwrap();
    assert_eq!(doc["stream"].as_str(), Some("Sandcastle"));
    assert_eq!(doc["name"].as_str(), Some("Sandcastle-Base"));
}

// A repo in no stream restates the empty string rather than None, so a repo
// whose stream was CLEARED does not keep advertising the old one from disk.
#[test]
fn a_repo_in_no_stream_publishes_no_stream_key() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([("Base".to_string(), root.clone())])
        .with_tuf_signer("Base", make_signer(9));
    p.publish_layer(
        &StageRepoName::from("Base"),
        &[item("acl", "bin", "2.3.2", 7, b"acl-manifest")],
        &RunId::from("R1"),
    )
    .unwrap();
    p.publish_provisional_pins(
        &StageRepoName::from("Base"),
        &pin_map(&[("acl", "2.3.2", 7)]),
        &pin_map(&[("acl", "2.3.2", 7)]),
    )
        .unwrap();

    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(repo_server::PROVISIONAL_PINS_FILE)).unwrap())
            .unwrap();
    assert!(doc.get("stream").is_none());
    assert_eq!(doc["name"].as_str(), Some("Base"));
}

#[test]
fn publish_provisional_pins_never_advertises_an_unbuilt_nvr() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));

    // Only acl 2.3.2-7 is built, and it is what this roll published.
    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("acl", "bin", "2.3.2", 7, b"acl-manifest")],
        &RunId::from("R1"),
    )
    .unwrap();
    p.publish_provisional_pins(
        &StageRepoName::from("test"),
        &pin_map(&[("acl", "2.3.2", 7), ("foo", "1.0", 1)]),
        &pin_map(&[("acl", "2.3.2", 7)]),
    )
    .unwrap();

    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(repo_server::PROVISIONAL_PINS_FILE)).unwrap())
            .unwrap();
    assert_eq!(doc["pins"]["acl"]["release"].as_u64(), Some(7));
    // foo is pinned by the registry but has never been built here: it has no
    // current set to advertise, so it stays out of the pointer.
    assert!(doc["pins"]["foo"].is_null(), "never-built name omitted");
}

// The live-usb regression: a recipe bump moves the registry N-V-R at commit
// time, long before the build lands. Every publish into the repo re-rolls the
// whole pointer, so an UNRELATED package's publish used to evict the bumped
// name -- and with it the name's entire current set, since targets.json's
// pkgs/ keys and the resolve-index are both derived from this map. The bumped
// package must keep advertising the N-V-R it last published.
#[test]
fn publish_provisional_pins_holds_a_mid_bump_name_across_an_unrelated_publish() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let repo = StageRepoName::from("test");
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));

    // samba 4.24.6-1 builds and is pinned.
    p.publish_layer(
        &repo,
        &[item("samba", "lib", "4.24.6", 1, b"samba-lib-manifest")],
        &RunId::from("R1"),
    )
    .unwrap();
    p.publish_provisional_pins(
        &repo,
        &pin_map(&[("samba", "4.24.6", 1)]),
        &pin_map(&[("samba", "4.24.6", 1)]),
    )
    .unwrap();

    // The samba recipe is bumped to 4.24.7-1 and its build starts. Before it
    // finishes, localsearch publishes. The registry now says samba 4.24.7-1.
    p.publish_layer(
        &repo,
        &[item("localsearch", "bin", "3.10.0", 1, b"localsearch-manifest")],
        &RunId::from("R2"),
    )
    .unwrap();
    p.publish_provisional_pins(
        &repo,
        &pin_map(&[("samba", "4.24.7", 1), ("localsearch", "3.10.0", 1)]),
        &pin_map(&[("localsearch", "3.10.0", 1)]),
    )
    .unwrap();

    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(repo_server::PROVISIONAL_PINS_FILE)).unwrap())
            .unwrap();
    assert_eq!(
        doc["pins"]["samba"]["version"].as_str(),
        Some("4.24.6"),
        "samba must hold its last published N-V-R, not vanish"
    );
    assert_eq!(doc["pins"]["localsearch"]["version"].as_str(), Some("3.10.0"));

    // And the current set still carries samba, which is what a composition
    // resolving `soname:libsmbclient.so.0` draws its candidates from. The set
    // lives in current.json; targets.json pins that file and carries no
    // pkg-meta of its own.
    let bytes = fs::read(root.join("metadata/targets.json")).unwrap();
    let signed: pkg_tuf::Signed<pkg_tuf::Targets> = pkg_tuf::Signed::parse(&bytes).unwrap();
    let current_json = fs::read(root.join(pkg_tuf::CURRENT_TARGET_KEY)).ok();
    let current = pkg_tuf::current_set(&signed.signed, current_json.as_deref()).unwrap();
    assert!(
        current.contains_key("pkgs/samba/lib/4.24.6/1/x86_64/pkg-meta"),
        "samba dropped out of the current set during its own bump window"
    );
}

// Once the bumped build lands, the pointer advances in that same roll: the
// transition is 4.24.6 -> 4.24.7 with no state in between where samba is absent.
#[test]
fn publish_provisional_pins_advances_when_the_bumped_build_lands() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let repo = StageRepoName::from("test");
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));

    p.publish_layer(
        &repo,
        &[item("samba", "lib", "4.24.6", 1, b"samba-lib-manifest")],
        &RunId::from("R1"),
    )
    .unwrap();
    p.publish_provisional_pins(
        &repo,
        &pin_map(&[("samba", "4.24.6", 1)]),
        &pin_map(&[("samba", "4.24.6", 1)]),
    )
    .unwrap();

    p.publish_layer(
        &repo,
        &[item("samba", "lib", "4.24.7", 1, b"samba-lib-manifest-7")],
        &RunId::from("R2"),
    )
    .unwrap();
    p.publish_provisional_pins(
        &repo,
        &pin_map(&[("samba", "4.24.7", 1)]),
        &pin_map(&[("samba", "4.24.7", 1)]),
    )
    .unwrap();

    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(repo_server::PROVISIONAL_PINS_FILE)).unwrap())
            .unwrap();
    assert_eq!(doc["pins"]["samba"]["version"].as_str(), Some("4.24.7"));
}

// A revert is a re-pin to an N-V-R the archive still holds. It has no build of
// its own, so only the registry side can move the pointer -- and it may,
// because the N-V-R is there to serve.
#[test]
fn publish_provisional_pins_honours_a_repin_to_an_archived_nvr() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let repo = StageRepoName::from("test");
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));

    p.publish_layer(
        &repo,
        &[item("acl", "bin", "2.3.2", 7, b"acl-7")],
        &RunId::from("R1"),
    )
    .unwrap();
    p.publish_layer(
        &repo,
        &[item("acl", "bin", "2.3.2", 8, b"acl-8")],
        &RunId::from("R2"),
    )
    .unwrap();
    p.publish_provisional_pins(
        &repo,
        &pin_map(&[("acl", "2.3.2", 8)]),
        &pin_map(&[("acl", "2.3.2", 8)]),
    )
    .unwrap();

    // Re-pin back to -7 with nothing published.
    p.publish_provisional_pins(
        &repo,
        &pin_map(&[("acl", "2.3.2", 7)]),
        &BTreeMap::new(),
    )
    .unwrap();

    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(repo_server::PROVISIONAL_PINS_FILE)).unwrap())
            .unwrap();
    assert_eq!(doc["pins"]["acl"]["release"].as_u64(), Some(7));
}

// An unreadable archive.json must not look like "nothing is built". The merge
// consults the archive to decide what the pointer may keep holding, so treating
// a read failure as an empty archive would write a pointer carrying only this
// roll's own names and silently drop every other one.
#[test]
fn publish_provisional_pins_leaves_the_pointer_alone_when_the_archive_is_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let repo = StageRepoName::from("test");
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));

    p.publish_layer(
        &repo,
        &[item("acl", "bin", "2.3.2", 7, b"acl-manifest")],
        &RunId::from("R1"),
    )
    .unwrap();
    p.publish_provisional_pins(
        &repo,
        &pin_map(&[("acl", "2.3.2", 7)]),
        &pin_map(&[("acl", "2.3.2", 7)]),
    )
    .unwrap();
    let before = fs::read(root.join(repo_server::PROVISIONAL_PINS_FILE)).unwrap();

    fs::write(root.join(repo_server::ARCHIVE_FILE), b"{not json").unwrap();
    p.publish_provisional_pins(
        &repo,
        &pin_map(&[("attr", "2.5.2", 3)]),
        &pin_map(&[("attr", "2.5.2", 3)]),
    )
    .unwrap();

    assert_eq!(
        fs::read(root.join(repo_server::PROVISIONAL_PINS_FILE)).unwrap(),
        before,
        "a corrupt archive must not rewrite the pointer"
    );
}

#[test]
fn clear_provisional_pins_retracts_to_empty_but_keeps_pkgs_targets() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));

    p.publish_layer(
        &StageRepoName::from("test"),
        &[item("acl", "bin", "2.3.2", 7, b"acl-manifest")],
        &RunId::from("R1"),
    )
    .unwrap();
    p.publish_provisional_pins(
        &StageRepoName::from("test"),
        &pin_map(&[("acl", "2.3.2", 7)]),
        &pin_map(&[("acl", "2.3.2", 7)]),
    )
        .unwrap();
    assert!(!fs::read(root.join(repo_server::PROVISIONAL_PINS_FILE)).unwrap().is_empty());

    // Clear: the pointer becomes an empty pins map...
    p.clear_provisional_pins(&StageRepoName::from("test")).unwrap();
    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(repo_server::PROVISIONAL_PINS_FILE)).unwrap())
            .unwrap();
    assert!(doc["pins"].as_object().unwrap().is_empty(), "pins cleared");

    // ...but the built package's history entry (archive.json) is untouched.
    let arch = archive(&root);
    assert!(
        arch["targets"]
            .as_object()
            .unwrap()
            .contains_key("pkgs/acl/bin/2.3.2/7/x86_64/pkg-meta")
    );
}

#[test]
fn clear_provisional_pins_on_repo_without_a_pointer_is_a_noop() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));
    p.clear_provisional_pins(&StageRepoName::from("test")).unwrap();
    assert!(!root.join(repo_server::PROVISIONAL_PINS_FILE).exists());
}

#[test]
fn publish_provisional_pins_without_signer_is_a_noop() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = publisher_with("test", &root);
    p.publish_provisional_pins(
        &StageRepoName::from("test"),
        &pin_map(&[("acl", "2.3.2", 7)]),
        &pin_map(&[("acl", "2.3.2", 7)]),
    )
        .unwrap();
    assert!(!root.join(repo_server::PROVISIONAL_PINS_FILE).exists());
}

#[test]
fn publish_provisional_pins_empty_map_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let p = FilesystemPublisher::new([("test".to_string(), root.clone())])
        .with_tuf_signer("test", make_signer(7));
    p.publish_provisional_pins(
        &StageRepoName::from("test"),
        &BTreeMap::new(),
        &BTreeMap::new(),
    )
        .unwrap();
    assert!(!root.join(repo_server::PROVISIONAL_PINS_FILE).exists());
}

#[test]
fn the_live_sink_records_runs_for_a_repo_added_after_startup() {
    let dir = tempfile::tempdir().unwrap();
    let topology = std::sync::Arc::new(std::sync::RwLock::new(Topology::default()));
    let sink = LiveRunRecordSink::new(topology.clone());
    let record = RunRecord {
        run: Run {
            id: RunId::from("R-LIVE"),
            trigger: Trigger::Scheduled,
            mode: BuildMode::Release,
            kind: JobKind::Build,
            registry: RegistryName::from("base"),
            registry_sha: String::new(),
            stage_repo: StageRepoName::from("Base"),
            started_at: "2026-09-23T00:00:00Z".into(),
            finished_at: None,
            summary: RunSummary {
                recipes_total: 0,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: None,
        },
        jobs: vec![],
    };
    let base = StageRepoName::from("Base");
    assert!(matches!(
        sink.write_run_record(&base, &record),
        Err(Error::StageRepoUnknown(_))
    ));

    topology.write().unwrap().stage_repos.push(StageRepoConfig {
        name: "Base".into(),
        root: dir.path().to_path_buf(),
        ..Default::default()
    });
    sink.write_run_record(&base, &record).unwrap();
    assert!(dir.path().join("runs/R-LIVE/manifest.toml").exists());
}
