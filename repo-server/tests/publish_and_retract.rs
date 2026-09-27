//! Integration tests for `Repo::publish_layer` and
//! `Repo::retract_package_nvra`. Drives both code paths
//! end-to-end against a real `pkg_tuf::Signer` (single-seed
//! Ed25519 key generated per test).

use std::path::Path;

use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use repo_server::{Nvr, PinSet, PublishItem, PublishOutcome, Repo, PROVISIONAL_PINS_FILE};
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn fixture_manifest(
    name: &str,
    subpkg: &str,
    version: &str,
    payload_sha: &str,
    payload_size: u64,
) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: subpkg.into(),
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

fn build_item(name: &str, version: &str, payload: &[u8]) -> PublishItem {
    build_subpkg_item(name, "bin", version, payload)
}

fn build_subpkg_item(name: &str, subpkg: &str, version: &str, payload: &[u8]) -> PublishItem {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let sha = sha256_hex(payload);
    let m = fixture_manifest(name, subpkg, version, &sha, payload.len() as u64);
    let manifest_bytes = pkg_format::canonical_bytes(&m);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let payload_path = std::env::temp_dir().join(format!(
        "ur-reposrv-test-{}-{n}.pkg-data",
        std::process::id()
    ));
    std::fs::write(&payload_path, payload).unwrap();
    PublishItem {
        name: m.package.name.clone(),
        subpkg: m.package.subpkg.clone(),
        version: m.package.version.clone(),
        release: m.package.release as u64,
        arch: m.package.arch.clone(),
        claimed_sha256: sha,
        manifest_bytes,
        payload_path,
    }
}

fn fresh_signer() -> pkg_tuf::Signer {
    // A per-test private key. Deterministic seed -- tests don't
    // need rotation surface, and a fixed seed makes failures
    // reproducible.
    let (_, priv_key) = pkg_sign::generate();
    pkg_tuf::Signer::new(priv_key).expect("tuf signer")
}

fn canonical_blob_path(root: &Path, sha: &str) -> std::path::PathBuf {
    root.join("data").join(&sha[..2]).join(&sha[2..4]).join(sha)
}

fn canonical_meta_path(root: &Path, item: &PublishItem) -> std::path::PathBuf {
    root.join("pkgs")
        .join(&item.name)
        .join(&item.subpkg)
        .join(&item.version)
        .join(item.release.to_string())
        .join(&item.arch)
        .join("pkg-meta")
}

#[test]
fn publish_empty_layer_is_noop() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let outcome = repo.publish_layer(&[], None, None).unwrap();
    assert!(matches!(outcome, PublishOutcome::NoOp));
}

#[test]
fn publish_writes_data_and_pkg_meta_in_canonical_layout() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();

    let item = build_item("libfoo", "1.0.0", b"foo-payload");
    let claimed_sha = item.claimed_sha256.clone();

    let outcome = repo.publish_layer(&[item.clone()], None, None).unwrap();
    assert!(matches!(outcome, PublishOutcome::Committed { artefacts: 1 }));

    let data_p = canonical_blob_path(tmp.path(), &claimed_sha);
    assert!(data_p.exists(), "data blob missing at {}", data_p.display());
    assert_eq!(
        std::fs::read(&data_p).unwrap(),
        std::fs::read(&item.payload_path).unwrap()
    );

    let meta_p = canonical_meta_path(tmp.path(), &item);
    assert!(meta_p.exists(), "pkg-meta missing at {}", meta_p.display());
    assert_eq!(std::fs::read(&meta_p).unwrap(), item.manifest_bytes);
}

#[test]
fn publish_denormalizes_payload_sizes_into_target_custom() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    // Known payload length -> payload_size; the fixture manifest's single
    // file has size 0, so uncompressed_size sums to 0.
    let payload = b"zlib-payload-bytes";
    let item = build_item("zlib", "1.3", payload);
    // Pin it so it is the current target that carries the custom.
    repo.publish_layer(&[item], Some(&pins(&[("zlib", "1.3", 1)])), Some(&signer))
        .unwrap();

    // The current set lives in current.json now; targets.json pins that file
    // and carries no pkg-meta of its own.
    let bytes = std::fs::read(tmp.path().join(repo_server::CURRENT_FILE)).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let custom = &v["targets"]["pkgs/zlib/bin/1.3/1/x86_64/pkg-meta"]["custom"];
    assert_eq!(
        custom[repo_layout::TARGET_CUSTOM_PAYLOAD_SIZE].as_u64(),
        Some(payload.len() as u64)
    );
    assert_eq!(
        custom[repo_layout::TARGET_CUSTOM_UNCOMPRESSED_SIZE].as_u64(),
        Some(0)
    );
}

#[test]
fn publish_rejects_payload_claim_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();

    let mut item = build_item("libbar", "1.0.0", b"actual-bytes");
    item.claimed_sha256 = "00".repeat(32); // does not match actual

    let err = repo.publish_layer(&[item.clone()], None, None).unwrap_err();
    match err {
        repo_server::Error::PayloadShaMismatch { label, claimed, actual } => {
            assert!(label.contains("libbar"), "{label}");
            assert_eq!(claimed, "00".repeat(32));
            assert!(actual.len() == 64);
        }
        other => panic!("expected PayloadShaMismatch, got {other:?}"),
    }
    // Nothing should have been written.
    assert!(!tmp.path().join("data").exists());
    assert!(!tmp.path().join("pkgs").exists());
}

#[test]
fn publish_is_idempotent_for_byte_identical_repeats() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();

    let item = build_item("libfoo", "1.0.0", b"foo-payload");
    let outcome1 = repo.publish_layer(&[item.clone()], None, None).unwrap();
    assert!(matches!(outcome1, PublishOutcome::Committed { artefacts: 1 }));

    // Second publish with the same bytes succeeds; nothing on disk
    // changed (data + pkg-meta byte-identity check passes silently).
    let outcome2 = repo.publish_layer(&[item.clone()], None, None).unwrap();
    assert!(matches!(outcome2, PublishOutcome::Committed { artefacts: 1 }));
}

#[test]
fn publish_rejects_divergent_same_path_pkg_meta() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();

    let item = build_item("libfoo", "1.0.0", b"foo-payload");
    repo.publish_layer(&[item.clone()], None, None).unwrap();

    // Build a second item with the same n-v-r-arch but different
    // manifest bytes (different payload sha -> different
    // PayloadRef -> different canonical bytes).
    let mut tampered = build_item("libfoo", "1.0.0", b"foo-payload-v2");
    tampered.subpkg = item.subpkg.clone();
    let outcome = repo.publish_layer(&[tampered], None, None).unwrap();
    match outcome {
        PublishOutcome::Rejected { reason } => {
            assert!(
                reason.contains("path-immutability"),
                "{reason}"
            );
        }
        other => panic!("expected Rejected, got {other:?}"),
    }
}

#[test]
fn concurrent_divergent_publishes_never_both_commit() {
    // Two publishers race the same n-v-r-arch path with different bytes.
    // The publish lock must serialize them: exactly one commits and the
    // loser is Rejected by the path-immutability check. Without the lock
    // both could pass pass-1 (file absent for both) and both return
    // Committed while only the first writer's bytes land on disk.
    use std::sync::Barrier;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();

    let item_a = build_item("librace", "1.0.0", b"race-payload-a");
    let mut item_b = build_item("librace", "1.0.0", b"race-payload-b");
    item_b.subpkg = item_a.subpkg.clone();
    assert_ne!(item_a.manifest_bytes, item_b.manifest_bytes);

    let barrier = Barrier::new(2);
    let (out_a, out_b) = std::thread::scope(|s| {
        let ha = s.spawn(|| {
            let repo = Repo::open(&root).unwrap();
            barrier.wait();
            repo.publish_layer(std::slice::from_ref(&item_a), None, None).unwrap()
        });
        let hb = s.spawn(|| {
            let repo = Repo::open(&root).unwrap();
            barrier.wait();
            repo.publish_layer(std::slice::from_ref(&item_b), None, None).unwrap()
        });
        (ha.join().unwrap(), hb.join().unwrap())
    });

    let committed = [&out_a, &out_b]
        .iter()
        .filter(|o| matches!(o, PublishOutcome::Committed { .. }))
        .count();
    let rejected = [&out_a, &out_b]
        .iter()
        .filter(|o| matches!(o, PublishOutcome::Rejected { .. }))
        .count();
    assert_eq!(committed, 1, "exactly one publish must commit: a={out_a:?} b={out_b:?}");
    assert_eq!(rejected, 1, "the loser must be Rejected, not silently Committed");

    // On-disk pkg-meta must equal whichever item actually committed.
    let on_disk = std::fs::read(canonical_meta_path(&root, &item_a)).unwrap();
    let winner = if matches!(out_a, PublishOutcome::Committed { .. }) {
        &item_a.manifest_bytes
    } else {
        &item_b.manifest_bytes
    };
    assert_eq!(&on_disk, winner, "on-disk bytes must match the committed publish");
}

#[test]
fn publish_dedups_data_blob_across_two_packages_sharing_payload() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();

    let shared = b"shared-payload";
    let one = build_item("libone", "1.0.0", shared);
    let two = build_item("libtwo", "1.0.0", shared);
    assert_eq!(one.claimed_sha256, two.claimed_sha256);

    repo.publish_layer(&[one.clone(), two.clone()], None, None).unwrap();

    let report = repo.validate().unwrap();
    assert_eq!(report.manifests, 2);
    assert_eq!(report.blobs_on_disk, 1);
    assert_eq!(report.referenced_blobs, 1);
}

#[test]
fn publish_with_signer_writes_signed_tuf_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    let item = build_item("libfoo", "1.0.0", b"foo-payload");
    repo.publish_layer(&[item], None, Some(&signer)).unwrap();

    let meta_dir = tmp.path().join("metadata");
    for name in ["1.root.json", "targets.json", "snapshot.json", "timestamp.json"] {
        let p = meta_dir.join(name);
        assert!(p.exists(), "missing {}", p.display());
        let bytes = std::fs::read(&p).unwrap();
        // Roughly parse as JSON to confirm it is well-formed signed
        // envelope output.
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v.get("signed").is_some(), "{} missing signed field", name);
        assert!(v.get("signatures").is_some(), "{} missing signatures", name);
    }
}

#[test]
fn publish_with_signer_bumps_targets_version_on_second_call() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    repo.publish_layer(&[build_item("a", "1.0.0", b"a")], None, Some(&signer)).unwrap();
    let v1: serde_json::Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("metadata/targets.json")).unwrap(),
    )
    .unwrap();
    let version1 = v1["signed"]["version"].as_u64().unwrap();

    repo.publish_layer(&[build_item("b", "1.0.0", b"b")], None, Some(&signer)).unwrap();
    let v2: serde_json::Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("metadata/targets.json")).unwrap(),
    )
    .unwrap();
    let version2 = v2["signed"]["version"].as_u64().unwrap();

    assert_eq!(version2, version1 + 1, "targets.json version must monotone-increase");
}

#[test]
fn retract_removes_pkg_meta_and_target_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    let item = build_item("libfoo", "1.0.0", b"foo-payload");
    // Pin it so it is BOTH current (current.json) and in history (archive.json).
    repo.publish_layer(
        &[item.clone()],
        Some(&pins(&[("libfoo", "1.0.0", 1)])),
        Some(&signer),
    )
    .unwrap();

    let meta_p = canonical_meta_path(tmp.path(), &item);
    assert!(meta_p.exists());

    let outcome = repo
        .retract_package_nvra(
            &signer,
            &item.name,
            &item.version,
            item.release,
            &item.arch,
        )
        .unwrap();
    assert_eq!(outcome.removed_target_keys.len(), 1);
    assert!(outcome.removed_target_keys[0].contains("libfoo"));
    assert!(!meta_p.exists(), "pkg-meta should be gone after retract");

    // The data blob is intentionally left in place.
    let data_p = canonical_blob_path(tmp.path(), &item.claimed_sha256);
    assert!(data_p.exists(), "data blob must survive retract");

    // Gone from BOTH the current set (current.json) and history (archive.json).
    let current = read_json(&tmp.path().join(repo_server::CURRENT_FILE));
    assert!(
        !current["targets"]
            .as_object()
            .unwrap()
            .keys()
            .any(|k| k.contains("libfoo")),
        "current set must drop the retracted key"
    );
    let archive: serde_json::Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("metadata/archive.json")).unwrap(),
    )
    .unwrap();
    assert!(
        !archive["targets"]
            .as_object()
            .unwrap()
            .keys()
            .any(|k| k.contains("libfoo")),
        "archive must drop the retracted key"
    );
}

#[test]
fn retract_with_no_metadata_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();
    let err = repo
        .retract_package_nvra(&signer, "libfoo", "1.0.0", 1, "x86_64")
        .unwrap_err();
    assert!(matches!(err, repo_server::Error::TufMetadataMissing { .. }));
}

#[test]
fn retract_with_no_matching_target_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    repo.publish_layer(&[build_item("libfoo", "1.0.0", b"x")], None, Some(&signer))
        .unwrap();

    let err = repo
        .retract_package_nvra(&signer, "ghost", "1.0.0", 1, "x86_64")
        .unwrap_err();
    assert!(matches!(err, repo_server::Error::RetractNoMatch { .. }));
}

#[test]
fn publish_rejects_traversal_in_name() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir(&repo_root).unwrap();
    let repo = Repo::open(&repo_root).unwrap();

    let mut item = build_item("libfoo", "1.0.0", b"x");
    item.name = "..".into();

    let err = repo.publish_layer(&[item], None, None).unwrap_err();
    assert!(
        matches!(&err, repo_server::Error::UnsafePathComponent { field, .. } if field == "name"),
        "got {err:?}"
    );
    // Nothing was written: pass-1 rejects before any FS touch.
    assert!(!repo_root.join("data").exists());
    assert!(!repo_root.join("pkgs").exists());
}

#[test]
fn publish_rejects_traversal_in_version_arch_and_subpkg() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();

    for (mutate, field) in [
        ((|i: &mut PublishItem| i.version = "..".into()) as fn(&mut PublishItem), "version"),
        ((|i: &mut PublishItem| i.arch = "../../etc".into()) as fn(&mut PublishItem), "arch"),
        ((|i: &mut PublishItem| i.subpkg = "lang/..".into()) as fn(&mut PublishItem), "subpkg"),
        ((|i: &mut PublishItem| i.name = "a\0b".into()) as fn(&mut PublishItem), "name"),
    ] {
        let mut item = build_item("libfoo", "1.0.0", b"x");
        mutate(&mut item);
        let err = repo.publish_layer(&[item], None, None).unwrap_err();
        assert!(
            matches!(&err, repo_server::Error::UnsafePathComponent { field: f, .. } if f == field),
            "expected UnsafePathComponent for {field}, got {err:?}"
        );
    }
    assert!(!tmp.path().join("pkgs").exists());
    assert!(!tmp.path().join("data").exists());
}

#[test]
fn publish_accepts_locale_modifier_subpkg_with_dots() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();

    let item = build_subpkg_item("gettext", "lang/en_US.UTF-8@boldquot", "0.22", b"po");

    let outcome = repo.publish_layer(&[item], None, None).unwrap();
    assert!(matches!(outcome, PublishOutcome::Committed { artefacts: 1 }));
}

fn pins(entries: &[(&str, &str, u64)]) -> PinSet {
    PinSet {
        current: entries
            .iter()
            .map(|(n, v, r)| {
                (
                    (*n).to_string(),
                    Nvr {
                        version: (*v).to_string(),
                        release: *r,
                    },
                )
            })
            .collect(),
        ..Default::default()
    }
}

fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn publish_with_pins_writes_provisional_pins_and_targets_it() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    let item = build_item("acl", "2.3.2", b"acl-payload");
    let pinset = pins(&[("acl", "2.3.2", 7), ("attr", "2.5.2", 3)]);
    repo.publish_layer(&[item], Some(&pinset), Some(&signer))
        .unwrap();

    // The pointer file landed at the repo root with the supplied map.
    let doc = read_json(&tmp.path().join(PROVISIONAL_PINS_FILE));
    assert_eq!(doc["schema"].as_u64(), Some(1));
    assert_eq!(doc["pins"]["acl"]["version"].as_str(), Some("2.3.2"));
    assert_eq!(doc["pins"]["acl"]["release"].as_u64(), Some(7));
    assert_eq!(doc["pins"]["attr"]["release"].as_u64(), Some(3));

    // It is a hash-pinned TUF target: its sha256 in targets.json matches the
    // bytes on disk.
    let targets = read_json(&tmp.path().join("metadata/targets.json"));
    let tgt = &targets["signed"]["targets"][PROVISIONAL_PINS_FILE];
    let on_disk = std::fs::read(tmp.path().join(PROVISIONAL_PINS_FILE)).unwrap();
    assert_eq!(
        tgt["hashes"]["sha256"].as_str().unwrap(),
        sha256_hex(&on_disk)
    );
    assert_eq!(tgt["length"].as_u64(), Some(on_disk.len() as u64));
}

#[test]
fn consumes_edge_is_published_and_hash_pinned() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    let mut pinset = pins(&[("acl", "2.3.2", 7)]);
    pinset.consumes = Some(vec!["Base".to_string()]);
    repo.publish_layer(&[], Some(&pinset), Some(&signer)).unwrap();

    let doc = read_json(&tmp.path().join(PROVISIONAL_PINS_FILE));
    assert_eq!(doc["consumes"][0].as_str(), Some("Base"));
    // The pin map still describes only this repo's own contents.
    assert_eq!(doc["pins"]["acl"]["version"].as_str(), Some("2.3.2"));
    assert!(doc["pins"].get("Base").is_none());

    // It rides the same signature chain as the pins themselves.
    let targets = read_json(&tmp.path().join("metadata/targets.json"));
    let on_disk = std::fs::read(tmp.path().join(PROVISIONAL_PINS_FILE)).unwrap();
    assert_eq!(
        targets["signed"]["targets"][PROVISIONAL_PINS_FILE]["hashes"]["sha256"]
            .as_str()
            .unwrap(),
        sha256_hex(&on_disk)
    );
}

// A pins reconcile that does not restate the edge must not drop the repo out
// of its stack.
#[test]
fn consumes_edge_survives_a_pins_roll_that_omits_it() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    let mut first = pins(&[("acl", "2.3.2", 7)]);
    first.consumes = Some(vec!["Base".to_string()]);
    repo.publish_layer(&[], Some(&first), Some(&signer)).unwrap();

    let second = pins(&[("acl", "2.3.2", 8)]);
    assert!(second.consumes.is_none());
    repo.publish_layer(&[], Some(&second), Some(&signer)).unwrap();

    let doc = read_json(&tmp.path().join(PROVISIONAL_PINS_FILE));
    assert_eq!(doc["pins"]["acl"]["release"].as_u64(), Some(8));
    assert_eq!(doc["consumes"][0].as_str(), Some("Base"));
}

// A root repo consumes nothing, and must not gain the key -- the bytes (and
// so the TUF hash) stay exactly as they were before the edge existed.
#[test]
fn repo_with_no_edge_omits_the_key_entirely() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    repo.publish_layer(&[], Some(&pins(&[("acl", "2.3.2", 7)])), Some(&signer))
        .unwrap();

    let doc = read_json(&tmp.path().join(PROVISIONAL_PINS_FILE));
    assert!(doc.get("consumes").is_none());
}

// A consumer must learn what repo it is talking to from a signature-verified
// file, not by splitting a URL path. Both halves ride the same target.
#[test]
fn stream_and_name_are_published_and_hash_pinned() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    let mut pinset = pins(&[("acl", "2.3.2", 7)]);
    pinset.stream = Some("Sandcastle".to_string());
    pinset.name = Some("Common".to_string());
    pinset.consumes = Some(vec!["Base".to_string()]);
    repo.publish_layer(&[], Some(&pinset), Some(&signer)).unwrap();

    let doc = read_json(&tmp.path().join(PROVISIONAL_PINS_FILE));
    assert_eq!(doc["stream"].as_str(), Some("Sandcastle"));
    assert_eq!(doc["name"].as_str(), Some("Common"));
    // The edge names a repo inside this repo's own stream: "Base" here can
    // only mean Sandcastle/Base, so a cross-stream edge has no encoding.
    assert_eq!(doc["consumes"][0].as_str(), Some("Base"));

    let targets = read_json(&tmp.path().join("metadata/targets.json"));
    let on_disk = std::fs::read(tmp.path().join(PROVISIONAL_PINS_FILE)).unwrap();
    assert_eq!(
        targets["signed"]["targets"][PROVISIONAL_PINS_FILE]["hashes"]["sha256"]
            .as_str()
            .unwrap(),
        sha256_hex(&on_disk)
    );
}

// A pins-only reconcile must not drop the repo out of its stream, for the same
// reason it must not drop it out of its stack.
#[test]
fn stream_and_name_survive_a_pins_roll_that_omits_them() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    let mut first = pins(&[("acl", "2.3.2", 7)]);
    first.stream = Some("Sandcastle".to_string());
    first.name = Some("Base".to_string());
    repo.publish_layer(&[], Some(&first), Some(&signer)).unwrap();

    let second = pins(&[("acl", "2.3.2", 8)]);
    assert!(second.stream.is_none() && second.name.is_none());
    repo.publish_layer(&[], Some(&second), Some(&signer)).unwrap();

    let doc = read_json(&tmp.path().join(PROVISIONAL_PINS_FILE));
    assert_eq!(doc["pins"]["acl"]["release"].as_u64(), Some(8));
    assert_eq!(doc["stream"].as_str(), Some("Sandcastle"));
    assert_eq!(doc["name"].as_str(), Some("Base"));
}

// Every already-published repo states no stream. Its bytes -- and so its TUF
// hash -- must be exactly what they were before the keys existed, or adding
// the field alone would re-hash every repo in the world.
#[test]
fn a_repo_in_no_stream_omits_both_keys_entirely() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    repo.publish_layer(&[], Some(&pins(&[("acl", "2.3.2", 7)])), Some(&signer))
        .unwrap();

    let doc = read_json(&tmp.path().join(PROVISIONAL_PINS_FILE));
    assert!(doc.get("stream").is_none());
    assert!(doc.get("name").is_none());
    assert_eq!(
        std::fs::read(tmp.path().join(PROVISIONAL_PINS_FILE)).unwrap(),
        br#"{"pins":{"acl":{"release":7,"version":"2.3.2"}},"schema":1}"#.to_vec()
    );
}

// Some("") is an explicit clear, matching Some(vec![]) for the edge.
#[test]
fn an_empty_stream_clears_a_previously_published_one() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    let mut first = pins(&[("acl", "2.3.2", 7)]);
    first.stream = Some("Sandcastle".to_string());
    repo.publish_layer(&[], Some(&first), Some(&signer)).unwrap();

    let mut second = pins(&[("acl", "2.3.2", 7)]);
    second.stream = Some(String::new());
    repo.publish_layer(&[], Some(&second), Some(&signer)).unwrap();

    let doc = read_json(&tmp.path().join(PROVISIONAL_PINS_FILE));
    assert!(doc.get("stream").is_none());
}

// Some(vec![]) is an explicit clear, distinct from None (preserve).
#[test]
fn empty_consumes_clears_a_previously_published_edge() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    let mut first = pins(&[("acl", "2.3.2", 7)]);
    first.consumes = Some(vec!["Base".to_string()]);
    repo.publish_layer(&[], Some(&first), Some(&signer)).unwrap();

    let mut second = pins(&[("acl", "2.3.2", 7)]);
    second.consumes = Some(Vec::new());
    repo.publish_layer(&[], Some(&second), Some(&signer)).unwrap();

    let doc = read_json(&tmp.path().join(PROVISIONAL_PINS_FILE));
    assert!(doc.get("consumes").is_none());
}

#[test]
fn publish_without_pins_writes_no_provisional_pins_file() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    repo.publish_layer(&[build_item("acl", "2.3.2", b"p")], None, Some(&signer))
        .unwrap();
    assert!(!tmp.path().join(PROVISIONAL_PINS_FILE).exists());
}

#[test]
fn empty_layer_with_pins_is_a_reconcile_not_a_noop() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    // Seed a build + initial pin.
    repo.publish_layer(
        &[build_item("acl", "2.3.2", b"p")],
        Some(&pins(&[("acl", "2.3.2", 7)])),
        Some(&signer),
    )
    .unwrap();

    // Re-point the pin with NO new artifact: the registry-pin-change reconcile.
    let outcome = repo
        .publish_layer(&[], Some(&pins(&[("acl", "2.3.2", 8)])), Some(&signer))
        .unwrap();
    assert!(
        matches!(outcome, PublishOutcome::Committed { artefacts: 0 }),
        "empty-layer reconcile should commit, got {outcome:?}"
    );

    let doc = read_json(&tmp.path().join(PROVISIONAL_PINS_FILE));
    assert_eq!(doc["pins"]["acl"]["release"].as_u64(), Some(8));

    // An empty layer with NO pins remains a no-op.
    let noop = repo.publish_layer(&[], None, Some(&signer)).unwrap();
    assert!(matches!(noop, PublishOutcome::NoOp));
}

#[test]
fn pin_naming_an_unbuilt_nvr_is_recorded_verbatim() {
    // repo-server is a verbatim recorder: it does NOT check built-ness. It
    // writes whatever PinSet it is handed. Built-ness gating (never advertise
    // an unbuilt N-V-R) is the dispatcher's job, applied before the map gets
    // here -- so in production this crate never sees an unbuilt pin, but the
    // contract is "record what you are given".
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    // Publish 2.3.2-7 but pin the (unbuilt) 2.4.0-1.
    repo.publish_layer(
        &[build_item("acl", "2.3.2", b"p")],
        Some(&pins(&[("acl", "2.4.0", 1)])),
        Some(&signer),
    )
    .unwrap();

    let doc = read_json(&tmp.path().join(PROVISIONAL_PINS_FILE));
    assert_eq!(doc["pins"]["acl"]["version"].as_str(), Some("2.4.0"));
    assert_eq!(doc["pins"]["acl"]["release"].as_u64(), Some(1));
}

#[test]
fn roll_drops_legacy_root_pins_key_and_file() {
    // Migration for the root -> metadata/ pins move: an already-deployed repo
    // carries a stale root-level provisional_pins.json (target key + file).
    // The next roll must drop both while keeping the metadata/ pointer.
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    repo.publish_layer(
        &[build_item("acl", "2.3.2", b"p")],
        Some(&pins(&[("acl", "2.3.2", 1)])),
        Some(&signer),
    )
    .unwrap();

    // Simulate the pre-move state: inject the legacy root target key (re-signed
    // with the same key) and drop the orphaned root file beside it.
    let tpath = tmp.path().join("metadata/targets.json");
    let mut signed: pkg_tuf::Signed<pkg_tuf::Targets> =
        pkg_tuf::Signed::parse(&std::fs::read(&tpath).unwrap()).unwrap();
    let mut hashes = std::collections::BTreeMap::new();
    hashes.insert("sha256".to_string(), "00".repeat(32));
    signed.signed.targets.insert(
        "provisional_pins.json".to_string(),
        pkg_tuf::TargetFile { length: 2, hashes, custom: None },
    );
    signed.signed.version += 1;
    let re = signer.sign_role(signed.signed).unwrap();
    std::fs::write(&tpath, re.to_json_bytes().unwrap()).unwrap();
    std::fs::write(tmp.path().join("provisional_pins.json"), b"{}").unwrap();

    // Next roll triggers the migration.
    repo.publish_layer(
        &[build_item("attr", "2.5.2", b"q")],
        Some(&pins(&[("acl", "2.3.2", 1), ("attr", "2.5.2", 1)])),
        Some(&signer),
    )
    .unwrap();

    let after: pkg_tuf::Signed<pkg_tuf::Targets> =
        pkg_tuf::Signed::parse(&std::fs::read(&tpath).unwrap()).unwrap();
    assert!(
        !after.signed.targets.contains_key("provisional_pins.json"),
        "legacy root key must be dropped"
    );
    assert!(
        after.signed.targets.contains_key(PROVISIONAL_PINS_FILE),
        "metadata/ pointer must remain"
    );
    assert!(!tmp.path().join("provisional_pins.json").exists(), "root file removed");
    assert!(tmp.path().join(PROVISIONAL_PINS_FILE).exists(), "metadata/ file kept");
}

#[test]
fn targets_carries_only_current_pin_history_goes_to_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    // Two releases of acl; pin the newer.
    repo.publish_layer(&[build_item("acl", "2.3.2", b"old")], None, Some(&signer))
        .unwrap();
    repo.publish_layer(
        &[build_item("acl", "2.4.0", b"new")],
        Some(&pins(&[("acl", "2.4.0", 1)])),
        Some(&signer),
    )
    .unwrap();

    let targets: serde_json::Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("metadata/targets.json")).unwrap(),
    )
    .unwrap();
    let tkeys: Vec<String> = targets["signed"]["targets"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    // targets.json is pointers only: no pkg-meta of any version.
    assert!(
        !tkeys.iter().any(|k| k.starts_with("pkgs/")),
        "targets.json must carry no pkg-meta: {tkeys:?}"
    );
    // Current set = only the pinned 2.4.0.
    let current: serde_json::Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join(repo_server::CURRENT_FILE)).unwrap(),
    )
    .unwrap();
    let ckeys: Vec<String> = current["targets"].as_object().unwrap().keys().cloned().collect();
    assert!(ckeys.iter().any(|k| k.contains("acl/bin/2.4.0/1/")));
    assert!(
        !ckeys.iter().any(|k| k.contains("2.3.2")),
        "superseded version must not be in the current set: {ckeys:?}"
    );
    assert!(tkeys.iter().any(|k| k == "metadata/archive.json"));
    assert!(tkeys.iter().any(|k| k == PROVISIONAL_PINS_FILE));

    // Archive carries the full history: both releases.
    let archive: serde_json::Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("metadata/archive.json")).unwrap(),
    )
    .unwrap();
    let akeys = archive["targets"].as_object().unwrap();
    assert!(akeys.keys().any(|k| k.contains("2.3.2")), "history keeps 2.3.2");
    assert!(akeys.keys().any(|k| k.contains("2.4.0")), "history keeps 2.4.0");
}

#[test]
fn retract_rejects_traversal_in_arguments() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    let err = repo
        .retract_package_nvra(&signer, "..", "1.0.0", 1, "x86_64")
        .unwrap_err();
    assert!(
        matches!(&err, repo_server::Error::UnsafePathComponent { field, .. } if field == "name"),
        "got {err:?}"
    );
}

/// `current.json` carries the bounded current set as one hash-pinned target,
/// the same demotion `archive.json` made for history. See docs/design/repo.md.
#[test]
fn current_json_holds_the_current_set_and_is_pinned() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    repo.publish_layer(
        &[build_item("acl", "2.3.2", b"old")],
        Some(&pins(&[("acl", "2.3.2", 1)])),
        Some(&signer),
    )
    .unwrap();
    repo.publish_layer(
        &[build_item("acl", "2.4.0", b"new")],
        Some(&pins(&[("acl", "2.4.0", 1)])),
        Some(&signer),
    )
    .unwrap();

    let targets: serde_json::Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("metadata/targets.json")).unwrap(),
    )
    .unwrap();
    let tmap = targets["signed"]["targets"].as_object().unwrap();
    let pinned = tmap
        .get(repo_server::CURRENT_FILE)
        .expect("targets.json pins current.json");

    let bytes = std::fs::read(tmp.path().join(repo_server::CURRENT_FILE)).unwrap();
    assert_eq!(
        pinned["hashes"]["sha256"].as_str().unwrap(),
        sha256_hex(&bytes),
        "the pinned hash must be the bytes on disk, or no client can verify it"
    );
    assert_eq!(pinned["length"].as_u64().unwrap(), bytes.len() as u64);

    let current: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let ckeys = current["targets"].as_object().unwrap();
    assert!(ckeys.keys().any(|k| k.contains("acl/bin/2.4.0/1/")));
    assert!(
        !ckeys.keys().any(|k| k.contains("2.3.2")),
        "current.json is the CURRENT set, not history: {:?}",
        ckeys.keys().collect::<Vec<_>>()
    );
    // It carries pkg-meta only; the metadata pointers stay in targets.json or
    // a client would have to fetch current.json to find current.json.
    assert!(
        ckeys.keys().all(|k| k.starts_with("pkgs/")),
        "current.json must carry only pkgs/ keys: {:?}",
        ckeys.keys().collect::<Vec<_>>()
    );

    // The transition is over: targets.json carries the pointer and nothing
    // else, which is the whole saving -- 4.25 MiB of pkg-meta hashes against
    // Common become one 4.2 MiB target the update path never fetches.
    assert!(
        !tmap.keys().any(|k| k.starts_with("pkgs/")),
        "targets.json must carry no pkg-meta: {:?}",
        tmap.keys().collect::<Vec<_>>()
    );
}

/// A retract drops the entry from the current set, so it has to leave
/// `current.json` too -- otherwise the file keeps pinning a withdrawn build.
#[test]
fn retract_removes_the_entry_from_current_json() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    repo.publish_layer(
        &[build_item("acl", "2.4.0", b"bytes")],
        Some(&pins(&[("acl", "2.4.0", 1)])),
        Some(&signer),
    )
    .unwrap();
    let before: serde_json::Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join(repo_server::CURRENT_FILE)).unwrap(),
    )
    .unwrap();
    assert!(before["targets"].as_object().unwrap().keys().any(|k| k.contains("2.4.0")));

    repo.retract_package_nvra(&signer, "acl", "2.4.0", 1, "x86_64")
        .unwrap();

    let after: serde_json::Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join(repo_server::CURRENT_FILE)).unwrap(),
    )
    .unwrap();
    assert!(
        !after["targets"].as_object().unwrap().keys().any(|k| k.contains("2.4.0")),
        "a retracted build must not stay pinned in current.json"
    );
}

// The index is derived from the current set, so a retract that shrinks the set
// has to shrink the index with it: a client refuses an index whose entry count
// disagrees with current.json, and a cold one then has nothing to resolve by.
#[test]
fn retract_rebuilds_the_resolve_index() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    repo.publish_layer(
        &[build_item("acl", "2.4.0", b"acl"), build_item("attr", "2.5.2", b"attr")],
        Some(&pins(&[("acl", "2.4.0", 1), ("attr", "2.5.2", 1)])),
        Some(&signer),
    )
    .unwrap();
    assert_eq!(repo.validate().unwrap().resolve_index.unwrap().entries, 2);

    repo.retract_package_nvra(&signer, "acl", "2.4.0", 1, "x86_64")
        .unwrap();

    let check = repo.validate().unwrap().resolve_index.unwrap();
    assert_eq!((check.entries, check.current), (1, 1), "{check:?}");
    assert!(check.unexpected.is_empty(), "{check:?}");
    assert!(check.missing.is_empty(), "{check:?}");
    assert!(check.mismatched.is_empty(), "{check:?}");
}

// Until timestamp.json moves, the live chain still pins the retracted
// pkg-meta; a roll that fails must not have deleted it already.
#[test]
fn a_retract_whose_roll_fails_keeps_the_pkg_meta() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    let item = build_item("acl", "2.4.0", b"acl");
    repo.publish_layer(
        std::slice::from_ref(&item),
        Some(&pins(&[("acl", "2.4.0", 1)])),
        Some(&signer),
    )
    .unwrap();
    let targets = read_json(&tmp.path().join("metadata/targets.json"));
    let next = targets["signed"]["version"].as_u64().unwrap() + 1;
    std::fs::write(
        tmp.path().join(format!("metadata/{next}.targets.json")),
        b"not this roll",
    )
    .unwrap();

    let err = repo
        .retract_package_nvra(&signer, "acl", "2.4.0", 1, "x86_64")
        .unwrap_err();
    assert!(err.to_string().contains("write-once"), "{err}");
    assert!(canonical_meta_path(tmp.path(), &item).exists());
}

fn metadata_snapshot(root: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    for sub in ["metadata", "pkgs", "data"] {
        for e in walkdir(&root.join(sub)) {
            out.push((e.clone(), std::fs::read(&e).unwrap()));
        }
    }
    out.sort();
    out
}

fn walkdir(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else { return out };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walkdir(&p));
        } else {
            out.push(p);
        }
    }
    out
}

// A dispatcher configured with the wrong seed would otherwise sign a chain the
// root does not vouch for, and every client of the repo stops verifying it.
#[test]
fn publish_and_retract_refuse_a_signer_the_root_does_not_enroll() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let a = fresh_signer();
    let b = fresh_signer();

    repo.publish_layer(
        &[build_item("acl", "2.4.0", b"acl")],
        Some(&pins(&[("acl", "2.4.0", 1)])),
        Some(&a),
    )
    .unwrap();
    let before = metadata_snapshot(tmp.path());

    let err = repo
        .publish_layer(
            &[build_item("attr", "2.5.2", b"attr")],
            Some(&pins(&[("acl", "2.4.0", 1), ("attr", "2.5.2", 1)])),
            Some(&b),
        )
        .unwrap_err();
    assert!(matches!(err, repo_server::Error::SignerNotEnrolled { .. }), "{err:?}");
    let err = repo
        .retract_package_nvra(&b, "acl", "2.4.0", 1, "x86_64")
        .unwrap_err();
    assert!(matches!(err, repo_server::Error::SignerNotEnrolled { .. }), "{err:?}");

    assert!(metadata_snapshot(tmp.path()) == before, "a refused signer wrote something");
}

// After a rotation the newest root decides, not 1.root.json.
#[test]
fn a_rotated_root_enrolls_the_new_key_and_retires_the_old_one() {
    use pkg_tuf::RoleName;
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let a = fresh_signer();
    let b = fresh_signer();

    repo.publish_layer(&[build_item("acl", "2.4.0", b"acl")], None, Some(&a))
        .unwrap();

    let mut root = pkg_tuf::Root::new(2, "2099-01-01T00:00:00Z".into());
    pkg_tuf::enroll(&mut root, RoleName::Root, &a).unwrap();
    for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        pkg_tuf::enroll(&mut root, role, &b).unwrap();
    }
    let signed = a.sign_role(root).unwrap();
    std::fs::write(
        tmp.path().join("metadata/2.root.json"),
        signed.to_json_bytes().unwrap(),
    )
    .unwrap();

    let err = repo
        .publish_layer(&[build_item("attr", "2.5.2", b"attr")], None, Some(&a))
        .unwrap_err();
    assert!(
        matches!(err, repo_server::Error::SignerNotEnrolled { root_version: 2, .. }),
        "{err:?}"
    );
    repo.publish_layer(&[build_item("attr", "2.5.2", b"attr")], None, Some(&b))
        .unwrap();
}

// The key match is a prefix and a suffix; a sibling name, a sibling version
// and every subpkg of the retracted N-V-R must each land on the right side.
#[test]
fn retract_takes_every_subpkg_of_the_nvr_and_nothing_else() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    let bin = build_item("libfoo", "1.0.0", b"bin");
    let lib = build_subpkg_item("libfoo", "lib", "1.0.0", b"lib");
    let newer = build_item("libfoo", "1.0.1", b"newer");
    let extra = build_item("libfoo-extra", "1.0.0", b"extra");
    repo.publish_layer(&[bin, lib, newer, extra], None, Some(&signer))
        .unwrap();

    let mut removed = repo
        .retract_package_nvra(&signer, "libfoo", "1.0.0", 1, "x86_64")
        .unwrap()
        .removed_target_keys;
    removed.sort();
    assert_eq!(
        removed,
        [
            "pkgs/libfoo/bin/1.0.0/1/x86_64/pkg-meta",
            "pkgs/libfoo/lib/1.0.0/1/x86_64/pkg-meta",
        ]
    );
    let archive = read_json(&tmp.path().join("metadata/archive.json"));
    let left: Vec<&String> = archive["targets"].as_object().unwrap().keys().collect();
    assert_eq!(
        left,
        [
            "pkgs/libfoo-extra/bin/1.0.0/1/x86_64/pkg-meta",
            "pkgs/libfoo/bin/1.0.1/1/x86_64/pkg-meta",
        ]
    );
}

fn nothing_written(root: &Path) {
    assert!(!root.join("data").exists(), "data/ was written");
    assert!(!root.join("pkgs").exists(), "pkgs/ was written");
}

// Pass 1 checks every item before pass 2 writes any; a bad item second in the
// layer must not leave the first one's files behind.
#[test]
fn a_bad_payload_second_in_a_layer_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let mut bad = build_item("libbar", "1.0.0", b"bar");
    bad.claimed_sha256 = "00".repeat(32);
    let err = repo
        .publish_layer(&[build_item("liba", "1.0.0", b"a"), bad], None, None)
        .unwrap_err();
    assert!(matches!(err, repo_server::Error::PayloadShaMismatch { .. }), "{err:?}");
    nothing_written(tmp.path());
}

#[test]
fn a_divergent_pkg_meta_second_in_a_layer_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    repo.publish_layer(&[build_item("libfoo", "1.0.0", b"foo")], None, None)
        .unwrap();

    let new = build_item("libnew", "1.0.0", b"new");
    let tampered = build_item("libfoo", "1.0.0", b"foo-v2");
    let outcome = repo
        .publish_layer(&[new.clone(), tampered], None, None)
        .unwrap();
    assert!(matches!(outcome, PublishOutcome::Rejected { .. }), "{outcome:?}");
    assert!(!canonical_meta_path(tmp.path(), &new).exists());
    assert!(!canonical_blob_path(tmp.path(), &new.claimed_sha256).exists());
}

#[test]
fn a_corrupt_blob_on_disk_is_refused_before_anything_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let new = build_item("liba", "1.0.0", b"a");
    let b = build_item("libb", "1.0.0", b"b");
    let blob = canonical_blob_path(tmp.path(), &b.claimed_sha256);
    std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
    std::fs::write(&blob, b"not b").unwrap();

    let err = repo
        .publish_layer(&[new.clone(), b.clone()], None, None)
        .unwrap_err();
    assert!(matches!(err, repo_server::Error::DataBlobShaMismatch { .. }), "{err:?}");
    assert!(!canonical_blob_path(tmp.path(), &new.claimed_sha256).exists());
    assert!(!tmp.path().join("pkgs").exists());
}

// Pass 1 checks each item against disk, so two items at one path used to both
// pass; the second's hash was pinned over the first's bytes.
#[test]
fn two_items_at_one_path_with_different_bytes_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let outcome = repo
        .publish_layer(
            &[build_item("libfoo", "1.0.0", b"one"), build_item("libfoo", "1.0.0", b"two")],
            None,
            None,
        )
        .unwrap();
    match outcome {
        PublishOutcome::Rejected { reason } => assert!(reason.contains("path-immutability"), "{reason}"),
        other => panic!("expected Rejected, got {other:?}"),
    }
    nothing_written(tmp.path());

    let same = build_item("libfoo", "1.0.0", b"one");
    let outcome = repo.publish_layer(&[same.clone(), same], None, None).unwrap();
    assert!(matches!(outcome, PublishOutcome::Committed { artefacts: 2 }), "{outcome:?}");
}
