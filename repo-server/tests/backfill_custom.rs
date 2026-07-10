//! Backfill of denormalized payload-size `custom` onto targets that
//! predate the denormalization, via `Repo::backfill_payload_custom`.
//! Drives the dry-run/commit/idempotent paths and the enrollment guard
//! against a real `pkg_tuf::Signer`.

use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_tuf::{Signed, Signer, Targets};
use repo_server::{PublishItem, Repo};
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn fresh_signer() -> Signer {
    let (_, priv_key) = pkg_sign::generate();
    Signer::new(priv_key).expect("tuf signer")
}

fn build_item(name: &str, payload: &[u8], file_size: u64) -> PublishItem {
    let sha = sha256_hex(payload);
    let m = Manifest {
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
            sha256: sha.clone(),
            size: payload.len() as u64,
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
            size: file_size,
            uid: 0,
            gid: 0,
            build_id: None,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let payload_path = std::env::temp_dir().join(format!(
        "urlinux-backfill-test-{}-{name}-{n}.pkg-data",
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
        manifest_bytes: pkg_format::canonical_bytes(&m),
        payload_path,
    }
}

/// Publish `item` with `signer`, then strip `custom` off every target and
/// re-sign -- reproducing a targets.json from before the denormalization.
fn publish_then_strip_custom(repo: &Repo, signer: &Signer, item: PublishItem) -> std::path::PathBuf {
    repo.publish_layer(&[item], None, Some(signer)).unwrap();
    let targets_path = repo.root().join("metadata/targets.json");
    let signed: Signed<Targets> = Signed::parse(&std::fs::read(&targets_path).unwrap()).unwrap();
    let mut targets = signed.signed;
    for tf in targets.targets.values_mut() {
        tf.custom = None;
    }
    let resigned = signer.sign_role(targets).unwrap();
    std::fs::write(&targets_path, resigned.to_json_bytes().unwrap()).unwrap();
    targets_path
}

fn read_targets(path: &std::path::Path) -> Targets {
    Signed::<Targets>::parse(&std::fs::read(path).unwrap())
        .unwrap()
        .signed
}

#[test]
fn dry_run_counts_without_writing() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();
    let targets_path = publish_then_strip_custom(&repo, &signer, build_item("zlib", b"zp", 0));

    let out = repo.backfill_payload_custom(&signer, true).unwrap();
    assert_eq!(out.filled, 1);
    assert_eq!(out.already, 0);
    assert!(!out.rolled);
    // Dry run wrote nothing: the stripped custom is still absent.
    assert!(read_targets(&targets_path)
        .targets
        .values()
        .all(|t| t.custom.is_none()));
}

#[test]
fn commit_fills_custom_and_rolls_chain() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();
    let payload = b"zlib-payload-bytes";
    let targets_path = publish_then_strip_custom(&repo, &signer, build_item("zlib", payload, 7));

    let out = repo.backfill_payload_custom(&signer, false).unwrap();
    assert_eq!(out.filled, 1);
    assert!(out.rolled);

    let targets = read_targets(&targets_path);
    let tf = targets
        .targets
        .get("pkgs/zlib/bin/1.0.0/1/x86_64/pkg-meta")
        .unwrap();
    let custom = tf.custom.as_ref().unwrap().as_object().unwrap();
    assert_eq!(
        custom[repo_layout::TARGET_CUSTOM_PAYLOAD_SIZE].as_u64(),
        Some(payload.len() as u64)
    );
    assert_eq!(
        custom[repo_layout::TARGET_CUSTOM_UNCOMPRESSED_SIZE].as_u64(),
        Some(7)
    );

    // The snapshot/timestamp chain points at the freshly signed targets.
    let meta = tmp.path().join("metadata");
    let targets_bytes = std::fs::read(&targets_path).unwrap();
    let snapshot: serde_json::Value =
        serde_json::from_slice(&std::fs::read(meta.join("snapshot.json")).unwrap()).unwrap();
    let snap_bytes = std::fs::read(meta.join("snapshot.json")).unwrap();
    let timestamp: serde_json::Value =
        serde_json::from_slice(&std::fs::read(meta.join("timestamp.json")).unwrap()).unwrap();
    assert_eq!(
        snapshot["signed"]["meta"]["targets.json"]["hashes"]["sha256"].as_str(),
        Some(sha256_hex(&targets_bytes).as_str())
    );
    assert_eq!(
        timestamp["signed"]["meta"]["snapshot.json"]["hashes"]["sha256"].as_str(),
        Some(sha256_hex(&snap_bytes).as_str())
    );
}

#[test]
fn second_run_is_idempotent_noop() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();
    publish_then_strip_custom(&repo, &signer, build_item("zlib", b"zp", 0));

    repo.backfill_payload_custom(&signer, false).unwrap();
    let again = repo.backfill_payload_custom(&signer, false).unwrap();
    assert_eq!(again.filled, 0);
    assert_eq!(again.already, 1);
    assert!(!again.rolled);
}

#[test]
fn refuses_unenrolled_signer() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let publisher = fresh_signer();
    publish_then_strip_custom(&repo, &publisher, build_item("zlib", b"zp", 0));

    // A different key than the one enrolled in 1.root.json must not roll.
    let stranger = fresh_signer();
    let err = repo
        .backfill_payload_custom(&stranger, false)
        .unwrap_err();
    assert!(
        matches!(err, repo_server::Error::SignerNotEnrolled { .. }),
        "expected SignerNotEnrolled, got {err:?}"
    );
}
