//! Backfill of denormalized payload-size `custom` onto targets that
//! predate the denormalization, via `Repo::backfill_payload_custom`.
//! Drives the dry-run/commit/idempotent paths and the enrollment guard
//! against a real `pkg_tuf::Signer`.

use pkg_format::FileEntry;
use pkg_tuf::Signer;
use common::{fresh_signer, sha256_hex};
use repo_server::{PublishItem, Repo};
use std::path::Path;

mod common;

/// The payload's single file claims `file_size` bytes, so the backfill has an
/// uncompressed size to fill in.
fn build_item(dir: &Path, name: &str, payload: &[u8], file_size: u64) -> PublishItem {
    let sha = sha256_hex(payload);
    let mut m = common::manifest(name, "bin", "1.0.0", &sha, payload.len() as u64);
    if let FileEntry::Regular(r) = &mut m.files[0] {
        r.size = file_size;
    }
    common::item_for(dir, &m, payload)
}

/// Publish `item`, then strip `custom` off every ARCHIVE entry (the history
/// index where pkg-meta targets live now) -- reproducing pre-denormalization
/// state. archive.json is a plain hash-pinned target, not a signed role, so it
/// is rewritten directly; the stale hash in targets.json is corrected by the
/// backfill re-roll.
fn publish_then_strip_custom(repo: &Repo, signer: &Signer, item: PublishItem) -> std::path::PathBuf {
    repo.publish_layer(&[item], None, Some(signer)).unwrap();
    let archive_path = repo.root().join("metadata/archive.json");
    let mut doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&archive_path).unwrap()).unwrap();
    for tf in doc["targets"].as_object_mut().unwrap().values_mut() {
        tf.as_object_mut().unwrap().remove("custom");
    }
    std::fs::write(&archive_path, serde_json::to_vec(&doc).unwrap()).unwrap();
    archive_path
}

fn read_archive(path: &std::path::Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn dry_run_counts_without_writing() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();
    let archive_path = publish_then_strip_custom(&repo, &signer, build_item(tmp.path(), "zlib", b"zp", 0));

    let out = repo.backfill_payload_custom(&signer, true).unwrap();
    assert_eq!(out.filled, 1);
    assert_eq!(out.already, 0);
    assert!(!out.rolled);
    // Dry run wrote nothing: the stripped custom is still absent from the archive.
    let archive = read_archive(&archive_path);
    assert!(archive["targets"]
        .as_object()
        .unwrap()
        .values()
        .all(|t| t.get("custom").is_none()));
}

#[test]
fn commit_fills_custom_and_rolls_chain() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();
    let payload = b"zlib-payload-bytes";
    let archive_path = publish_then_strip_custom(&repo, &signer, build_item(tmp.path(), "zlib", payload, 7));

    let out = repo.backfill_payload_custom(&signer, false).unwrap();
    assert_eq!(out.filled, 1);
    assert!(out.rolled);

    let archive = read_archive(&archive_path);
    let custom = archive["targets"]["pkgs/zlib/bin/1.0.0/1/x86_64/pkg-meta"]["custom"]
        .as_object()
        .unwrap();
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
    let targets_path = meta.join("targets.json");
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
    publish_then_strip_custom(&repo, &signer, build_item(tmp.path(), "zlib", b"zp", 0));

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
    publish_then_strip_custom(&repo, &publisher, build_item(tmp.path(), "zlib", b"zp", 0));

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
