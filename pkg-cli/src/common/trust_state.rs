//! What metadata versions this machine has already trusted, per repo.
//!
//! A TUF signature says the producer meant these bytes. It says nothing about
//! whether they are the CURRENT bytes, so an attacker who can serve responses
//! -- a mirror, a caching proxy, anyone on the path -- can replay an older
//! validly signed set forever and hold the machine on a package set with a
//! known hole in it. Every signature checks out, because it was all genuine
//! once. Only a comparison against what was already seen tells the two apart,
//! and that comparison needs state that outlives the command.
//!
//! **Under the state root, not the cache.** `pkg` already keeps a metadata
//! cache under `$HOME`, and putting this beside it would have been less code.
//! It would also have been wrong twice over: a cache is something an operator
//! is entitled to delete, and deleting this one silently switches the
//! protection off; and `$HOME` differs between the operator who runs
//! `pkg check-update` and the root that runs `pkg upgrade`, so the two would
//! keep separate, weaker floors for the same machine. What a machine has
//! trusted is a property of the machine. See `cache.rs` for the same argument
//! about staged blobs.
//!
//! **Advisory, never fatal.** A read-only state root, a missing directory, a
//! truncated file: all of them mean "no floor recorded", which is exactly the
//! first-contact case. Refusing to run because the floor could not be loaded
//! would turn a hardening measure into a way to break every command, and a
//! machine that cannot write here is no worse off than one that never had the
//! file.

use std::path::{Path, PathBuf};

use pkg_fetch_blob::TrustedVersions;
use sha2::{Digest, Sha256};

/// Where a command's `--state-root` is published for the readers that build
/// TUF clients deep inside a call chain.
///
/// A process is one command and one state root, so this is a constant for the
/// life of the process rather than a moving value; threading it through every
/// intermediate signature would have bought nothing over saying so once.
static ROOT: std::sync::RwLock<Option<PathBuf>> = std::sync::RwLock::new(None);

pub fn set_root(root: &Path) {
    if let Ok(mut w) = ROOT.write() {
        *w = Some(root.to_path_buf());
    }
}

fn dir() -> Option<PathBuf> {
    ROOT.read().ok()?.as_ref().map(|r| r.join("trust"))
}

/// A repo's trust anchor: where it lives, and what it says.
pub struct Anchor {
    pub path: PathBuf,
    digest: String,
}

impl Anchor {
    pub fn new(path: &Path, bytes: &[u8]) -> Self {
        Anchor { path: path.to_path_buf(), digest: format!("{:x}", Sha256::digest(bytes)) }
    }
}

/// One repo's file name: a digest of the URL and the anchor's content.
///
/// Both halves, because both are half of a repo's identity -- the same URL
/// verified under a different root is a different trust relationship and must
/// not inherit the other's floor. The content, not the path: a repo removed
/// and re-added with a new root lands at the same anchor path. The anchor
/// file is never rewritten (rotation is in memory), so the key is stable
/// across rotations.
fn key(url: &str, anchor: &Anchor) -> String {
    let mut h = Sha256::new();
    h.update(url.as_bytes());
    h.update(b"\n");
    h.update(anchor.digest.as_bytes());
    format!("{:x}", h.finalize())
}

fn path(url: &str, anchor: &Anchor) -> Option<PathBuf> {
    Some(dir()?.join(format!("{}.json", key(url, anchor))))
}

/// Drop this repo's floor, for a repo being removed.
pub fn forget(url: &str, anchor: &Anchor) {
    if let Some(p) = path(url, anchor) {
        let _ = std::fs::remove_file(p);
    }
}

/// The floor recorded for this repo, or `None` for first contact.
pub fn load(url: &str, anchor: &Anchor) -> Option<TrustedVersions> {
    let bytes = std::fs::read(path(url, anchor)?).ok()?;
    let doc: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let field = |k: &str| doc.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0);
    Some(TrustedVersions {
        root: field("root"),
        timestamp: field("timestamp"),
        snapshot: field("snapshot"),
        targets: field("targets"),
    })
}

/// The digest of the root this repo's floor was recorded under, keyed by its
/// version, or `None` for a floor that predates recording one.
pub fn root_digest(url: &str, anchor: &Anchor) -> Option<(u64, String)> {
    let bytes = std::fs::read(path(url, anchor)?).ok()?;
    let doc: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let version = doc.get("root")?.as_u64()?;
    let digest = doc.get("root_sha256")?.as_str()?;
    Some((version, digest.to_string()))
}

/// Raise this repo's floor by what a client just verified.
///
/// Field-wise max against what is already on disk, for two reasons. A client
/// that only took the cached path reports a timestamp and leaves the other
/// three at zero, and those three must keep the values they had. And two
/// commands can overlap, the later one having started before the repo rolled;
/// the read-merge-write runs under the trust dir's lock, so the loser of that
/// race cannot lower the floor.
///
/// Except across a root rotation: a client that followed one compared against
/// `floor`, the held floor with any role whose keys the rotation replaced
/// reset (TUF 5.3.11), and that is what gets raised. Taking the max against
/// the old floor would put a stolen key's fast-forwarded versions straight
/// back. A report made under an older root than the one on disk is stale and
/// dropped for the same reason.
///
/// Best-effort by construction: see the module note.
pub fn record(
    url: &str,
    anchor: &Anchor,
    seen: TrustedVersions,
    floor: Option<TrustedVersions>,
    root_sha256: Option<String>,
) {
    let Some(path) = path(url, anchor) else {
        return;
    };
    let Some(_lock) = lock(path.parent().expect("a file under the trust dir")) else {
        return;
    };
    let held = load(url, anchor).unwrap_or_default();
    let base = match seen.root.cmp(&held.root) {
        std::cmp::Ordering::Less => return,
        std::cmp::Ordering::Equal => held,
        std::cmp::Ordering::Greater => floor.unwrap_or(held),
    };
    let merged = TrustedVersions {
        root: base.root.max(seen.root),
        timestamp: base.timestamp.max(seen.timestamp),
        snapshot: base.snapshot.max(seen.snapshot),
        targets: base.targets.max(seen.targets),
    };
    // Only the digest of the root the floor's own version names: one recorded
    // under an older root says nothing about the newer one.
    let held_digest = root_digest(url, anchor).filter(|(v, _)| *v == merged.root).map(|(_, d)| d);
    let digest = root_sha256.filter(|_| seen.root == merged.root).or(held_digest.clone());
    if merged == held && digest == held_digest && path.exists() {
        return;
    }
    let mut doc = serde_json::json!({
        // Carried for the operator reading the directory, not for the
        // comparison: the file name is a digest and says nothing on its own.
        "url": url,
        "trust_root": anchor.path.to_string_lossy(),
        "root": merged.root,
        "timestamp": merged.timestamp,
        "snapshot": merged.snapshot,
        "targets": merged.targets,
    });
    if let Some(d) = digest {
        doc["root_sha256"] = serde_json::Value::String(d);
    }
    let Ok(body) = serde_json::to_vec_pretty(&doc) else {
        return;
    };
    let _ = repo_layout::atomic_write(&path, &body);
}

/// The trust dir's exclusive lock, held until the returned file drops. `None`
/// when it cannot be taken, and then nothing is recorded.
fn lock(dir: &Path) -> Option<std::fs::File> {
    std::fs::create_dir_all(dir).ok()?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(".lock"))
        .ok()?;
    rustix::fs::flock(&f, rustix::fs::FlockOperation::LockExclusive).ok()?;
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn versions(root: u64, timestamp: u64, snapshot: u64, targets: u64) -> TrustedVersions {
        TrustedVersions {
            root,
            timestamp,
            snapshot,
            targets,
        }
    }

    // The tests share one process-wide root, so they run under one lock and
    // point it at their own directory.
    fn guard() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn a_recorded_floor_comes_back() {
        let _g = guard();
        let tmp = tempfile::tempdir().unwrap();
        set_root(tmp.path());
        let anchor = &Anchor::new(Path::new("/etc/pkg/trust/Base.root.json"), b"root v1");
        assert_eq!(load("http://repo.example/Base", anchor), None);
        record("http://repo.example/Base", anchor, versions(1, 42, 42, 40), None, None);
        assert_eq!(
            load("http://repo.example/Base", anchor),
            Some(versions(1, 42, 42, 40))
        );
    }

    // Another command's read-merge-write in progress holds the lock; this one
    // waits for it and then merges against what that one wrote.
    #[test]
    fn a_record_waits_for_the_lock_and_merges_after_it() {
        let _g = guard();
        let tmp = tempfile::tempdir().unwrap();
        set_root(tmp.path());
        let url = "http://repo.example/Base";
        let anchor = &Anchor::new(Path::new("/etc/pkg/trust/Base.root.json"), b"root v1");
        let held = lock(&tmp.path().join("trust")).expect("lock");

        let late = std::thread::spawn(move || {
            let anchor = &Anchor::new(Path::new("/etc/pkg/trust/Base.root.json"), b"root v1");
            record(url, anchor, versions(1, 100, 100, 100), None, None)
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(load(url, anchor), None, "wrote without the lock");

        // What the lock holder writes before releasing: a higher floor.
        let body = serde_json::json!({"root": 1, "timestamp": 101, "snapshot": 101, "targets": 101});
        repo_layout::atomic_write(&path(url, anchor).unwrap(), body.to_string().as_bytes()).unwrap();
        drop(held);
        late.join().unwrap();
        assert_eq!(load(url, anchor), Some(versions(1, 101, 101, 101)));
        let leftovers: Vec<_> = std::fs::read_dir(tmp.path().join("trust"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    // Two repos at one URL under different anchors are different trust
    // relationships; one must not inherit the other's floor, even when the
    // new root was written to the old anchor's path.
    #[test]
    fn the_anchor_content_is_part_of_the_identity() {
        let _g = guard();
        let tmp = tempfile::tempdir().unwrap();
        set_root(tmp.path());
        let url = "http://repo.example/Base";
        let at = Path::new("/etc/pkg/trust/Base.root.json");
        record(url, &Anchor::new(at, b"root A"), versions(1, 9, 9, 9), None, None);
        assert_eq!(load(url, &Anchor::new(at, b"root B")), None);
        assert_eq!(
            load(url, &Anchor::new(Path::new("/elsewhere.json"), b"root A")),
            Some(versions(1, 9, 9, 9))
        );
    }

    #[test]
    fn forget_drops_the_floor() {
        let _g = guard();
        let tmp = tempfile::tempdir().unwrap();
        set_root(tmp.path());
        let anchor = &Anchor::new(Path::new("/anchor.json"), b"root v1");
        record("u", anchor, versions(1, 9, 9, 9), None, None);
        forget("u", anchor);
        assert_eq!(load("u", anchor), None);
    }

    // The cached path reports a timestamp and nothing else. Persisting that
    // verbatim would drop the snapshot and targets floors to zero.
    #[test]
    fn a_partial_observation_does_not_lower_the_rest() {
        let _g = guard();
        let tmp = tempfile::tempdir().unwrap();
        set_root(tmp.path());
        let anchor = &Anchor::new(Path::new("/anchor.json"), b"root v1");
        record("u", anchor, versions(1, 42, 42, 40), None, None);
        record("u", anchor, versions(1, 43, 0, 0), None, None);
        assert_eq!(load("u", anchor), Some(versions(1, 43, 42, 40)));
    }

    // A command that started before the repo rolled can finish after one that
    // did not. Losing that race must not walk the floor backwards.
    #[test]
    fn a_late_older_observation_cannot_lower_the_floor() {
        let _g = guard();
        let tmp = tempfile::tempdir().unwrap();
        set_root(tmp.path());
        let anchor = &Anchor::new(Path::new("/anchor.json"), b"root v1");
        record("u", anchor, versions(1, 50, 50, 50), None, None);
        record("u", anchor, versions(1, 49, 49, 49), None, None);
        assert_eq!(load("u", anchor), Some(versions(1, 50, 50, 50)));
    }

    // A truncated or hand-mangled file means "no floor recorded", which is the
    // first-contact case. It must never be an error that stops a command.
    #[test]
    fn a_corrupt_file_reads_as_first_contact() {
        let _g = guard();
        let tmp = tempfile::tempdir().unwrap();
        set_root(tmp.path());
        let anchor = &Anchor::new(Path::new("/anchor.json"), b"root v1");
        record("u", anchor, versions(1, 7, 7, 7), None, None);
        std::fs::write(path("u", anchor).unwrap(), b"{not json").unwrap();
        assert_eq!(load("u", anchor), None);
    }

    // A state root that cannot be written is not a reason to fail. Modelled
    // with a regular file where the directory should be, which no permission
    // -- root's included -- makes writable.
    #[test]
    fn an_unusable_state_root_is_silent() {
        let _g = guard();
        let tmp = tempfile::tempdir().unwrap();
        let not_a_dir = tmp.path().join("file");
        std::fs::write(&not_a_dir, b"").unwrap();
        set_root(&not_a_dir);
        let anchor = &Anchor::new(Path::new("/anchor.json"), b"root v1");
        record("u", anchor, versions(1, 1, 1, 1), None, None);
        assert_eq!(load("u", anchor), None);
    }

    // A clerk rotation reset the timestamp and snapshot floors a stolen key
    // had raised. The record must keep the reset, not max it away.
    #[test]
    fn a_rotation_rebases_the_floor_instead_of_raising_it() {
        let _g = guard();
        let tmp = tempfile::tempdir().unwrap();
        set_root(tmp.path());
        let anchor = &Anchor::new(Path::new("/anchor.json"), b"root v1");
        record("u", anchor, versions(1, 1_000_000, 1_000_000, 40), None, None);
        record("u", anchor, versions(2, 12, 12, 41), Some(versions(1, 0, 0, 40)), None);
        assert_eq!(load("u", anchor), Some(versions(2, 12, 12, 41)));
    }

    // A command still on the pre-rotation root finishing last must not
    // restore the floors the rotation dropped.
    #[test]
    fn a_report_under_an_older_root_is_dropped() {
        let _g = guard();
        let tmp = tempfile::tempdir().unwrap();
        set_root(tmp.path());
        let anchor = &Anchor::new(Path::new("/anchor.json"), b"root v1");
        record("u", anchor, versions(2, 12, 12, 41), None, None);
        record("u", anchor, versions(1, 1_000_000, 1_000_000, 40), None, None);
        assert_eq!(load("u", anchor), Some(versions(2, 12, 12, 41)));
    }

    // The digest names the root at the floor's own version: it moves with a
    // rotation, survives a report that carries none, and an older root's
    // digest never stands in for the newer one.
    #[test]
    fn the_root_digest_follows_the_floor_version() {
        let _g = guard();
        let tmp = tempfile::tempdir().unwrap();
        set_root(tmp.path());
        let anchor = &Anchor::new(Path::new("/anchor.json"), b"root v1");
        assert_eq!(root_digest("u", anchor), None);
        record("u", anchor, versions(1, 5, 5, 5), None, Some("d1".into()));
        assert_eq!(root_digest("u", anchor), Some((1, "d1".into())));
        record("u", anchor, versions(1, 6, 6, 6), None, None);
        assert_eq!(root_digest("u", anchor), Some((1, "d1".into())));
        record("u", anchor, versions(2, 7, 7, 7), None, Some("d2".into()));
        assert_eq!(root_digest("u", anchor), Some((2, "d2".into())));
        record("u", anchor, versions(1, 9, 9, 9), None, Some("d1".into()));
        assert_eq!(root_digest("u", anchor), Some((2, "d2".into())));
    }
}
