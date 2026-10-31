//! Where pkg keeps its caches: metadata per user (root: /var/cache/pkg), and
//! staged blobs under the state root, since a user stages what root applies and
//! sudo resets HOME. Never /tmp, which is often a small tmpfs.

use std::path::{Path, PathBuf};

const SYSTEM: &str = "/var/cache/pkg";

/// Disk-backed per-user base: `$XDG_CACHE_HOME/pkg`, else `~/.cache/pkg`,
/// else `$PWD/.pkg-cache`. Root always uses `/var/cache/pkg`.
pub fn base() -> PathBuf {
    base_from(
        rustix::process::geteuid().is_root(),
        std::env::var("XDG_CACHE_HOME").ok(),
        std::env::var("HOME").ok(),
        || std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    )
}

/// Root never takes its cache from the environment: under `sudo -E`, `su`
/// without `-` or an inherited HOME that names the invoking user's directory,
/// and a cache hit there is trusted without being verified again.
fn base_from(
    root: bool,
    xdg: Option<String>,
    home: Option<String>,
    cwd: impl FnOnce() -> PathBuf,
) -> PathBuf {
    if root {
        return PathBuf::from(SYSTEM);
    }
    if let Some(v) = xdg.filter(|v| !v.is_empty()) {
        return PathBuf::from(v).join("pkg");
    }
    if let Some(h) = home.filter(|h| !h.is_empty()) {
        return PathBuf::from(h).join(".cache/pkg");
    }
    cwd().join(".pkg-cache")
}

/// A `<name>.tmp.<pid>` an interrupted write left behind: old enough that no
/// live writer can still be renaming it into place.
pub fn is_stale_tmp(path: &Path, now: std::time::SystemTime) -> bool {
    let named = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.rsplit_once(".tmp."))
        .is_some_and(|(_, pid)| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()));
    named
        && std::fs::symlink_metadata(path)
            .and_then(|m| m.modified())
            .is_ok_and(|m| now.duration_since(m).unwrap_or_default() > STALE_TMP_AGE)
}

const STALE_TMP_AGE: std::time::Duration = std::time::Duration::from_secs(3600);

/// Verified TUF metadata (see `pkg_fetch_blob::MetadataCache`). Holding this
/// is what makes a cheap "did anything change?" possible at all.
pub fn metadata_dir() -> PathBuf {
    base().join("metadata")
}

/// Root's [`metadata_dir`], which every user can read: what the package
/// manager itself last verified.
pub fn system_metadata_dir() -> PathBuf {
    PathBuf::from(SYSTEM).join("metadata")
}

/// Verified TUF *metadata targets*, content-addressed by the target's own
/// sha256 rather than by the snapshot that named it.
///
/// This is the manifest cache, and the addressing is the whole point. The
/// snapshot-keyed [`MetadataCache`](pkg_fetch_blob::MetadataCache) is right
/// for `pins.json` and `sets.json`, which keep their key and change their
/// content: an entry is stale exactly when the snapshot rolls. A `pkg-meta`
/// is the opposite -- `docs/design/repo.md` publishes it immutable and
/// long-cache, so its bytes are pinned by their hash forever. Keying those on
/// the snapshot would throw away all 18,998 of Common's cached manifests
/// every time one new package is published, when `targets.json` still names
/// the same hash for every one of the unchanged ones.
///
/// A hit asserts nothing the signature chain did not already say. The name of
/// the file IS the hash `targets.json` pins the target at, verified against
/// the freshly-refreshed view before the bytes are used, so a tampered or
/// truncated cache entry is a miss rather than a lie. Per-user for the same
/// reason [`metadata_dir`] is.
pub fn targets_dir() -> PathBuf {
    base().join("targets")
}

/// How long a target-cache entry survives without being used.
///
/// Entries are immutable and individually cheap to re-fetch, so the cost of
/// expiring one that is still wanted is a single GET on the next run -- which
/// also refreshes it. That asymmetry is why the policy can be this crude.
pub const TARGET_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 24 * 3600);

/// How often the sweep is allowed to walk the directory. The walk is tens of
/// thousands of `stat`s; paying it per command would cost more than the cache
/// saves.
const TARGET_PRUNE_EVERY: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// Write and rename, deliberately WITHOUT the fsync `repo_layout::atomic_write`
/// does. The rename is what readers need -- nobody ever sees a partial file --
/// and durability across a crash is worth nothing for a derived cache: the
/// entry would simply be rebuilt. fsyncing 22 MiB cost more than the whole
/// index build it was saving (1.87s cold against 0.59s uncached).
///
/// The tmp name carries the pid so two concurrent runs racing to populate the
/// same entry each write their own and the later rename wins.
pub fn write_unsynced(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    std::fs::create_dir_all(parent)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let result = std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Mark `path` as used, so a sweep does not expire an entry that is still
/// wanted. Only writes when the entry is over halfway to `ttl`, so a warm run
/// of 19,000 cached manifests normally issues no timestamp updates at all;
/// best-effort, since a read-only cache is still a usable one.
pub fn touch(path: &Path, modified: Option<std::time::SystemTime>, ttl: std::time::Duration) {
    let now = std::time::SystemTime::now();
    if let Some(m) = modified {
        if now.duration_since(m).unwrap_or_default() < ttl / 2 {
            return;
        }
    }
    if let Ok(f) = std::fs::File::options().write(true).open(path) {
        let _ = f.set_times(std::fs::FileTimes::new().set_modified(now));
    }
}

/// Claim a sweep of `dir` if none ran within `every`, returning the time it
/// was claimed at. The stamp is written before the walk so two pkg processes
/// starting together do not both walk the tree.
pub fn claim_sweep(dir: &Path, every: std::time::Duration) -> Option<std::time::SystemTime> {
    if !dir.is_dir() {
        return None;
    }
    let stamp = dir.join(".last-prune");
    let now = std::time::SystemTime::now();
    if let Ok(m) = stamp.metadata().and_then(|m| m.modified()) {
        if now.duration_since(m).unwrap_or_default() < every {
            return None;
        }
    }
    std::fs::write(&stamp, b"").ok()?;
    Some(now)
}

/// Drop target-cache entries untouched for longer than [`TARGET_TTL`], at
/// most once per `TARGET_PRUNE_EVERY`. Returns `(entries, bytes)` when a
/// sweep actually ran.
///
/// Rate-limited through a stamp file rather than a timer or a separate
/// command: the cache is written by whoever runs `pkg`, so it has to be
/// collected by the same, and an operator should never have to know it
/// exists. A cache that cannot be swept (read-only, missing) is not an
/// error -- there is nothing to collect.
pub fn prune_targets_if_due(dir: &Path) -> Option<(usize, u64)> {
    claim_sweep(dir, TARGET_PRUNE_EVERY).map(|now| sweep_expired(dir, now, TARGET_TTL))
}

/// Drop metadata-cache entries untouched for longer than [`TARGET_TTL`], at
/// most once per `TARGET_PRUNE_EVERY`. Returns `(entries, bytes)` when a
/// sweep actually ran.
///
/// The metadata cache needs its own sweep because nothing else can collect
/// it. A target entry is content-addressed and shared by every repo that
/// pins those bytes; a metadata entry is keyed on `(base_url, target_key)`,
/// so every base URL a command ever names gets its own `snapshot.json` and
/// `targets.json` and keeps them forever. That is bounded by how many repos
/// an operator configures -- and unbounded for anything that mints a URL per
/// run. A cache holding 7,439 base URLs for 8 real repos is what this is for.
///
/// Entries are re-fetchable in one GET, so expiring a live one costs the
/// same single request the target sweep's does.
pub fn prune_metadata_if_due(dir: &Path) -> Option<(usize, u64)> {
    claim_sweep(dir, TARGET_PRUNE_EVERY).map(|now| sweep_flat_expired(dir, now, TARGET_TTL))
}

/// The metadata sweep's walk: one flat directory, and the `.json` sidecar is
/// what decides. Removing the sidecar first means a torn sweep leaves an
/// orphaned `.bin` that the next one collects, never a sidecar promising
/// bytes that are gone -- the same ordering argument `MetadataCache::store`
/// makes in the other direction.
fn sweep_flat_expired(
    dir: &Path,
    now: std::time::SystemTime,
    ttl: std::time::Duration,
) -> (usize, u64) {
    let (mut n, mut freed) = (0usize, 0u64);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (n, freed);
    };
    for e in entries.flatten() {
        let path = e.path();
        if path.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let Ok(meta) = e.metadata() else { continue };
        let Ok(m) = meta.modified() else { continue };
        if now.duration_since(m).unwrap_or_default() <= ttl {
            continue;
        }
        let bin = path.with_extension("bin");
        let bin_len = bin.metadata().map(|m| m.len()).unwrap_or(0);
        if std::fs::remove_file(&path).is_ok() {
            n += 1;
            freed += meta.len();
            if std::fs::remove_file(&bin).is_ok() {
                freed += bin_len;
            }
        }
    }
    (n, freed)
}

/// The walk itself, with the clock and TTL passed in so it is testable
/// without waiting a month.
fn sweep_expired(dir: &Path, now: std::time::SystemTime, ttl: std::time::Duration) -> (usize, u64) {
    let (mut n, mut freed) = (0usize, 0u64);
    let mut stack = vec![dir.join("data")];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let path = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                stack.push(path);
                continue;
            }
            let Ok(meta) = e.metadata() else { continue };
            let Ok(m) = meta.modified() else { continue };
            if now.duration_since(m).unwrap_or_default() > ttl && std::fs::remove_file(&path).is_ok()
            {
                n += 1;
                freed += meta.len();
            }
        }
    }
    (n, freed)
}

/// Content-addressed payload blobs staged by `pkg stage-update`, for the
/// system rooted at `state_root`.
///
/// Follows the state root rather than `$HOME` so that whoever stages and
/// whoever applies land on the same directory. Under `/var/lib/pkg`
/// rather than `/var/cache` because the binding that matters is to the state
/// being operated on: a second state root (a staged tree, a test, an image
/// being composed) must get its own blobs, not share one global cache.
pub fn blobs_dir(state_root: &Path) -> PathBuf {
    state_root.join("cache/blobs")
}

/// Drop the staged copies of `digests`. Returns `(count, bytes_freed)`.
///
/// Once a payload is unpacked into the system, its staged copy is pure
/// duplication: the same bytes now exist twice, and the cache half will never
/// be read again unless the exact same artifact is installed a second time.
/// Dropping them is what keeps the cache self-bounding rather than growing
/// until someone remembers `stage-update --prune`.
///
/// Called after a successful apply with the digests that are now installed.
/// A digest that is not staged is a miss, not an error -- most will be, on a
/// system that never ran `stage-update` -- costing one `remove_file` attempt
/// each and nothing else.
pub fn drop_staged(state_root: &Path, digests: &[String]) -> (usize, u64) {
    let dir = blobs_dir(state_root);
    let mut dropped = 0usize;
    let mut freed = 0u64;
    for sha in digests {
        let Ok(path) = repo_layout::data_path(&dir, sha) else {
            continue;
        };
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if std::fs::remove_file(&path).is_ok() {
            dropped += 1;
            freed += size;
        }
    }
    (dropped, freed)
}

/// Buildroot payloads `pkg build` fetched over a network, in the repo
/// `data/<xx>/<yy>/<sha256>` layout. Per user, unlike [`blobs_dir`]: a build
/// runs as whoever builds, against no state root.
pub fn build_blobs_dir() -> PathBuf {
    base().join("blobs")
}

/// Upstream source archives, addressed as `autobuilder_core::cache_path` does.
pub fn sources_dir() -> PathBuf {
    base().join("sources")
}

/// A download-cache entry opened for reading, only if it is a regular file
/// at `path` itself: a symlink is never followed, and a FIFO or device, which
/// could block or never end, is never read.
pub fn open_entry(path: &Path) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let f = std::fs::File::options()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
        .ok()?;
    f.metadata().ok()?.is_file().then_some(f)
}

/// Mark an entry used, so [`trim_to_budget`] keeps it; best-effort.
pub fn mark_used(f: &std::fs::File) {
    let _ = f.set_times(std::fs::FileTimes::new().set_modified(std::time::SystemTime::now()));
}

/// A temp file beside `entry`, for a download that is renamed over it only
/// once it verified. Unique across processes and threads, and created fresh,
/// so it is never one another writer holds or a link someone planted.
pub fn temp_beside(entry: &Path) -> std::io::Result<(PathBuf, std::fs::File)> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidInput);
    let shard = entry.parent().ok_or_else(invalid)?;
    let name = entry.file_name().and_then(|n| n.to_str()).ok_or_else(invalid)?;
    std::fs::create_dir_all(shard)?;
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = shard.join(format!("{name}.{}.{seq}{TEMP_SUFFIX}", std::process::id()));
    let file = std::fs::File::options().write(true).create_new(true).open(&tmp)?;
    Ok((tmp, file))
}

const TEMP_SUFFIX: &str = ".partial";

/// Remove the least recently modified entries under `dirs` until what is left
/// fits in `budget` bytes. Returns `(entries, bytes)` removed.
///
/// An entry is a regular file named by its 64-hex digest. Anything else is a
/// writer's temp file: left alone while a live build could still be renaming
/// it, removed once it is older than any build could be holding it open, and
/// never counted against the budget. Symlinks are never followed or removed.
pub fn trim_to_budget(dirs: &[&Path], budget: u64) -> (usize, u64) {
    trim_at(dirs, budget, std::time::SystemTime::now(), repo_layout::is_valid_sha256_hex)
}

/// [`trim_to_budget`] for a cache mirroring a repo tree, where manifests and
/// records are named, not digested: every regular file is an entry except a
/// writer's temp file, which includes the `.fetch-tmp` older clients wrote.
pub fn trim_tree_to_budget(dirs: &[&Path], budget: u64) -> (usize, u64) {
    trim_at(dirs, budget, std::time::SystemTime::now(), |name| {
        !name.ends_with(TEMP_SUFFIX) && !name.ends_with(".fetch-tmp")
    })
}

fn trim_at(
    dirs: &[&Path],
    budget: u64,
    now: std::time::SystemTime,
    is_entry: fn(&str) -> bool,
) -> (usize, u64) {
    let mut entries = Vec::new();
    let mut stack: Vec<PathBuf> = dirs.iter().map(|d| d.to_path_buf()).collect();
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let path = e.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            if e.file_name().to_str().is_some_and(is_entry) {
                entries.push((mtime, meta.len(), path));
            } else if now.duration_since(mtime).unwrap_or_default() > STALE_TMP_AGE {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    let mut total: u64 = entries.iter().map(|(_, len, _)| len).sum();
    entries.sort();
    let (mut n, mut freed) = (0usize, 0u64);
    for (_, len, path) in entries {
        if total <= budget {
            break;
        }
        if std::fs::remove_file(&path).is_ok() {
            total -= len;
            n += 1;
            freed += len;
        }
    }
    (n, freed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_at(p: &Path, len: usize, age_secs: u64, now: std::time::SystemTime) -> PathBuf {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, vec![0u8; len]).unwrap();
        let f = std::fs::File::options().write(true).open(p).unwrap();
        let mtime = now - std::time::Duration::from_secs(age_secs);
        f.set_times(std::fs::FileTimes::new().set_modified(mtime)).unwrap();
        p.to_path_buf()
    }

    fn entry(dir: &Path, sha: &str, len: usize, age_secs: u64, now: std::time::SystemTime) -> PathBuf {
        file_at(&dir.join(&sha[..2]).join(&sha[2..4]).join(sha), len, age_secs, now)
    }

    #[test]
    fn trim_drops_the_oldest_until_the_total_fits() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let now = std::time::SystemTime::now();
        let oldest = entry(a.path(), &"aa".repeat(32), 100, 300, now);
        let middle = entry(b.path(), &"bb".repeat(32), 100, 200, now);
        let newest = entry(a.path(), &"cc".repeat(32), 100, 100, now);
        assert_eq!(trim_at(&[a.path(), b.path()], 150, now, DIGESTED), (2, 200));
        assert!(!oldest.exists() && !middle.exists());
        assert!(newest.exists());
    }

    #[test]
    fn trim_within_budget_removes_nothing() {
        let a = tempfile::tempdir().unwrap();
        let now = std::time::SystemTime::now();
        let p = entry(a.path(), &"aa".repeat(32), 100, 300, now);
        assert_eq!(trim_at(&[a.path()], 100, now, DIGESTED), (0, 0));
        assert!(p.exists());
    }

    #[test]
    fn a_zero_budget_empties_the_cache() {
        let a = tempfile::tempdir().unwrap();
        let now = std::time::SystemTime::now();
        entry(a.path(), &"aa".repeat(32), 1, 1, now);
        entry(a.path(), &"bb".repeat(32), 1, 2, now);
        assert_eq!(trim_at(&[a.path()], 0, now, DIGESTED), (2, 2));
    }

    // A live writer's temp file is neither an entry to evict nor budget to
    // count; one older than any build could hold open is litter.
    #[test]
    fn temp_files_are_spared_while_fresh_and_swept_once_stale() {
        let a = tempfile::tempdir().unwrap();
        let now = std::time::SystemTime::now();
        let fresh = file_at(&a.path().join("aa/aa/fresh.partial"), 1000, 1, now);
        let stale = file_at(&a.path().join("aa/aa/stale.partial"), 1000, 2 * 3600, now);
        assert_eq!(trim_at(&[a.path()], 0, now, DIGESTED), (0, 0));
        assert!(fresh.exists());
        assert!(!stale.exists());
    }

    #[test]
    fn trim_never_follows_or_removes_a_symlink() {
        let (a, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let now = std::time::SystemTime::now();
        let target = entry(outside.path(), &"aa".repeat(32), 100, 300, now);
        let link = a.path().join("bb".repeat(32));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(trim_at(&[a.path()], 0, now, DIGESTED), (0, 0));
        assert!(target.exists());
        assert!(std::fs::symlink_metadata(&link).is_ok());
    }

    const DIGESTED: fn(&str) -> bool = repo_layout::is_valid_sha256_hex;

    #[test]
    fn a_tree_trim_counts_named_files_and_spares_fresh_temps() {
        let a = tempfile::tempdir().unwrap();
        let now = std::time::SystemTime::now();
        let meta = file_at(&a.path().join("Base/pkgs/x/bin/1/1/x86_64/pkg-meta"), 100, 300, now);
        let blob = entry(&a.path().join("Base/data"), &"aa".repeat(32), 100, 100, now);
        let fresh = file_at(&a.path().join("Base/data/aa/aa/t.1.0.partial"), 100, 1, now);
        let legacy = file_at(&a.path().join("Base/pkgs/old.fetch-tmp"), 100, 2 * 3600, now);
        assert_eq!(trim_tree_to_budget(&[a.path()], 150), (1, 100));
        assert!(!meta.exists(), "the oldest named file goes first");
        assert!(blob.exists() && fresh.exists());
        assert!(!legacy.exists(), "a stale temp from an older client is swept");
    }

    #[test]
    fn temp_files_beside_one_entry_never_collide() {
        let a = tempfile::tempdir().unwrap();
        let entry = a.path().join("aa/aa").join("aa".repeat(32));
        let (t1, _f1) = temp_beside(&entry).unwrap();
        let (t2, _f2) = temp_beside(&entry).unwrap();
        assert_ne!(t1, t2);
        assert_eq!(t1.parent(), entry.parent());
        assert!(t1.to_str().unwrap().ends_with(".partial"));
    }

    #[test]
    fn a_temp_file_is_never_opened_through_a_planted_link() {
        let (a, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let entry = a.path().join("pkg-meta");
        let victim = outside.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        for seq in 0..64 {
            let name = format!("pkg-meta.{}.{seq}.partial", std::process::id());
            let _ = std::os::unix::fs::symlink(&victim, a.path().join(name));
        }
        if let Ok((tmp, mut f)) = temp_beside(&entry) {
            std::io::Write::write_all(&mut f, b"new").unwrap();
            assert!(std::fs::symlink_metadata(&tmp).unwrap().is_file());
        }
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    }

    #[test]
    fn only_a_regular_file_opens_as_an_entry() {
        let a = tempfile::tempdir().unwrap();
        let now = std::time::SystemTime::now();
        let real = entry(a.path(), &"aa".repeat(32), 1, 1, now);
        assert!(open_entry(&real).is_some());
        let link = a.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(open_entry(&link).is_none());
        let fifo = a.path().join("fifo");
        rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, rustix::fs::Mode::from_raw_mode(0o600)).unwrap();
        assert!(open_entry(&fifo).is_none());
        assert!(open_entry(a.path()).is_none());
        assert!(open_entry(&a.path().join("absent")).is_none());
    }

    #[test]
    fn mark_used_refreshes_the_mtime_trim_reads() {
        let a = tempfile::tempdir().unwrap();
        let now = std::time::SystemTime::now();
        let p = entry(a.path(), &"aa".repeat(32), 1, 86400, now);
        mark_used(&open_entry(&p).unwrap());
        let m = std::fs::metadata(&p).unwrap().modified().unwrap();
        assert!(now.duration_since(m).unwrap_or_default() < std::time::Duration::from_secs(60));
    }

    #[test]
    fn a_missing_cache_dir_is_nothing_to_trim() {
        let a = tempfile::tempdir().unwrap();
        assert_eq!(trim_to_budget(&[&a.path().join("absent")], 0), (0, 0));
    }

    // The cache must never land under the root-owned state root, or an
    // unprivileged check-update cannot write it.
    #[test]
    fn honors_xdg_then_home_then_cwd() {
        let s = |v: &str| Some(v.to_string());
        let cwd = || PathBuf::from("/work");
        assert_eq!(base_from(false, s("/xdg"), s("/home/u"), cwd), PathBuf::from("/xdg/pkg"));
        assert_eq!(base_from(false, None, s("/home/u"), cwd), PathBuf::from("/home/u/.cache/pkg"));
        // An empty XDG_CACHE_HOME is unset, not a relative cache at "pkg".
        assert_eq!(base_from(false, s(""), s("/home/u"), cwd), PathBuf::from("/home/u/.cache/pkg"));
        assert_eq!(base_from(false, None, s(""), cwd), PathBuf::from("/work/.pkg-cache"));
    }

    #[test]
    fn root_ignores_the_environment() {
        let s = |v: &str| Some(v.to_string());
        let cwd = || PathBuf::from("/home/u");
        assert_eq!(base_from(true, s("/home/u/.cache"), s("/home/u"), cwd), PathBuf::from("/var/cache/pkg"));
        assert_eq!(base_from(true, None, None, cwd), PathBuf::from("/var/cache/pkg"));
    }

    // Staged blobs must follow the state root, not the user: this is the
    // property that makes `stage-update` as an operator and `sudo upgrade`
    // agree on one directory.
    #[test]
    fn blobs_follow_the_state_root_not_the_environment() {
        let a = blobs_dir(Path::new("/var/lib/pkg"));
        assert_eq!(a, PathBuf::from("/var/lib/pkg/cache/blobs"));
        // A different system gets different blobs.
        assert_ne!(blobs_dir(Path::new("/other/root")), a);
    }

    #[test]
    fn drop_staged_removes_only_named_digests_and_tolerates_absent_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let keep = "aa".repeat(32);
        let go = "bb".repeat(32);
        for (sha, body) in [(&keep, &b"keep me"[..]), (&go, &b"drop me!!"[..])] {
            let p = repo_layout::data_path(&blobs_dir(root), sha).unwrap();
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        // A digest that was never staged is a miss, not a failure: most
        // digests will be, on a system that never staged anything.
        let never = "cc".repeat(32);
        let (dropped, freed) = drop_staged(root, &[go.clone(), never]);
        assert_eq!((dropped, freed), (1, 9));
        assert!(repo_layout::data_path(&blobs_dir(root), &keep).unwrap().is_file());
        assert!(!repo_layout::data_path(&blobs_dir(root), &go).unwrap().is_file());
    }

    /// An entry backdated by `age` relative to `now`. The clock is passed in
    /// rather than read here so a boundary case is decided by arithmetic, not
    /// by how long the test took to get from this line to the sweep.
    fn entry_at(
        dir: &Path,
        sha: &str,
        now: std::time::SystemTime,
        age: std::time::Duration,
    ) -> PathBuf {
        let p = repo_layout::data_path(dir, sha).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"manifest bytes").unwrap();
        let when = now - age;
        std::fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(when))
            .unwrap();
        p
    }

    fn age_of(p: &Path) -> std::time::Duration {
        std::time::SystemTime::now()
            .duration_since(p.metadata().unwrap().modified().unwrap())
            .unwrap()
    }

    #[test]
    fn the_sweep_expires_only_what_the_ttl_covers() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let now = std::time::SystemTime::now();
        let old = entry_at(dir, &"aa".repeat(32), now, TARGET_TTL * 2);
        let fresh = entry_at(dir, &"bb".repeat(32), now, std::time::Duration::from_secs(60));
        // Exactly at the TTL is not yet past it.
        let edge = entry_at(dir, &"cc".repeat(32), now, TARGET_TTL);

        let (n, freed) = sweep_expired(dir, now, TARGET_TTL);
        assert_eq!((n, freed), (1, 14));
        assert!(!old.exists());
        assert!(fresh.exists());
        assert!(edge.exists(), "the boundary is inclusive: an entry is kept until it is past");
    }

    #[test]
    fn the_sweep_runs_at_most_once_a_day() {
        // The walk is tens of thousands of stats on a real cache; paying it
        // per command would cost more than the cache saves.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        entry_at(dir, &"aa".repeat(32), std::time::SystemTime::now(), TARGET_TTL * 2);
        assert_eq!(prune_targets_if_due(dir), Some((1, 14)));
        entry_at(dir, &"dd".repeat(32), std::time::SystemTime::now(), TARGET_TTL * 2);
        assert_eq!(prune_targets_if_due(dir), None, "the stamp file holds off a second sweep");

        // Backdating the stamp is the same as a day passing.
        let stamp = dir.join(".last-prune");
        std::fs::File::options()
            .write(true)
            .open(&stamp)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(std::time::SystemTime::now() - TARGET_PRUNE_EVERY * 2),
            )
            .unwrap();
        assert_eq!(prune_targets_if_due(dir), Some((1, 14)));
    }

    fn meta_entry_at(dir: &Path, slug: &str, age: std::time::Duration) {
        std::fs::create_dir_all(dir).unwrap();
        let json = dir.join(format!("{slug}.json"));
        let bin = dir.join(format!("{slug}.bin"));
        std::fs::write(&json, b"{}").unwrap();
        std::fs::write(&bin, b"0123456789").unwrap();
        let when = std::time::SystemTime::now() - age;
        for p in [&json, &bin] {
            std::fs::File::options()
                .write(true)
                .open(p)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_modified(when))
                .unwrap();
        }
    }

    #[test]
    fn the_metadata_sweep_drops_both_files_of_an_expired_entry() {
        // 7,439 base URLs accumulated for 8 real repos, because every base URL
        // a command ever names keeps its own snapshot.json and targets.json
        // and nothing collected them.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        meta_entry_at(dir, "dead", TARGET_TTL * 2);
        meta_entry_at(dir, "live", TARGET_TTL / 2);
        let (n, freed) = prune_metadata_if_due(dir).expect("a sweep was due");
        assert_eq!(n, 1);
        assert_eq!(freed, 12, "both the sidecar and its payload are counted");
        assert!(!dir.join("dead.json").exists());
        assert!(!dir.join("dead.bin").exists(), "the payload goes with its sidecar");
        assert!(dir.join("live.json").exists());
        assert!(dir.join("live.bin").exists());
    }

    #[test]
    fn an_orphaned_payload_does_not_stop_the_metadata_sweep() {
        // A torn sweep removes the sidecar and leaves the .bin; the next one
        // must still count the entry rather than fail on the missing file.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        meta_entry_at(dir, "torn", TARGET_TTL * 2);
        std::fs::remove_file(dir.join("torn.bin")).unwrap();
        assert_eq!(prune_metadata_if_due(dir), Some((1, 2)));
    }

    #[test]
    fn the_metadata_sweep_runs_at_most_once_a_day() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        meta_entry_at(dir, "one", TARGET_TTL * 2);
        assert_eq!(prune_metadata_if_due(dir), Some((1, 12)));
        meta_entry_at(dir, "two", TARGET_TTL * 2);
        assert_eq!(prune_metadata_if_due(dir), None, "the stamp file holds off a second sweep");
    }

    #[test]
    fn a_missing_metadata_cache_is_nothing_to_collect() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(prune_metadata_if_due(&tmp.path().join("never-created")), None);
    }

    #[test]
    fn a_missing_cache_is_nothing_to_collect() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(prune_targets_if_due(&tmp.path().join("never-created")), None);
    }

    #[test]
    fn touching_refreshes_an_aging_entry_and_leaves_a_fresh_one_alone() {
        // A warm run reads 19,000 cached manifests; if every hit wrote a
        // timestamp that would be 19,000 pointless syscalls, so only entries
        // over halfway to expiry are refreshed.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let aging = entry_at(dir, &"aa".repeat(32), std::time::SystemTime::now(), TARGET_TTL - TARGET_TTL / 4);
        let fresh_age = TARGET_TTL / 4;
        let fresh = entry_at(dir, &"bb".repeat(32), std::time::SystemTime::now(), fresh_age);

        let meta = |p: &Path| p.metadata().unwrap().modified().ok();
        touch(&aging, meta(&aging), TARGET_TTL);
        touch(&fresh, meta(&fresh), TARGET_TTL);

        assert!(age_of(&aging) < std::time::Duration::from_secs(60), "the aging entry was renewed");
        assert!(
            age_of(&fresh) >= fresh_age,
            "a fresh entry is left alone rather than rewritten on every hit"
        );
    }

    #[test]
    fn touching_an_entry_with_no_known_mtime_still_renews_it() {
        let tmp = tempfile::tempdir().unwrap();
        let p = entry_at(tmp.path(), &"aa".repeat(32), std::time::SystemTime::now(), TARGET_TTL * 2);
        touch(&p, None, TARGET_TTL);
        assert!(age_of(&p) < std::time::Duration::from_secs(60));
    }
}
