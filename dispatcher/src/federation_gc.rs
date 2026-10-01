//! Garbage collection for the federated upstream blob cache
//! (`<cache_dir>/upstream`).
//!
//! Blobs land in the cache once and each upstream view hardlinks the ones
//! it needs (see `base_sync`), so a cache blob's hardlink count IS its
//! reference count: `nlink == 1` means the cache holds the only link -- no
//! view references it (the upstream dropped/replaced the package, or a sync
//! was interrupted). Such a blob is reapable once older than the retention
//! grace, and reaped ahead of the grace, oldest first, when free space on
//! the cache filesystem drops below the disk-pressure floor.
//!
//! This is a PARALLEL sweep to `gc.rs` (which reaps work dirs + logs and
//! must never touch a content-addressed store): a distinct pure planner
//! ([`plan_cache_sweep`]) + apply, so the "work-dirs+logs only" invariant of
//! `plan_sweep` stays intact.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::Error;
use crate::config::FederationConfig;

/// Disk-pressure reaping additionally skips any cache blob whose mtime is
/// within this many seconds of `now`. A blob just downloaded into the cache
/// but not yet hardlinked into its view (base_sync links immediately after
/// `fetch_to`, but the two steps are not atomic), or a fetch's in-progress
/// atomic-write tmp, is transiently `nlink == 1` and freshly stamped. Reaping
/// it out from under a concurrent sync (daemon poll or a manual `base-sync`)
/// would break that sync's link/copy step -- self-healing on the next poll,
/// but avoidable. The retention path is already safe (fresh == kept by grace);
/// this guards only the ahead-of-grace pressure path.
const CACHE_PRESSURE_MIN_AGE_SECS: i64 = 60;

/// One cache blob's GC-relevant facts.
struct CacheBlob {
    path: PathBuf,
    nlink: u64,
    mtime_secs: i64,
    size: u64,
}

/// Outcome of a cache sweep.
pub struct CacheSweepReport {
    pub blobs_removed: usize,
    pub bytes_reclaimed: u64,
}

/// Pure planner: which unreferenced (`nlink <= 1`) cache blobs to reap.
/// Normal reap = unreferenced AND older than the retention grace. Under
/// disk pressure (`free_bytes < min_free_bytes`, floor enabled) additionally
/// reap unreferenced blobs oldest-first until projected free clears the
/// floor, regardless of grace. Returns `(path, size)` per reaped blob.
fn plan_cache_sweep(
    blobs: &[CacheBlob],
    retention_secs: i64,
    now_secs: i64,
    min_free_bytes: u64,
    free_bytes: u64,
) -> Vec<(PathBuf, u64)> {
    let candidates: Vec<&CacheBlob> = blobs.iter().filter(|b| b.nlink <= 1).collect();

    let mut reap: Vec<(PathBuf, u64)> = Vec::new();
    let mut reaped: std::collections::HashSet<&Path> = std::collections::HashSet::new();
    for b in &candidates {
        if now_secs.saturating_sub(b.mtime_secs) > retention_secs {
            reap.push((b.path.clone(), b.size));
            reaped.insert(b.path.as_path());
        }
    }

    if min_free_bytes > 0 && free_bytes < min_free_bytes {
        let mut extra: Vec<&&CacheBlob> = candidates
            .iter()
            .filter(|b| !reaped.contains(b.path.as_path()))
            .filter(|b| now_secs.saturating_sub(b.mtime_secs) >= CACHE_PRESSURE_MIN_AGE_SECS)
            .collect();
        extra.sort_by_key(|b| b.mtime_secs); // oldest first
        let mut projected = free_bytes + reap.iter().map(|(_, s)| *s).sum::<u64>();
        for b in extra {
            if projected >= min_free_bytes {
                break;
            }
            reap.push((b.path.clone(), b.size));
            projected += b.size;
        }
    }
    reap
}

/// Sweep the upstream cache once, applying [`plan_cache_sweep`].
pub fn sweep_cache(
    cache_root: &Path,
    cfg: &FederationConfig,
    now_secs: i64,
) -> Result<CacheSweepReport, Error> {
    if !cache_root.is_dir() {
        return Ok(CacheSweepReport {
            blobs_removed: 0,
            bytes_reclaimed: 0,
        });
    }
    let blobs = collect_cache_blobs(cache_root)?;
    let retention_secs = (cfg.retention_days as i64) * 86_400;
    let free_bytes = crate::gc::free_bytes(cache_root).unwrap_or(u64::MAX);
    let reap = plan_cache_sweep(
        &blobs,
        retention_secs,
        now_secs,
        cfg.min_free_bytes,
        free_bytes,
    );

    let mut blobs_removed = 0;
    let mut bytes_reclaimed = 0;
    for (path, size) in &reap {
        if std::fs::remove_file(path).is_ok() {
            blobs_removed += 1;
            bytes_reclaimed += size;
        }
    }
    Ok(CacheSweepReport {
        blobs_removed,
        bytes_reclaimed,
    })
}

/// Walk the content-addressed 2-level shard tree `cache_root/<ab>/<cd>/<sha>`.
fn collect_cache_blobs(cache_root: &Path) -> Result<Vec<CacheBlob>, Error> {
    let mut out = Vec::new();
    for ab in subdirs(cache_root) {
        for cd in subdirs(&ab) {
            let rd = match std::fs::read_dir(&cd) {
                Ok(rd) => rd,
                Err(_) => continue,
            };
            for e in rd.flatten() {
                let path = e.path();
                let meta = match e.metadata() {
                    Ok(m) if m.is_file() => m,
                    _ => continue,
                };
                out.push(CacheBlob {
                    path,
                    nlink: meta.nlink(),
                    mtime_secs: meta.mtime(),
                    size: meta.len(),
                });
            }
        }
    }
    Ok(out)
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                out.push(e.path());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_mtime(p: &Path, secs: i64) {
        let ts = rustix::fs::Timestamps {
            last_access: rustix::fs::Timespec { tv_sec: secs, tv_nsec: 0 },
            last_modification: rustix::fs::Timespec { tv_sec: secs, tv_nsec: 0 },
        };
        rustix::fs::utimensat(rustix::fs::CWD, p, &ts, rustix::fs::AtFlags::empty()).unwrap();
    }

    #[test]
    fn sweep_cache_reaps_only_stale_unlinked_blobs_on_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("upstream");
        let shard = cache.join("ab").join("cd");
        std::fs::create_dir_all(&shard).unwrap();
        let view = tmp.path().join("view");
        std::fs::create_dir_all(&view).unwrap();

        let now = 10_000_000;
        let old = now - 30 * 86_400;
        let linked = shard.join("linked");
        let stale = shard.join("stale");
        let fresh = shard.join("fresh");
        std::fs::write(&linked, b"1111").unwrap();
        std::fs::write(&stale, b"22222").unwrap();
        std::fs::write(&fresh, b"333").unwrap();
        std::fs::hard_link(&linked, view.join("linked")).unwrap();
        set_mtime(&linked, old);
        set_mtime(&stale, old);
        set_mtime(&fresh, now);
        std::fs::write(cache.join("ab").join("stray-file"), b"x").unwrap();
        std::fs::create_dir_all(shard.join("deeper")).unwrap();
        std::fs::write(shard.join("deeper").join("nested"), b"y").unwrap();
        set_mtime(&shard.join("deeper").join("nested"), old);

        let cfg = FederationConfig {
            retention_days: 14,
            min_free_bytes: 0,
            ..Default::default()
        };
        let report = sweep_cache(&cache, &cfg, now).unwrap();
        assert_eq!(report.blobs_removed, 1);
        assert_eq!(report.bytes_reclaimed, 5);
        assert!(!stale.exists());
        assert!(linked.exists(), "a blob a view links must survive");
        assert!(fresh.exists(), "an unlinked blob inside the grace survives");
        assert!(cache.join("ab").join("stray-file").exists());
        assert!(shard.join("deeper").join("nested").exists(), "only the 2-level shard is swept");
    }

    #[test]
    fn sweep_cache_of_a_missing_root_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let report =
            sweep_cache(&tmp.path().join("absent"), &FederationConfig::default(), 0).unwrap();
        assert_eq!(report.blobs_removed, 0);
        assert_eq!(report.bytes_reclaimed, 0);
    }

    #[test]
    fn a_blob_from_the_future_is_kept_and_max_retention_does_not_overflow() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("upstream");
        let shard = cache.join("ab").join("cd");
        std::fs::create_dir_all(&shard).unwrap();
        let skewed = shard.join("skewed");
        std::fs::write(&skewed, b"z").unwrap();
        set_mtime(&skewed, 2_000_000_000);

        let cfg = FederationConfig {
            retention_days: u32::MAX,
            min_free_bytes: 0,
            ..Default::default()
        };
        let report = sweep_cache(&cache, &cfg, 1_000_000_000).unwrap();
        assert_eq!(report.blobs_removed, 0);
        assert!(skewed.exists());
    }

    fn blob(path: &str, nlink: u64, mtime_secs: i64, size: u64) -> CacheBlob {
        CacheBlob {
            path: PathBuf::from(path),
            nlink,
            mtime_secs,
            size,
        }
    }

    #[test]
    fn referenced_blobs_are_never_reaped() {
        // nlink >= 2 -> a view links it -> keep, however old.
        let blobs = vec![blob("/c/aa/bb/x", 3, 0, 100)];
        let reap = plan_cache_sweep(&blobs, 0, 1_000_000, 0, u64::MAX);
        assert!(reap.is_empty());
    }

    #[test]
    fn unreferenced_reaped_only_past_retention() {
        let now = 1_000_000;
        let retention = 100;
        // fresh unreferenced: kept; stale unreferenced: reaped.
        let blobs = vec![
            blob("/c/aa/bb/fresh", 1, now - 50, 10),
            blob("/c/aa/bb/stale", 1, now - 200, 20),
        ];
        let reap = plan_cache_sweep(&blobs, retention, now, 0, u64::MAX);
        assert_eq!(reap.len(), 1);
        assert!(reap[0].0.ends_with("stale"));
    }

    #[test]
    fn disk_pressure_reaps_fresh_unreferenced_oldest_first() {
        let now = 1_000_000;
        let retention = 1_000_000; // nothing is "old" by grace
        // free 10 below a 100 floor; reap oldest unreferenced until >= floor.
        let blobs = vec![
            blob("/c/aa/bb/older", 1, now - 500, 60),
            blob("/c/aa/bb/newer", 1, now - 100, 60),
            blob("/c/aa/bb/pinned", 2, now - 900, 999), // referenced: never
        ];
        let reap = plan_cache_sweep(&blobs, retention, now, 100, 10);
        // 10 + 60(older) = 70 < 100 -> also take newer: 130 >= 100. Stop.
        assert_eq!(reap.len(), 2);
        assert!(reap.iter().any(|(p, _)| p.ends_with("older")));
        assert!(reap.iter().any(|(p, _)| p.ends_with("newer")));
        assert!(!reap.iter().any(|(p, _)| p.ends_with("pinned")));
    }

    #[test]
    fn disk_pressure_skips_freshly_written_blobs() {
        // A blob younger than the pressure grace is transiently nlink==1
        // (downloaded, not yet hardlinked into its view) -- never reap it out
        // from under a concurrent sync, even under disk pressure.
        let now = 1_000_000;
        let retention = 1_000_000; // nothing is "old" by grace
        let blobs = vec![
            blob("/c/aa/bb/young", 1, now - (CACHE_PRESSURE_MIN_AGE_SECS - 1), 1000),
            blob("/c/aa/bb/aged", 1, now - (CACHE_PRESSURE_MIN_AGE_SECS + 1), 1000),
        ];
        // Free far below the floor: pressure wants to reap everything it can.
        let reap = plan_cache_sweep(&blobs, retention, now, 100_000, 0);
        assert_eq!(reap.len(), 1, "only the aged blob is eligible");
        assert!(reap[0].0.ends_with("aged"));
        assert!(!reap.iter().any(|(p, _)| p.ends_with("young")));
    }

    #[test]
    fn disk_pressure_disabled_when_floor_zero() {
        let now = 1_000_000;
        let blobs = vec![blob("/c/aa/bb/fresh", 1, now, 10)];
        let reap = plan_cache_sweep(&blobs, 1_000_000, now, 0, 0);
        assert!(reap.is_empty());
    }
}
