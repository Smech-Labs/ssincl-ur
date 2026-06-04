//! Disk reclamation ("reap" / GC) for terminal closures.
//!
//! Retention is an axis orthogonal to `closures.state`: a closure is
//! first driven terminal (`abandoned` or `completed`), and may later
//! be reaped to reclaim the on-disk iteration artifacts its targets
//! accumulated -- per-attempt candidate recipe dirs under
//! `candidates/` and build logs under `logs/`. Journal rows are kept;
//! only files on disk are removed, and `closures.reaped_at` is
//! stamped. This preserves full history and the failure corpus that
//! rule mining depends on while freeing the bytes that actually grow.
//!
//! Reclamation is journal-driven, per the crate invariant that the
//! journal -- not the filesystem -- is the source of truth for which
//! files belong to which attempt. Every path removed is gated to live
//! under [`DataDirs::candidates`] / [`DataDirs::logs`]; anything that
//! resolves outside designer's data dir is left untouched.

use std::path::Path;

use crate::error::Error;
use crate::journal::Journal;
use crate::layout::DataDirs;
use crate::model::{ClosureState, TargetState};

/// Read-only reclamation estimate for one closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReclaimPlan {
    pub closure: String,
    pub state: String,
    /// `true` once `closure_reap` has already run on this closure.
    pub reaped: bool,
    /// `true` when a reap would do work: terminal state and not yet
    /// reaped. The UI gates the reap button on this.
    pub eligible: bool,
    pub targets: usize,
    pub attempts: usize,
    /// Bytes a reap would free now (candidate dirs + logs). Measured
    /// only when `eligible`; `0` otherwise, since a non-terminal or
    /// already-reaped closure has nothing to reclaim.
    pub bytes: u64,
}

/// Result of an executed reap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapOutcome {
    pub closure: String,
    pub bytes_freed: u64,
    pub candidate_dirs_removed: usize,
    pub logs_removed: usize,
    /// `true` when the closure already carried a `reaped_at` stamp, so
    /// this call was a no-op. Lets callers distinguish "reclaimed just
    /// now" from "nothing to do".
    pub already_reaped: bool,
}

/// A closure can only be reaped once it is in a terminal state.
pub fn is_terminal(state: ClosureState) -> bool {
    matches!(state, ClosureState::Completed | ClosureState::Abandoned)
}

/// Read-only: how much a reap of `name` would reclaim right now.
/// Cheap for ineligible closures (no filesystem walk).
pub fn plan(dirs: &DataDirs, journal: &Journal, name: &str) -> Result<ReclaimPlan, Error> {
    let closure = journal
        .closure_by_name(name)?
        .ok_or_else(|| Error::ConfigInvalid {
            field: "closure",
            reason: format!("closure {name:?} not found"),
        })?;
    let reaped = closure.reaped_at.is_some();
    let eligible = is_terminal(closure.state) && !reaped;

    let targets = journal.all_targets_in_closure(&closure.id)?;
    let mut attempts = 0usize;
    let mut bytes = 0u64;
    for t in &targets {
        let atts = journal.list_attempts_for_target(&t.id)?;
        attempts += atts.len();
        if eligible {
            for a in &atts {
                bytes += measure_attempt(dirs, &a.recipe_path, a.log_path.as_deref());
            }
        }
    }

    Ok(ReclaimPlan {
        closure: closure.name,
        state: closure.state.as_str().to_string(),
        reaped,
        eligible,
        targets: targets.len(),
        attempts,
        bytes,
    })
}

/// Reclaim the on-disk artifacts of every attempt under `name`, then
/// stamp `closures.reaped_at`. Preconditions: the closure exists, is
/// terminal, and has no in-flight (`building`) target. Idempotent: a
/// second reap of an already-reaped closure is a no-op.
pub fn reap_closure(dirs: &DataDirs, journal: &Journal, name: &str) -> Result<ReapOutcome, Error> {
    let closure = journal
        .closure_by_name(name)?
        .ok_or_else(|| Error::ConfigInvalid {
            field: "closure",
            reason: format!("closure {name:?} not found"),
        })?;

    if closure.reaped_at.is_some() {
        return Ok(ReapOutcome {
            closure: closure.name,
            bytes_freed: 0,
            candidate_dirs_removed: 0,
            logs_removed: 0,
            already_reaped: true,
        });
    }

    if !is_terminal(closure.state) {
        return Err(Error::ConfigInvalid {
            field: "closure",
            reason: format!(
                "refuse to reap closure {name:?} in state {:?}; abandon or complete it first",
                closure.state.as_str()
            ),
        });
    }

    let targets = journal.all_targets_in_closure(&closure.id)?;
    let building = targets
        .iter()
        .filter(|t| t.state == TargetState::Building)
        .count();
    if building > 0 {
        return Err(Error::ConfigInvalid {
            field: "closure",
            reason: format!(
                "refuse to reap closure {name:?}: {building} target(s) still building; \
                 wait for them or abandon them first"
            ),
        });
    }

    let mut bytes_freed = 0u64;
    let mut candidate_dirs_removed = 0usize;
    let mut logs_removed = 0usize;
    for t in &targets {
        for a in journal.list_attempts_for_target(&t.id)? {
            if remove_under(&dirs.candidates, &a.recipe_path, &mut bytes_freed) {
                candidate_dirs_removed += 1;
            }
            if let Some(log) = a.log_path.as_deref() {
                if remove_under(&dirs.logs, log, &mut bytes_freed) {
                    logs_removed += 1;
                }
            }
        }
        prune_empty_dir(&dirs.candidates.join(&t.name));
    }

    journal.mark_closure_reaped(name)?;

    Ok(ReapOutcome {
        closure: closure.name,
        bytes_freed,
        candidate_dirs_removed,
        logs_removed,
        already_reaped: false,
    })
}

/// Size of an attempt's artifacts without deleting them (for `plan`).
fn measure_attempt(dirs: &DataDirs, recipe_path: &str, log_path: Option<&str>) -> u64 {
    let mut bytes = 0u64;
    if is_under(&dirs.candidates, recipe_path) {
        bytes += path_size(Path::new(recipe_path));
    }
    if let Some(log) = log_path {
        if is_under(&dirs.logs, log) {
            bytes += path_size(Path::new(log));
        }
    }
    bytes
}

/// Delete `path` (file or dir) if it lives under `root` and exists,
/// adding its size to `freed`. Returns true when something was
/// removed. Best-effort: a path that resolves outside `root`, is
/// already gone, or fails to delete contributes nothing.
fn remove_under(root: &Path, path: &str, freed: &mut u64) -> bool {
    if !is_under(root, path) {
        return false;
    }
    let p = Path::new(path);
    let meta = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(_) => return false,
    };
    let size = path_size(p);
    let removed = if meta.is_dir() {
        std::fs::remove_dir_all(p).is_ok()
    } else {
        std::fs::remove_file(p).is_ok()
    };
    if removed {
        *freed += size;
    }
    removed
}

/// Whether `path` is lexically contained in `root`. Both are compared
/// as-is (no canonicalization): designer always stores these paths as
/// `root.join(...).display()`, so a prefix check is exact, and the
/// guard's purpose is to refuse a malformed path that points elsewhere
/// rather than to resolve symlinks.
fn is_under(root: &Path, path: &str) -> bool {
    let p = Path::new(path);
    p != root && p.starts_with(root)
}

/// Recursive byte size of a file or directory tree. Best-effort: any
/// stat error counts as zero.
fn path_size(path: &Path) -> u64 {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return 0,
    };
    if meta.is_dir() {
        let mut total = 0u64;
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                total += path_size(&entry.path());
            }
        }
        total
    } else {
        meta.len()
    }
}

/// Remove `dir` if it is an empty directory. Used to tidy the
/// `candidates/<target>/` parent left behind once every attempt dir
/// under it is gone.
fn prune_empty_dir(dir: &Path) {
    if dir.is_dir() {
        let _ = std::fs::remove_dir(dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::{init_data_dir, DataDirs};
    use crate::model::ClosureState;
    use crate::rows::{NewAttempt, NewClosure, NewTarget};
    use std::fs;
    use tempfile::tempdir;

    struct Fixture {
        _tmp: tempfile::TempDir,
        dirs: DataDirs,
        journal: Journal,
    }

    fn fixture() -> Fixture {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        Fixture { _tmp: tmp, dirs, journal }
    }

    /// Insert a closure with one target that carries one finished
    /// attempt whose candidate dir (with `bytes` of payload) and log
    /// file both live under the data dir. Returns the closure name.
    fn seed_with_artifacts(fx: &Fixture, name: &str, bytes: usize) -> String {
        let closure_id = fx
            .journal
            .insert_closure(&NewClosure {
                name: name.to_string(),
                spec_path: String::new(),
            })
            .unwrap();

        let candidate_dir = fx.dirs.candidates.join(name).join("01ATTEMPT");
        fs::create_dir_all(&candidate_dir).unwrap();
        fs::write(candidate_dir.join("recipe.toml"), vec![b'x'; bytes]).unwrap();
        let recipe_path = candidate_dir.display().to_string();

        let log_path = fx.dirs.logs.join(format!("{name}.log"));
        fs::write(&log_path, vec![b'l'; bytes]).unwrap();

        let target_id = fx
            .journal
            .insert_target(&NewTarget {
                closure_id,
                name: name.to_string(),
                upstream: "https://example/x.tar".into(),
                topo_rank: 0,
                recipe_path: Some(recipe_path.clone()),
            })
            .unwrap();

        let attempt_id = fx
            .journal
            .insert_attempt(&NewAttempt {
                target_id,
                parent_id: None,
                recipe_path,
                mutation: "seed".into(),
                rule_id: None,
                budget_class: None,
            })
            .unwrap();
        fx.journal
            .attempt_finish(
                &attempt_id,
                crate::model::AttemptVerdict::Pass,
                None,
                Some(log_path.to_str().unwrap()),
            )
            .unwrap();

        name.to_string()
    }

    fn terminal(fx: &Fixture, name: &str) {
        fx.journal
            .set_closure_state(name, ClosureState::Abandoned, &[ClosureState::Active], Some("done"))
            .unwrap();
    }

    #[test]
    fn reap_frees_artifacts_and_stamps() {
        let fx = fixture();
        seed_with_artifacts(&fx, "stage1", 100);
        terminal(&fx, "stage1");

        let candidate_dir = fx.dirs.candidates.join("stage1");
        let log = fx.dirs.logs.join("stage1.log");
        assert!(candidate_dir.exists() && log.exists());

        let out = reap_closure(&fx.dirs, &fx.journal, "stage1").unwrap();
        assert!(!out.already_reaped);
        assert_eq!(out.candidate_dirs_removed, 1);
        assert_eq!(out.logs_removed, 1);
        assert_eq!(out.bytes_freed, 200);
        assert!(!candidate_dir.exists(), "empty parent pruned");
        assert!(!log.exists());

        let c = fx.journal.closure_by_name("stage1").unwrap().unwrap();
        assert!(c.reaped_at.is_some());
    }

    #[test]
    fn reap_is_idempotent() {
        let fx = fixture();
        seed_with_artifacts(&fx, "stage1", 50);
        terminal(&fx, "stage1");
        reap_closure(&fx.dirs, &fx.journal, "stage1").unwrap();

        let again = reap_closure(&fx.dirs, &fx.journal, "stage1").unwrap();
        assert!(again.already_reaped);
        assert_eq!(again.bytes_freed, 0);
    }

    #[test]
    fn reap_refuses_non_terminal() {
        let fx = fixture();
        seed_with_artifacts(&fx, "stage1", 10);
        // left in default `active` state
        let err = reap_closure(&fx.dirs, &fx.journal, "stage1").unwrap_err();
        assert!(format!("{err}").contains("refuse to reap"));
        assert!(fx.dirs.candidates.join("stage1").exists(), "artifacts kept");
    }

    #[test]
    fn reap_refuses_in_flight_build() {
        let fx = fixture();
        seed_with_artifacts(&fx, "stage1", 10);
        terminal(&fx, "stage1");
        let t = fx
            .journal
            .all_targets_in_closure(
                &fx.journal.closure_by_name("stage1").unwrap().unwrap().id,
            )
            .unwrap()
            .remove(0);
        fx.journal
            .advance_target_state(&t.id, TargetState::Building)
            .unwrap();

        let err = reap_closure(&fx.dirs, &fx.journal, "stage1").unwrap_err();
        assert!(format!("{err}").contains("still building"));
    }

    #[test]
    fn reap_unknown_closure_errors() {
        let fx = fixture();
        let err = reap_closure(&fx.dirs, &fx.journal, "ghost").unwrap_err();
        assert!(format!("{err}").contains("not found"));
    }

    #[test]
    fn plan_reports_bytes_only_when_eligible() {
        let fx = fixture();
        seed_with_artifacts(&fx, "stage1", 100);

        let active = plan(&fx.dirs, &fx.journal, "stage1").unwrap();
        assert!(!active.eligible);
        assert_eq!(active.bytes, 0, "no reclaim estimate for non-terminal");
        assert_eq!(active.attempts, 1);

        terminal(&fx, "stage1");
        let ready = plan(&fx.dirs, &fx.journal, "stage1").unwrap();
        assert!(ready.eligible);
        assert_eq!(ready.bytes, 200);

        reap_closure(&fx.dirs, &fx.journal, "stage1").unwrap();
        let after = plan(&fx.dirs, &fx.journal, "stage1").unwrap();
        assert!(after.reaped && !after.eligible);
        assert_eq!(after.bytes, 0);
    }

    #[test]
    fn is_under_rejects_escapes() {
        let root = Path::new("/data/designer/candidates");
        assert!(is_under(root, "/data/designer/candidates/x/01"));
        assert!(!is_under(root, "/data/designer/candidates"));
        assert!(!is_under(root, "/etc/passwd"));
        assert!(!is_under(root, "/data/designer/logs/x.log"));
    }
}
