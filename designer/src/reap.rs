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
//! Reaping is not terminal. `reaped_at` is a reclamation marker, never a
//! tombstone: re-editing a recipe into the closure (the `redo` /
//! candidate-submit paths, via [`crate::journal::Journal::revive_closure`])
//! clears the stamp and returns the closure to `active`. A reaped closure
//! that gets fresh work simply comes back to life -- the runner recreates
//! any per-closure store it needs on demand.
//!
//! Reclamation is journal-driven, per the crate invariant that the
//! journal -- not the filesystem -- is the source of truth for which
//! files belong to which attempt. Every path removed is gated to live
//! under [`DataDirs::candidates`] / [`DataDirs::logs`]; anything that
//! resolves outside designer's data dir is left untouched.

use std::path::{Path, PathBuf};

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

pub fn is_terminal(state: ClosureState) -> bool {
    matches!(state, ClosureState::Completed | ClosureState::Abandoned)
}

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
    let mut failed = Vec::new();
    for t in &targets {
        for a in journal.list_attempts_for_target(&t.id)? {
            match remove_under(&dirs.candidates, &a.recipe_path, &mut bytes_freed) {
                Ok(true) => candidate_dirs_removed += 1,
                Ok(false) => {}
                Err(e) => failed.push(format!("{}: {e}", a.recipe_path)),
            }
            if let Some(log) = a.log_path.as_deref() {
                match remove_under(&dirs.logs, log, &mut bytes_freed) {
                    Ok(true) => logs_removed += 1,
                    Ok(false) => {}
                    Err(e) => failed.push(format!("{log}: {e}")),
                }
            }
        }
        prune_empty_dir(&dirs.candidates.join(&t.name));
    }

    // An image is a snapshot of the store, so it goes when the store does.
    for tree in [dirs.closure_store(&closure.name), dirs.closure_images(&closure.name)] {
        if tree.is_dir() {
            let size = path_size(&tree);
            match std::fs::remove_dir_all(&tree) {
                Ok(()) => bytes_freed += size,
                Err(e) => failed.push(format!("{}: {e}", tree.display())),
            }
        }
    }
    prune_empty_dir(&dirs.closures.join(&closure.name));

    if !failed.is_empty() {
        return Err(Error::ConfigInvalid {
            field: "reap",
            reason: format!(
                "closure {name:?} is not marked reaped, so a retry continues: {} path(s) \
                 could not be removed: {}",
                failed.len(),
                failed.join("; ")
            ),
        });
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

/// Result of a closure-store reconcile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoreReconcileOutcome {
    /// Distinct superseded/orphan/accepted `(name, v, r)` builds whose
    /// manifests were removed from the store.
    pub builds_reaped: usize,
    /// Content-addressed payload blobs removed once unreferenced.
    pub blobs_reaped: usize,
    pub bytes_freed: u64,
}

/// The N-V-R an in-flight closure member contributes to the overlay,
/// or `None` when it contributes nothing and defers to base.
///
/// The single definition of the desired set. Every consumer must
/// agree: [`reconcile_store`] decides which builds stay in the closure
/// store, `runner::write_closure_pins` decides which N-V-Rs the
/// buildroot is told to resolve, and `runner::hold_on_unbacked_peer`
/// decides which peers are worth waiting on. Disagreement is worse
/// than any one rule alone -- evicting a copy while still naming it
/// turns a silently-wrong build into a hard-pin `PackageNotFound`, and
/// waiting on a peer that contributes nothing waits forever. See
/// docs/design/closure-resolution.md.
pub(crate) fn overlay_contribution(
    journal: &Journal,
    t: &crate::rows::Target,
    stage_roots: &[PathBuf],
) -> Result<Option<(String, String, i64)>, Error> {
    // An abandoned member's candidate is withdrawn.
    if t.state == TargetState::Abandoned {
        return Ok(None);
    }
    // Same for a member parked in `proposed` whose every proposal was
    // withdrawn or rejected: an operator dropped the option, so nothing
    // vouches for the build and it must stop being named.
    //
    // Scoped to `proposed` on purpose. A supersede also withdraws the
    // proposal, but returns the target to `pending` for a rebuild --
    // that one keeps its pin through the transient window so in-flight
    // siblings still resolve.
    if t.state == TargetState::Proposed && !journal.target_has_live_proposal(&t.id)? {
        return Ok(None);
    }
    let Some(rp) = t.recipe_path.as_deref() else {
        return Ok(None);
    };
    let Ok((name, version, release)) = crate::closure::recipe_nvr(Path::new(rp)) else {
        return Ok(None);
    };
    // Promotion landed (canonical >= it) -> defer to base.
    if t.state == TargetState::Promoted
        && stage_roots
            .iter()
            .any(|dev| repo_has_ge(dev, &name, &version, release))
    {
        return Ok(None);
    }
    // Already the published current build, landed through another closure:
    // base names the same N-V-R and the stage repo backs it. Pinning it here
    // instead held every sibling on a store copy a blocked member would never
    // publish -- common-bumps' failed accountsservice 26.27.3-1 kept gdm
    // waiting after the same 26.27.3-1 shipped from an operator closure.
    if stage_roots
        .iter()
        .any(|root| crate::abi_index::is_current_nvr(root, &name, &version, release))
    {
        return Ok(None);
    }
    Ok(Some((name, version, release)))
}

/// Reconcile a closure's package store to its desired set, the during-
/// life GC (run after a member builds / is accepted, and on a sweep).
///
/// Desired set = [`overlay_contribution`] over every member. A member
/// in `Promoted` state is *evicted* once `stage_dev_root` proves it
/// published there at the accepted N-V-R (verify-before-delete: never
/// drop the store copy on a state flag alone, or a sibling mid-build
/// loses its dep). Anything in the store outside the desired set -- a
/// superseded release after a redo, an orphan, an evicted member -- has
/// its manifests removed, then unreferenced payload blobs are swept.
///
/// Every removed path is under the closure store (itself under
/// `DataDirs::closures`); nothing outside designer's data dir is
/// touched. Idempotent: a store already matching the desired set
/// reaps nothing.
///
/// Deferred while the closure has any `building` member: a store build
/// writes its payload blob before the manifest that references it, so
/// the sweep would race an in-flight publish and delete a live blob.
/// The reconcile is a no-op until the closure quiesces.
pub fn reconcile_store(
    dirs: &DataDirs,
    journal: &Journal,
    closure_name: &str,
    stage_dev_roots: &[PathBuf],
) -> Result<StoreReconcileOutcome, Error> {
    let closure = journal
        .closure_by_name(closure_name)?
        .ok_or_else(|| Error::ConfigInvalid {
            field: "closure",
            reason: format!("closure {closure_name:?} not found"),
        })?;
    let store = dirs.closure_store(&closure.name);
    let pkgs = store.join("pkgs");
    let mut out = StoreReconcileOutcome::default();
    if !pkgs.is_dir() {
        return Ok(out); // nothing has published into the store yet
    }

    let targets = journal.all_targets_in_closure(&closure.id)?;

    // Quiescence guard: a closure-store build publishes its payload
    // blob (pass 2) before the referencing manifest (pass 3), so a
    // freshly written blob is transiently unreferenced. Sweeping the
    // store while any member is mid-build would race that window --
    // delete the live blob and prune its shard dir out from under the
    // publisher, ENOENT-ing the in-flight write. Defer the whole
    // reconcile until the closure is quiescent (no `building` member,
    // hence no publish in flight; designer marks Building before it
    // submits). Mirrors reap_closure's "refuse while building".
    if targets.iter().any(|t| t.state == TargetState::Building) {
        return Ok(out);
    }

    let mut keep: std::collections::HashMap<String, (String, String)> =
        std::collections::HashMap::new();
    for t in &targets {
        let Some((name, version, release)) =
            overlay_contribution(journal, t, stage_dev_roots)?
        else {
            continue;
        };
        keep.insert(name, (version, release.to_string()));
    }

    let mut reaped_nvrs: std::collections::HashSet<(String, String, String)> =
        std::collections::HashSet::new();
    let mut referenced: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Ok(name_entries) = std::fs::read_dir(&pkgs) {
        for name_entry in name_entries.flatten() {
            if !name_entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let name = name_entry.file_name().to_string_lossy().into_owned();
            let kept = keep.get(&name);
            for meta in collect_pkg_meta_files(&name_entry.path()) {
                let Ok(bytes) = std::fs::read(&meta) else {
                    continue;
                };
                let Ok(manifest) = pkg_format::parse(&bytes) else {
                    continue;
                };
                let (v, r) = (
                    manifest.package.version.clone(),
                    manifest.package.release.to_string(),
                );
                let superseded = match kept {
                    None => true,
                    Some((kv, kr)) => !(v == *kv && r == *kr),
                };
                if superseded {
                    // pkg-meta lives at <subpkg>/<v>/<r>/<arch>/pkg-meta;
                    // drop its <arch> leaf and let prune tidy the rest.
                    if let Some(arch_dir) = meta.parent() {
                        out.bytes_freed += path_size(arch_dir);
                        if std::fs::remove_dir_all(arch_dir).is_ok() {
                            reaped_nvrs.insert((name.clone(), v, r));
                        }
                    }
                } else {
                    referenced.insert(manifest.payload.sha256.clone());
                }
            }
            prune_empty_tree(&name_entry.path());
        }
    }
    out.builds_reaped = reaped_nvrs.len();

    let data = store.join("data");
    for blob in collect_files(&data) {
        let Some(sha) = blob.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !referenced.contains(sha) {
            out.bytes_freed += path_size(&blob);
            if std::fs::remove_file(&blob).is_ok() {
                out.blobs_reaped += 1;
            }
        }
    }
    prune_empty_tree(&data);

    Ok(out)
}

/// True when `repo` (a stage-repo-shaped tree) holds a build of `name`
/// at `version`/`release`, by parsing manifests rather than guessing
/// the subpkg-nested path depth.
pub(crate) fn nvr_in_repo(repo: &Path, name: &str, version: &str, release: i64) -> bool {
    repo_nvrs(repo, name)
        .iter()
        .any(|(v, r)| v == version && i64::from(*r) == release)
}

/// True when `repo` holds a build of `name` at `version`/`release` **or newer**,
/// by the canonical N-V-R ordering (`pkg_resolve::cmp_nvr`). This is the "has
/// canonical caught up to (or past) this promoted member" test that gates
/// pin-drop and store-eviction of a promoted closure member.
///
/// `nvr_in_repo` (exact match) was the original gate, but it clings forever once
/// base advances the package PAST the promoted release: an ABI re-cascade bumps
/// e.g. `rust-sha2 0.10.9-4 -> 0.10.9-7`, the exact `-4` leaves canonical, the
/// gate goes false, and the closure re-pins/re-keeps its frozen `-4` -- shadowing
/// an ahead-of-it base with a stale ABI. `>=` defers the instant canonical
/// reflects the promotion; `<`/absent still keeps the bridge for a
/// promoted-but-not-yet-landed member (the transient-safety case).
pub(crate) fn repo_has_ge(repo: &Path, name: &str, version: &str, release: i64) -> bool {
    let Ok(release) = u64::try_from(release) else {
        return false;
    };
    repo_nvrs(repo, name).iter().any(|(v, r)| {
        pkg_resolve::cmp_nvr(v, (*r).into(), version, release) != std::cmp::Ordering::Less
    })
}

/// Every version-release `repo` holds a pkg-meta for under `name`.
///
/// A pkg-meta that fails to parse (e.g. an invalid-SPDX license shipped
/// verbatim by the build pipeline) would otherwise be silently skipped --
/// making a present artifact read as "absent" and stranding every
/// dependent on a WaitingOnTarget hold with no visible cause. Surface it.
fn repo_nvrs(repo: &Path, name: &str) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    for meta in collect_pkg_meta_files(&repo.join("pkgs").join(name)) {
        let Ok(bytes) = std::fs::read(&meta) else {
            continue;
        };
        match pkg_format::parse(&bytes) {
            Ok(m) => out.push((m.package.version, m.package.release)),
            Err(e) => eprintln!(
                "designer: WARNING skipping unparseable pkg-meta {} while resolving {name}: {e}",
                meta.display()
            ),
        }
    }
    out
}

fn collect_pkg_meta_files(root: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for f in collect_files(root) {
        if f.file_name().and_then(|s| s.to_str()) == Some("pkg-meta") {
            out.push(f);
        }
    }
    out
}

fn collect_files(root: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    for e in entries.flatten() {
        let p = e.path();
        match e.file_type() {
            Ok(t) if t.is_dir() => out.extend(collect_files(&p)),
            Ok(t) if t.is_file() => out.push(p),
            _ => {}
        }
    }
    out
}

fn prune_empty_tree(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            prune_empty_tree(&e.path());
        }
    }
    let _ = std::fs::remove_dir(root); // no-op unless now empty
}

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

/// Remove `path` when it lies under `root`, adding its size to `freed`
/// once it is gone. `Ok(false)` when there was nothing to remove.
fn remove_under(root: &Path, path: &str, freed: &mut u64) -> std::io::Result<bool> {
    if !is_under(root, path) {
        return Ok(false);
    }
    let p = Path::new(path);
    let meta = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let size = path_size(p);
    if meta.is_dir() {
        std::fs::remove_dir_all(p)?;
    } else {
        std::fs::remove_file(p)?;
    }
    *freed += size;
    Ok(true)
}

/// Whether `path` is lexically contained in `root`. Both are compared
/// as-is (no canonicalization): designer always stores these paths as
/// `root.join(...).display()`, so a prefix check is exact, and the
/// guard's purpose is to refuse a malformed path that points elsewhere
/// rather than to resolve symlinks. A `..` would climb back out past
/// the prefix, so a path carrying one is never under anything.
fn is_under(root: &Path, path: &str) -> bool {
    let p = Path::new(path);
    p != root
        && p.starts_with(root)
        && !p
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir))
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
    fn reap_that_cannot_remove_a_path_is_not_stamped_and_retries() {
        use std::os::unix::fs::PermissionsExt;
        let fx = fixture();
        seed_with_artifacts(&fx, "stage1", 100);
        terminal(&fx, "stage1");
        let cand = fx.dirs.candidates.join("stage1/01ATTEMPT");
        fs::set_permissions(&cand, fs::Permissions::from_mode(0o555)).unwrap();
        if fs::write(cand.join("probe"), b"").is_ok() {
            fs::set_permissions(&cand, fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }

        let err = reap_closure(&fx.dirs, &fx.journal, "stage1").unwrap_err();
        assert!(err.to_string().contains("not marked reaped"), "{err}");
        assert!(err.to_string().contains("01ATTEMPT"), "{err}");
        let c = fx.journal.closure_by_name("stage1").unwrap().unwrap();
        assert!(c.reaped_at.is_none());
        assert!(!fx.dirs.logs.join("stage1.log").exists(), "removable paths still go");

        fs::set_permissions(&cand, fs::Permissions::from_mode(0o755)).unwrap();
        let out = reap_closure(&fx.dirs, &fx.journal, "stage1").unwrap();
        assert!(!out.already_reaped);
        assert_eq!(out.candidate_dirs_removed, 1);
        assert_eq!(out.bytes_freed, 100);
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
        assert!(!is_under(root, "/data/designer/candidates/x/../../../../etc"));
        assert!(!is_under(root, "/data/designer/candidates/x/.."));
    }

    #[test]
    fn reap_leaves_a_dotdot_path_outside_the_data_root_alone() {
        let fx = fixture();
        seed_with_artifacts(&fx, "stage1", 10);
        terminal(&fx, "stage1");
        let victim = fx.dirs.candidates.parent().unwrap().join("victim");
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("keep"), b"x").unwrap();
        let cid = fx.journal.closure_by_name("stage1").unwrap().unwrap().id;
        let t = fx.journal.all_targets_in_closure(&cid).unwrap().remove(0);
        fx.journal
            .insert_attempt(&NewAttempt {
                target_id: t.id,
                parent_id: None,
                recipe_path: fx.dirs.candidates.join("stage1/../../victim").display().to_string(),
                mutation: "seed".into(),
                budget_class: None,
            })
            .unwrap();

        let out = reap_closure(&fx.dirs, &fx.journal, "stage1").unwrap();
        assert_eq!(out.candidate_dirs_removed, 1);
        assert!(victim.join("keep").exists());
    }

    fn sha64(prefix: &str) -> String {
        format!("{prefix:0<64}")
    }

    /// Write a parseable pkg-meta into a stage-repo-shaped `root` at
    /// `<name>/bin/<ver>/<rel>/x86_64/pkg-meta`, with `payload_sha` as
    /// the payload blob key.
    fn write_meta(root: &Path, name: &str, ver: &str, rel: u32, payload_sha: &str) {
        let dir = root
            .join("pkgs")
            .join(name)
            .join("bin")
            .join(ver)
            .join(rel.to_string())
            .join("x86_64");
        fs::create_dir_all(&dir).unwrap();
        let z = "0".repeat(64);
        let sig = "0".repeat(128);
        let body = format!(
            "[package]\nname = \"{name}\"\nsubpkg = \"bin\"\nversion = \"{ver}\"\nrelease = {rel}\narch = \"x86_64\"\n\n\
             [payload]\nalgorithm = \"tar.zst\"\nsha256 = \"{payload_sha}\"\nsize = 10\n\n\
             [deps.requires]\n[deps.provides]\n[deps.conflicts]\n\n\
             [multi-installable]\nenabled = false\n\n\
             [drops.sysusers]\n[drops.tmpfiles]\n[drops.preset]\n\n\
             [license]\nspdx = \"MIT\"\nfiles = []\n\n\
             [[files]]\ntype = \"directory\"\nmode = \"0755\"\npath = \"/usr/bin\"\n\n\
             [signature]\nalgorithm = \"ed25519\"\npublic_key = \"{z}\"\nvalue = \"{sig}\"\n"
        );
        fs::write(dir.join("pkg-meta"), body).unwrap();
    }

    fn write_blob(store: &Path, sha: &str) {
        let dir = store.join("data").join(&sha[0..2]).join(&sha[2..4]);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(sha), b"blob").unwrap();
    }

    /// Closure with one member whose candidate recipe.toml carries
    /// `(name, ver, rel)`. Returns the member's TargetId.
    fn seed_member(
        fx: &Fixture,
        closure: &str,
        name: &str,
        ver: &str,
        rel: u32,
    ) -> crate::id::TargetId {
        let cid = fx
            .journal
            .closure_by_name(closure)
            .unwrap()
            .map(|c| c.id)
            .unwrap_or_else(|| {
                fx.journal
                    .insert_closure(&NewClosure {
                        name: closure.to_string(),
                        spec_path: String::new(),
                    })
                    .unwrap()
            });
        let cand = fx.dirs.candidates.join(name).join("cand");
        fs::create_dir_all(&cand).unwrap();
        fs::write(
            cand.join("recipe.toml"),
            format!("[recipe]\nname = \"{name}\"\nversion = \"{ver}\"\nrelease = {rel}\n"),
        )
        .unwrap();
        fx.journal
            .insert_target(&NewTarget {
                closure_id: cid,
                name: name.to_string(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some(cand.display().to_string()),
            })
            .unwrap()
    }

    #[test]
    fn reconcile_drops_superseded_release_and_orphan_blob() {
        let fx = fixture();
        seed_member(&fx, "stage1", "m4", "1.4.19", 2);
        let store = fx.dirs.closure_store("stage1");
        let (old_sha, new_sha) = (sha64("aaaa"), sha64("bbbb"));
        // A redo bumped release 1 -> 2; the store still holds both.
        write_meta(&store, "m4", "1.4.19", 1, &old_sha);
        write_meta(&store, "m4", "1.4.19", 2, &new_sha);
        write_blob(&store, &old_sha);
        write_blob(&store, &new_sha);

        let out = reconcile_store(&fx.dirs, &fx.journal, "stage1", &[]).unwrap();
        assert_eq!(out.builds_reaped, 1, "the superseded -1 build");
        assert_eq!(out.blobs_reaped, 1, "its now-orphan blob");

        // -2 survives, -1 is gone, only the new blob remains.
        assert!(store
            .join("pkgs/m4/bin/1.4.19/2/x86_64/pkg-meta")
            .is_file());
        assert!(!store.join("pkgs/m4/bin/1.4.19/1").exists());
        assert!(store.join("data").join(&new_sha[0..2]).join(&new_sha[2..4]).join(&new_sha).is_file());
        assert!(!store.join("data").join(&old_sha[0..2]).join(&old_sha[2..4]).join(&old_sha).is_file());
    }

    #[test]
    fn reconcile_is_idempotent_on_a_clean_store() {
        let fx = fixture();
        seed_member(&fx, "stage1", "m4", "1.4.19", 2);
        let store = fx.dirs.closure_store("stage1");
        let sha = sha64("bbbb");
        write_meta(&store, "m4", "1.4.19", 2, &sha);
        write_blob(&store, &sha);

        let out = reconcile_store(&fx.dirs, &fx.journal, "stage1", &[]).unwrap();
        assert_eq!(out.builds_reaped, 0);
        assert_eq!(out.blobs_reaped, 0);
        assert!(store.join("pkgs/m4/bin/1.4.19/2/x86_64/pkg-meta").is_file());
    }

    #[test]
    fn reconcile_evicts_accepted_member_only_when_in_canonical() {
        let fx = fixture();
        let tid = seed_member(&fx, "stage1", "m4", "1.4.19", 2);
        fx.journal
            .advance_target_state(&tid, TargetState::Promoted)
            .unwrap();
        let store = fx.dirs.closure_store("stage1");
        let sha = sha64("bbbb");
        write_meta(&store, "m4", "1.4.19", 2, &sha);
        write_blob(&store, &sha);

        // Canonical does NOT have it yet: verify-before-delete keeps it.
        let empty_dev = fx._tmp.path().join("stage-dev");
        let out = reconcile_store(&fx.dirs, &fx.journal, "stage1", std::slice::from_ref(&empty_dev)).unwrap();
        assert_eq!(out.builds_reaped, 0, "kept until canonical proves it");
        assert!(store.join("pkgs/m4/bin/1.4.19/2/x86_64/pkg-meta").is_file());

        // Now canonical has m4 1.4.19-2 -> evict the store copy.
        write_meta(&empty_dev, "m4", "1.4.19", 2, &sha);
        let out = reconcile_store(&fx.dirs, &fx.journal, "stage1", std::slice::from_ref(&empty_dev)).unwrap();
        assert_eq!(out.builds_reaped, 1, "evicted once in canonical");
        assert!(!store.join("pkgs/m4").exists());
    }

    #[test]
    fn repo_has_ge_matches_equal_or_newer_only() {
        let fx = fixture();
        let repo = fx._tmp.path().join("repo");
        write_meta(&repo, "m4", "1.4.19", 5, &sha64("aaaa"));
        assert!(!repo_has_ge(&repo, "m4", "1.4.19", 6), "older release -> false");
        assert!(repo_has_ge(&repo, "m4", "1.4.19", 5), "equal N-V-R -> true");
        assert!(repo_has_ge(&repo, "m4", "1.4.19", 4), "newer release -> true");
        assert!(repo_has_ge(&repo, "m4", "1.4.18", 9), "newer version -> true");
        assert!(!repo_has_ge(&repo, "m4", "1.4.20", 1), "older version -> false");
        assert!(!repo_has_ge(&repo, "absent", "1.0", 1), "absent package -> false");
        assert!(!repo_has_ge(&repo, "m4", "1.4.18", -1), "negative release -> false");
    }

    #[test]
    fn reconcile_evicts_promoted_member_when_canonical_advanced_past_it() {
        // The ABI re-cascade case. A promoted member (m4 1.4.19-2) whose exact
        // release has left canonical because base rebuilt it to 1.4.19-3. The
        // frozen store copy must dissipate (canonical is ahead of it), not cling
        // and shadow base with a stale ABI. Exact-match kept it forever; the
        // `repo_has_ge` gate (3 >= 2) evicts it.
        let fx = fixture();
        let tid = seed_member(&fx, "stage1", "m4", "1.4.19", 2);
        fx.journal
            .advance_target_state(&tid, TargetState::Promoted)
            .unwrap();
        let store = fx.dirs.closure_store("stage1");
        let sha = sha64("bbbb");
        write_meta(&store, "m4", "1.4.19", 2, &sha);
        write_blob(&store, &sha);

        let dev = fx._tmp.path().join("stage-dev");
        write_meta(&dev, "m4", "1.4.19", 3, &sha64("cccc"));
        let out = reconcile_store(&fx.dirs, &fx.journal, "stage1", std::slice::from_ref(&dev)).unwrap();
        assert_eq!(out.builds_reaped, 1, "canonical ahead -> evict the frozen copy");
        assert_eq!(out.blobs_reaped, 1);
        assert!(!store.join("pkgs/m4").exists());
    }

    #[test]
    fn reconcile_evicts_promoted_member_found_in_a_consumed_stage_root() {
        // The multi-registry gate passes the whole stage-repo stack. A promoted
        // member absent from the first root (an empty Base) but present in the
        // second (Common) must still be recognised as landed and evicted -- the
        // common-closure case the single-Base-root gate missed entirely.
        let fx = fixture();
        let tid = seed_member(&fx, "stage1", "m4", "1.4.19", 2);
        fx.journal
            .advance_target_state(&tid, TargetState::Promoted)
            .unwrap();
        let store = fx.dirs.closure_store("stage1");
        let sha = sha64("bbbb");
        write_meta(&store, "m4", "1.4.19", 2, &sha);
        write_blob(&store, &sha);

        let base = fx._tmp.path().join("Base"); // empty
        let common = fx._tmp.path().join("Common");
        write_meta(&common, "m4", "1.4.19", 2, &sha64("cccc"));
        let roots = vec![base, common];
        let out = reconcile_store(&fx.dirs, &fx.journal, "stage1", &roots).unwrap();
        assert_eq!(out.builds_reaped, 1, "found in a consumed stage root -> evict");
        assert!(!store.join("pkgs/m4").exists());
    }

    #[test]
    fn a_member_whose_exact_nvr_is_already_current_defers_to_base() {
        // common-bumps' accountsservice 26.27.3-1 failed to build, while the
        // same 26.27.3-1 shipped from an operator closure. The blocked member
        // kept pinning it, and gdm waited on a store copy nothing would publish.
        let fx = fixture();
        let tid = seed_member(&fx, "common-bumps", "accountsservice", "26.27.3", 1);
        let t = fx.journal.get_target(&tid).unwrap().unwrap();
        let common = fx._tmp.path().join("Common");
        write_meta(&common, "accountsservice", "23.13.9", 2, &sha64("aaaa"));
        write_meta(&common, "accountsservice", "26.27.3", 1, &sha64("bbbb"));
        let current = |v: &str, r: u32| {
            fs::create_dir_all(common.join("metadata")).unwrap();
            fs::write(
                common.join("metadata/targets.json"),
                format!(
                    "{{\"signed\":{{\"targets\":{{\"pkgs/accountsservice/bin/{v}/{r}/x86_64/pkg-meta\":{{}}}}}}}}"
                ),
            )
            .unwrap();
        };
        let roots = std::slice::from_ref(&common);

        // On disk but not current (the pointer still names the old build):
        // the member is still the only way to reach 26.27.3-1.
        current("23.13.9", 2);
        assert_eq!(
            overlay_contribution(&fx.journal, &t, roots).unwrap(),
            Some(("accountsservice".into(), "26.27.3".into(), 1))
        );

        current("26.27.3", 1);
        assert_eq!(overlay_contribution(&fx.journal, &t, roots).unwrap(), None);
    }

    #[test]
    fn reconcile_evicts_abandoned_member() {
        let fx = fixture();
        let tid = seed_member(&fx, "stage1", "m4", "1.4.19", 1);
        let store = fx.dirs.closure_store("stage1");
        let sha = sha64("dddd");
        write_meta(&store, "m4", "1.4.19", 1, &sha);
        write_blob(&store, &sha);

        // While live, the build is kept.
        let out = reconcile_store(&fx.dirs, &fx.journal, "stage1", &[]).unwrap();
        assert_eq!(out.builds_reaped, 0);

        fx.journal
            .advance_target_state(&tid, TargetState::Abandoned)
            .unwrap();
        let out = reconcile_store(&fx.dirs, &fx.journal, "stage1", &[]).unwrap();
        assert_eq!(out.builds_reaped, 1, "abandoned member evicted");
        assert_eq!(out.blobs_reaped, 1);
        assert!(!store.join("pkgs/m4").exists());
    }

    #[test]
    fn reconcile_defers_while_a_member_is_building() {
        let fx = fixture();
        // A redo left a superseded -1 release reconcile would normally reap.
        seed_member(&fx, "stage1", "m4", "1.4.19", 2);
        let store = fx.dirs.closure_store("stage1");
        let (old_sha, new_sha) = (sha64("aaaa"), sha64("bbbb"));
        write_meta(&store, "m4", "1.4.19", 1, &old_sha);
        write_meta(&store, "m4", "1.4.19", 2, &new_sha);
        write_blob(&store, &old_sha);
        write_blob(&store, &new_sha);

        // A sibling is mid-build: its publish may have written a blob
        // whose manifest hasn't landed. Reconcile must defer wholesale.
        let sibling = seed_member(&fx, "stage1", "bison", "3.8.2", 1);
        fx.journal
            .advance_target_state(&sibling, TargetState::Building)
            .unwrap();

        let out = reconcile_store(&fx.dirs, &fx.journal, "stage1", &[]).unwrap();
        assert_eq!(out, StoreReconcileOutcome::default(), "deferred while building");
        assert!(store.join("pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta").is_file());
        assert!(store
            .join("data")
            .join(&old_sha[0..2])
            .join(&old_sha[2..4])
            .join(&old_sha)
            .is_file());

        // Once the sibling leaves building, the deferred reap proceeds.
        fx.journal
            .advance_target_state(&sibling, TargetState::Proposed)
            .unwrap();
        let out = reconcile_store(&fx.dirs, &fx.journal, "stage1", &[]).unwrap();
        assert_eq!(out.builds_reaped, 1, "reaps once quiescent");
        assert_eq!(out.blobs_reaped, 1);
        assert!(!store.join("pkgs/m4/bin/1.4.19/1").exists());
    }

    #[test]
    fn reconcile_absent_store_is_noop() {
        let fx = fixture();
        seed_member(&fx, "stage1", "m4", "1.4.19", 1);
        let out = reconcile_store(&fx.dirs, &fx.journal, "stage1", &[]).unwrap();
        assert_eq!(out, StoreReconcileOutcome::default());
    }

    #[test]
    fn terminal_reap_removes_the_store() {
        let fx = fixture();
        seed_with_artifacts(&fx, "stage1", 10);
        let store = fx.dirs.closure_store("stage1");
        write_meta(&store, "m4", "1.4.19", 1, &sha64("cccc"));
        write_blob(&store, &sha64("cccc"));
        assert!(store.exists());
        terminal(&fx, "stage1");

        reap_closure(&fx.dirs, &fx.journal, "stage1").unwrap();
        assert!(!store.exists(), "terminal reap drops the closure store");
    }

    /// An image is a snapshot of the store, and an `images/` left behind
    /// would also keep `closures/<name>` alive after the store went.
    #[test]
    fn terminal_reap_removes_the_closure_images_too() {
        let fx = fixture();
        seed_with_artifacts(&fx, "stage1", 10);
        let build = fx.dirs.closure_images("stage1").join("live-usb/builds/01JOB");
        std::fs::create_dir_all(&build).unwrap();
        std::fs::write(build.join("live-usb.img"), b"img").unwrap();
        terminal(&fx, "stage1");

        reap_closure(&fx.dirs, &fx.journal, "stage1").unwrap();
        assert!(!fx.dirs.closure_images("stage1").exists());
        assert!(!fx.dirs.closures.join("stage1").exists());
    }
}
