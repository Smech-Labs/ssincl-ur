//! Builder garbage collection for `<state_dir>/work/` and
//! `<state_dir>/logs/`.
//!
//! Per-job build trees (`work/<job-id>/{build-1,build-2,sysroot}`)
//! are the disk hog -- each carries a ~250 MB buildroot plus the
//! unpacked source and build output. Left uncollected they fill the
//! filesystem and surface as spurious `No space left` novel failures.
//!
//! Reclamation policy lives in [`GcConfig`]. The decision core
//! ([`plan_sweep`]) is pure over a job snapshot plus the on-disk
//! entries, so every retention edge is unit-testable without a
//! daemon or a real build. [`apply_plan`] performs the deletions.
//!
//! Reap rules per `work/<job-id>/`:
//!   - Pending / Running: never (the job may still be writing).
//!   - Succeeded / Skipped: always (pure derived output; artefacts
//!     already published).
//!   - Cancelled: once older than `work_retention_days`.
//!   - Failed: once it falls outside the most-recent
//!     `max_kept_failures` OR is older than `work_retention_days`,
//!     whichever trips first.
//!   - No matching job row (orphan): once older than
//!     `work_retention_days`.
//!
//! Per-job logs reap on their own `log_retention_days` clock so a
//! succeeded job's log survives its eagerly-reaped work dir.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use autobuilder_api::{Job, JobState};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::Error;
use crate::config::GcConfig;
use crate::state::{JobFilter, StateStore};

/// The slice of a [`Job`] the planner reasons over.
#[derive(Debug, Clone)]
pub struct JobMeta {
    pub id: String,
    pub state: JobState,
    pub finished_at: Option<OffsetDateTime>,
}

impl JobMeta {
    pub fn from_job(job: &Job) -> JobMeta {
        let finished_at = job
            .finished_at
            .as_deref()
            .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok());
        JobMeta {
            id: job.id.as_str().to_string(),
            state: job.state,
            finished_at,
        }
    }
}

/// What a sweep would delete. Paths are absolute under the state dir.
#[derive(Debug, Default, Clone, Eq, PartialEq)]
pub struct GcPlan {
    pub work_dirs: Vec<PathBuf>,
    pub logs: Vec<PathBuf>,
}

impl GcPlan {
    pub fn is_empty(&self) -> bool {
        self.work_dirs.is_empty() && self.logs.is_empty()
    }
}

/// Outcome of applying a plan: paths removed and bytes reclaimed.
#[derive(Debug, Default, Clone, Eq, PartialEq)]
pub struct GcReport {
    pub work_dirs_removed: usize,
    pub logs_removed: usize,
    pub bytes_reclaimed: u64,
}

/// Build the deletion plan for one sweep.
///
/// `jobs` is the full job snapshot; `now` is injected so tests pin the
/// clock. Errors only on a failed `read_dir` of an existing directory;
/// a missing `work_root` / `logs_dir` yields an empty contribution.
pub fn plan_sweep(
    work_root: &Path,
    logs_dir: &Path,
    jobs: &[JobMeta],
    cfg: &GcConfig,
    now: OffsetDateTime,
) -> std::io::Result<GcPlan> {
    let by_id: HashMap<&str, &JobMeta> = jobs.iter().map(|j| (j.id.as_str(), j)).collect();
    let kept_failures = most_recent_failures(jobs, cfg.max_kept_failures);

    let mut plan = GcPlan::default();

    if work_root.is_dir() {
        for entry in std::fs::read_dir(work_root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let path = entry.path();
            let id = entry.file_name().to_string_lossy().into_owned();
            let reference = reference_time(by_id.get(id.as_str()).and_then(|m| m.finished_at), &path);
            if reap_work_dir(
                by_id.get(id.as_str()).copied(),
                kept_failures.contains(id.as_str()),
                age_days(reference, now),
                cfg,
            ) {
                plan.work_dirs.push(path);
            }
        }
    }

    if logs_dir.is_dir() {
        for entry in std::fs::read_dir(logs_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("log") {
                continue;
            }
            let id = path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let meta = by_id.get(id.as_str()).copied();
            let reference = reference_time(meta.and_then(|m| m.finished_at), &path);
            if reap_log(meta.map(|m| m.state), age_days(reference, now), cfg) {
                plan.logs.push(path);
            }
        }
    }

    Ok(plan)
}

/// Reap decision for one `work/<job-id>/` dir. Pure; the I/O-derived
/// inputs (`in_recent_failures`, `age`) are computed by the caller.
fn reap_work_dir(
    meta: Option<&JobMeta>,
    in_recent_failures: bool,
    age_days: i64,
    cfg: &GcConfig,
) -> bool {
    let too_old = age_days > cfg.work_retention_days as i64;
    match meta.map(|m| m.state) {
        Some(JobState::Pending) | Some(JobState::Running) | Some(JobState::Interrupted) => false,
        Some(JobState::Succeeded) | Some(JobState::Skipped) => true,
        Some(JobState::Cancelled) => too_old,
        Some(JobState::Failed) => too_old || !in_recent_failures,
        None => too_old,
    }
}

/// Reap decision for one `logs/<job-id>.log`. A still-live job's log
/// is never reaped; everything else goes on the `log_retention_days`
/// clock.
fn reap_log(state: Option<JobState>, age_days: i64, cfg: &GcConfig) -> bool {
    match state {
        Some(JobState::Pending) | Some(JobState::Running) | Some(JobState::Interrupted) => false,
        _ => age_days > cfg.log_retention_days as i64,
    }
}

/// The set of failed-job ids to keep by recency: the `keep`
/// most-recently-finished failures. Failures with no `finished_at`
/// sort oldest (least likely to be kept).
fn most_recent_failures(jobs: &[JobMeta], keep: usize) -> HashSet<&str> {
    let mut failed: Vec<&JobMeta> = jobs
        .iter()
        .filter(|j| j.state == JobState::Failed)
        .collect();
    failed.sort_by(|a, b| b.finished_at.cmp(&a.finished_at));
    failed
        .into_iter()
        .take(keep)
        .map(|j| j.id.as_str())
        .collect()
}

/// Plan one sweep from a live state store, without applying it. Shared
/// by the daemon's background sweep, the `dispatch gc` CLI, and its
/// `--dry-run`. Reads the full job snapshot once.
pub fn build_sweep_plan(
    store: &dyn StateStore,
    state_dir: &Path,
    cfg: &GcConfig,
    now: OffsetDateTime,
) -> Result<GcPlan, Error> {
    let jobs = store.list_jobs(&JobFilter::default())?;
    let metas: Vec<JobMeta> = jobs.iter().map(JobMeta::from_job).collect();
    plan_sweep(&state_dir.join("work"), &state_dir.join("logs"), &metas, cfg, now).map_err(|e| {
        Error::State {
            message: format!("gc: read state dir {}: {e}", state_dir.display()),
        }
    })
}

/// Plan and apply one sweep. Per-path removal errors are logged, not
/// fatal; the reclaimable remainder is still freed.
pub fn run_sweep(
    store: &dyn StateStore,
    state_dir: &Path,
    cfg: &GcConfig,
    now: OffsetDateTime,
) -> Result<GcReport, Error> {
    let plan = build_sweep_plan(store, state_dir, cfg, now)?;
    let (report, errors) = apply_plan(&plan);
    for (path, e) in &errors {
        eprintln!("gc: failed to remove {}: {e}", path.display());
    }
    Ok(report)
}

/// Eagerly reap a single succeeded job's work dir. Idempotent: a
/// missing dir is `Ok(0)`. Returns bytes reclaimed.
pub fn reap_work_dir_now(work_root: &Path, job_id: &str) -> std::io::Result<u64> {
    let path = work_root.join(job_id);
    if !path.exists() {
        return Ok(0);
    }
    let bytes = dir_size(&path);
    force_remove_dir_all(&path)?;
    Ok(bytes)
}

/// Remove a tree even when build installs left read-only directories
/// behind (pm-utils ships `module.d` et al. at mode 0555). The plain
/// [`std::fs::remove_dir_all`] cannot unlink children of a directory
/// that lacks the owner write bit, so a fast attempt is followed, on
/// `PermissionDenied`, by a walk that restores `u+wx` on every
/// directory before retrying.
fn force_remove_dir_all(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(path) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            restore_dir_writability(path)?;
            std::fs::remove_dir_all(path)
        }
        other => other,
    }
}

/// Add owner read/write/execute to every directory in the tree so its
/// entries can be unlinked. Files are left untouched -- unlinking a
/// file needs write on its parent, not on the file itself.
fn restore_dir_writability(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let md = std::fs::symlink_metadata(&dir)?;
        if !md.is_dir() {
            continue;
        }
        let mut perms = md.permissions();
        perms.set_mode(perms.mode() | 0o700);
        std::fs::set_permissions(&dir, perms)?;
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    Ok(())
}

/// Execute a plan. Failures on individual paths are collected into
/// `errors` rather than aborting -- a sweep should reclaim what it
/// can even if one entry is wedged (e.g. a vanished dir mid-sweep).
pub fn apply_plan(plan: &GcPlan) -> (GcReport, Vec<(PathBuf, std::io::Error)>) {
    let mut report = GcReport::default();
    let mut errors = Vec::new();

    for dir in &plan.work_dirs {
        let bytes = dir_size(dir);
        match force_remove_dir_all(dir) {
            Ok(()) => {
                report.work_dirs_removed += 1;
                report.bytes_reclaimed += bytes;
            }
            Err(e) => errors.push((dir.clone(), e)),
        }
    }
    for log in &plan.logs {
        let bytes = std::fs::metadata(log).map(|m| m.len()).unwrap_or(0);
        match std::fs::remove_file(log) {
            Ok(()) => {
                report.logs_removed += 1;
                report.bytes_reclaimed += bytes;
            }
            Err(e) => errors.push((log.clone(), e)),
        }
    }

    (report, errors)
}

/// Estimate bytes a plan would reclaim, without deleting. Used by the
/// `--dry-run` path.
pub fn estimate_bytes(plan: &GcPlan) -> u64 {
    let work: u64 = plan.work_dirs.iter().map(|d| dir_size(d)).sum();
    let logs: u64 = plan
        .logs
        .iter()
        .map(|l| std::fs::metadata(l).map(|m| m.len()).unwrap_or(0))
        .sum();
    work + logs
}

/// Whole-tree apparent size in bytes. Best-effort: unreadable entries
/// contribute zero rather than aborting the walk.
fn dir_size(path: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                stack.push(entry.path());
            } else if let Ok(md) = entry.metadata() {
                total += md.len();
            }
        }
    }
    total
}

/// A job's `finished_at` if known, else the path's mtime, else `now`
/// (unknown age reads as fresh -> kept, the safe default).
fn reference_time(finished_at: Option<OffsetDateTime>, path: &Path) -> OffsetDateTime {
    finished_at.or_else(|| mtime(path)).unwrap_or_else(OffsetDateTime::now_utc)
}

fn mtime(path: &Path) -> Option<OffsetDateTime> {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .map(OffsetDateTime::from)
}

fn age_days(reference: OffsetDateTime, now: OffsetDateTime) -> i64 {
    (now - reference).whole_days()
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    fn meta(id: &str, state: JobState, finished_days_ago: Option<i64>, now: OffsetDateTime) -> JobMeta {
        JobMeta {
            id: id.to_string(),
            state,
            finished_at: finished_days_ago.map(|d| now - Duration::days(d)),
        }
    }

    fn cfg() -> GcConfig {
        GcConfig {
            enabled: true,
            work_retention_days: 7,
            max_kept_failures: 2,
            log_retention_days: 5,
            sweep_interval_secs: 3600,
        }
    }

    #[test]
    fn running_and_pending_are_never_reaped() {
        let c = cfg();
        assert!(!reap_work_dir(
            Some(&JobMeta { id: "j".into(), state: JobState::Running, finished_at: None }),
            false,
            999,
            &c
        ));
        assert!(!reap_work_dir(
            Some(&JobMeta { id: "j".into(), state: JobState::Pending, finished_at: None }),
            false,
            999,
            &c
        ));
    }

    #[test]
    fn succeeded_reaped_regardless_of_age() {
        let c = cfg();
        let m = JobMeta { id: "j".into(), state: JobState::Succeeded, finished_at: None };
        assert!(reap_work_dir(Some(&m), false, 0, &c));
    }

    #[test]
    fn cancelled_reaped_only_past_retention() {
        let c = cfg();
        let m = JobMeta { id: "j".into(), state: JobState::Cancelled, finished_at: None };
        assert!(!reap_work_dir(Some(&m), false, 7, &c));
        assert!(reap_work_dir(Some(&m), false, 8, &c));
    }

    #[test]
    fn failed_kept_only_when_recent_and_fresh() {
        let c = cfg();
        let m = JobMeta { id: "j".into(), state: JobState::Failed, finished_at: None };
        // recent + fresh -> kept
        assert!(!reap_work_dir(Some(&m), true, 3, &c));
        // recent but stale -> reaped (age bound trips first)
        assert!(reap_work_dir(Some(&m), true, 8, &c));
        // fresh but beyond count -> reaped (count bound trips first)
        assert!(reap_work_dir(Some(&m), false, 3, &c));
    }

    #[test]
    fn orphan_reaped_past_retention() {
        let c = cfg();
        assert!(!reap_work_dir(None, false, 7, &c));
        assert!(reap_work_dir(None, false, 8, &c));
    }

    #[test]
    fn most_recent_failures_keeps_n_newest() {
        let now = OffsetDateTime::now_utc();
        let jobs = vec![
            meta("old", JobState::Failed, Some(10), now),
            meta("mid", JobState::Failed, Some(5), now),
            meta("new", JobState::Failed, Some(1), now),
            meta("ok", JobState::Succeeded, Some(1), now),
        ];
        let keep = most_recent_failures(&jobs, 2);
        assert!(keep.contains("new"));
        assert!(keep.contains("mid"));
        assert!(!keep.contains("old"));
        assert!(!keep.contains("ok"));
    }

    #[test]
    fn log_reap_respects_live_job_and_own_clock() {
        let c = cfg();
        assert!(!reap_log(Some(JobState::Running), 999, &c));
        assert!(!reap_log(Some(JobState::Succeeded), 5, &c));
        assert!(reap_log(Some(JobState::Succeeded), 6, &c));
        assert!(reap_log(None, 6, &c)); // orphan log
    }

    #[test]
    fn plan_sweep_classifies_dirs_and_logs() {
        let now = OffsetDateTime::now_utc();
        let tmp = std::env::temp_dir().join(format!("gc-test-{}", ulid::Ulid::new()));
        let work = tmp.join("work");
        let logs = tmp.join("logs");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&logs).unwrap();

        for id in ["succ", "fail-recent", "fail-old", "running", "orphan"] {
            std::fs::create_dir_all(work.join(id)).unwrap();
            std::fs::write(logs.join(format!("{id}.log")), b"x").unwrap();
        }

        let jobs = vec![
            meta("succ", JobState::Succeeded, Some(0), now),
            meta("fail-recent", JobState::Failed, Some(1), now),
            meta("fail-old", JobState::Failed, Some(30), now),
            meta("running", JobState::Running, None, now),
        ];

        let plan = plan_sweep(&work, &logs, &jobs, &cfg(), now).unwrap();

        let reaped: HashSet<String> = plan
            .work_dirs
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(reaped.contains("succ"));
        assert!(reaped.contains("fail-old"));
        assert!(!reaped.contains("fail-recent"));
        assert!(!reaped.contains("running"));
        // orphan dir was just created (mtime now) -> not past retention
        assert!(!reaped.contains("orphan"));

        // logs: succ (0d) kept, but fail-old (30d) reaped; running kept.
        let log_reaped: HashSet<String> = plan
            .logs
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(log_reaped.contains("fail-old.log"));
        assert!(!log_reaped.contains("running.log"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn apply_plan_removes_and_counts() {
        let tmp = std::env::temp_dir().join(format!("gc-apply-{}", ulid::Ulid::new()));
        let d = tmp.join("work").join("j1");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("f"), vec![0u8; 1024]).unwrap();
        let log = tmp.join("logs").join("j1.log");
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        std::fs::write(&log, vec![0u8; 16]).unwrap();

        let plan = GcPlan { work_dirs: vec![d.clone()], logs: vec![log.clone()] };
        let (report, errors) = apply_plan(&plan);
        assert!(errors.is_empty());
        assert_eq!(report.work_dirs_removed, 1);
        assert_eq!(report.logs_removed, 1);
        assert_eq!(report.bytes_reclaimed, 1024 + 16);
        assert!(!d.exists());
        assert!(!log.exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn apply_plan_removes_read_only_dirs() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = std::env::temp_dir().join(format!("gc-ro-{}", ulid::Ulid::new()));
        let job = tmp.join("work").join("j1");
        let ro = job.join("sysroot").join("pm-utils").join("module.d");
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::write(ro.join("f"), vec![0u8; 512]).unwrap();
        // Strip the write bit, deepest dir first, as a build install would.
        for d in [&ro, ro.parent().unwrap(), ro.parent().unwrap().parent().unwrap()] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o555)).unwrap();
        }

        let plan = GcPlan { work_dirs: vec![job.clone()], logs: vec![] };
        let (report, errors) = apply_plan(&plan);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert_eq!(report.work_dirs_removed, 1);
        assert!(!job.exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn reap_work_dir_now_is_idempotent() {
        let tmp = std::env::temp_dir().join(format!("gc-eager-{}", ulid::Ulid::new()));
        let work = tmp.join("work");
        std::fs::create_dir_all(work.join("j1")).unwrap();
        std::fs::write(work.join("j1").join("f"), vec![0u8; 2048]).unwrap();

        assert_eq!(reap_work_dir_now(&work, "j1").unwrap(), 2048);
        assert!(!work.join("j1").exists());
        // second call: gone already, Ok(0)
        assert_eq!(reap_work_dir_now(&work, "j1").unwrap(), 0);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
