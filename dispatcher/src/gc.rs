//! Builder garbage collection for `<cache_dir>/work/` and `<state_dir>/logs/`:
//! a pure planner ([`plan_sweep`], [`plan_disk_pressure`]) plus [`apply_plan`].
//! Policy: docs/components/dispatcher.md "Builder garbage collection".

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
    /// The job belongs to a scratch-class run (see the executor's eager-reap
    /// exemption); its Succeeded tree is kept for `work_retention_days`.
    pub scratch: bool,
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
            scratch: false,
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

/// Human-readable byte count in binary units, one decimal place. KiB
/// is the floor unit, so sub-KiB values still read as `0.0 KiB`.
pub fn fmt_bytes(n: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let f = n as f64;
    if f >= TIB {
        format!("{:.1} TiB", f / TIB)
    } else if f >= GIB {
        format!("{:.1} GiB", f / GIB)
    } else if f >= MIB {
        format!("{:.1} MiB", f / MIB)
    } else {
        format!("{:.1} KiB", f / KIB)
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
    let mut kept = most_recent(jobs, |j| j.state == JobState::Failed, cfg.max_kept_failures);
    kept.extend(most_recent(
        jobs,
        |j| j.state == JobState::Succeeded && j.scratch,
        cfg.max_kept_scratch,
    ));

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
                kept.contains(id.as_str()),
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
            // `<job>.repro/` holds the files a reproducibility failure
            // diverged on (crate::repro_keep) and goes with the job's log.
            if !matches!(path.extension().and_then(|e| e.to_str()), Some("log" | "repro")) {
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
/// inputs (`in_recent`, `age`) are computed by the caller. `in_recent` is
/// membership in the count-bounded keep set of the dir's own class: recent
/// failures, or recent scratch successes.
fn reap_work_dir(
    meta: Option<&JobMeta>,
    in_recent: bool,
    age_days: i64,
    cfg: &GcConfig,
) -> bool {
    let too_old = age_days > cfg.work_retention_days as i64;
    let state = meta.map(|m| m.state);
    if is_live(state) {
        return false;
    }
    match state {
        Some(JobState::Succeeded) => !meta.is_some_and(|m| m.scratch) || too_old || !in_recent,
        Some(JobState::Skipped) => true,
        Some(JobState::Cancelled) => too_old,
        Some(JobState::Failed) => too_old || !in_recent,
        _ => too_old, // orphan (None); live states handled above
    }
}

/// A work dir whose job may still be writing to it -- never reapable,
/// not by the time+count policy nor under disk pressure.
fn is_live(state: Option<JobState>) -> bool {
    matches!(
        state,
        Some(JobState::Pending) | Some(JobState::Running) | Some(JobState::Interrupted)
    )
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

/// The ids of the `keep` most-recently-finished jobs matching `class`.
/// Jobs with no `finished_at` sort oldest (least likely to be kept).
fn most_recent(jobs: &[JobMeta], class: impl Fn(&JobMeta) -> bool, keep: usize) -> HashSet<&str> {
    let mut matching: Vec<&JobMeta> = jobs.iter().filter(|j| class(j)).collect();
    matching.sort_by_key(|j| std::cmp::Reverse(&j.finished_at));
    matching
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
    work_root: &Path,
    cfg: &GcConfig,
    now: OffsetDateTime,
) -> Result<GcPlan, Error> {
    let jobs = store.list_jobs(&JobFilter::default())?;
    let scratch_runs: HashSet<String> = store
        .list_all_runs()?
        .iter()
        .filter(|r| crate::executor::is_scratch_class(r))
        .map(|r| r.id.as_str().to_string())
        .collect();
    let metas: Vec<JobMeta> = jobs
        .iter()
        .map(|j| JobMeta {
            scratch: scratch_runs.contains(j.run_id.as_str()),
            ..JobMeta::from_job(j)
        })
        .collect();
    let mut plan = plan_sweep(work_root, &state_dir.join("logs"), &metas, cfg, now).map_err(|e| {
        Error::State {
            message: format!("gc: read state dir {}: {e}", state_dir.display()),
        }
    })?;
    if cfg.min_free_bytes > 0 {
        if let Some(free) = free_bytes(work_root) {
            plan_disk_pressure(work_root, &metas, cfg, free, &mut plan).map_err(|e| {
                Error::State {
                    message: format!("gc: disk-pressure scan {}: {e}", work_root.display()),
                }
            })?;
        }
    }
    Ok(plan)
}

/// A work dir reapable under disk pressure: pre-sized, time-stamped,
/// and tiered by disposability so [`select_under_pressure`] can stay a
/// pure core.
#[derive(Debug, Clone)]
struct PressureCandidate {
    path: PathBuf,
    size: u64,
    reference: OffsetDateTime,
    /// Reap order under pressure; lower goes first. See
    /// [`pressure_priority`].
    priority: u8,
}

/// Disk-pressure reap priority for a non-live work dir: lower is reaped
/// first. A `Cancelled` build was explicitly discarded by an operator,
/// so it is the most disposable; an orphan (no job row) is next; a
/// `Failed` job is last, kept for post-mortem as long as the floor
/// allows. (`Skipped` and non-scratch `Succeeded` never reach here -- the
/// normal policy already reaps them; a kept scratch `Succeeded` tree ranks
/// with orphans.)
fn pressure_priority(state: Option<JobState>) -> u8 {
    match state {
        Some(JobState::Cancelled) => 0,
        Some(JobState::Failed) => 2,
        _ => 1, // orphan (None) and any other non-live state
    }
}

/// Escalate `plan` under disk pressure. When `free_bytes` (already the
/// fs reading for `work_root`) plus what the normal plan reclaims is
/// still below `cfg.min_free_bytes`, reap additional non-live work
/// dirs the time+count policy kept, oldest first, until projected free
/// space clears the floor. `free_bytes` is injected so the core is
/// testable without a low-disk filesystem.
fn plan_disk_pressure(
    work_root: &Path,
    metas: &[JobMeta],
    cfg: &GcConfig,
    free_bytes: u64,
    plan: &mut GcPlan,
) -> std::io::Result<()> {
    if cfg.min_free_bytes == 0 {
        return Ok(());
    }
    let credited = free_bytes.saturating_add(estimate_bytes(plan));
    if credited >= cfg.min_free_bytes {
        return Ok(());
    }
    let by_id: HashMap<&str, &JobMeta> = metas.iter().map(|j| (j.id.as_str(), j)).collect();
    let already: HashSet<&Path> = plan.work_dirs.iter().map(|p| p.as_path()).collect();
    let candidates = gather_pressure_candidates(work_root, &by_id, &already)?;
    let extra = select_under_pressure(candidates, credited, cfg.min_free_bytes);
    plan.work_dirs.extend(extra);
    Ok(())
}

/// Enumerate non-live work dirs not already in the plan, sizing each.
/// Only called under pressure (the walk is expensive), and the
/// candidate set is bounded by the time+count policy's keep set.
fn gather_pressure_candidates(
    work_root: &Path,
    by_id: &HashMap<&str, &JobMeta>,
    already: &HashSet<&Path>,
) -> std::io::Result<Vec<PressureCandidate>> {
    let mut out = Vec::new();
    if !work_root.is_dir() {
        return Ok(out);
    }
    for entry in std::fs::read_dir(work_root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let path = entry.path();
        if already.contains(path.as_path()) {
            continue;
        }
        let id = entry.file_name().to_string_lossy().into_owned();
        let meta = by_id.get(id.as_str()).copied();
        if is_live(meta.map(|m| m.state)) {
            continue;
        }
        let reference = reference_time(meta.and_then(|m| m.finished_at), &path);
        let size = dir_size(&path);
        let priority = pressure_priority(meta.map(|m| m.state));
        out.push(PressureCandidate { path, size, reference, priority });
    }
    Ok(out)
}

/// Pure core: pick candidates whose combined size lifts `free_bytes` to
/// `min_free_bytes`. Most-disposable first (by [`pressure_priority`]),
/// oldest-first within a tier -- so a freshly-cancelled build is
/// reclaimed ahead of an older kept failure. Returns the prefix of
/// paths to reap (possibly all of them, if even that won't reach the
/// floor -- freeing what we can still beats ENOSPC).
fn select_under_pressure(
    mut candidates: Vec<PressureCandidate>,
    free_bytes: u64,
    min_free_bytes: u64,
) -> Vec<PathBuf> {
    if min_free_bytes == 0 || free_bytes >= min_free_bytes {
        return Vec::new();
    }
    candidates.sort_by(|a, b| a.priority.cmp(&b.priority).then(a.reference.cmp(&b.reference)));
    let mut projected = free_bytes;
    let mut selected = Vec::new();
    for c in candidates {
        if projected >= min_free_bytes {
            break;
        }
        projected = projected.saturating_add(c.size);
        selected.push(c.path);
    }
    selected
}

/// Free bytes available to the dispatcher user on the filesystem
/// holding `path` (`f_bavail`, excluding the root reserve -- the
/// number a build running as that user can actually consume). `None`
/// on a stat failure, in which case pressure escalation no-ops and the
/// time+count policy still applies.
pub(crate) fn free_bytes(path: &Path) -> Option<u64> {
    let stat = rustix::fs::statvfs(path).ok()?;
    Some(stat.f_bavail.saturating_mul(stat.f_frsize))
}

/// Plan and apply one sweep. Per-path removal errors are logged, not
/// fatal; the reclaimable remainder is still freed.
pub fn run_sweep(
    store: &dyn StateStore,
    state_dir: &Path,
    work_root: &Path,
    cfg: &GcConfig,
    now: OffsetDateTime,
) -> Result<GcReport, Error> {
    let plan = build_sweep_plan(store, state_dir, work_root, cfg, now)?;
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
        let is_dir = log.is_dir();
        let bytes = if is_dir { dir_size(log) } else { std::fs::metadata(log).map(|m| m.len()).unwrap_or(0) };
        let removed = if is_dir { force_remove_dir_all(log) } else { std::fs::remove_file(log) };
        match removed {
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
        .map(|l| if l.is_dir() { dir_size(l) } else { std::fs::metadata(l).map(|m| m.len()).unwrap_or(0) })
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
            scratch: false,
        }
    }

    fn cfg() -> GcConfig {
        GcConfig {
            enabled: true,
            work_retention_days: 7,
            max_kept_failures: 2,
            max_kept_scratch: 2,
            log_retention_days: 5,
            sweep_interval_secs: 3600,
            min_free_bytes: 50 * 1024 * 1024 * 1024,
            pressure_check_interval_secs: 60,
        }
    }

    #[test]
    fn fmt_bytes_uses_kib_floor_and_one_decimal() {
        assert_eq!(fmt_bytes(0), "0.0 KiB");
        assert_eq!(fmt_bytes(512), "0.5 KiB");
        assert_eq!(fmt_bytes(1024), "1.0 KiB");
        assert_eq!(fmt_bytes(21044225), "20.1 MiB");
        assert_eq!(fmt_bytes(1073741824), "1.0 GiB");
        assert_eq!(fmt_bytes(33919221451), "31.6 GiB");
        assert_eq!(fmt_bytes(5497558138880), "5.0 TiB");
    }

    #[test]
    fn running_and_pending_are_never_reaped() {
        let c = cfg();
        assert!(!reap_work_dir(
            Some(&JobMeta { id: "j".into(), state: JobState::Running, finished_at: None, scratch: false }),
            false,
            999,
            &c
        ));
        assert!(!reap_work_dir(
            Some(&JobMeta { id: "j".into(), state: JobState::Pending, finished_at: None, scratch: false }),
            false,
            999,
            &c
        ));
    }

    #[test]
    fn succeeded_reaped_regardless_of_age() {
        let c = cfg();
        let m = JobMeta { id: "j".into(), state: JobState::Succeeded, finished_at: None, scratch: false };
        assert!(reap_work_dir(Some(&m), false, 0, &c));
    }

    #[test]
    fn scratch_succeeded_kept_while_recent_and_fresh_and_failures_unchanged() {
        let c = cfg();
        let scratch = JobMeta { id: "j".into(), state: JobState::Succeeded, finished_at: None, scratch: true };
        assert!(!reap_work_dir(Some(&scratch), true, 0, &c), "1 hour old");
        assert!(!reap_work_dir(Some(&scratch), true, 7, &c));
        assert!(reap_work_dir(Some(&scratch), true, 8, &c), "8 days old");
        assert!(reap_work_dir(Some(&scratch), false, 0, &c), "beyond the count goes at once");
        let registry = JobMeta { scratch: false, ..scratch.clone() };
        assert!(reap_work_dir(Some(&registry), false, 0, &c), "non-scratch goes at once");
        let failed = JobMeta { state: JobState::Failed, ..scratch };
        assert!(!reap_work_dir(Some(&failed), true, 7, &c), "a recent failure waits for retention");
        assert!(reap_work_dir(Some(&failed), true, 8, &c));
    }

    #[test]
    fn cancelled_reaped_only_past_retention() {
        let c = cfg();
        let m = JobMeta { id: "j".into(), state: JobState::Cancelled, finished_at: None, scratch: false };
        assert!(!reap_work_dir(Some(&m), false, 7, &c));
        assert!(reap_work_dir(Some(&m), false, 8, &c));
    }

    #[test]
    fn failed_kept_only_when_recent_and_fresh() {
        let c = cfg();
        let m = JobMeta { id: "j".into(), state: JobState::Failed, finished_at: None, scratch: false };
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
    fn most_recent_keeps_n_newest_of_its_class() {
        let now = OffsetDateTime::now_utc();
        let jobs = vec![
            meta("old", JobState::Failed, Some(10), now),
            meta("mid", JobState::Failed, Some(5), now),
            meta("new", JobState::Failed, Some(1), now),
            meta("ok", JobState::Succeeded, Some(1), now),
        ];
        let keep = most_recent(&jobs, |j| j.state == JobState::Failed, 2);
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

    /// A reproducibility failure's kept files go when its log goes.
    #[test]
    fn a_kept_repro_dir_is_reaped_with_its_log() {
        let now = OffsetDateTime::now_utc();
        let tmp = std::env::temp_dir().join(format!("gc-repro-{}", ulid::Ulid::new()));
        let (work, logs) = (tmp.join("work"), tmp.join("logs"));
        for id in ["new", "old"] {
            std::fs::create_dir_all(logs.join(format!("{id}.repro/1/usr"))).unwrap();
            std::fs::write(logs.join(format!("{id}.repro/1/usr/f")), vec![0u8; 100]).unwrap();
            std::fs::write(logs.join(format!("{id}.log")), b"x").unwrap();
        }
        let jobs = vec![
            meta("new", JobState::Failed, Some(1), now),
            meta("old", JobState::Failed, Some(30), now),
        ];
        let plan = plan_sweep(&work, &logs, &jobs, &cfg(), now).unwrap();
        let mut names: Vec<String> =
            plan.logs.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, ["old.log", "old.repro"]);
        assert_eq!(estimate_bytes(&plan), 101);
        let (report, errors) = apply_plan(&plan);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(report.bytes_reclaimed, 101);
        assert!(!logs.join("old.repro").exists());
        assert!(logs.join("new.repro/1/usr/f").exists());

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

    fn candidate(path: &str, size: u64, ref_days_ago: i64, now: OffsetDateTime) -> PressureCandidate {
        // Default tier (1); the priority-ordering tests build their own.
        candidate_pri(path, size, ref_days_ago, 1, now)
    }

    fn candidate_pri(
        path: &str,
        size: u64,
        ref_days_ago: i64,
        priority: u8,
        now: OffsetDateTime,
    ) -> PressureCandidate {
        PressureCandidate {
            path: PathBuf::from(path),
            size,
            reference: now - Duration::days(ref_days_ago),
            priority,
        }
    }

    #[test]
    fn select_under_pressure_noop_when_floor_met_or_disabled() {
        let now = OffsetDateTime::now_utc();
        let cands = vec![candidate("/a", 100, 1, now)];
        // already above floor
        assert!(select_under_pressure(cands.clone(), 200, 100).is_empty());
        // floor disabled
        assert!(select_under_pressure(cands, 0, 0).is_empty());
    }

    #[test]
    fn select_under_pressure_takes_oldest_first_until_floor() {
        let now = OffsetDateTime::now_utc();
        let cands = vec![
            candidate("/new", 100, 1, now),
            candidate("/old", 100, 10, now),
            candidate("/mid", 100, 5, now),
        ];
        // need 150 more bytes; oldest (/old, 100) then next-oldest (/mid, 100)
        // -> reaches 200 >= floor after two, newest spared.
        let picked = select_under_pressure(cands, 0, 150);
        assert_eq!(picked, vec![PathBuf::from("/old"), PathBuf::from("/mid")]);
    }

    #[test]
    fn pressure_priority_orders_cancelled_first_failed_last() {
        assert!(pressure_priority(Some(JobState::Cancelled)) < pressure_priority(None));
        assert!(pressure_priority(None) < pressure_priority(Some(JobState::Failed)));
    }

    #[test]
    fn select_under_pressure_reaps_cancelled_before_older_failed() {
        let now = OffsetDateTime::now_utc();
        // A freshly-cancelled dir (tier 0) vs a much older kept failure
        // (tier 2). Only one is needed to clear the floor; disposability
        // wins over age, so the cancelled dir goes despite being newer.
        let cands = vec![
            candidate_pri("/failed-old", 100, 30, pressure_priority(Some(JobState::Failed)), now),
            candidate_pri(
                "/cancelled-new",
                100,
                1,
                pressure_priority(Some(JobState::Cancelled)),
                now,
            ),
        ];
        let picked = select_under_pressure(cands, 0, 100);
        assert_eq!(picked, vec![PathBuf::from("/cancelled-new")]);
    }

    #[test]
    fn plan_disk_pressure_prefers_cancelled_over_failed() {
        let now = OffsetDateTime::now_utc();
        let tmp = std::env::temp_dir().join(format!("gc-press-cancel-{}", ulid::Ulid::new()));
        let work = tmp.join("work");
        std::fs::create_dir_all(&work).unwrap();
        // An old kept failure and a fresh cancelled build, both 1 KiB and
        // both kept by the time+count policy. Floor needs only one reaped.
        for id in ["f-old", "c-new"] {
            std::fs::create_dir_all(work.join(id)).unwrap();
            std::fs::write(work.join(id).join("blob"), vec![0u8; 1024]).unwrap();
        }
        let metas = vec![
            meta("f-old", JobState::Failed, Some(6), now),
            meta("c-new", JobState::Cancelled, Some(1), now),
        ];
        let small = GcConfig { min_free_bytes: 1024, max_kept_failures: 10, ..cfg() };
        let mut plan = plan_sweep(&work, &tmp.join("logs"), &metas, &small, now).unwrap();
        assert!(plan.work_dirs.is_empty(), "time+count policy keeps both");

        plan_disk_pressure(&work, &metas, &small, 0, &mut plan).unwrap();
        let reaped: HashSet<String> = plan
            .work_dirs
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(reaped.contains("c-new"), "cancelled reaped first under pressure");
        assert!(!reaped.contains("f-old"), "older failure spared -- post-mortem value");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn select_under_pressure_takes_all_when_insufficient() {
        let now = OffsetDateTime::now_utc();
        let cands = vec![
            candidate("/a", 10, 1, now),
            candidate("/b", 10, 2, now),
        ];
        // floor unreachable even reaping everything -> free what we can
        let picked = select_under_pressure(cands, 0, 1_000);
        assert_eq!(picked.len(), 2);
    }

    #[test]
    fn plan_disk_pressure_reaps_kept_failures_oldest_first() {
        let now = OffsetDateTime::now_utc();
        let tmp = std::env::temp_dir().join(format!("gc-press-{}", ulid::Ulid::new()));
        let work = tmp.join("work");
        std::fs::create_dir_all(&work).unwrap();

        // Three recent+fresh failures the time+count policy keeps, each
        // 1 KiB. Distinct finished_at so order is deterministic.
        for (id, bytes) in [("f-new", 1024), ("f-mid", 1024), ("f-old", 1024)] {
            std::fs::create_dir_all(work.join(id)).unwrap();
            std::fs::write(work.join(id).join("blob"), vec![0u8; bytes]).unwrap();
        }
        let metas = vec![
            meta("f-new", JobState::Failed, Some(1), now),
            meta("f-mid", JobState::Failed, Some(2), now),
            meta("f-old", JobState::Failed, Some(3), now),
        ];

        // A floor that keeps all three under the time+count policy, so
        // escalation -- not the normal bounds -- is what reaps them.
        let small = GcConfig { min_free_bytes: 2048, max_kept_failures: 10, ..cfg() };
        let mut plan = plan_sweep(&work, &tmp.join("logs"), &metas, &small, now).unwrap();
        assert!(plan.work_dirs.is_empty());

        // Free = 0, floor = 2048: reap the two oldest, spare the newest.
        plan_disk_pressure(&work, &metas, &small, 0, &mut plan).unwrap();
        let reaped: HashSet<String> = plan
            .work_dirs
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(reaped.contains("f-old"));
        assert!(reaped.contains("f-mid"));
        assert!(!reaped.contains("f-new"), "newest failure spared");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn plan_disk_pressure_never_reaps_live_dirs() {
        let now = OffsetDateTime::now_utc();
        let tmp = std::env::temp_dir().join(format!("gc-press-live-{}", ulid::Ulid::new()));
        let work = tmp.join("work");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(work.join("running")).unwrap();
        std::fs::write(work.join("running").join("blob"), vec![0u8; 4096]).unwrap();

        let metas = vec![meta("running", JobState::Running, None, now)];
        let mut plan = GcPlan::default();
        // Desperate floor, but the only dir is live -> nothing reaped.
        let cfg = GcConfig { min_free_bytes: 1 << 30, ..cfg() };
        plan_disk_pressure(&work, &metas, &cfg, 0, &mut plan).unwrap();
        assert!(plan.work_dirs.is_empty());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn plan_disk_pressure_credits_normal_plan_reclaim() {
        let now = OffsetDateTime::now_utc();
        let tmp = std::env::temp_dir().join(format!("gc-press-credit-{}", ulid::Ulid::new()));
        let work = tmp.join("work");
        std::fs::create_dir_all(&work).unwrap();
        // A succeeded dir the normal plan already reaps (2 KiB), plus a
        // kept failure (2 KiB).
        std::fs::create_dir_all(work.join("succ")).unwrap();
        std::fs::write(work.join("succ").join("blob"), vec![0u8; 2048]).unwrap();
        std::fs::create_dir_all(work.join("fail")).unwrap();
        std::fs::write(work.join("fail").join("blob"), vec![0u8; 2048]).unwrap();

        let metas = vec![
            meta("succ", JobState::Succeeded, Some(0), now),
            meta("fail", JobState::Failed, Some(1), now),
        ];
        let mut plan = plan_sweep(&work, &tmp.join("logs"), &metas, &cfg(), now).unwrap();
        assert_eq!(plan.work_dirs.len(), 1); // succ reaped by normal policy

        // Floor 2048, free 0: the normal plan already frees 2048, so the
        // kept failure must NOT be escalated.
        let small = GcConfig { min_free_bytes: 2048, ..cfg() };
        plan_disk_pressure(&work, &metas, &small, 0, &mut plan).unwrap();
        let reaped: HashSet<String> = plan
            .work_dirs
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(reaped.contains("succ"));
        assert!(!reaped.contains("fail"), "credited normal reclaim, failure spared");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn gc_plan_is_empty_only_when_both_lists_are_empty() {
        assert!(GcPlan::default().is_empty());
        let only_work = GcPlan {
            work_dirs: vec![PathBuf::from("/x")],
            logs: vec![],
        };
        assert!(!only_work.is_empty());
        let only_logs = GcPlan {
            work_dirs: vec![],
            logs: vec![PathBuf::from("/y")],
        };
        assert!(!only_logs.is_empty());
    }

    #[test]
    fn free_bytes_reports_a_real_filesystems_availability() {
        let d = tempfile::tempdir().unwrap();
        let f = free_bytes(d.path());
        assert!(f.is_some(), "statvfs on a real dir must succeed");
        assert!(f.unwrap() > 1, "a real fs has more than a byte free");
    }

    #[test]
    fn estimate_bytes_sums_work_dirs_and_logs() {
        let d = tempfile::tempdir().unwrap();
        let work = d.path().join("work-job");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(work.join("artifact"), vec![0u8; 100]).unwrap();
        let log = d.path().join("job.log");
        std::fs::write(&log, vec![0u8; 25]).unwrap();
        let plan = GcPlan {
            work_dirs: vec![work],
            logs: vec![log],
        };
        assert_eq!(estimate_bytes(&plan), 125);
    }

    #[test]
    fn mtime_reads_an_existing_file_and_is_none_when_absent() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("f");
        std::fs::write(&f, "x").unwrap();
        assert!(mtime(&f).is_some());
        assert!(mtime(&d.path().join("nonexistent")).is_none());
    }

    #[test]
    fn build_sweep_plan_escalates_under_disk_pressure() {
        let store = crate::SqliteStateStore::open_in_memory().expect("store");
        let d = tempfile::tempdir().unwrap();
        let orphan = d.path().join("work").join("01ORPHAN");
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::write(orphan.join("blob"), vec![0u8; 64]).unwrap();
        std::fs::create_dir_all(d.path().join("logs")).unwrap();
        let now = OffsetDateTime::now_utc();

        // A fresh orphan is not reapable by the time+count policy, and with
        // the floor disabled the disk-pressure backstop is gated off too.
        let mut c = cfg();
        c.min_free_bytes = 0;
        let calm = build_sweep_plan(&store, d.path(), &d.path().join("work"), &c, now).expect("calm");
        assert!(
            !calm.work_dirs.iter().any(|p| p.ends_with("01ORPHAN")),
            "fresh orphan must survive without pressure: {calm:?}"
        );

        // An impossibly-high floor keeps free space perpetually below it, so
        // the backstop escalates and reaps the otherwise-kept orphan.
        c.min_free_bytes = u64::MAX;
        let pressured = build_sweep_plan(&store, d.path(), &d.path().join("work"), &c, now).expect("pressured");
        assert!(
            pressured.work_dirs.iter().any(|p| p.ends_with("01ORPHAN")),
            "disk pressure must reap the orphan: {pressured:?}"
        );
    }

    #[test]
    fn build_sweep_plan_keeps_a_fresh_scratch_success_and_reaps_a_registry_one() {
        use autobuilder_api::{BuildMode, JobKind, RegistryName, Run, RunId, RunSummary, StageRepoName, Trigger};
        let store = crate::SqliteStateStore::open_in_memory().expect("store");
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("logs")).unwrap();
        for (run, registry, job) in [("R-SCR", "_scratch", "J-SCR"), ("R-REG", "native", "J-REG")] {
            store
                .create_run(&Run {
                    id: RunId::from(run),
                    trigger: Trigger::Scheduled,
                    mode: BuildMode::Release,
                    kind: JobKind::Build,
                    registry: RegistryName::from(registry),
                    registry_sha: String::new(),
                    stage_repo: StageRepoName::from("s"),
                    started_at: "2026-01-01T00:00:00Z".into(),
                    finished_at: None,
                    summary: RunSummary { recipes_total: 1, recipes_ok: 0, recipes_fail: 0, recipes_skip: 0 },
                    recipe_path: None,
                })
                .unwrap();
            store
                .create_job(&Job {
                    id: autobuilder_api::JobId::from(job),
                    run_id: RunId::from(run),
                    recipe: "r".into(),
                    kind: JobKind::Build,
                    state: JobState::Pending,
                    started_at: None,
                    finished_at: None,
                    duration_s: None,
                    artifacts: Vec::new(),
                    log_path: None,
                    failure_kind: None,
                    version: String::new(),
                    release: 0,
                    check: None,
                })
                .unwrap();
            let id = autobuilder_api::JobId::from(job);
            store.update_job_state(&id, JobState::Running).unwrap();
            store.update_job_state(&id, JobState::Succeeded).unwrap();
            std::fs::create_dir_all(d.path().join("work").join(job)).unwrap();
        }
        let mut c = cfg();
        c.min_free_bytes = 0;
        let now = OffsetDateTime::now_utc();
        let plan = build_sweep_plan(&store, d.path(), &d.path().join("work"), &c, now).unwrap();
        assert!(!plan.work_dirs.iter().any(|p| p.ends_with("J-SCR")), "{plan:?}");
        assert!(plan.work_dirs.iter().any(|p| p.ends_with("J-REG")), "{plan:?}");

        let later = now + Duration::days(8);
        let plan = build_sweep_plan(&store, d.path(), &d.path().join("work"), &c, later).unwrap();
        assert!(plan.work_dirs.iter().any(|p| p.ends_with("J-SCR")), "{plan:?}");
    }

    #[test]
    fn plan_sweep_keeps_only_the_newest_scratch_successes() {
        let d = tempfile::tempdir().unwrap();
        let work = d.path().join("work");
        let now = OffsetDateTime::now_utc();
        let mut jobs = Vec::new();
        for (id, hours) in [("s1", 1), ("s2", 2), ("s3", 3), ("s4", 4)] {
            std::fs::create_dir_all(work.join(id)).unwrap();
            jobs.push(JobMeta {
                id: id.into(),
                state: JobState::Succeeded,
                finished_at: Some(now - Duration::hours(hours)),
                scratch: true,
            });
        }
        let plan = plan_sweep(&work, &d.path().join("logs"), &jobs, &cfg(), now).unwrap();
        let mut reaped: Vec<String> = plan
            .work_dirs
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        reaped.sort();
        assert_eq!(reaped, ["s3", "s4"], "max_kept_scratch = 2 keeps the two newest");
    }
}
