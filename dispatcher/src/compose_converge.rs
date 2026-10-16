//! The composition drift sweep: the composition-side peer of
//! [`crate::convergence`].
//!
//! Per composition, compare two things against the last published build:
//! the descriptor's content hash, and the resolved closure's fingerprint.
//! Either differing is drift, and drift dispatches -- subject to
//! `[compose].hold_off_secs`.
//!
//! Level-triggered, like convergence. A pass computes the answer from the
//! world as it currently is and does not carry state between passes, so a
//! suppressed dispatch is a delay and never a loss: the next pass past the
//! hold-off window sees the same drift and acts on it.
//!
//! Spec: docs/components/dispatcher.md, "Data flow (composition side)".

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use autobuilder_api::{BuildMode, RunId, Trigger};

use crate::Error;
use crate::compositions::CompositionRef;
use crate::config::ComposeConfig;
use crate::publisher_images::closure_fingerprint;
use crate::scheduler::{DispatchKind, DispatchRequest, Scheduler};
use crate::state::StateStore;

/// Why a pass did or did not dispatch one composition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Never composed. The first build of a new descriptor.
    NeverBuilt,
    /// The `composition.toml` changed since the last build.
    DescriptorChanged { from: String, to: String },
    /// The resolved closure changed: a package in it moved.
    ClosureChanged { from: String, to: String },
    /// Drift, but the last build finished less than `hold_off_secs` ago.
    /// Not a refusal -- the next pass past the window dispatches it.
    HeldOff { seconds_remaining: u64 },
    /// Nothing moved.
    UpToDate,
    /// A compose of this composition is already queued or running; it
    /// consumes whatever drift this pass would act on.
    InFlight,
    /// The last compose against this descriptor failed, and the backoff
    /// window has not elapsed. Distinct from HeldOff: that spaces out
    /// successes, this spaces out failures.
    Backoff { seconds_remaining: u64, failures: u32 },
    /// Consecutive failures against this descriptor exceeded
    /// `max_auto_retries`. The sweep stops on its own; editing the
    /// descriptor or composing by hand starts it again.
    Suppressed { failures: u32 },
    /// The closure could not be resolved: a broken descriptor, an
    /// unreachable repo, a package that no longer exists. Reported rather
    /// than dispatched, because composing would fail the same way, slower.
    Unresolvable { error: String },
}

impl Verdict {
    pub fn wants_dispatch(&self) -> bool {
        matches!(
            self,
            Verdict::NeverBuilt | Verdict::DescriptorChanged { .. } | Verdict::ClosureChanged { .. }
        )
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::NeverBuilt => "never-built",
            Verdict::DescriptorChanged { .. } => "descriptor-changed",
            Verdict::ClosureChanged { .. } => "closure-changed",
            Verdict::HeldOff { .. } => "held-off",
            Verdict::UpToDate => "up-to-date",
            Verdict::InFlight => "in-flight",
            Verdict::Backoff { .. } => "backoff",
            Verdict::Suppressed { .. } => "suppressed",
            Verdict::Unresolvable { .. } => "unresolvable",
        }
    }
}

/// One composition's standing after a pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    pub composition: String,
    /// The descriptor the verdict was reached against; empty for a
    /// directory that would not parse.
    pub descriptor_sha256: String,
    pub verdict: Verdict,
}

/// The sweep's latest verdict per composition, so the listing can show
/// closure drift and countdowns without a `pkg compose --dry-run` per row.
#[derive(Debug, Default)]
pub struct AssessmentCache(Mutex<HashMap<String, CachedAssessment>>);

#[derive(Debug, Clone)]
struct CachedAssessment {
    descriptor_sha256: String,
    verdict: Verdict,
    assessed_at: i64,
}

impl AssessmentCache {
    pub fn record(&self, report: &Report, now_epoch: i64) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|k, _| report.assessed.iter().any(|a| &a.composition == k));
        for a in &report.assessed {
            m.insert(
                a.composition.clone(),
                CachedAssessment {
                    descriptor_sha256: a.descriptor_sha256.clone(),
                    verdict: a.verdict.clone(),
                    assessed_at: now_epoch,
                },
            );
        }
    }

    /// The cached verdict as it stands at `now_epoch`, with its countdown
    /// aged. `None` once the descriptor has moved on from it.
    pub fn current(
        &self,
        composition: &str,
        descriptor_sha256: &str,
        last_published_epoch: Option<i64>,
        now_epoch: i64,
    ) -> Option<Verdict> {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let c = m.get(composition)?;
        if c.descriptor_sha256 != descriptor_sha256 {
            return None;
        }
        // A build that published after the pass resolved the closure itself,
        // so whatever drift the pass saw is what that build consumed.
        if last_published_epoch.is_some_and(|p| p >= c.assessed_at) {
            return Some(Verdict::UpToDate);
        }
        let aged = now_epoch.saturating_sub(c.assessed_at).max(0) as u64;
        Some(match &c.verdict {
            Verdict::HeldOff { seconds_remaining } => Verdict::HeldOff {
                seconds_remaining: seconds_remaining.saturating_sub(aged),
            },
            Verdict::Backoff {
                seconds_remaining,
                failures,
            } => Verdict::Backoff {
                seconds_remaining: seconds_remaining.saturating_sub(aged),
                failures: *failures,
            },
            v => v.clone(),
        })
    }
}

/// A compose run this pass queued.
///
/// Carries the run id because dispatching only persists the rows -- the
/// caller still has to drive the executor, and it needs the id to do it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchedCompose {
    pub composition: String,
    pub run_id: RunId,
}

/// What one pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub assessed: Vec<Assessment>,
    pub dispatched: Vec<DispatchedCompose>,
    pub held_off: usize,
    pub suppressed: usize,
    pub unresolvable: usize,
}

/// Resolve a descriptor's closure. Injected so a pass is testable without
/// a `pkg` binary; the daemon passes [`crate::worker_compose::resolve_closure`].
pub trait ClosureResolver: Send + Sync {
    fn fingerprint(&self, cfg: &ComposeConfig, descriptor: &Path) -> Result<String, Error>;
}

/// The live resolver: shells out to `pkg compose --json --dry-run`.
pub struct PkgResolver;

impl ClosureResolver for PkgResolver {
    fn fingerprint(&self, cfg: &ComposeConfig, descriptor: &Path) -> Result<String, Error> {
        Ok(closure_fingerprint(&crate::worker_compose::resolve_closure(cfg, descriptor)?))
    }
}

/// Assess one composition without dispatching anything.
///
/// The order of the checks is the point. The descriptor hash is free and
/// the closure resolve costs a subprocess, so a descriptor that changed
/// short-circuits before paying for a resolve whose answer cannot change
/// the verdict. The hold-off is checked *after* drift is established, so a
/// held-off composition still reports what it is holding off on -- an
/// operator asking "why has this not rebuilt" gets "closure changed, 41
/// minutes to go" rather than a bare "held".
pub fn assess(
    cfg: &ComposeConfig,
    c: &CompositionRef,
    store: &dyn StateStore,
    resolver: &dyn ClosureResolver,
    now_epoch: i64,
) -> Result<Verdict, Error> {
    // Failure backoff comes FIRST, before any drift question.
    //
    // It has to, and the reason is the bug this exists to stop. A compose
    // that fails publishes nothing, so `latest_composition_build` stays
    // None and the composition reads NeverBuilt forever -- a verdict that
    // wants dispatch, with no rate limit on the path to it, because the
    // hold-off is keyed on a published build that will never appear. The
    // sweep then re-dispatches on every pass and on every job-completion
    // wake, including the wake its own failure just caused.
    //
    // It is also the cheap check: a composition in backoff never pays for
    // the closure resolve below.
    //
    // An in-flight compose comes before even that. Its build has not
    // published, so the drift it is fixing still reads as drift, and every
    // package-build wake would queue another compose of the same closure.
    let attempts = store.recent_compose_attempts(&c.dir_name, 64)?;
    if attempts.iter().any(|a| {
        matches!(a.state, autobuilder_api::JobState::Pending | autobuilder_api::JobState::Running)
    }) {
        return Ok(Verdict::InFlight);
    }
    let failures = consecutive_failures(store, &c.dir_name, &c.descriptor_sha256)?;
    if failures.count > 0 {
        if failures.count > cfg.max_auto_retries {
            return Ok(Verdict::Suppressed { failures: failures.count });
        }
        if let Some(remaining) = failures.backoff_remaining(cfg, now_epoch) {
            return Ok(Verdict::Backoff {
                seconds_remaining: remaining,
                failures: failures.count,
            });
        }
    }

    let Some(last) = store.latest_composition_build(&c.dir_name)? else {
        return Ok(Verdict::NeverBuilt);
    };

    let drift = if last.descriptor_sha256 != c.descriptor_sha256 {
        Some(Verdict::DescriptorChanged {
            from: last.descriptor_sha256.clone(),
            to: c.descriptor_sha256.clone(),
        })
    } else {
        match resolver.fingerprint(cfg, &c.path) {
            Err(e) => return Ok(Verdict::Unresolvable { error: e.to_string() }),
            Ok(fp) if fp != last.closure_fingerprint => Some(Verdict::ClosureChanged {
                from: last.closure_fingerprint.clone(),
                to: fp,
            }),
            Ok(_) => None,
        }
    };

    let Some(drift) = drift else {
        return Ok(Verdict::UpToDate);
    };

    if cfg.hold_off_secs > 0 {
        if let Some(published) = parse_rfc3339_epoch(&last.published_at) {
            let elapsed = now_epoch.saturating_sub(published);
            if elapsed >= 0 && (elapsed as u64) < cfg.hold_off_secs {
                return Ok(Verdict::HeldOff {
                    seconds_remaining: cfg.hold_off_secs - elapsed as u64,
                });
            }
        }
        // An unparseable timestamp does not hold anything off. The
        // alternative -- treating it as "just published" -- would wedge a
        // composition forever on one bad row, and the row is the daemon's
        // own writing, so a parse failure means something is already wrong.
    }

    Ok(drift)
}

/// Consecutive failed compose attempts against the *current* descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FailureRun {
    pub count: u32,
    /// When the newest of them finished, if it recorded a time.
    pub last_finished: Option<String>,
}

impl FailureRun {
    /// Seconds left in the backoff window, or `None` if it has elapsed.
    ///
    /// Doubles per consecutive failure: one failure waits `retry_base`,
    /// two wait twice that, and so on.
    pub fn backoff_remaining(&self, cfg: &ComposeConfig, now_epoch: i64) -> Option<u64> {
        let last = parse_rfc3339_epoch(self.last_finished.as_deref()?)?;
        let window = cfg.retry_base_secs.saturating_mul(
            1u64.checked_shl(self.count.saturating_sub(1).min(16)).unwrap_or(u64::MAX),
        );
        let elapsed = now_epoch.saturating_sub(last);
        if elapsed < 0 {
            return None;
        }
        window.checked_sub(elapsed as u64).filter(|r| *r > 0)
    }
}

/// Count failures back from the newest attempt, stopping at the first
/// success or at an attempt made against a different descriptor.
///
/// Stopping on a descriptor change is what makes an edit the way out of a
/// suppression: the failures belonged to the old input and say nothing
/// about the new one.
pub fn consecutive_failures(
    store: &dyn StateStore,
    composition: &str,
    descriptor_sha256: &str,
) -> Result<FailureRun, Error> {
    let mut run = FailureRun::default();
    for a in store.recent_compose_attempts(composition, 64)? {
        if a.descriptor_sha256 != descriptor_sha256 {
            break;
        }
        match a.state {
            autobuilder_api::JobState::Failed => {
                if run.last_finished.is_none() {
                    run.last_finished = a.finished_at.clone();
                }
                run.count += 1;
            }
            autobuilder_api::JobState::Succeeded => break,
            // Pending / Running / Cancelled / Interrupted are not verdicts
            // on the descriptor; skip without breaking the run.
            _ => {}
        }
    }
    Ok(run)
}

/// Run one sweep over every composition under `root`.
///
/// `max_in_flight` counts compose jobs *this pass* dispatches, not jobs
/// already running: the caller subtracts what is in flight before calling.
/// The cap fills toward capacity rather than firing the whole drifted set,
/// same as convergence.
pub fn converge_once(
    cfg: &ComposeConfig,
    root: &Path,
    store: &dyn StateStore,
    scheduler: &Arc<dyn Scheduler>,
    resolver: &dyn ClosureResolver,
    now_epoch: i64,
    budget: usize,
) -> Report {
    let mut report = Report::default();
    let scan = crate::compositions::scan(root);

    // A directory that will not parse is surfaced here too, not only in the
    // API listing: a sweep that silently skipped it would let a typo take a
    // composition out of rotation with nothing in any log.
    for p in &scan.problems {
        report.assessed.push(Assessment {
            composition: p.dir_name.clone(),
            descriptor_sha256: String::new(),
            verdict: Verdict::Unresolvable { error: p.error.clone() },
        });
        report.unresolvable += 1;
    }

    for c in &scan.compositions {
        if !c.kind.publishes_artifact() {
            continue;
        }
        let verdict = match assess(cfg, c, store, resolver, now_epoch) {
            Ok(v) => v,
            Err(e) => Verdict::Unresolvable { error: e.to_string() },
        };

        match &verdict {
            Verdict::HeldOff { .. } | Verdict::Backoff { .. } => report.held_off += 1,
            Verdict::Suppressed { .. } => report.suppressed += 1,
            Verdict::Unresolvable { .. } => report.unresolvable += 1,
            _ => {}
        }

        if verdict.wants_dispatch() && report.dispatched.len() < budget {
            match scheduler.dispatch_run(DispatchRequest {
                kind: DispatchKind::Composition {
                    composition: c.dir_name.clone(),
                    overlay: None,
                },
                // Composition has no bootstrap/release axis; the field is
                // required by the request and ignored by the compose path.
                mode: BuildMode::Release,
                trigger: Trigger::Scheduled,
                attestations: Vec::new(),
            }) {
                Ok(run_id) => report.dispatched.push(DispatchedCompose {
                    composition: c.dir_name.clone(),
                    run_id,
                }),
                Err(e) => {
                    eprintln!("compose-converge: dispatch {} failed: {e}", c.dir_name);
                }
            }
        }

        report.assessed.push(Assessment {
            composition: c.dir_name.clone(),
            descriptor_sha256: c.descriptor_sha256.clone(),
            verdict,
        });
    }

    report.assessed.sort_by(|a, b| a.composition.cmp(&b.composition));
    report
}

/// Seconds since the epoch for an RFC3339 timestamp, or `None`; the
/// caller treats `None` as "do not hold off" rather than as an error.
pub fn parse_rfc3339_epoch(s: &str) -> Option<i64> {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(|t| t.unix_timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compositions::Kind;
    use crate::state::CompositionBuild;
    use std::path::PathBuf;
    use std::sync::Mutex;

    struct StubResolver {
        fingerprint: Mutex<Result<String, String>>,
        calls: Mutex<usize>,
    }

    impl StubResolver {
        fn ok(fp: &str) -> Self {
            StubResolver {
                fingerprint: Mutex::new(Ok(fp.to_string())),
                calls: Mutex::new(0),
            }
        }
        fn failing(msg: &str) -> Self {
            StubResolver {
                fingerprint: Mutex::new(Err(msg.to_string())),
                calls: Mutex::new(0),
            }
        }
        fn calls(&self) -> usize {
            *self.calls.lock().unwrap()
        }
    }

    impl ClosureResolver for StubResolver {
        fn fingerprint(&self, _cfg: &ComposeConfig, _d: &Path) -> Result<String, Error> {
            *self.calls.lock().unwrap() += 1;
            self.fingerprint
                .lock()
                .unwrap()
                .clone()
                .map_err(|message| Error::Publish { message })
        }
    }

    fn comp(name: &str, sha: &str) -> CompositionRef {
        CompositionRef {
            dir_name: name.into(),
            declared_name: name.into(),
            description: String::new(),
            kind: Kind::Oci,
            arch: None,
            version: None,
            path: PathBuf::from("/nowhere/composition.toml"),
            descriptor_sha256: sha.into(),
            repos: Vec::new(),
            disk_format: None,
        }
    }

    fn store_with(build: Option<CompositionBuild>) -> crate::SqliteStateStore {
        let s = crate::SqliteStateStore::open_in_memory().unwrap();
        if let Some(b) = build {
            s.record_composition_build(&b).unwrap();
        }
        s
    }

    fn last(desc: &str, fp: &str, at: &str) -> CompositionBuild {
        CompositionBuild {
            build_id: "j-1".into(),
            composition: "container-base".into(),
            run_id: "r-1".into(),
            descriptor_sha256: desc.into(),
            closure_fingerprint: fp.into(),
            published_at: at.into(),
            artifact_sha256: "cc".into(),
        }
    }

    /// 2026-09-06T12:00:00Z, the reference "now" for the hold-off tests.
    const NOW: i64 = 1_788_696_000;

    fn no_hold_off() -> ComposeConfig {
        ComposeConfig {
            hold_off_secs: 0,
            ..ComposeConfig::default()
        }
    }

    /// A real in-memory store seeded with real compose rows, so the tests
    /// exercise the actual join in `recent_compose_attempts` rather than a
    /// hand-written fake of a trait with forty methods.
    fn store_with_attempts(attempts: &[(&str, autobuilder_api::JobState, &str)]) -> crate::SqliteStateStore {
        use autobuilder_api::{Job, JobKind, RegistryName, Run, RunSummary, StageRepoName, Trigger};
        let s = crate::SqliteStateStore::open_in_memory().unwrap();
        // Oldest first, so ULID-ish ids ascend and `id DESC` is newest first.
        for (i, (sha, state, finished)) in attempts.iter().enumerate().rev() {
            let run_id = autobuilder_api::RunId::from(format!("r-{i:04}").as_str());
            let job_id = autobuilder_api::JobId::from(format!("j-{i:04}").as_str());
            s.create_run(&Run {
                id: run_id.clone(),
                trigger: Trigger::Scheduled,
                mode: autobuilder_api::BuildMode::Release,
                kind: JobKind::Compose,
                registry: RegistryName::from("_composition"),
                registry_sha: (*sha).to_string(),
                stage_repo: StageRepoName::from("_images"),
                started_at: finished.to_string(),
                finished_at: Some(finished.to_string()),
                summary: RunSummary {
                    recipes_total: 1,
                    recipes_ok: 0,
                    recipes_fail: 1,
                    recipes_skip: 0,
                },
                recipe_path: None,
            })
            .unwrap();
            s.create_job(&Job {
                id: job_id.clone(),
                run_id,
                recipe: autobuilder_api::RecipeName::from("container-base"),
                kind: JobKind::Compose,
                state: autobuilder_api::JobState::Pending,
                started_at: Some(finished.to_string()),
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
            if *state != autobuilder_api::JobState::Pending {
                s.update_job_state(&job_id, autobuilder_api::JobState::Running).unwrap();
                s.update_job_state(&job_id, *state).unwrap();
            }
        }
        s
    }

    /// Ids ascend with insertion order above, so the newest attempt is the
    /// LAST tuple. Written oldest-first for readability.
    const FAILED: autobuilder_api::JobState = autobuilder_api::JobState::Failed;

    /// `update_job_state` stamps `finished_at` from the wall clock, so a
    /// store-backed test has to reckon "now" from the same clock -- a fixed
    /// constant would sit in the past and read every attempt as future-dated.
    fn real_now() -> i64 {
        crate::clock::now_epoch()
    }

    /// THE FLOOD. A compose that fails publishes nothing, so the store has
    /// no build row and the composition reads NeverBuilt -- a verdict that
    /// wants dispatch. Without a failure-aware brake it re-dispatches on
    /// every pass forever; in the field that produced 331 failed runs in
    /// twenty minutes.
    #[test]
    fn a_failing_composition_that_never_published_still_backs_off() {
        let cfg = ComposeConfig::default();
        let s = store_with_attempts(&[("d1", FAILED, "2026-09-06T11:59:00Z")]);
        let v = assess(&cfg, &comp("container-base", "d1"), &s, &StubResolver::ok("f1"), real_now())
            .unwrap();

        match v {
            Verdict::Backoff { failures, .. } => assert_eq!(failures, 1),
            other => panic!("a failed compose must not immediately re-dispatch: {other:?}"),
        }
        assert!(!v.wants_dispatch());
    }

    /// A closure compose is not an attempt at the composition: a failed one
    /// must not back the drift sweep off the stock descriptor.
    #[test]
    fn a_failed_closure_compose_is_not_a_failure_of_the_composition() {
        let tmp = tempfile::tempdir().unwrap();
        let comps = tmp.path().join("compositions/container-base");
        std::fs::create_dir_all(&comps).unwrap();
        std::fs::write(
            comps.join("composition.toml"),
            "[composition]\nname = \"container-base\"\ntype = \"oci\"\n",
        )
        .unwrap();
        let store_dir = tmp.path().join("closures/gnome/store");
        std::fs::create_dir_all(&store_dir).unwrap();
        let state = std::sync::Arc::new(crate::SqliteStateStore::open_in_memory().unwrap());
        let common = crate::config::StageRepoConfig {
            name: "Common".into(),
            ..Default::default()
        };
        let sched = crate::scheduler_local::LocalScheduler::new(vec![], vec![common], state.clone())
            .with_compositions_root(tmp.path().join("compositions"));
        let run_id = crate::scheduler::Scheduler::dispatch_run(
            &sched,
            crate::scheduler::DispatchRequest {
                kind: DispatchKind::Composition {
                    composition: "container-base".into(),
                    overlay: Some(crate::scheduler::ClosureOverlay {
                        closure: "gnome".into(),
                        store: store_dir,
                        stage_repo: autobuilder_api::StageRepoName::from("Common"),
                        patch: None,
                    }),
                },
                mode: autobuilder_api::BuildMode::Release,
                trigger: autobuilder_api::Trigger::Scheduled,
                attestations: Vec::new(),
            },
        )
        .unwrap();
        let job = state
            .list_jobs(&crate::state::JobFilter {
                run_id: Some(run_id),
                ..Default::default()
            })
            .unwrap()
            .remove(0);
        state.update_job_state(&job.id, autobuilder_api::JobState::Running).unwrap();
        state.update_job_state(&job.id, FAILED).unwrap();

        assert!(state.recent_compose_attempts("container-base", 64).unwrap().is_empty());
        let v = assess(
            &ComposeConfig::default(),
            &comp("container-base", "d1"),
            state.as_ref(),
            &StubResolver::ok("f1"),
            real_now(),
        )
        .unwrap();
        assert_eq!(v, Verdict::NeverBuilt);
    }

    #[test]
    fn the_backoff_window_doubles_with_each_consecutive_failure() {
        let cfg = ComposeConfig {
            retry_base_secs: 100,
            max_auto_retries: 99,
            ..ComposeConfig::default()
        };
        let one = FailureRun { count: 1, last_finished: Some("2026-09-06T11:59:00Z".into()) };
        let two = FailureRun { count: 2, ..one.clone() };
        let three = FailureRun { count: 3, ..one.clone() };
        // 60s elapsed at NOW.
        assert_eq!(one.backoff_remaining(&cfg, NOW), Some(40));
        assert_eq!(two.backoff_remaining(&cfg, NOW), Some(140));
        assert_eq!(three.backoff_remaining(&cfg, NOW), Some(340));
        // Past the window, nothing is held.
        assert_eq!(one.backoff_remaining(&cfg, NOW + 3600), None);
    }

    #[test]
    fn enough_consecutive_failures_suppress_rather_than_retry_forever() {
        let cfg = ComposeConfig { max_auto_retries: 3, ..ComposeConfig::default() };
        let s = store_with_attempts(&[
            ("d1", FAILED, "2020-01-01T00:00:00Z"),
            ("d1", FAILED, "2020-01-01T00:00:00Z"),
            ("d1", FAILED, "2020-01-01T00:00:00Z"),
            ("d1", FAILED, "2020-01-01T00:00:00Z"),
        ]);
        // Long past any backoff window, and still not dispatched.
        let v = assess(&cfg, &comp("container-base", "d1"), &s, &StubResolver::ok("f1"), real_now())
            .unwrap();
        match v {
            Verdict::Suppressed { failures } => assert_eq!(failures, 4),
            other => panic!("{other:?}"),
        }
        assert!(!v.wants_dispatch());
    }

    /// `max_auto_retries` counts retries after the first attempt, the same
    /// cutoff convergence applies: 3 allows four attempts in all.
    #[test]
    fn max_auto_retries_counts_retries_after_the_first_attempt() {
        let cfg = ComposeConfig { max_auto_retries: 3, ..ComposeConfig::default() };
        let s = store_with_attempts(&[
            ("d1", FAILED, "2020-01-01T00:00:00Z"),
            ("d1", FAILED, "2020-01-01T00:00:00Z"),
            ("d1", FAILED, "2020-01-01T00:00:00Z"),
        ]);
        let v = assess(&cfg, &comp("container-base", "d1"), &s, &StubResolver::ok("f1"), real_now())
            .unwrap();
        assert!(
            matches!(v, Verdict::Backoff { failures: 3, .. }),
            "three failures leave the third retry, waiting on its backoff: {v:?}"
        );
    }

    /// Editing the descriptor is the way out of a suppression: those
    /// failures belonged to the old input and say nothing about the new one.
    #[test]
    fn a_descriptor_edit_clears_the_failure_run() {
        let cfg = ComposeConfig { max_auto_retries: 3, ..ComposeConfig::default() };
        let s = store_with_attempts(&[
            ("d1", FAILED, "2020-01-01T00:00:00Z"),
            ("d1", FAILED, "2020-01-01T00:00:00Z"),
            ("d1", FAILED, "2020-01-01T00:00:00Z"),
        ]);
        // Same store, but the descriptor on disk now hashes to d2.
        let v = assess(&cfg, &comp("container-base", "d2"), &s, &StubResolver::ok("f1"), real_now())
            .unwrap();
        assert_eq!(v, Verdict::NeverBuilt, "a new input deserves an attempt");
        assert!(v.wants_dispatch());
    }

    /// The backoff is checked before the closure resolve, so a composition
    /// in backoff costs no subprocess.
    #[test]
    fn a_composition_in_backoff_does_not_pay_for_a_resolve() {
        let cfg = ComposeConfig::default();
        let s = store_with_attempts(&[("d1", FAILED, "2026-09-06T11:59:00Z")]);
        let r = StubResolver::ok("f1");
        assess(&cfg, &comp("container-base", "d1"), &s, &r, real_now()).unwrap();
        assert_eq!(r.calls(), 0);
    }

    /// THE SECOND FLOOD. Every package-build wake saw the drift a queued
    /// compose was about to fix and queued another; seven generic-iso
    /// composes of one closure ran back to back.
    #[test]
    fn a_queued_or_running_compose_is_not_dispatched_again() {
        use autobuilder_api::JobState::{Pending, Running, Succeeded};
        for state in [Pending, Running] {
            let s = store_with_attempts(&[("d0", Succeeded, "2020-01-01T00:00:00Z"), ("d1", state, "")]);
            let r = StubResolver::ok("f1");
            let v = assess(&no_hold_off(), &comp("container-base", "d1"), &s, &r, real_now()).unwrap();
            assert_eq!(v, Verdict::InFlight, "{state:?}");
            assert!(!v.wants_dispatch());
            assert_eq!(r.calls(), 0);
        }
    }

    #[test]
    fn a_composition_never_built_wants_its_first_build() {
        let s = store_with(None);
        let v = assess(&no_hold_off(), &comp("container-base", "d1"), &s, &StubResolver::ok("f1"), NOW)
            .unwrap();
        assert_eq!(v, Verdict::NeverBuilt);
        assert!(v.wants_dispatch());
    }

    /// A `pkg` that hangs on the resolve is killed at
    /// `resolve_timeout_secs` and the composition reads Unresolvable, so
    /// one stalled repo fetch cannot pin the sweep.
    #[test]
    fn a_hanging_resolve_reads_unresolvable_after_the_deadline() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let pkg = tmp.path().join("pkg-hang");
        std::fs::write(&pkg, "#!/bin/sh\nsleep 300\n").unwrap();
        std::fs::set_permissions(&pkg, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = ComposeConfig { resolve_timeout_secs: 1, pkg_binary: pkg, ..no_hold_off() };
        let s = store_with(Some(last("d1", "f1", "2026-09-06T00:00:00Z")));
        let v = assess(&cfg, &comp("container-base", "d1"), &s, &PkgResolver, NOW).unwrap();
        match v {
            Verdict::Unresolvable { error } => {
                assert!(error.contains("resolve_timeout_secs"), "{error}")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn nothing_moving_is_up_to_date() {
        let s = store_with(Some(last("d1", "f1", "2026-09-06T00:00:00Z")));
        let v = assess(&no_hold_off(), &comp("container-base", "d1"), &s, &StubResolver::ok("f1"), NOW)
            .unwrap();
        assert_eq!(v, Verdict::UpToDate);
        assert!(!v.wants_dispatch());
    }

    #[test]
    fn a_moved_closure_is_drift_even_with_an_unchanged_descriptor() {
        // The case the whole sweep exists for: a package published into the
        // repo, nobody touched the descriptor.
        let s = store_with(Some(last("d1", "f1", "2026-09-06T00:00:00Z")));
        let v = assess(&no_hold_off(), &comp("container-base", "d1"), &s, &StubResolver::ok("f2"), NOW)
            .unwrap();
        assert!(matches!(v, Verdict::ClosureChanged { .. }), "{v:?}");
        assert!(v.wants_dispatch());
    }

    /// The descriptor hash is free and a closure resolve costs a
    /// subprocess, so an edited descriptor must not pay for an answer that
    /// cannot change the verdict.
    #[test]
    fn an_edited_descriptor_short_circuits_before_resolving() {
        let s = store_with(Some(last("d1", "f1", "2026-09-06T00:00:00Z")));
        let r = StubResolver::ok("f1");
        let v = assess(&no_hold_off(), &comp("container-base", "d2"), &s, &r, NOW).unwrap();
        assert!(matches!(v, Verdict::DescriptorChanged { .. }), "{v:?}");
        assert_eq!(r.calls(), 0, "resolver must not run once the descriptor already differs");
    }

    #[test]
    fn drift_inside_the_hold_off_window_is_suppressed_not_dispatched() {
        let cfg = ComposeConfig {
            hold_off_secs: 3600,
            ..ComposeConfig::default()
        };
        // Published 10 minutes ago.
        let s = store_with(Some(last("d1", "f1", "2026-09-06T11:50:00Z")));
        let v = assess(&cfg, &comp("container-base", "d1"), &s, &StubResolver::ok("f2"), NOW).unwrap();
        match v {
            Verdict::HeldOff { seconds_remaining } => assert_eq!(seconds_remaining, 3000),
            other => panic!("{other:?}"),
        }
    }

    /// The suppression is a delay, never a loss: the same drift, assessed
    /// after the window, dispatches. This is what makes the sweep's
    /// level-triggered design safe.
    #[test]
    fn the_same_drift_dispatches_once_the_window_has_passed() {
        let cfg = ComposeConfig {
            hold_off_secs: 3600,
            ..ComposeConfig::default()
        };
        let s = store_with(Some(last("d1", "f1", "2026-09-06T11:50:00Z")));
        let c = comp("container-base", "d1");

        assert!(matches!(
            assess(&cfg, &c, &s, &StubResolver::ok("f2"), NOW).unwrap(),
            Verdict::HeldOff { .. }
        ));
        // Same store, same descriptor, same closure -- one hour later.
        let v = assess(&cfg, &c, &s, &StubResolver::ok("f2"), NOW + 3600).unwrap();
        assert!(matches!(v, Verdict::ClosureChanged { .. }), "{v:?}");
    }

    #[test]
    fn a_zero_hold_off_never_suppresses() {
        let s = store_with(Some(last("d1", "f1", "2026-09-06T11:59:59Z")));
        let v = assess(&no_hold_off(), &comp("container-base", "d1"), &s, &StubResolver::ok("f2"), NOW)
            .unwrap();
        assert!(v.wants_dispatch(), "{v:?}");
    }

    /// A timestamp the daemon cannot parse is its own writing, so a parse
    /// failure means something is already wrong. Holding off forever on one
    /// bad row would wedge the composition permanently; not holding off is
    /// the recoverable direction.
    #[test]
    fn an_unparseable_publish_time_does_not_wedge_the_composition() {
        let cfg = ComposeConfig {
            hold_off_secs: 3600,
            ..ComposeConfig::default()
        };
        let s = store_with(Some(last("d1", "f1", "not a timestamp")));
        let v = assess(&cfg, &comp("container-base", "d1"), &s, &StubResolver::ok("f2"), NOW).unwrap();
        assert!(v.wants_dispatch(), "{v:?}");
    }

    /// A closure that will not resolve is reported, not dispatched:
    /// composing would fail the same way, only slower and with an artifact
    /// half-written.
    #[test]
    fn an_unresolvable_closure_is_reported_rather_than_dispatched() {
        let s = store_with(Some(last("d1", "f1", "2026-09-06T00:00:00Z")));
        let v = assess(
            &no_hold_off(),
            &comp("container-base", "d1"),
            &s,
            &StubResolver::failing("no trust keys"),
            NOW,
        )
        .unwrap();
        match v {
            Verdict::Unresolvable { ref error } => assert!(error.contains("no trust keys"), "{error}"),
            other => panic!("{other:?}"),
        }
        assert!(!v.wants_dispatch());
    }

    #[test]
    fn rfc3339_parses_the_shape_the_clock_emits_and_rejects_others() {
        assert_eq!(parse_rfc3339_epoch("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339_epoch("2026-09-06T12:00:00Z"), Some(NOW));
        assert_eq!(parse_rfc3339_epoch("2026-09-06T14:00:00+02:00"), Some(NOW));
        assert_eq!(parse_rfc3339_epoch(&crate::clock::now_rfc3339()).map(|t| t > NOW), Some(true));
        assert_eq!(
            parse_rfc3339_epoch("2024-03-01T00:00:00Z").unwrap()
                - parse_rfc3339_epoch("2024-02-28T00:00:00Z").unwrap(),
            2 * 86_400
        );
        for bad in [
            "",
            "nonsense",
            "2026-09-06",
            "2026/09/06T00:00:00Z",
            "2026-13-06T00:00:00Z",
            "2026-02-31T00:00:00Z",
            "2026-09-06T25:00:00Z",
        ] {
            assert_eq!(parse_rfc3339_epoch(bad), None, "{bad}");
        }
    }


    struct FakeScheduler {
        fail: bool,
        calls: Mutex<usize>,
    }

    impl Scheduler for FakeScheduler {
        fn dispatch_run(&self, _req: DispatchRequest) -> Result<RunId, Error> {
            let mut n = self.calls.lock().unwrap();
            *n += 1;
            if self.fail {
                return Err(Error::Publish { message: "scheduler down".into() });
            }
            Ok(RunId::from(format!("r-{n}").as_str()))
        }
        fn cancel_run(&self, _id: &RunId) -> Result<(), Error> {
            Ok(())
        }
    }

    fn scheduler(fail: bool) -> Arc<dyn Scheduler> {
        Arc::new(FakeScheduler { fail, calls: Mutex::new(0) })
    }

    fn write_compositions(root: &Path, names: &[&str]) {
        for n in names {
            let dir = root.join(n);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("composition.toml"),
                format!("[composition]\nname = \"{n}\"\ntype = \"disk\"\n"),
            )
            .unwrap();
        }
    }

    fn assessed_names(r: &Report) -> Vec<&str> {
        r.assessed.iter().map(|a| a.composition.as_str()).collect()
    }

    #[test]
    fn converge_once_dispatches_within_budget_and_sorts_its_report() {
        let tmp = tempfile::tempdir().unwrap();
        write_compositions(tmp.path(), &["c", "a", "b"]);
        std::fs::create_dir_all(tmp.path().join("z")).unwrap();
        std::fs::write(tmp.path().join("z/composition.toml"), "not toml [").unwrap();
        let store = store_with(None);
        let r = converge_once(
            &no_hold_off(),
            tmp.path(),
            &store,
            &scheduler(false),
            &StubResolver::ok("f1"),
            NOW,
            1,
        );
        assert_eq!(r.dispatched.len(), 1);
        assert_eq!(assessed_names(&r), vec!["a", "b", "c", "z"]);
        assert_eq!(r.unresolvable, 1);
        assert!(matches!(r.assessed[3].verdict, Verdict::Unresolvable { .. }));
        assert!(r.assessed[..3].iter().all(|a| a.verdict == Verdict::NeverBuilt));
    }

    #[test]
    fn converge_once_records_the_assessment_when_dispatch_fails() {
        let tmp = tempfile::tempdir().unwrap();
        write_compositions(tmp.path(), &["a", "b"]);
        let store = store_with(None);
        let r = converge_once(
            &no_hold_off(),
            tmp.path(),
            &store,
            &scheduler(true),
            &StubResolver::ok("f1"),
            NOW,
            9,
        );
        assert!(r.dispatched.is_empty());
        assert_eq!(assessed_names(&r), vec!["a", "b"]);
    }

    #[test]
    fn converge_once_counts_a_resolver_failure_as_unresolvable() {
        let tmp = tempfile::tempdir().unwrap();
        write_compositions(tmp.path(), &["container-base"]);
        let sha = crate::compositions::scan(tmp.path()).compositions[0].descriptor_sha256.clone();
        let store = store_with(Some(last(&sha, "f1", "2026-09-06T11:00:00Z")));
        let r = converge_once(
            &no_hold_off(),
            tmp.path(),
            &store,
            &scheduler(false),
            &StubResolver::failing("pkg exploded"),
            NOW,
            9,
        );
        assert!(r.dispatched.is_empty());
        assert_eq!(r.unresolvable, 1);
        assert!(
            matches!(&r.assessed[0].verdict, Verdict::Unresolvable { error } if error.contains("pkg exploded")),
            "{:?}",
            r.assessed
        );
    }

    fn cache_with(verdict: Verdict, at: i64) -> AssessmentCache {
        let cache = AssessmentCache::default();
        cache.record(
            &Report {
                assessed: vec![Assessment {
                    composition: "img".into(),
                    descriptor_sha256: "d1".into(),
                    verdict,
                }],
                ..Default::default()
            },
            at,
        );
        cache
    }

    #[test]
    fn a_cached_countdown_ages_with_the_clock() {
        let cache = cache_with(Verdict::HeldOff { seconds_remaining: 600 }, 1000);
        assert_eq!(
            cache.current("img", "d1", Some(500), 1100),
            Some(Verdict::HeldOff { seconds_remaining: 500 })
        );
        assert_eq!(
            cache.current("img", "d1", Some(500), 5000),
            Some(Verdict::HeldOff { seconds_remaining: 0 })
        );
        let cache = cache_with(Verdict::Backoff { seconds_remaining: 60, failures: 2 }, 1000);
        assert_eq!(
            cache.current("img", "d1", None, 1030),
            Some(Verdict::Backoff { seconds_remaining: 30, failures: 2 })
        );
    }

    #[test]
    fn a_moved_descriptor_voids_the_cached_verdict() {
        let cache = cache_with(Verdict::UpToDate, 1000);
        assert_eq!(cache.current("img", "d2", Some(500), 1100), None);
        assert_eq!(cache.current("other", "d1", Some(500), 1100), None);
    }

    #[test]
    fn a_publish_after_the_pass_reads_up_to_date() {
        let cache = cache_with(
            Verdict::ClosureChanged { from: "a".into(), to: "b".into() },
            1000,
        );
        assert!(matches!(
            cache.current("img", "d1", Some(900), 1100),
            Some(Verdict::ClosureChanged { .. })
        ));
        assert_eq!(cache.current("img", "d1", Some(1050), 1100), Some(Verdict::UpToDate));
    }

    #[test]
    fn a_composition_missing_from_a_full_pass_is_evicted() {
        let assessed = |name: &str| Assessment {
            composition: name.into(),
            descriptor_sha256: "d1".into(),
            verdict: Verdict::UpToDate,
        };
        let cache = AssessmentCache::default();
        cache.record(&Report { assessed: vec![assessed("A"), assessed("B")], ..Default::default() }, 1000);
        assert_eq!(cache.current("B", "d1", None, 1000), Some(Verdict::UpToDate));
        cache.record(&Report { assessed: vec![assessed("A")], ..Default::default() }, 1100);
        assert_eq!(cache.current("A", "d1", None, 1100), Some(Verdict::UpToDate));
        assert_eq!(cache.current("B", "d1", None, 1100), None);
    }
}
