//! Run executor.
//!
//! [`RunExecutor`] walks a previously-dispatched [`Run`]'s jobs in
//! order. It transitions each Pending job to Running, hands it to a
//! [`WorkerHarness`], waits for the worker, transitions to Succeeded /
//! Failed / Cancelled based on the exit, emits a
//! [`JobEvent::StateChange`] per transition, and updates the Run's
//! summary counters. When every job is done (or the run is aborted in
//! release mode), `finished_at` is stamped.
//!
//! Failure semantics follow `docs/design/autobuilder-pipeline.md`:
//!
//! - [`BuildMode::Release`]: the first failure aborts the run. Every
//!   subsequent Pending job is marked Skipped.
//! - [`BuildMode::Bootstrap`]: per-recipe failures do not halt the
//!   run. Every job runs; failures are recorded.
//!
//! Jobs within a run execute sequentially (one worker at a time);
//! concurrency across runs is capped by the shared build gate.

use std::sync::{Arc, Condvar, Mutex};

use autobuilder_api::{BuildMode, JobEvent, JobFailureKind, JobId, JobState, RunId, RunSummary};

use std::path::PathBuf;

use crate::Error;
use crate::clock::now_rfc3339;
use crate::config::GcConfig;
use crate::event_bus::{EventBus, EventMessage};
use crate::publisher::StageRepoPublisher;
use crate::state::{JobFilter, RunRecord, StateStore};
use crate::worker::{WorkerExit, WorkerHarness};

/// A blocking counting semaphore that caps how many worker
/// subprocesses run at once across every concurrently-executing run.
/// `execute_run` holds one permit for the lifetime of each worker
/// (`config.max_parallel_builds` permits total).
struct BuildGate {
    available: Mutex<usize>,
    cv: Condvar,
}

impl BuildGate {
    fn new(permits: usize) -> Self {
        // Clamp to >=1: a zero gate would deadlock every build.
        BuildGate {
            available: Mutex::new(permits.max(1)),
            cv: Condvar::new(),
        }
    }

    /// Block until a build slot is free, then take it. The returned
    /// permit releases the slot when dropped.
    fn acquire(&self) -> BuildPermit<'_> {
        // Recover the guard on poison rather than unwrapping: the gate
        // invariant is just an integer counter, so a worker panicking
        // elsewhere while holding this lock must not cascade into an
        // executor-wide abort (matches worker_subprocess.rs::lock_children).
        let mut available = self.available.lock().unwrap_or_else(|e| e.into_inner());
        while *available == 0 {
            available = self.cv.wait(available).unwrap_or_else(|e| e.into_inner());
        }
        *available -= 1;
        BuildPermit { gate: self }
    }
}

/// RAII slot from [`BuildGate::acquire`]. Returns the permit to the
/// gate on drop -- including on panic / early `?` return.
struct BuildPermit<'a> {
    gate: &'a BuildGate,
}

impl Drop for BuildPermit<'_> {
    fn drop(&mut self) {
        // Recover on poison: a panicking permit drop here would
        // double-panic and abort the process. Releasing the slot is a
        // counter increment, safe to do on a poisoned-but-recovered guard.
        let mut available = self.gate.available.lock().unwrap_or_else(|e| e.into_inner());
        *available += 1;
        self.gate.cv.notify_one();
    }
}

/// Walks dispatched runs through their jobs.
pub struct RunExecutor {
    state: Arc<dyn StateStore>,
    harness: Arc<dyn WorkerHarness>,
    bus: Arc<EventBus>,
    gate: BuildGate,
    /// Awaited by [`Self::spawn_run`] before it takes a blocking thread, so
    /// queued runs wait on the async side instead of parking a thread each.
    run_slots: Arc<tokio::sync::Semaphore>,
    capacity: usize,
    /// When set, a *registry* job's `work/<job-id>/` tree is reaped the
    /// instant it reaches `Succeeded` -- its artefacts are already
    /// published, so the build tree is pure derived output. Scratch-class
    /// runs ([`is_scratch_class`]) are exempt: they are operator-initiated
    /// and review-bound, so their trees survive for the periodic sweep's
    /// retention window. `None` disables eager reap entirely (the periodic
    /// sweep still runs). See [`Self::with_eager_gc`].
    gc_work_root: Option<PathBuf>,
    /// When set, `execute_run` writes a `runs/<run-id>/manifest.toml`
    /// run record into the run's stage repo on completion (registry
    /// runs only -- scratch runs are throwaway and skipped). `None`
    /// leaves the write off. See [`Self::with_run_record_sink`].
    run_record_sink: Option<Arc<dyn StageRepoPublisher>>,
}

impl std::fmt::Debug for RunExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunExecutor").finish_non_exhaustive()
    }
}

impl RunExecutor {
    pub fn new(
        state: Arc<dyn StateStore>,
        harness: Arc<dyn WorkerHarness>,
        bus: Arc<EventBus>,
        max_parallel_builds: usize,
    ) -> Self {
        RunExecutor {
            state,
            harness,
            bus,
            gate: BuildGate::new(max_parallel_builds),
            run_slots: Arc::new(tokio::sync::Semaphore::new(max_parallel_builds.clamp(1, tokio::sync::Semaphore::MAX_PERMITS))),
            capacity: max_parallel_builds.max(1),
            gc_work_root: None,
            run_record_sink: None,
        }
    }

    /// Configured worker-slot capacity: the most concurrent build
    /// subprocesses the gate ever admits (`config.max_parallel_builds`,
    /// clamped to >=1 to mirror the gate). Drives the `/api/v1/slots`
    /// saturation view.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Enable eager reclamation of succeeded jobs' work dirs. When
    /// `gc.enabled`, a registry job's `<work_root>/<job-id>/` is
    /// removed the moment it reaches `Succeeded`; scratch-class runs are
    /// exempt (see [`Self::execute_run`]). A disabled `gc` leaves eager
    /// reap off; the daemon's periodic sweep is configured separately.
    pub fn with_eager_gc(mut self, work_root: &std::path::Path, gc: &GcConfig) -> Self {
        if gc.enabled {
            self.gc_work_root = Some(work_root.to_path_buf());
        }
        self
    }

    /// Attach a stage-repo sink that receives a `runs/<run-id>/
    /// manifest.toml` record when a run finishes. The record is what
    /// the read side (dispatch-web `/local/runs`) enumerates. Only
    /// registry runs are recorded; scratch runs are skipped.
    pub fn with_run_record_sink(mut self, sink: Arc<dyn StageRepoPublisher>) -> Self {
        self.run_record_sink = Some(sink);
        self
    }

    /// Execute `run_id` in the background: wait for a run slot on the async
    /// side, then drive [`Self::execute_run`] on a blocking thread that holds
    /// the slot. At most `max_parallel_builds` runs occupy a blocking thread.
    /// Must be called from within a tokio runtime; `label` prefixes the error log.
    pub fn spawn_run(self: &Arc<Self>, run_id: RunId, label: &'static str) -> tokio::task::JoinHandle<()> {
        let exec = Arc::clone(self);
        let slots = Arc::clone(&self.run_slots);
        tokio::spawn(async move {
            let Ok(permit) = slots.acquire_owned().await else {
                return;
            };
            let id = run_id.clone();
            let done = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                exec.execute_run(&id)
            })
            .await;
            match done {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("{label}: execute_run({}) failed: {e}", run_id.as_str()),
                Err(e) => eprintln!("{label}: execute_run({}) task failed: {e}", run_id.as_str()),
            }
        })
    }

    /// Execute a previously-dispatched run to completion. Returns when
    /// every job has reached a terminal state and the run's
    /// `finished_at` has been set.
    pub fn execute_run(&self, run_id: &RunId) -> Result<(), Error> {
        let run = self
            .state
            .get_run(run_id)?
            .ok_or_else(|| Error::RunNotFound(run_id.as_str().to_string()))?;

        let mut jobs = self.state.list_jobs(&JobFilter {
            run_id: Some(run_id.clone()),
            ..Default::default()
        })?;
        // list_jobs orders by (recipe ASC, id ASC) so this is already in
        // execution order, but re-sort defensively in case a backend ever
        // changes that contract.
        jobs.sort_by(|a, b| {
            a.recipe
                .as_str()
                .cmp(b.recipe.as_str())
                .then_with(|| a.id.as_str().cmp(b.id.as_str()))
        });

        // Scratch-class runs (bare scratch dispatches and designer
        // closure members) are operator-initiated and exist to be
        // reviewed; their work trees are kept for the periodic sweep's
        // retention window instead of being reaped the instant they
        // succeed. Only convergence (registry) runs reap eagerly.
        let scratch_run = is_scratch_class(&run);
        let mut delta = RunSummary {
            recipes_total: 0,
            recipes_ok: 0,
            recipes_fail: 0,
            recipes_skip: 0,
        };
        let mut aborted = run.mode == BuildMode::Release
            && jobs.iter().any(|j| j.state == JobState::Failed);

        for job in &jobs {
            if aborted {
                if self.transition_logged(&job.id, JobState::Pending, JobState::Skipped) {
                    delta.recipes_skip += 1;
                }
                continue;
            }

            // Cap concurrent workers across all in-flight runs:
            // block until a build slot is free before claiming the
            // job, so a job only enters Running once a worker can
            // actually start. The permit is released when it drops
            // at the end of this iteration (or on early return).
            let _permit = self.gate.acquire();

            // Refused: cancelled out-of-band, and the canceller counted it.
            if !self.transition_logged(&job.id, JobState::Pending, JobState::Running) {
                continue;
            }

            let mut harness_failed = false;
            let waited = match self.harness.spawn(&job.id) {
                Ok(handle) => {
                    // Force-cancelled between the claim and the spawn: the canceller found no worker to kill.
                    if matches!(self.state.get_job(&job.id), Ok(Some(j)) if j.state == JobState::Cancelled) {
                        let _ = self.harness.cancel(&job.id);
                    }
                    self.harness.wait(handle)
                }
                Err(e) => Err(e),
            };
            let exit = match waited {
                Ok(exit) => exit,
                Err(e) => {
                    eprintln!(
                        "converge: worker harness error for recipe {} job {}: {e}",
                        job.recipe.as_str(),
                        job.id.as_str()
                    );
                    harness_failed = true;
                    WorkerExit::Failed { exit_code: -1 }
                }
            };

            let new_state = match &exit {
                WorkerExit::Ok => JobState::Succeeded,
                WorkerExit::Failed { .. } => JobState::Failed,
                // A kill AFTER the artifact published must not void a
                // committed build. The worker records artifacts before the
                // advisory (non-fatal) check phase, so their presence means
                // the publish succeeded and the kill only interrupted the
                // check -- an out-of-band cancel, a converger reset, a
                // restart, the check timeout. That lands Succeeded. Only a
                // kill BEFORE publish (early cancel, crash mid-build) is
                // Cancelled.
                WorkerExit::Killed { .. } => {
                    if self.published_before_kill(&job.id) {
                        eprintln!(
                            "converge: job {} killed during advisory check after publish; \
                             landing Succeeded (see logs/{}.log)",
                            job.id.as_str(),
                            job.id.as_str(),
                        );
                        JobState::Succeeded
                    } else {
                        JobState::Cancelled
                    }
                }
            };
            let landed = self.transition_logged(&job.id, JobState::Running, new_state);
            if harness_failed {
                if let Err(e) = self.state.set_job_failure_kind(&job.id, JobFailureKind::Other) {
                    eprintln!("converge: set failure_kind for job {}: {e}", job.id.as_str());
                }
            }

            if !landed {
                continue;
            }

            if matches!(new_state, JobState::Succeeded) && !scratch_run {
                if let Some(root) = &self.gc_work_root {
                    match crate::gc::reap_work_dir_now(root, job.id.as_str()) {
                        Ok(bytes) => eprintln!(
                            "gc: reaped succeeded work dir {} ({})",
                            job.id.as_str(),
                            crate::gc::fmt_bytes(bytes)
                        ),
                        Err(e) => eprintln!(
                            "gc: failed to reap work dir {}: {e}",
                            job.id.as_str()
                        ),
                    }
                }
            }

            match new_state {
                JobState::Succeeded => delta.recipes_ok += 1,
                JobState::Failed => {
                    delta.recipes_fail += 1;
                    // Bubble the failure to the daemon's stderr (-> service
                    // journal). Without this a build failure is silent
                    // outside the per-job log file: the operator sees
                    // nothing in `journalctl` and convergence keeps the
                    // recipe "buildable". Name the recipe, job, exit code,
                    // and point at the log that carries the detail.
                    let code = match &exit {
                        WorkerExit::Failed { exit_code } => *exit_code,
                        _ => -1,
                    };
                    eprintln!(
                        "converge: build FAILED: recipe {} job {} (exit {code}); see logs/{}.log",
                        job.recipe.as_str(),
                        job.id.as_str(),
                        job.id.as_str()
                    );
                    if run.mode == BuildMode::Release {
                        aborted = true;
                    }
                }
                JobState::Cancelled => delta.recipes_skip += 1,
                _ => {}
            }
        }
        self.state.add_run_summary(run_id, &delta)?;

        // A graceful shutdown flips a Running job to Interrupted under us;
        // the run stays open so the startup reconcile resumes it.
        let live = self
            .state
            .list_jobs(&JobFilter {
                run_id: Some(run_id.clone()),
                ..Default::default()
            })?
            .iter()
            .any(|j| {
                !matches!(
                    j.state,
                    JobState::Succeeded | JobState::Failed | JobState::Cancelled | JobState::Skipped
                )
            });
        if live {
            eprintln!(
                "converge: run {} left a job unfinished; leaving it open",
                run_id.as_str()
            );
            return Ok(());
        }
        self.state
            .set_run_finished_at(run_id, &now_rfc3339())?;
        self.write_run_record(run_id);
        Ok(())
    }

    /// Best-effort publish of the finished run's `runs/<run-id>/
    /// manifest.toml`. Skips scratch runs (throwaway; the read side
    /// does not enumerate them) and any run whose stage repo the sink
    /// does not know. A write failure is logged, never propagated --
    /// the run itself already completed.
    fn write_run_record(&self, run_id: &RunId) {
        let Some(sink) = &self.run_record_sink else {
            return;
        };
        let run = match self.state.get_run(run_id) {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(e) => {
                eprintln!(
                    "run-record: get_run({}) failed: {e}",
                    run_id.as_str()
                );
                return;
            }
        };
        if is_scratch_class(&run) {
            return;
        }
        let jobs = match self.state.list_jobs(&JobFilter {
            run_id: Some(run_id.clone()),
            ..Default::default()
        }) {
            Ok(j) => j,
            Err(e) => {
                eprintln!(
                    "run-record: list_jobs({}) failed: {e}",
                    run_id.as_str()
                );
                return;
            }
        };
        let stage_repo = run.stage_repo.clone();
        let record = RunRecord { run, jobs };
        if let Err(e) = sink.write_run_record(&stage_repo, &record) {
            eprintln!(
                "run-record: write {}/{} failed: {e}",
                stage_repo.as_str(),
                run_id.as_str()
            );
        }
    }

    /// A store error is logged and read as not applied so the run still finishes.
    fn transition_logged(&self, id: &JobId, from: JobState, to: JobState) -> bool {
        self.transition(id, from, to).unwrap_or_else(|e| {
            eprintln!("converge: job {} {from:?} -> {to:?} failed: {e}", id.as_str());
            false
        })
    }

    /// Returns true if the transition was applied (state changed),
    /// false if the job had already left `from` (refused).
    /// The StateChange event is appended only on a successful
    /// transition, and the same event is broadcast over the
    /// [`EventBus`] for live-tail subscribers.
    fn transition(&self, id: &JobId, from: JobState, to: JobState) -> Result<bool, Error> {
        let changed = self.state.update_job_state_if(id, from, to)?;
        if changed {
            let event = JobEvent::StateChange {
                ts: now_rfc3339(),
                from,
                to,
            };
            let cursor = self.state.append_event(id, &event)?;
            self.bus.publish(EventMessage {
                job_id: id.clone(),
                cursor,
                event,
            });
        }
        Ok(changed)
    }

    /// True when the job already recorded published artifacts -- the build's
    /// durable success milestone, written by the worker before the advisory
    /// check phase. Used to keep a kill during that phase (out-of-band cancel,
    /// converger reset, restart, check timeout) from voiding a committed build.
    /// A read error or unknown job is treated as "not published" so a genuine
    /// mid-build kill still lands Cancelled.
    fn published_before_kill(&self, id: &JobId) -> bool {
        matches!(self.state.get_job(id), Ok(Some(job)) if !job.artifacts.is_empty())
    }
}

/// A scratch-class run is either a bare scratch dispatch or a designer
/// closure member -- both carry the `_scratch` registry sentinel and a
/// `recipe_path`. They are operator-initiated and review-bound, so they
/// opt out of eager work-dir reap and of run-record publishing.
///
/// A compose run opts out of the same two, for the opposite reason: not
/// that they are premature, but that neither exists. It publishes to the
/// image store rather than a stage repo, so there is no repo to write a
/// run record into (`_images` is a sentinel, and the sink would decline it
/// anyway, noisily); and its worker composes through `pkg` rather than a
/// build tree, so `work/<job-id>` is never created and reaping it is a
/// walk to nowhere.
pub(crate) fn is_scratch_class(run: &autobuilder_api::Run) -> bool {
    run.registry.as_str() == "_scratch"
        || run.recipe_path.is_some()
        || run.kind == autobuilder_api::JobKind::Compose
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn build_gate_recovers_from_poisoned_mutex() {
        let gate = Arc::new(BuildGate::new(1));

        // Poison the gate mutex by panicking while holding the lock.
        let g = Arc::clone(&gate);
        let h = std::thread::spawn(move || {
            let _guard = g.available.lock().unwrap();
            panic!("poison the gate");
        });
        assert!(h.join().is_err());
        assert!(gate.available.is_poisoned());

        // acquire must still hand out a permit despite the poison
        // (pre-fix this unwrapped and panicked), taking the slot 1 -> 0.
        let permit = gate.acquire();
        assert_eq!(*gate.available.lock().unwrap_or_else(|e| e.into_inner()), 0);

        // Dropping the permit must not double-panic and must restore
        // the slot 0 -> 1.
        drop(permit);
        assert_eq!(*gate.available.lock().unwrap_or_else(|e| e.into_inner()), 1);
    }

    fn run_with(registry: &str, recipe_path: Option<&str>) -> autobuilder_api::Run {
        use autobuilder_api::{JobKind, RegistryName, RunSummary, StageRepoName, Trigger};
        autobuilder_api::Run {
            id: RunId::from("r"),
            trigger: Trigger::Manual { operator: "op".into() },
            mode: BuildMode::Bootstrap,
            kind: JobKind::Build,
            registry: RegistryName::from(registry),
            registry_sha: String::new(),
            stage_repo: StageRepoName::from("stage"),
            started_at: String::new(),
            finished_at: None,
            summary: RunSummary {
                recipes_total: 0,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: recipe_path.map(str::to_string),
        }
    }

    #[test]
    fn debug_names_the_executor() {
        let exec = RunExecutor::new(
            Arc::new(crate::SqliteStateStore::open_in_memory().unwrap()),
            Arc::new(crate::worker::NoopWorkerHarness),
            Arc::new(EventBus::new(16)),
            1,
        );
        assert!(format!("{exec:?}").contains("RunExecutor"));
    }

    #[test]
    fn scratch_class_covers_sentinel_and_recipe_path() {
        // Bare scratch dispatch: sentinel registry + recipe_path.
        assert!(is_scratch_class(&run_with("_scratch", Some("/r/foo"))));
        // Designer closure member: recipe_path set under any registry name.
        assert!(is_scratch_class(&run_with("stage1-core", Some("/r/foo"))));
        // Registry convergence run: no recipe_path, real registry.
        assert!(!is_scratch_class(&run_with("stage1-core", None)));
    }
}

