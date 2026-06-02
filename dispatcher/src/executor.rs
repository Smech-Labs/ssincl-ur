//! Per-layer run executor.
//!
//! [`LayerExecutor`] walks a previously-dispatched [`Run`] through its
//! layers. For each layer, it transitions every Pending job in that
//! layer to Running, hands it to a [`WorkerHarness`], waits for the
//! worker, transitions to Succeeded / Failed / Cancelled based on the
//! exit, emits a [`JobEvent::StateChange`] per transition, and
//! updates the Run's summary counters. When every layer is done (or
//! the run is aborted in release mode), `finished_at` is stamped.
//!
//! Failure semantics follow `docs/design/autobuilder-pipeline.md`:
//!
//! - [`BuildMode::Release`]: the first failure aborts the run. Every
//!   subsequent Pending job (including jobs later in the same layer
//!   and every job in every later layer) is marked Skipped.
//! - [`BuildMode::Bootstrap`]: per-recipe failures do not halt the
//!   layer or the run. Every job runs; failures are recorded.
//!
//! Scope of the v0 implementation:
//!
//! - Sequential within a layer (one worker at a time). Parallel
//!   intra-layer dispatch lands when the worker harness grows real
//!   subprocess management.
//! - Bootstrap mode does not yet mark downstream-blocked jobs as
//!   Skipped. We don't carry per-job dep edges at this layer; the
//!   layer index alone is not enough to identify the transitive
//!   blocked set. Documented in STATUS.toml as a follow-up.
//! - No SSE event broadcast. Events are persisted via
//!   [`StateStore::append_event`] for future SSE replay; the runtime
//!   broadcast channel arrives with the API server.

use std::sync::{Arc, Condvar, Mutex};

use autobuilder_api::{BuildMode, JobEvent, JobId, JobState, RunId};

use std::path::PathBuf;

use crate::Error;
use crate::config::GcConfig;
use crate::event_bus::{EventBus, EventMessage};
use crate::state::{JobFilter, StateStore};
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
        let mut available = self.available.lock().unwrap();
        while *available == 0 {
            available = self.cv.wait(available).unwrap();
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
        let mut available = self.gate.available.lock().unwrap();
        *available += 1;
        self.gate.cv.notify_one();
    }
}

/// Walks dispatched runs through their layers.
pub struct LayerExecutor {
    state: Arc<dyn StateStore>,
    harness: Arc<dyn WorkerHarness>,
    bus: Arc<EventBus>,
    gate: BuildGate,
    /// When set, a job's `work/<job-id>/` tree is reaped the instant it
    /// reaches `Succeeded` -- its artefacts are already published, so
    /// the build tree is pure derived output. `None` disables eager
    /// reap (the periodic sweep still runs). See [`Self::with_eager_gc`].
    gc_work_root: Option<PathBuf>,
}

impl std::fmt::Debug for LayerExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LayerExecutor").finish_non_exhaustive()
    }
}

impl LayerExecutor {
    pub fn new(
        state: Arc<dyn StateStore>,
        harness: Arc<dyn WorkerHarness>,
        bus: Arc<EventBus>,
        max_parallel_builds: usize,
    ) -> Self {
        LayerExecutor {
            state,
            harness,
            bus,
            gate: BuildGate::new(max_parallel_builds),
            gc_work_root: None,
        }
    }

    /// Enable eager reclamation of succeeded jobs' work dirs. When
    /// `gc.enabled`, a job's `<state_dir>/work/<job-id>/` is removed
    /// the moment it reaches `Succeeded`. A disabled `gc` leaves eager
    /// reap off; the daemon's periodic sweep is configured separately.
    pub fn with_eager_gc(mut self, state_dir: &std::path::Path, gc: &GcConfig) -> Self {
        if gc.enabled {
            self.gc_work_root = Some(state_dir.join("work"));
        }
        self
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
        // list_jobs orders by (layer ASC, recipe ASC, id ASC) so this
        // is already in execution order, but re-sort defensively in
        // case a backend ever changes that contract.
        jobs.sort_by(|a, b| {
            a.layer
                .cmp(&b.layer)
                .then_with(|| a.recipe.as_str().cmp(b.recipe.as_str()))
                .then_with(|| a.id.as_str().cmp(b.id.as_str()))
        });

        let max_layer = jobs.iter().map(|j| j.layer).max().unwrap_or(0);
        let mut summary = run.summary;
        let mut aborted = false;

        for layer in 0..=max_layer {
            for job in jobs.iter().filter(|j| j.layer == layer) {
                if aborted {
                    if self.transition(&job.id, JobState::Pending, JobState::Skipped)? {
                        summary.recipes_skip += 1;
                    }
                    continue;
                }

                // Cap concurrent workers across all in-flight runs:
                // block until a build slot is free before claiming the
                // job, so a job only enters Running once a worker can
                // actually start. The permit is released when it drops
                // at the end of this iteration (or on early return).
                let _permit = self.gate.acquire();

                // Pending -> Running. Refused transitions mean the job
                // was cancelled out-of-band (e.g., via DELETE /jobs/
                // {id} between dispatch and execute). Skip silently;
                // counters were already updated by the cancellation
                // path.
                if !self.transition(&job.id, JobState::Pending, JobState::Running)? {
                    continue;
                }

                let handle = self.harness.spawn(&job.id)?;
                let exit = self.harness.wait(handle)?;

                let new_state = match &exit {
                    WorkerExit::Ok => JobState::Succeeded,
                    WorkerExit::Failed { .. } => JobState::Failed,
                    WorkerExit::Killed { .. } => JobState::Cancelled,
                };
                self.transition(&job.id, JobState::Running, new_state)?;

                if matches!(new_state, JobState::Succeeded) {
                    if let Some(root) = &self.gc_work_root {
                        match crate::gc::reap_work_dir_now(root, job.id.as_str()) {
                            Ok(bytes) => eprintln!(
                                "gc: reaped succeeded work dir {} ({bytes} bytes)",
                                job.id.as_str()
                            ),
                            Err(e) => eprintln!(
                                "gc: failed to reap work dir {}: {e}",
                                job.id.as_str()
                            ),
                        }
                    }
                }

                match new_state {
                    JobState::Succeeded => summary.recipes_ok += 1,
                    JobState::Failed => {
                        summary.recipes_fail += 1;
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
                    JobState::Cancelled => summary.recipes_skip += 1,
                    _ => {}
                }
            }
            summary.layers_done = layer + 1;
            self.state.update_run_summary(run_id, &summary)?;
        }

        self.state
            .set_run_finished_at(run_id, &now_rfc3339())?;
        Ok(())
    }

    /// Returns true if the transition was applied (state changed),
    /// false if the job was already in a terminal state (refused).
    /// The StateChange event is appended only on a successful
    /// transition, and the same event is broadcast over the
    /// [`EventBus`] for live-tail subscribers.
    fn transition(&self, id: &JobId, from: JobState, to: JobState) -> Result<bool, Error> {
        let changed = self.state.update_job_state(id, to)?;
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
}

/// Wall-clock time formatted as an RFC3339 UTC string.
fn now_rfc3339() -> String {
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

