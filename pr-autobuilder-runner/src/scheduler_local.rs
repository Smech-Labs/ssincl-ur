//! Single-machine, in-process [`Scheduler`] implementation.
//!
//! `LocalScheduler` is the runner's default scheduler. It walks a
//! recipe registry through [`autobuilder_deps::load`] +
//! [`autobuilder_deps::order`], persists a [`Run`] plus one
//! `Pending`-state [`Job`] per recipe into a [`StateStore`], and
//! returns the new [`RunId`].
//!
//! Scope of the current implementation (the "skeleton"):
//!
//! - Full-registry dispatch only. A request with `recipe = Some(...)`
//!   for a single-recipe closure dispatch returns
//!   [`Error::NotImplemented`]; that path needs a closure helper in
//!   `autobuilder-deps` that we have not authored yet.
//! - No per-layer fanout, no worker spawn, no SSE event emission.
//!   Those land in subsequent implementing-phase chunks.
//! - `cancel_run` is stubbed; cancellation requires the worker
//!   harness to exist first.
//! - The Run's `registry_sha` is recorded as the empty string. Future
//!   work threads the registry's `git_sha` through here once a
//!   "registry pinned at commit X" notion lives in autobuilder-deps.
//! - The DAG is always computed against [`Stage::Native`]; bootstrap-
//!   stage selection lands when the stage repo config grows a stage
//!   marker.
//!
//! These gaps are documented in STATUS.toml. The trait surface
//! [`Scheduler`] does not change as they fill in.

use std::collections::BTreeMap;
use std::sync::Arc;

use autobuilder_api::{
    Job, JobEvent, JobId, JobState, RecipeName, RegistryName, Run, RunId, RunSummary,
    StageRepoName,
};
use autobuilder_deps::{Stage, load as load_registry, order as compute_order};

use crate::Error;
use crate::config::RegistryConfig;
use crate::scheduler::{DispatchRequest, Scheduler};
use crate::state::{JobFilter, StateStore};

/// Build a [`LocalScheduler`] from a list of registry configurations
/// and a shared [`StateStore`].
pub struct LocalScheduler {
    registries: BTreeMap<String, RegistryConfig>,
    state: Arc<dyn StateStore>,
}

impl std::fmt::Debug for LocalScheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.registries.keys().map(String::as_str).collect();
        f.debug_struct("LocalScheduler")
            .field("registries", &names)
            .finish_non_exhaustive()
    }
}

impl LocalScheduler {
    pub fn new(registries: Vec<RegistryConfig>, state: Arc<dyn StateStore>) -> Self {
        let map: BTreeMap<String, RegistryConfig> = registries
            .into_iter()
            .map(|r| (r.name.clone(), r))
            .collect();
        LocalScheduler {
            registries: map,
            state,
        }
    }

    fn lookup_registry(&self, name: &RegistryName) -> Result<&RegistryConfig, Error> {
        self.registries
            .get(name.as_str())
            .ok_or_else(|| Error::RegistryUnknown(name.as_str().to_string()))
    }
}

impl Scheduler for LocalScheduler {
    fn dispatch_run(&self, req: DispatchRequest) -> Result<RunId, Error> {
        let DispatchRequest {
            registry,
            recipe,
            mode,
            trigger,
        } = req;

        if recipe.is_some() {
            return Err(Error::NotImplemented);
        }

        let cfg = self.lookup_registry(&registry)?;
        let parsed = load_registry(&cfg.local_path)?;
        let order = compute_order(&parsed, Stage::Native)?;

        let run_id = mint_run_id();
        let recipes_total: usize = order.layers.iter().map(|l| l.len()).sum();
        let layers_total = order.layers.len();

        let run = Run {
            id: run_id.clone(),
            trigger,
            mode,
            registry: registry.clone(),
            registry_sha: String::new(),
            stage_repo: StageRepoName::from(cfg.default_stage_repo.as_str()),
            started_at: now_rfc3339(),
            finished_at: None,
            summary: RunSummary {
                layers_total: layers_total as u32,
                layers_done: 0,
                recipes_total: recipes_total as u32,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: 0,
            },
        };
        self.state.create_run(&run)?;

        for (layer_idx, layer) in order.layers.iter().enumerate() {
            for recipe_name in layer {
                let job = Job {
                    id: mint_job_id(),
                    run_id: run_id.clone(),
                    recipe: RecipeName::from(recipe_name.as_str()),
                    layer: layer_idx as u32,
                    state: JobState::Pending,
                    started_at: None,
                    finished_at: None,
                    duration_s: None,
                    artifacts: Vec::new(),
                };
                self.state.create_job(&job)?;
            }
        }

        Ok(run_id)
    }

    /// Cancel a dispatched run.
    ///
    /// Semantics, v0:
    ///
    /// - Looks up the run. Returns [`Error::RunNotFound`] for unknown.
    /// - Returns [`Error::Conflict`] if the run already has
    ///   `finished_at` set.
    /// - Marks every `Pending` job in the run as `Cancelled`, emits a
    ///   `StateChange` event for each, increments `recipes_skip`, and
    ///   sets `finished_at` on the run.
    /// - `Running` jobs are **not** interrupted. The state machine has
    ///   no state-check yet on `update_job_state`, so an already-
    ///   running executor task could overwrite a `Cancelled` state on
    ///   its next transition. Acceptable v0 caveat; real interruption
    ///   needs either a watch channel into the executor or a state-
    ///   machine-aware update_job_state. Documented in STATUS.toml.
    fn cancel_run(&self, id: &RunId) -> Result<(), Error> {
        let run = self
            .state
            .get_run(id)?
            .ok_or_else(|| Error::RunNotFound(id.as_str().to_string()))?;

        if run.finished_at.is_some() {
            return Err(Error::Conflict {
                message: format!("run {} already finished", id.as_str()),
            });
        }

        let jobs = self.state.list_jobs(&JobFilter {
            run_id: Some(id.clone()),
            ..Default::default()
        })?;
        let now = now_rfc3339();
        let mut cancelled = 0u32;
        for job in &jobs {
            if job.state == JobState::Pending {
                self.state
                    .update_job_state(&job.id, JobState::Cancelled)?;
                let event = JobEvent::StateChange {
                    ts: now.clone(),
                    from: JobState::Pending,
                    to: JobState::Cancelled,
                };
                self.state.append_event(&job.id, &event)?;
                cancelled += 1;
            }
        }
        let mut summary = run.summary;
        summary.recipes_skip = summary.recipes_skip.saturating_add(cancelled);
        self.state.update_run_summary(id, &summary)?;
        self.state.set_run_finished_at(id, &now)?;
        Ok(())
    }
}

fn mint_run_id() -> RunId {
    RunId::from(ulid::Ulid::new().to_string().as_str())
}

fn mint_job_id() -> JobId {
    JobId::from(ulid::Ulid::new().to_string().as_str())
}

/// Current wall-clock time, formatted as an RFC3339 UTC string. If
/// the clock somehow refuses to format (extremely unlikely; would
/// indicate a bug in `time`), fall back to the Unix epoch so the row
/// still inserts.
fn now_rfc3339() -> String {
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}
