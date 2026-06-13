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

use autobuilder_api::{BuildMode, Trigger};
use autobuilder_api::{
    Job, JobEvent, JobId, JobState, RecipeName, RegistryName, Run, RunId, RunSummary,
    StageRepoName,
};
use autobuilder_deps::{Stage, load as load_registry, order as compute_order};

use crate::Error;
use crate::clock::now_rfc3339;
use crate::config::RegistryConfig;
use crate::scheduler::{DispatchKind, DispatchRequest, Scheduler};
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

impl LocalScheduler {
    fn dispatch_registry(
        &self,
        registry: RegistryName,
        recipe: Option<RecipeName>,
        mode: BuildMode,
        trigger: Trigger,
    ) -> Result<RunId, Error> {
        if let Some(name) = recipe {
            return self.dispatch_single_recipe(registry, name, mode, trigger);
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
            recipe_path: None,
        };
        self.state.create_run(&run)?;

        for (layer_idx, layer) in order.layers.iter().enumerate() {
            for recipe_name in layer {
                let nvr = parsed.recipes.get(recipe_name);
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
                    log_path: None,
                    failure_kind: None,
                    version: nvr.map(|r| r.version.clone()).unwrap_or_default(),
                    release: nvr.map(|r| r.release).unwrap_or(0),
                };
                self.state.create_job(&job)?;
            }
        }

        Ok(run_id)
    }

    /// Single-recipe registry dispatch: mint a Run with exactly one
    /// Job for `recipe` in `registry`. No DAG walk, no closure
    /// expansion.
    ///
    /// Semantics: the operator is asking for `<pkg>` to be rebuilt
    /// against the current autobuilder ruleset. The recipe's build
    /// dependencies are assumed already present in the registry's
    /// stage repo (this is a rebuild, not a from-scratch build);
    /// the worker fetches them from there as normal. Reverse-
    /// dependency cascades are emitted by `autobuilder-rebuild`
    /// after this Job's artifact lands, not synthesized here.
    ///
    /// Validation: the recipe must be a known member of the
    /// registry's parsed manifest. Unknown recipe -> `ConfigInvalid`
    /// (HTTP 400 at the API boundary), not `NotImplemented`.
    fn dispatch_single_recipe(
        &self,
        registry: RegistryName,
        recipe: RecipeName,
        mode: BuildMode,
        trigger: Trigger,
    ) -> Result<RunId, Error> {
        let cfg = self.lookup_registry(&registry)?;
        let parsed = load_registry(&cfg.local_path)?;
        let recipe_deps = autobuilder_deps::RecipeName::from(recipe.as_str());
        if !parsed.recipes.contains_key(&recipe_deps) {
            return Err(Error::ConfigInvalid {
                message: format!(
                    "recipe '{}' is not a member of registry '{}'",
                    recipe.as_str(),
                    registry.as_str()
                ),
            });
        }

        let run_id = mint_run_id();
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
                layers_total: 1,
                layers_done: 0,
                recipes_total: 1,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: None,
        };
        self.state.create_run(&run)?;

        let nvr = parsed.recipes.get(&recipe_deps);
        let job = Job {
            id: mint_job_id(),
            run_id: run_id.clone(),
            recipe,
            layer: 0,
            state: JobState::Pending,
            started_at: None,
            finished_at: None,
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: nvr.map(|r| r.version.clone()).unwrap_or_default(),
            release: nvr.map(|r| r.release).unwrap_or(0),
        };
        self.state.create_job(&job)?;

        Ok(run_id)
    }

    /// Scratch dispatch: read `recipe.toml` at `recipe_path`, mint a
    /// single-job run that publishes to `stage_repo`. No registry,
    /// no DAG walk, no closure expansion.
    ///
    /// The "registry" field of the persisted `Run` carries the
    /// sentinel value `_scratch` so the schema invariant (registry
    /// always non-empty) holds; the worker recognises this sentinel
    /// or, equivalently, the presence of `recipe_path` and skips the
    /// registry-walking path.
    fn dispatch_scratch(
        &self,
        recipe_path: std::path::PathBuf,
        stage_repo: StageRepoName,
        closure_store: Option<std::path::PathBuf>,
        mode: BuildMode,
        trigger: Trigger,
    ) -> Result<RunId, Error> {
        if !recipe_path.is_absolute() {
            return Err(Error::ConfigInvalid {
                message: format!(
                    "scratch dispatch: recipe_path {} must be absolute",
                    recipe_path.display()
                ),
            });
        }
        if let Some(store) = &closure_store {
            if !store.is_absolute() {
                return Err(Error::ConfigInvalid {
                    message: format!(
                        "scratch dispatch: closure_store {} must be absolute",
                        store.display()
                    ),
                });
            }
        }
        if !recipe_path.is_dir() {
            return Err(Error::ConfigInvalid {
                message: format!(
                    "scratch dispatch: recipe_path {} is not a directory",
                    recipe_path.display()
                ),
            });
        }
        // Validate by reading recipe.toml; fail fast if missing /
        // malformed so the operator sees the error on dispatch, not
        // post hoc from a failed worker.
        let recipe_toml = autobuilder_deps::read_recipe_toml(&recipe_path)
            .map_err(|e| Error::ConfigInvalid {
                message: format!("scratch dispatch: {e}"),
            })?;
        let recipe_name = RecipeName::from(recipe_toml.recipe.name.as_str());

        // Validate the stage repo is configured. The worker also
        // checks, but again -- fail fast.
        if !self
            .state
            .list_runs(&stage_repo)
            .ok()
            .map(|_| true)
            .unwrap_or(true)
        {
            // list_runs returns Ok on unknown stage repo names today;
            // the worker is the real enforcement point. This branch
            // is defensive.
        }

        let run_id = mint_run_id();
        let run = Run {
            id: run_id.clone(),
            trigger,
            mode,
            registry: RegistryName::from("_scratch"),
            registry_sha: String::new(),
            stage_repo: stage_repo.clone(),
            started_at: now_rfc3339(),
            finished_at: None,
            summary: RunSummary {
                layers_total: 1,
                layers_done: 0,
                recipes_total: 1,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: Some(recipe_path.display().to_string()),
        };
        self.state.create_run(&run)?;
        if let Some(store) = &closure_store {
            self.state
                .set_run_closure_store(&run_id, &store.display().to_string())?;
        }

        let job = Job {
            id: mint_job_id(),
            run_id: run_id.clone(),
            recipe: recipe_name,
            layer: 0,
            state: JobState::Pending,
            started_at: None,
            finished_at: None,
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: recipe_toml.recipe.version.clone(),
            release: recipe_toml.recipe.release,
        };
        self.state.create_job(&job)?;

        Ok(run_id)
    }
}

impl Scheduler for LocalScheduler {
    fn dispatch_run(&self, req: DispatchRequest) -> Result<RunId, Error> {
        let DispatchRequest { kind, mode, trigger } = req;
        match kind {
            DispatchKind::Registry { registry, recipe } => {
                self.dispatch_registry(registry, recipe, mode, trigger)
            }
            DispatchKind::Scratch {
                recipe_path,
                stage_repo,
                closure_store,
            } => self.dispatch_scratch(recipe_path, stage_repo, closure_store, mode, trigger),
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn scheduler() -> LocalScheduler {
        let store = Arc::new(crate::SqliteStateStore::open_in_memory().unwrap());
        LocalScheduler::new(vec![], store)
    }

    fn trigger() -> Trigger {
        Trigger::Manual {
            operator: "tester".into(),
        }
    }

    #[test]
    fn debug_names_the_scheduler() {
        let s = format!("{:?}", scheduler());
        assert!(s.contains("LocalScheduler"), "got {s}");
    }

    #[test]
    fn dispatch_scratch_rejects_a_relative_recipe_path() {
        let err = scheduler()
            .dispatch_scratch(
                PathBuf::from("relative/recipe"),
                StageRepoName::from("scratch"),
                None,
                BuildMode::Release,
                trigger(),
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::ConfigInvalid { ref message } if message.contains("recipe_path") && message.contains("must be absolute")),
            "{err:?}"
        );
    }

    #[test]
    fn dispatch_scratch_rejects_a_relative_closure_store() {
        let err = scheduler()
            .dispatch_scratch(
                PathBuf::from("/abs/recipe"),
                StageRepoName::from("scratch"),
                Some(PathBuf::from("relative/store")),
                BuildMode::Release,
                trigger(),
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::ConfigInvalid { ref message } if message.contains("closure_store") && message.contains("must be absolute")),
            "{err:?}"
        );
    }

    #[test]
    fn dispatch_scratch_rejects_a_recipe_path_that_is_not_a_directory() {
        let err = scheduler()
            .dispatch_scratch(
                PathBuf::from("/nonexistent/scratch/recipe/xyz"),
                StageRepoName::from("scratch"),
                None,
                BuildMode::Release,
                trigger(),
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::ConfigInvalid { ref message } if message.contains("is not a directory")),
            "{err:?}"
        );
    }
}

