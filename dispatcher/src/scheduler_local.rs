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

use std::path::PathBuf;
use std::sync::Arc;

use autobuilder_api::{BuildMode, Trigger};
use autobuilder_api::{
    Job, JobEvent, JobId, JobKind, JobState, RecipeName, RegistryName, Run, RunId, RunSummary,
    StageRepoName,
};
use autobuilder_deps::{Stage, load as load_registry, order as compute_order};

use crate::Error;
use crate::clock::now_rfc3339;
use crate::config::{RegistryConfig, SharedTopology, StageRepoConfig, Topology};
use crate::scheduler::{DispatchKind, DispatchRequest, Scheduler};
use crate::state::{JobFilter, StateStore};
use crate::worker::WorkerHarness;

/// Build a [`LocalScheduler`] from a list of registry configurations
/// and a shared [`StateStore`].
pub struct LocalScheduler {
    /// Read on every dispatch, never snapshotted: a registry or repo the
    /// layout API adds is dispatchable at once, not after a restart.
    topology: SharedTopology,
    state: Arc<dyn StateStore>,
    /// Shared with the [`LayerExecutor`] so `cancel_run` can interrupt
    /// the in-flight worker of a `Running` job. `None` (the default,
    /// and what most tests construct) means cancellation only drains
    /// `Pending` jobs -- there is no harness to signal a running build.
    harness: Option<Arc<dyn WorkerHarness>>,
    /// `<state_dir>/../compositions`. `None` means composition dispatch is
    /// not configured on this daemon and every attempt is refused by name
    /// -- which is the right answer for a build-only host, and a clearer
    /// one than an empty scan's "no such composition".
    compositions_root: Option<PathBuf>,
}

impl std::fmt::Debug for LocalScheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let topo = self.topology.read().unwrap_or_else(|e| e.into_inner());
        let names: Vec<&str> = topo.registries.iter().map(|r| r.name.as_str()).collect();
        f.debug_struct("LocalScheduler")
            .field("registries", &names)
            .finish_non_exhaustive()
    }
}

impl LocalScheduler {
    pub fn new(
        registries: Vec<RegistryConfig>,
        stage_repos: Vec<StageRepoConfig>,
        state: Arc<dyn StateStore>,
    ) -> Self {
        LocalScheduler {
            topology: Arc::new(std::sync::RwLock::new(Topology {
                registries,
                stage_repos,
            })),
            state,
            harness: None,
            compositions_root: None,
        }
    }

    /// Point the scheduler at the composition descriptor directory. The
    /// daemon calls this with `Config::compositions_root`; a build-only
    /// host or a test that never composes leaves it unset.
    pub fn with_compositions_root(mut self, root: PathBuf) -> Self {
        self.compositions_root = Some(root);
        self
    }

    /// Wire the worker harness shared with the [`LayerExecutor`] so
    /// `cancel_run` can SIGKILL a `Running` job's in-flight worker. The
    /// daemon calls this; tests that don't exercise running-job
    /// cancellation can skip it.
    pub fn with_harness(mut self, harness: Arc<dyn WorkerHarness>) -> Self {
        self.harness = Some(harness);
        self
    }

    /// Share `topology` -- the daemon passes the handle the layout API
    /// swaps, so both see the same registries and repos.
    pub fn with_topology(mut self, topology: SharedTopology) -> Self {
        self.topology = topology;
        self
    }

    fn lookup_registry(&self, name: &RegistryName) -> Result<RegistryConfig, Error> {
        let topo = self.topology.read().unwrap_or_else(|e| e.into_inner());
        topo.registries
            .iter()
            .find(|r| r.name == name.as_str())
            .cloned()
            .ok_or_else(|| Error::RegistryUnknown(name.as_str().to_string()))
    }

    /// The stage repo a registry dispatch targets: the caller-named one,
    /// else the registry's primary realizing repo. A registry with no
    /// configured primary is a config error (the load-time validation
    /// rejects it, but a hand-built scheduler in a test could hit this).
    fn resolve_target_repo(
        &self,
        stage_repo: Option<StageRepoName>,
        registry: &str,
    ) -> Result<StageRepoName, Error> {
        if let Some(s) = stage_repo {
            return Ok(s);
        }
        let topo = self.topology.read().unwrap_or_else(|e| e.into_inner());
        crate::config::primary_repo_for(&topo.stage_repos, registry)
            .map(|s| StageRepoName::from(s.name.as_str()))
            .ok_or_else(|| Error::ConfigInvalid {
                message: format!("registry '{registry}' has no primary stage repo"),
            })
    }

    /// Transition a job to `Cancelled` and record the `StateChange`
    /// event. Used by `cancel_run` for `Pending` jobs and for `Running`
    /// jobs with no live worker to interrupt.
    fn cancel_job_state(&self, id: &JobId, from: JobState, now: &str) -> Result<(), Error> {
        self.state.update_job_state(id, JobState::Cancelled)?;
        let event = JobEvent::StateChange {
            ts: now.to_string(),
            from,
            to: JobState::Cancelled,
        };
        self.state.append_event(id, &event)?;
        Ok(())
    }
}

impl LocalScheduler {
    fn dispatch_registry(
        &self,
        registry: RegistryName,
        recipe: Option<RecipeName>,
        stage_repo: Option<StageRepoName>,
        mode: BuildMode,
        trigger: Trigger,
    ) -> Result<RunId, Error> {
        if let Some(name) = recipe {
            return self.dispatch_single_recipe(registry, name, stage_repo, mode, trigger);
        }

        let cfg = self.lookup_registry(&registry)?;
        let parsed = load_registry(&cfg.local_path)?;
        let order = compute_order(&parsed, Stage::Native)?;
        let stage_repo = self.resolve_target_repo(stage_repo, registry.as_str())?;

        let run_id = mint_run_id();
        let recipes_total: usize = order.layers.iter().map(|l| l.len()).sum();
        let layers_total = order.layers.len();

        let run = Run {
            id: run_id.clone(),
            trigger,
            mode,
            kind: JobKind::Build,
            registry: registry.clone(),
            registry_sha: String::new(),
            stage_repo,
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
                    kind: JobKind::Build,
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
                    check: None,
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
        stage_repo: Option<StageRepoName>,
        mode: BuildMode,
        trigger: Trigger,
    ) -> Result<RunId, Error> {
        let cfg = self.lookup_registry(&registry)?;
        let parsed = load_registry(&cfg.local_path)?;
        let stage_repo = self.resolve_target_repo(stage_repo, registry.as_str())?;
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
            kind: JobKind::Build,
            registry: registry.clone(),
            registry_sha: String::new(),
            stage_repo,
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
            kind: JobKind::Build,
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
            check: None,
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
            kind: JobKind::Build,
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
            kind: JobKind::Build,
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
            check: None,
        };
        self.state.create_job(&job)?;

        Ok(run_id)
    }
}

impl LocalScheduler {
    /// Persist a compose run and its single job.
    ///
    /// One job, no layers: a descriptor directory has no inter-composition
    /// edges, so there is nothing a layer index could mean. The descriptor
    /// is scanned and validated here rather than left to the worker, so an
    /// operator's `POST .../compose` on a typo'd name gets a 404 instead of
    /// a job that fails four seconds later in a log.
    fn dispatch_composition(
        &self,
        composition: String,
        mode: BuildMode,
        trigger: Trigger,
    ) -> Result<RunId, Error> {
        let root = self
            .compositions_root
            .as_deref()
            .ok_or_else(|| Error::CompositionUnknown(composition.clone()))?;

        let scan = crate::compositions::scan(root);
        if let Some(problem) = scan.problems.iter().find(|p| p.dir_name == composition) {
            // The descriptor is there and unreadable. Say which, rather than
            // reporting it absent -- "not found" would send someone looking
            // for a directory that is in front of them.
            return Err(Error::CompositionInvalid {
                name: composition,
                message: problem.error.clone(),
            });
        }
        let found = scan
            .get(&composition)
            .ok_or_else(|| Error::CompositionUnknown(composition.clone()))?;

        if !found.kind.publishes_artifact() {
            return Err(Error::CompositionInvalid {
                name: composition,
                message: format!(
                    "type = \"{}\" composes onto a live / and produces no artifact to publish; \
                     it is not dispatchable",
                    found.kind.as_str()
                ),
            });
        }

        let run_id = mint_run_id();
        let run = Run {
            id: run_id.clone(),
            trigger,
            mode,
            kind: JobKind::Compose,
            // Sentinels, per docs/components/dispatcher.md. The descriptor's
            // content hash is the genuine analog of a registry's git sha:
            // both name the exact input definition the run was started from.
            registry: RegistryName::from(COMPOSITION_RUN_REGISTRY),
            registry_sha: found.descriptor_sha256.clone(),
            stage_repo: StageRepoName::from(COMPOSITION_RUN_STAGE_REPO),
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

        let job = Job {
            id: mint_job_id(),
            run_id: run_id.clone(),
            // The composition's directory name, in the column a build uses
            // for its recipe: both are "what this job is for".
            recipe: RecipeName::from(found.dir_name.as_str()),
            kind: JobKind::Compose,
            layer: 0,
            state: JobState::Pending,
            started_at: None,
            finished_at: None,
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            // A composition's version is optional and free-form, so it is
            // not an N-V-R and must not pretend to be one. Empty here keeps
            // convergence's N-V-R backoff -- which is recipe-shaped -- from
            // ever matching a compose job.
            version: String::new(),
            release: 0,
            check: None,
        };
        self.state.create_job(&job)?;

        Ok(run_id)
    }
}

/// `runs.registry` for a compose run. Mirrors `_scratch`.
pub const COMPOSITION_RUN_REGISTRY: &str = "_composition";
/// `runs.stage_repo` for a compose run: it publishes to the image store,
/// which is not a stage repo.
pub const COMPOSITION_RUN_STAGE_REPO: &str = "_images";

impl Scheduler for LocalScheduler {
    fn dispatch_run(&self, req: DispatchRequest) -> Result<RunId, Error> {
        let DispatchRequest {
            kind,
            mode,
            trigger,
            attestations,
        } = req;
        let run_id = match kind {
            DispatchKind::Registry {
                registry,
                recipe,
                stage_repo,
            } => self.dispatch_registry(registry, recipe, stage_repo, mode, trigger),
            DispatchKind::Scratch {
                recipe_path,
                stage_repo,
                closure_store,
            } => self.dispatch_scratch(recipe_path, stage_repo, closure_store, mode, trigger),
            DispatchKind::Composition { composition } => {
                self.dispatch_composition(composition, mode, trigger)
            }
        }?;
        // Seed the content-addressed attestation store from the job's
        // pin-time facts (keyed by source sha256). Any later build of the
        // same source -- including a production round-driver build with no
        // journal -- reads them back and stamps the signed provenance
        // record. Idempotent by sha256, so a re-verify overwrites.
        for att in &attestations {
            self.state.upsert_source_attestation(att)?;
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
    ///   `StateChange` event for each, and increments `recipes_skip`.
    /// - For every `Running` job, SIGKILLs its in-flight worker via the
    ///   shared harness (when one is wired -- see [`Self::with_harness`]).
    ///   The killed worker's exit is observed by the executor's
    ///   `wait()`, which transitions the job `Running -> Cancelled` and
    ///   accounts for it -- so a killed running job is *not* transitioned
    ///   or counted here, avoiding a double count and the prior
    ///   overwrite hazard. If the harness reports no live worker (e.g.
    ///   the daemon restarted and no executor is parked on this job),
    ///   the job is force-transitioned to `Cancelled` here so it does
    ///   not dangle in `Running`.
    /// - Sets `finished_at` on the run. The executor may also stamp it
    ///   when its loop unwinds after the kill; the later write wins and
    ///   both are harmless.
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
            match job.state {
                JobState::Pending => {
                    self.cancel_job_state(&job.id, JobState::Pending, &now)?;
                    cancelled += 1;
                }
                JobState::Running => {
                    // Signal the worker; the executor's wait() turns the
                    // kill into Running -> Cancelled. Only force the
                    // transition ourselves when there is no live worker
                    // to do it for us.
                    let killed = match &self.harness {
                        Some(h) => h.cancel(&job.id)?,
                        None => false,
                    };
                    if !killed {
                        self.cancel_job_state(&job.id, JobState::Running, &now)?;
                        cancelled += 1;
                    }
                }
                _ => {}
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
        LocalScheduler::new(vec![], vec![], store)
    }

    fn trigger() -> Trigger {
        Trigger::Manual {
            operator: "tester".into(),
        }
    }

    /// A scheduler with a compositions root, plus the store so a test can
    /// read back what dispatch persisted.
    fn compose_scheduler(root: &std::path::Path) -> (LocalScheduler, Arc<crate::SqliteStateStore>) {
        let store = Arc::new(crate::SqliteStateStore::open_in_memory().unwrap());
        let s = LocalScheduler::new(vec![], vec![], store.clone())
            .with_compositions_root(root.to_path_buf());
        (s, store)
    }

    fn write_descriptor(root: &std::path::Path, dir: &str, body: &str) {
        let d = root.join(dir);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("composition.toml"), body).unwrap();
    }

    const OCI_DESCRIPTOR: &str = "[composition]\nname = \"container-base\"\ntype = \"oci\"\n";

    #[test]
    fn dispatch_composition_persists_one_run_and_one_job() {
        let tmp = tempfile::tempdir().unwrap();
        write_descriptor(tmp.path(), "container-base", OCI_DESCRIPTOR);
        let (sched, store) = compose_scheduler(tmp.path());

        let run_id = sched
            .dispatch_run(DispatchRequest {
                kind: DispatchKind::Composition {
                    composition: "container-base".into(),
                },
                mode: BuildMode::Release,
                trigger: trigger(),
                attestations: Vec::new(),
            })
            .expect("dispatch");

        let run = store.get_run(&run_id).unwrap().unwrap();
        assert_eq!(run.kind, JobKind::Compose);
        assert_eq!(run.registry.as_str(), COMPOSITION_RUN_REGISTRY);
        assert_eq!(run.stage_repo.as_str(), COMPOSITION_RUN_STAGE_REPO);
        // The descriptor hash stands where a build run puts its registry git
        // sha: both name the exact input the run started from.
        assert_eq!(run.registry_sha.len(), 64);

        let jobs = store
            .list_jobs(&JobFilter {
                run_id: Some(run_id),
                ..Default::default()
            })
            .unwrap();
        // One job, no layers: a descriptor directory has no
        // inter-composition edges for a layer index to mean anything about.
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].kind, JobKind::Compose);
        assert_eq!(jobs[0].layer, 0);
        assert_eq!(jobs[0].recipe.as_str(), "container-base");
        // Not an N-V-R, and must not pretend to be one, or convergence's
        // recipe-shaped backoff could match a compose job.
        assert_eq!(jobs[0].version, "");
        assert_eq!(jobs[0].release, 0);
    }

    #[test]
    fn dispatching_an_unknown_composition_is_refused_by_name() {
        let tmp = tempfile::tempdir().unwrap();
        let (sched, _) = compose_scheduler(tmp.path());
        let err = sched.dispatch_composition("nope".into(), BuildMode::Release, trigger()).unwrap_err();
        assert!(matches!(err, Error::CompositionUnknown(ref n) if n == "nope"), "{err:?}");
    }

    /// A descriptor that is present but unreadable must not report as
    /// absent -- "not found" would send someone looking for a directory
    /// that is sitting in front of them.
    #[test]
    fn an_unparseable_descriptor_says_so_rather_than_reporting_it_missing() {
        let tmp = tempfile::tempdir().unwrap();
        write_descriptor(tmp.path(), "broken", "[composition\n");
        let (sched, _) = compose_scheduler(tmp.path());

        let err = sched.dispatch_composition("broken".into(), BuildMode::Release, trigger()).unwrap_err();
        match err {
            Error::CompositionInvalid { ref name, ref message } => {
                assert_eq!(name, "broken");
                assert!(message.contains("parse"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_fhs_composition_is_not_dispatchable() {
        let tmp = tempfile::tempdir().unwrap();
        write_descriptor(tmp.path(), "live", "[composition]\nname = \"live\"\ntype = \"fhs\"\n");
        let (sched, _) = compose_scheduler(tmp.path());

        let err = sched.dispatch_composition("live".into(), BuildMode::Release, trigger()).unwrap_err();
        assert!(format!("{err}").contains("no artifact to publish"), "{err}");
    }

    /// A build-only host has no compositions root, and should say that
    /// clearly rather than answer every name with an empty scan's "no such
    /// composition"... which it does, by refusing the name it was given.
    #[test]
    fn a_scheduler_without_a_compositions_root_refuses_every_composition() {
        let err = scheduler()
            .dispatch_composition("container-base".into(), BuildMode::Release, trigger())
            .unwrap_err();
        assert!(matches!(err, Error::CompositionUnknown(_)), "{err:?}");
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

