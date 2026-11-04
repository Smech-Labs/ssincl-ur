//! Single-machine, in-process [`Scheduler`] implementation.
//!
//! `LocalScheduler` is the runner's default scheduler. Every dispatch
//! persists a one-job [`Run`] into a [`StateStore`] and returns the new
//! [`RunId`]: a registry dispatch names exactly one recipe (checked
//! against [`autobuilder_deps::load`]), a scratch dispatch reads its
//! recipe from a directory, a composition dispatch names a descriptor.
//! There is no whole-registry walk; convergence decides what to build
//! and dispatches one recipe at a time.
//!
//! - `cancel_run` drains `Pending` jobs and, with a harness wired,
//!   interrupts a `Running` job's worker.
//! - The Run's `registry_sha` is recorded as the empty string. Future
//!   work threads the registry's `git_sha` through here once a
//!   "registry pinned at commit X" notion lives in autobuilder-deps.

use std::path::PathBuf;
use std::sync::Arc;

use autobuilder_api::{BuildMode, Trigger};
use autobuilder_api::{
    Job, JobEvent, JobId, JobKind, JobState, RecipeName, RegistryName, Run, RunId, RunSummary,
    SourceAttestationInput, StageRepoName,
};
use autobuilder_deps::load as load_registry;

use crate::Error;
use crate::clock::now_rfc3339;
use crate::config::{RegistryConfig, SharedTopology, StageRepoConfig, Topology};
use crate::scheduler::{ClosureOverlay, DispatchKind, DispatchRequest, Scheduler};
use crate::state::{JobFilter, StateStore};
use crate::worker::WorkerHarness;

/// Build a [`LocalScheduler`] from a list of registry configurations
/// and a shared [`StateStore`].
pub struct LocalScheduler {
    /// Read on every dispatch, never snapshotted: a registry or repo the
    /// layout API adds is dispatchable at once, not after a restart.
    topology: SharedTopology,
    state: Arc<dyn StateStore>,
    /// Shared with the [`RunExecutor`] so `cancel_run` can interrupt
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

    /// Wire the worker harness shared with the [`RunExecutor`] so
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

    /// Cancel a job still in `from`, recording the `StateChange` event.
    /// `false` when it had already moved on.
    fn cancel_job_state(&self, id: &JobId, from: JobState, now: &str) -> Result<bool, Error> {
        if !self.state.update_job_state_if(id, from, JobState::Cancelled)? {
            return Ok(false);
        }
        let event = JobEvent::StateChange {
            ts: now.to_string(),
            from,
            to: JobState::Cancelled,
        };
        self.state.append_event(id, &event)?;
        Ok(true)
    }

    /// Kill a `Running` job's worker; the executor counts the kill. With no
    /// live worker, force it to `Cancelled` here. True when this call counted it.
    fn cancel_running(&self, id: &JobId, now: &str) -> Result<bool, Error> {
        let killed = match &self.harness {
            Some(h) => h.cancel(id)?,
            None => false,
        };
        if killed {
            return Ok(false);
        }
        let counted = self.cancel_job_state(id, JobState::Running, now)?;
        if counted {
            // A worker spawned since the first try sees Cancelled after its spawn, or is killed here.
            if let Some(h) = &self.harness {
                h.cancel(id)?;
            }
        }
        Ok(counted)
    }

    /// Seed the content-addressed attestation store from the job's pin-time
    /// facts first (idempotent by sha256, so a failed dispatch leaves nothing
    /// a retry would duplicate), then persist the run and its job together.
    fn persist(
        &self,
        run: &Run,
        job: &Job,
        closure_store: Option<&str>,
        closure_patch: Option<&str>,
        attestations: &[SourceAttestationInput],
    ) -> Result<RunId, Error> {
        for att in attestations {
            self.state.upsert_source_attestation(att)?;
        }
        self.state
            .create_run_with_jobs(run, std::slice::from_ref(job), closure_store, closure_patch)?;
        Ok(run.id.clone())
    }
}

impl LocalScheduler {
    /// Mint a Run with one job rebuilding `recipe` in `registry`; an unknown
    /// recipe is `ConfigInvalid` (HTTP 400).
    fn dispatch_single_recipe(
        &self,
        registry: RegistryName,
        recipe: RecipeName,
        stage_repo: Option<StageRepoName>,
        mode: BuildMode,
        trigger: Trigger,
        attestations: &[SourceAttestationInput],
    ) -> Result<RunId, Error> {
        let cfg = self.lookup_registry(&registry)?;
        let parsed = load_registry(&cfg.local_path)?;
        let stage_repo = self.resolve_target_repo(stage_repo, registry.as_str())?;
        let recipe_deps = autobuilder_deps::RecipeName::from(recipe.as_str());
        let Some(nvr) = parsed.recipes.get(&recipe_deps) else {
            return Err(Error::ConfigInvalid {
                message: format!(
                    "recipe '{}' is not a member of registry '{}'",
                    recipe.as_str(),
                    registry.as_str()
                ),
            });
        };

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
                recipes_total: 1,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: None,
        };
        let job = Job {
            id: mint_job_id(),
            run_id: run_id.clone(),
            recipe,
            kind: JobKind::Build,
            state: JobState::Pending,
            started_at: None,
            finished_at: None,
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: nvr.version.clone(),
            release: nvr.release,
            check: None,
        };
        self.persist(&run, &job, None, None, attestations)
    }

    /// Mint a single-job run for the recipe dir at `recipe_path`; `_scratch`
    /// stands in for the registry so the non-empty column invariant holds.
    fn dispatch_scratch(
        &self,
        recipe_path: std::path::PathBuf,
        stage_repo: StageRepoName,
        closure_store: Option<std::path::PathBuf>,
        mode: BuildMode,
        trigger: Trigger,
        attestations: &[SourceAttestationInput],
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
        let why = match std::fs::metadata(&recipe_path) {
            Ok(m) if m.is_dir() => None,
            Ok(_) => Some("is not a directory".to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Some(
                "is not readable by the dispatch user; file it with `designer-mcp call \
                 candidate_submit`, which sends the recipe as content"
                    .to_string(),
            ),
            Err(e) => Some(e.to_string()),
        };
        if let Some(why) = why {
            return Err(Error::ConfigInvalid {
                message: format!("scratch dispatch: recipe_path {} {why}", recipe_path.display()),
            });
        }
        let recipe = autobuilder_deps::recipe_ref_from_dir(&recipe_path).map_err(|e| {
            Error::ConfigInvalid {
                message: format!("scratch dispatch: {e}"),
            }
        })?;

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
                recipes_total: 1,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: Some(recipe_path.display().to_string()),
        };

        let job = Job {
            id: mint_job_id(),
            run_id: run_id.clone(),
            recipe: RecipeName::from(recipe.name.as_str()),
            kind: JobKind::Build,
            state: JobState::Pending,
            started_at: None,
            finished_at: None,
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: recipe.version,
            release: recipe.release,
            check: None,
        };
        let closure_store = closure_store.map(|p| p.display().to_string());
        self.persist(&run, &job, closure_store.as_deref(), None, attestations)
    }
}

impl LocalScheduler {
    /// Persist a compose run and its single job.
    ///
    /// One job: a descriptor directory has no inter-composition edges to
    /// order. The descriptor is scanned and validated here rather than left to the worker, so an
    /// operator's `POST .../compose` on a typo'd name gets a 404 instead of
    /// a job that fails four seconds later in a log.
    fn dispatch_composition(
        &self,
        composition: String,
        overlay: Option<ClosureOverlay>,
        mode: BuildMode,
        trigger: Trigger,
        attestations: &[SourceAttestationInput],
    ) -> Result<RunId, Error> {
        if let Some(o) = &overlay {
            self.check_overlay(o)?;
        }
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

        let patch = match &overlay {
            Some(o) => check_patch(o, &found.path)?,
            None => None,
        };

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
            registry: RegistryName::from(match overlay {
                Some(_) => CLOSURE_COMPOSITION_RUN_REGISTRY,
                None => COMPOSITION_RUN_REGISTRY,
            }),
            registry_sha: found.descriptor_sha256.clone(),
            // A closure compose names the repo whose seed signed the store,
            // which is the trust key its overlay entry needs.
            stage_repo: match &overlay {
                Some(o) => o.stage_repo.clone(),
                None => StageRepoName::from(COMPOSITION_RUN_STAGE_REPO),
            },
            started_at: now_rfc3339(),
            finished_at: None,
            summary: RunSummary {
                recipes_total: 1,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: None,
        };

        let job = Job {
            id: mint_job_id(),
            run_id: run_id.clone(),
            // The composition's directory name, in the column a build uses
            // for its recipe: both are "what this job is for".
            recipe: RecipeName::from(found.dir_name.as_str()),
            kind: JobKind::Compose,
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
        let store = overlay.as_ref().map(|o| o.store.display().to_string());
        self.persist(&run, &job, store.as_deref(), patch.as_deref(), attestations)
    }

    /// Refuse a closure overlay the worker could not compose, here rather
    /// than four seconds into a job.
    fn check_overlay(&self, o: &ClosureOverlay) -> Result<(), Error> {
        let bad = |why: String| Error::ConfigInvalid {
            message: format!("closure compose for {}: {why}", o.closure),
        };
        let Some(compositions) = &self.compositions_root else {
            return Err(bad("composition dispatch is not configured on this daemon".to_string()));
        };
        ClosureOverlay::confined_store(&o.store, &compositions.with_file_name("images")).map_err(bad)?;
        let topo = self.topology.read().unwrap_or_else(|e| e.into_inner());
        if !topo.stage_repos.iter().any(|r| r.name == o.stage_repo.as_str()) {
            return Err(bad(format!("no stage repo {}", o.stage_repo.as_str())));
        }
        Ok(())
    }
}

/// A closure compose's patch, dry-applied to the descriptor on disk so a
/// bad one is refused before a job exists. `None` when it changes nothing.
fn check_patch(o: &ClosureOverlay, descriptor: &std::path::Path) -> Result<Option<String>, Error> {
    let Some(text) = &o.patch else { return Ok(None) };
    let bad = |why: String| Error::ConfigInvalid {
        message: format!("closure compose for {}: {why}", o.closure),
    };
    let Some(patch) = crate::compose_patch::PackagePatch::parse(text).map_err(bad)? else {
        return Ok(None);
    };
    let body = std::fs::read_to_string(descriptor)
        .map_err(|e| bad(format!("read {}: {e}", descriptor.display())))?;
    let mut doc: toml::Table =
        toml::from_str(&body).map_err(|e| bad(format!("parse {}: {e}", descriptor.display())))?;
    patch.apply(&mut doc).map_err(bad)?;
    Ok(Some(text.clone()))
}

/// `runs.registry` for a compose run. Mirrors `_scratch`.
pub const COMPOSITION_RUN_REGISTRY: &str = "_composition";
/// `runs.registry` for a closure compose. Its `stage_repo` is the closure's
/// signing repo and `closure_store` its store; the drift sweep skips it.
pub const CLOSURE_COMPOSITION_RUN_REGISTRY: &str = "_closure-composition";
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
        match kind {
            DispatchKind::Registry {
                registry,
                recipe,
                stage_repo,
            } => self.dispatch_single_recipe(registry, recipe, stage_repo, mode, trigger, &attestations),
            DispatchKind::Scratch {
                recipe_path,
                stage_repo,
                closure_store,
            } => self.dispatch_scratch(recipe_path, stage_repo, closure_store, mode, trigger, &attestations),
            DispatchKind::Composition { composition, overlay } => {
                self.dispatch_composition(composition, overlay, mode, trigger, &attestations)
            }
        }
    }

    /// Cancel a run: Pending jobs are cancelled and counted here; a Running
    /// job's worker is killed and the executor's `wait()` counts it, unless no
    /// live worker exists, in which case it is force-cancelled here.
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
            let counted = match job.state {
                JobState::Pending => {
                    if self.cancel_job_state(&job.id, JobState::Pending, &now)? {
                        true
                    } else {
                        // The executor claimed it between the list and the cancel.
                        match self.state.get_job(&job.id)? {
                            Some(j) if j.state == JobState::Running => {
                                self.cancel_running(&job.id, &now)?
                            }
                            _ => false,
                        }
                    }
                }
                JobState::Running => self.cancel_running(&job.id, &now)?,
                _ => false,
            };
            if counted {
                cancelled += 1;
            }
        }
        self.state.add_run_summary(
            id,
            &RunSummary {
                recipes_total: 0,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: cancelled,
            },
        )?;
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
                    overlay: None,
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
        // One job: a descriptor directory has no inter-composition edges.
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].kind, JobKind::Compose);
        assert_eq!(jobs[0].recipe.as_str(), "container-base");
        // Not an N-V-R, and must not pretend to be one, or convergence's
        // recipe-shaped backoff could match a compose job.
        assert_eq!(jobs[0].version, "");
        assert_eq!(jobs[0].release, 0);
    }

    fn closure_scheduler(root: &std::path::Path) -> (LocalScheduler, Arc<crate::SqliteStateStore>) {
        let store = Arc::new(crate::SqliteStateStore::open_in_memory().unwrap());
        let common = crate::config::StageRepoConfig {
            name: "Common".into(),
            ..Default::default()
        };
        let s = LocalScheduler::new(vec![], vec![common], store.clone())
            .with_compositions_root(root.join("compositions"));
        (s, store)
    }

    fn closure_overlay(root: &std::path::Path) -> ClosureOverlay {
        let store = root.join("closures/gnome/store");
        std::fs::create_dir_all(&store).unwrap();
        ClosureOverlay {
            closure: "gnome".into(),
            store,
            stage_repo: StageRepoName::from("Common"),
            patch: None,
        }
    }

    #[test]
    fn a_closure_compose_records_its_store_and_signing_repo() {
        let tmp = tempfile::tempdir().unwrap();
        write_descriptor(&tmp.path().join("compositions"), "container-base", OCI_DESCRIPTOR);
        let (sched, store) = closure_scheduler(tmp.path());
        let o = closure_overlay(tmp.path());

        let run_id = sched
            .dispatch_composition("container-base".into(), Some(o.clone()), BuildMode::Release, trigger(), &[])
            .expect("dispatch");
        let run = store.get_run(&run_id).unwrap().unwrap();
        assert_eq!(run.kind, JobKind::Compose);
        assert_eq!(run.registry.as_str(), CLOSURE_COMPOSITION_RUN_REGISTRY);
        assert_eq!(run.stage_repo.as_str(), "Common");
        assert_eq!(
            store.run_closure_store(&run_id).unwrap(),
            Some(o.store.display().to_string())
        );
    }

    #[test]
    fn a_closure_compose_records_a_patch_that_applies_and_refuses_one_that_does_not() {
        let tmp = tempfile::tempdir().unwrap();
        let body = format!("{OCI_DESCRIPTOR}[packages]\nneeded = [\"bash\"]\n");
        write_descriptor(&tmp.path().join("compositions"), "container-base", &body);
        let (sched, store) = closure_scheduler(tmp.path());
        let with = |patch: &str| ClosureOverlay {
            patch: Some(patch.to_string()),
            ..closure_overlay(tmp.path())
        };
        let dispatch = |o| sched.dispatch_composition("container-base".into(), Some(o), BuildMode::Release, trigger(), &[]);

        let good = "[packages.append]\nneeded = [\"htop\"]\n";
        let id = dispatch(with(good)).expect("dispatch");
        assert_eq!(store.run_closure_patch(&id).unwrap().as_deref(), Some(good));

        let id = dispatch(with("# nothing\n")).expect("dispatch");
        assert_eq!(store.run_closure_patch(&id).unwrap(), None, "a no-op patch is not recorded");

        for (patch, want) in [
            ("[packages.remove]\nneeded = [\"zsh\"]\n", "zsh is not in [packages].needed"),
            ("[[repos]]\nname = \"x\"\n", "unknown field"),
        ] {
            let err = dispatch(with(patch)).unwrap_err();
            assert!(format!("{err}").contains(want), "{err} lacks {want}");
        }
    }

    #[test]
    fn a_closure_compose_refuses_a_store_it_could_not_compose() {
        let tmp = tempfile::tempdir().unwrap();
        write_descriptor(&tmp.path().join("compositions"), "container-base", OCI_DESCRIPTOR);
        let (sched, _) = closure_scheduler(tmp.path());
        let good = closure_overlay(tmp.path());
        // The main store's images/ is the compositions root's sibling.
        let main_store = tmp.path().join("store");
        std::fs::create_dir_all(&main_store).unwrap();
        std::fs::create_dir_all(tmp.path().join("images")).unwrap();
        let linked = tmp.path().join("closures/linked/store");
        std::fs::create_dir_all(linked.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&main_store, &linked).unwrap();
        let cases = [
            (ClosureOverlay { store: "closures/gnome/store".into(), ..good.clone() }, "ending in /store"),
            (ClosureOverlay { store: tmp.path().join("closures/gnome"), ..good.clone() }, "ending in /store"),
            (ClosureOverlay { store: tmp.path().join("closures/ghost/store"), ..good.clone() }, "not a directory"),
            (ClosureOverlay { stage_repo: StageRepoName::from("Nope"), ..good.clone() }, "no stage repo Nope"),
            (ClosureOverlay { store: main_store.clone(), ..good.clone() }, "beside the published image store"),
            (ClosureOverlay { store: linked, ..good.clone() }, "beside the published image store"),
            (ClosureOverlay { store: tmp.path().join("closures/../store"), ..good.clone() }, "must not contain"),
        ];
        for (o, want) in cases {
            let err = sched
                .dispatch_composition("container-base".into(), Some(o), BuildMode::Release, trigger(), &[])
                .unwrap_err();
            assert!(format!("{err}").contains(want), "{err} lacks {want}");
        }
    }

    #[test]
    fn dispatching_an_unknown_composition_is_refused_by_name() {
        let tmp = tempfile::tempdir().unwrap();
        let (sched, _) = compose_scheduler(tmp.path());
        let err = sched.dispatch_composition("nope".into(), None, BuildMode::Release, trigger(), &[]).unwrap_err();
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

        let err = sched.dispatch_composition("broken".into(), None, BuildMode::Release, trigger(), &[]).unwrap_err();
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

        let err = sched.dispatch_composition("live".into(), None, BuildMode::Release, trigger(), &[]).unwrap_err();
        assert!(format!("{err}").contains("no artifact to publish"), "{err}");
    }

    /// A build-only host has no compositions root, and should say that
    /// clearly rather than answer every name with an empty scan's "no such
    /// composition"... which it does, by refusing the name it was given.
    #[test]
    fn a_scheduler_without_a_compositions_root_refuses_every_composition() {
        let err = scheduler()
            .dispatch_composition("container-base".into(), None, BuildMode::Release, trigger(), &[])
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
                &[],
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
                &[],
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::ConfigInvalid { ref message } if message.contains("closure_store") && message.contains("must be absolute")),
            "{err:?}"
        );
    }

    fn scratch_error(recipe_path: PathBuf) -> String {
        let err = scheduler()
            .dispatch_scratch(
                recipe_path,
                StageRepoName::from("scratch"),
                None,
                BuildMode::Release,
                trigger(),
                &[],
            )
            .unwrap_err();
        match err {
            Error::ConfigInvalid { message } => message,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn dispatch_scratch_says_why_a_recipe_path_is_unusable() {
        let m = scratch_error(PathBuf::from("/nonexistent/scratch/recipe/xyz"));
        assert!(m.contains("No such file or directory"), "{m}");

        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("recipe.toml");
        std::fs::write(&file, "").unwrap();
        let m = scratch_error(file);
        assert!(m.ends_with("is not a directory"), "{m}");

        // A 0700 home seen by another user: the dir exists, its parent is shut.
        use std::os::unix::fs::PermissionsExt;
        let home = tmp.path().join("home");
        std::fs::create_dir_all(home.join("hello")).unwrap();
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o000)).unwrap();
        let m = scratch_error(home.join("hello"));
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        if rustix::process::geteuid().is_root() {
            return;
        }
        assert!(m.contains("not readable by the dispatch user"), "{m}");
        assert!(!m.contains("is not a directory"), "{m}");
    }

    fn scratch_recipe(dir: &std::path::Path, body: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("recipe.toml"), body).unwrap();
    }

    const SCRATCH_RECIPE: &str = "[recipe]\nname = \"hello\"\nversion = \"2.12\"\nrelease = 3\nlicense_hint = \"MIT\"\n\n\
        [[source]]\nurl = \"https://hello.example.com/hello-2.12.tar.gz\"\n\
        sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n";

    #[test]
    fn dispatch_scratch_persists_a_sentinel_run_and_one_pending_job() {
        let tmp = tempfile::tempdir().unwrap();
        let recipe = tmp.path().join("hello");
        scratch_recipe(&recipe, SCRATCH_RECIPE);
        let store = Arc::new(crate::SqliteStateStore::open_in_memory().unwrap());
        let sched = LocalScheduler::new(vec![], vec![], store.clone());

        for closure_store in [None, Some(tmp.path().join("store"))] {
            let run_id = sched
                .dispatch_scratch(
                    recipe.clone(),
                    StageRepoName::from("scratch"),
                    closure_store.clone(),
                    BuildMode::Release,
                    trigger(),
                    &[],
                )
                .unwrap();
            let run = store.get_run(&run_id).unwrap().unwrap();
            assert_eq!(run.registry.as_str(), "_scratch");
            assert_eq!(run.stage_repo.as_str(), "scratch");
            assert_eq!(run.recipe_path.as_deref(), Some(recipe.display().to_string().as_str()));
            assert_eq!(run.summary.recipes_total, 1);
            assert_eq!(
                store.run_closure_store(&run_id).unwrap(),
                closure_store.map(|p| p.display().to_string())
            );
            let jobs = store
                .list_jobs(&JobFilter {
                    run_id: Some(run_id),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(jobs.len(), 1);
            assert_eq!(jobs[0].kind, JobKind::Build);
            assert_eq!(jobs[0].state, JobState::Pending);
            assert_eq!(jobs[0].recipe.as_str(), "hello");
            assert_eq!(jobs[0].version, "2.12");
            assert_eq!(jobs[0].release, 3);
        }
    }

    #[test]
    fn a_failed_attestation_upsert_persists_no_run_or_job() {
        let tmp = tempfile::tempdir().unwrap();
        let recipe = tmp.path().join("hello");
        scratch_recipe(&recipe, SCRATCH_RECIPE);
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let store = Arc::new(crate::SqliteStateStore::open(&state_dir).unwrap());
        rusqlite::Connection::open(state_dir.join("orchestrator.db"))
            .unwrap()
            .execute_batch("DROP TABLE source_attestations;")
            .unwrap();
        let sched = LocalScheduler::new(vec![], vec![], store.clone());

        let err = sched.dispatch_run(DispatchRequest {
            kind: DispatchKind::Scratch {
                recipe_path: recipe,
                stage_repo: StageRepoName::from("scratch"),
                closure_store: None,
            },
            mode: BuildMode::Release,
            trigger: trigger(),
            attestations: vec![SourceAttestationInput {
                sha256: "a".repeat(64),
                verified_by: "gpg".into(),
                key_fpr: "F".repeat(40),
                sig_created: None,
            }],
        });
        assert!(err.is_err());
        assert!(store.list_all_runs().unwrap().is_empty());
        assert!(store.list_jobs(&JobFilter::default()).unwrap().is_empty());
    }

    #[test]
    fn dispatch_scratch_rejects_a_malformed_recipe() {
        let tmp = tempfile::tempdir().unwrap();
        scratch_recipe(tmp.path(), "[recipe\n");
        let err = scheduler()
            .dispatch_scratch(
                tmp.path().to_path_buf(),
                StageRepoName::from("scratch"),
                None,
                BuildMode::Release,
                trigger(),
                &[],
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::ConfigInvalid { ref message } if message.starts_with("scratch dispatch:")),
            "{err:?}"
        );
    }
}
