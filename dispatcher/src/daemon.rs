use std::path::PathBuf;
use std::sync::Arc;

use tokio::net::UnixListener;

use autobuilder_api::{BuildMode, JobFailureKind, JobState, RecipeName, RegistryName, RunId, Trigger};

use crate::api::{AppState, routes};
use crate::auth_paseto::PasetoTokenVerifier;
use crate::config::{ConvergeConfig, GcConfig, RegistryConfig, StageRepoConfig, WorkerMode};
use crate::scheduler::{DispatchKind, DispatchRequest};
use crate::state::JobFilter;
use crate::event_bus::EventBus;
use crate::executor::LayerExecutor;
use crate::scheduler_local::LocalScheduler;
use crate::state_sqlite::SqliteStateStore;
use crate::worker::{NoopWorkerHarness, WorkerHarness};
use crate::worker_subprocess::SubprocessWorkerHarness;
use crate::{Config, Error, Scheduler, StateStore, TokenVerifier};

/// Top-level daemon handle. Owns every component the API server
/// dispatches against: state store, scheduler, token verifier, layer
/// executor, and the worker harness wired into the executor.
///
/// Status: serves the HTTP+JSON API against the live state path,
/// dispatched jobs execute via a [`NoopWorkerHarness`] (so the state
/// machine runs through to Succeeded without invoking real builds).
/// Real `WorkerHarness` subprocess management lands as a separate
/// chunk.
///
/// v0 binds to a TCP socket -- the design doc calls for a Unix domain
/// socket, but UDS support requires a slightly different serve loop
/// (axum's `serve` API takes a TCP listener). The bind address is
/// configurable; the API contract is unchanged.
pub struct Daemon {
    config: Config,
    app_state: AppState,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Daemon")
            .field("socket_path", &self.config.socket_path)
            .field("state_dir", &self.config.state_dir)
            .finish_non_exhaustive()
    }
}

impl Daemon {
    /// Build a daemon from a validated configuration. Materialises the
    /// SQLite state store under `config.state_dir` (the directory is
    /// expected to exist), the PASETO verifier from the config's hex
    /// key, a [`LocalScheduler`] over the configured registries, and
    /// a [`LayerExecutor`] wired to either a [`NoopWorkerHarness`] or
    /// a [`SubprocessWorkerHarness`] depending on
    /// [`Config::worker_mode`].
    ///
    /// `config_path` is the on-disk path the daemon's config was
    /// loaded from. Required only when `worker_mode = Subprocess`
    /// (the worker subcommand re-reads the config); `None` is fine
    /// for `Noop` mode (tests, dev mode).
    pub fn from_config(config: Config, config_path: Option<PathBuf>) -> Result<Daemon, Error> {
        if !config.state_dir.is_dir() {
            return Err(Error::ConfigInvalid {
                message: format!(
                    "state_dir {} is not a directory",
                    config.state_dir.display()
                ),
            });
        }

        let store: Arc<dyn StateStore> =
            Arc::new(SqliteStateStore::open(&config.state_dir)?);
        let scheduler: Arc<dyn Scheduler> = Arc::new(LocalScheduler::new(
            config.registries.clone(),
            store.clone(),
        ));
        let verifier: Arc<dyn TokenVerifier> =
            Arc::new(PasetoTokenVerifier::from_hex_key(&config.auth_verify_key_hex)?);
        let bus = Arc::new(EventBus::default());
        let harness: Arc<dyn WorkerHarness> = match config.worker_mode {
            WorkerMode::Noop => Arc::new(NoopWorkerHarness),
            WorkerMode::Subprocess => {
                let exe = std::env::current_exe().map_err(|e| Error::ConfigInvalid {
                    message: format!("current_exe: {e}"),
                })?;
                let cfg_path = config_path.clone().ok_or_else(|| Error::ConfigInvalid {
                    message: "worker_mode = subprocess requires a config_path \
                              so workers can re-read registries and stage repos"
                        .into(),
                })?;
                Arc::new(SubprocessWorkerHarness::for_daemon(
                    exe,
                    cfg_path,
                    config.state_dir.clone(),
                ))
            }
        };
        let executor = Arc::new(
            LayerExecutor::new(store.clone(), harness, bus.clone(), config.max_parallel_builds)
                .with_eager_gc(&config.state_dir, &config.gc),
        );

        let app_state = AppState {
            store,
            scheduler,
            verifier,
            executor,
            registries: Arc::new(config.registries.clone()),
            stage_repos: Arc::new(config.stage_repos.clone()),
            converge: config.converge.clone(),
            events: bus,
            state_dir: config.state_dir.clone(),
        };

        Ok(Daemon { config, app_state })
    }

    /// Borrow the daemon's shared application state. Useful for tests
    /// that want to assemble the router without going through the bind
    /// path.
    pub fn app_state(&self) -> &AppState {
        &self.app_state
    }

    /// Run the daemon's HTTP server, blocking the calling thread until
    /// the OS sends SIGINT/SIGTERM or the bound listener errors. Builds
    /// its own tokio multi-threaded runtime; callers do not need an
    /// existing runtime.
    pub fn run(self) -> Result<(), Error> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::State {
                message: format!("tokio runtime: {e}"),
            })?;
        runtime.block_on(self.run_async())
    }

    /// Async variant of [`Daemon::run`]. Useful for callers that
    /// already have a runtime (the test suite does).
    ///
    /// Binds a Unix domain socket at `config.socket_path` per
    /// `docs/design/autobuilder-pipeline.md` ("Unix domain socket
    /// only in v0"). If the path already exists -- typically because
    /// a prior daemon crashed before unlinking -- it is removed
    /// before bind. The socket is unlinked on graceful shutdown.
    pub async fn run_async(self) -> Result<(), Error> {
        let socket_path = self.config.socket_path.clone();
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| Error::State {
                message: format!("mkdir {}: {e}", parent.display()),
            })?;
        }
        // Best-effort cleanup of a stale socket from a previous run.
        // Ignore failures here; if the path is e.g. a regular file
        // (not a socket), the bind below will surface the error.
        let _ = std::fs::remove_file(&socket_path);

        let listener = UnixListener::bind(&socket_path).map_err(|e| Error::State {
            message: format!("bind UDS {}: {e}", socket_path.display()),
        })?;
        eprintln!(
            "dispatch: serving on unix:{}",
            socket_path.display()
        );

        // Background builder GC. Reaps stale work dirs and logs on an
        // interval so completed-but-uncollected build trees can't fill
        // the filesystem (the eager reap only covers succeeded jobs).
        if self.config.gc.enabled {
            tokio::spawn(gc_sweep_loop(
                self.app_state.store.clone(),
                self.config.state_dir.clone(),
                self.config.gc.clone(),
            ));
        }

        // Background registry -> stage-repo convergence. Drives each
        // registry toward its stage repo on an interval, building
        // recipes missing at their current N-V-R whose build-deps are
        // present. Enabled by default; see docs/design/rebuilds.md
        // "Convergence".
        if self.config.converge.enabled {
            tokio::spawn(converge_loop(self.app_state.clone()));
        }

        // Authoritative restart recovery: reconcile jobs the previous
        // process left non-terminal and re-spawn the runs that still
        // have pending work. Runs before we accept any request. See
        // docs/components/dispatcher.md "Job lifecycle and restart
        // recovery".
        {
            let store = self.app_state.store.clone();
            let cap = self.config.interrupt_retry_cap;
            let resume = tokio::task::spawn_blocking(move || {
                reconcile_interrupted_jobs(&store, cap)
            })
            .await
            .map_err(|e| Error::State {
                message: format!("reconcile join: {e}"),
            })??;
            for run_id in resume {
                eprintln!("reconcile: resuming run {}", run_id.as_str());
                let exec = self.app_state.executor.clone();
                tokio::task::spawn_blocking(move || {
                    if let Err(e) = exec.execute_run(&run_id) {
                        eprintln!(
                            "execute_run({}) failed on resume: {e}",
                            run_id.as_str()
                        );
                    }
                });
            }
        }

        let router = routes(self.app_state.clone());
        let serve_result = axum::serve(listener, router)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .map_err(|e| Error::State {
                message: format!("serve: {e}"),
            });

        // Best-effort on graceful shutdown: flag jobs still Running as
        // Interrupted so a consumer polling right now sees a non-Running
        // state without waiting for the next startup. This is advisory;
        // the startup reconcile above is what actually guarantees no
        // job is stranded (it also covers crash / SIGKILL, which never
        // reach this path).
        if let Ok(running) = self.app_state.store.list_jobs(&JobFilter {
            state: Some(JobState::Running),
            ..Default::default()
        }) {
            for job in running {
                let _ = self
                    .app_state
                    .store
                    .update_job_state(&job.id, JobState::Interrupted);
            }
        }

        // Always try to unlink the socket on the way out so a clean
        // restart doesn't see a stale file. The cleanup at startup
        // catches the crashed-daemon case; this catches the graceful
        // case.
        let _ = std::fs::remove_file(&socket_path);
        serve_result
    }
}

/// Periodic builder GC. Ticks every `gc.sweep_interval_secs`; the
/// first tick fires immediately so a freshly-started daemon reclaims
/// any backlog. Each sweep runs on a blocking thread (it walks the
/// filesystem) and never aborts the loop on error.
async fn gc_sweep_loop(
    store: Arc<dyn crate::state::StateStore>,
    state_dir: PathBuf,
    gc: GcConfig,
) {
    let period = std::time::Duration::from_secs(gc.sweep_interval_secs.max(1));
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let store = store.clone();
        let state_dir = state_dir.clone();
        let gc = gc.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            crate::gc::run_sweep(&*store, &state_dir, &gc, now_utc())
        })
        .await;
        match outcome {
            Ok(Ok(report)) => {
                if report.work_dirs_removed + report.logs_removed > 0 {
                    eprintln!(
                        "gc: sweep reclaimed {} work dir(s), {} log(s), {} bytes",
                        report.work_dirs_removed, report.logs_removed, report.bytes_reclaimed
                    );
                }
            }
            Ok(Err(e)) => eprintln!("gc: sweep failed: {e}"),
            Err(e) => eprintln!("gc: sweep task join error: {e}"),
        }
    }
}

fn now_utc() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

/// Periodic registry -> stage-repo convergence. Ticks every
/// `converge.interval_secs` (first tick fires immediately so a
/// freshly-started daemon fills any backlog), running one
/// [`converge_once`] pass over every registry. Never aborts on error.
///
/// Event-driven with a resync floor (`docs/design/rebuilds.md`: "on an
/// interval AND after each build completes"). The loop wakes on either
/// the interval tick (the backstop that recovers from missed events,
/// restarts, and out-of-band stage-repo changes) or a build-completion
/// event from the [`EventBus`]. Building a dependency makes its
/// consumers buildable, so an event-triggered pass picks them up
/// immediately rather than waiting up to a full interval. A burst of
/// completions (a whole layer finishing) is coalesced by a short
/// debounce so the layer yields one pass, not one per recipe.
async fn converge_loop(app: AppState) {
    let period = std::time::Duration::from_secs(app.converge.interval_secs.max(1));
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut rx = app.events.subscribe();
    loop {
        // Wait for the resync tick or a build-completion event. A
        // Lagged receiver (we fell behind the bus) is treated as a
        // trigger -- some completion happened; reconcile from scratch.
        // Closed means the bus is gone (shutdown): stop the loop.
        tokio::select! {
            _ = interval.tick() => {}
            ev = rx.recv() => match ev {
                Ok(msg) if is_build_completion(&msg.event) => {}
                Ok(_) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            }
        }
        // Coalesce a burst of completions into a single pass: pause
        // briefly, then drain whatever else has queued so each of those
        // events doesn't drive its own redundant pass.
        tokio::time::sleep(CONVERGE_EVENT_DEBOUNCE).await;
        while rx.try_recv().is_ok() {}

        let report = converge_once(&app, None).await;
        if !report.dispatched.is_empty() {
            eprintln!(
                "converge: dispatched {} recipe(s) ({} built, {} blocked)",
                report.dispatched.len(),
                report.built,
                report.blocked
            );
        }
    }
}

/// Debounce window for event-triggered convergence: long enough that a
/// layer of jobs finishing within it coalesces into one pass, short
/// enough that an unblocked consumer is picked up promptly.
const CONVERGE_EVENT_DEBOUNCE: std::time::Duration = std::time::Duration::from_millis(500);

/// A build-completion event -- a state change into a terminal build
/// state. Succeeded is the one that unblocks consumers; Failed is
/// included so a fixed-and-rebuilt recipe (new N-V-R) is re-evaluated
/// promptly too. Non-terminal transitions and phase/diagnostic events
/// don't change buildability, so they don't wake convergence.
fn is_build_completion(event: &autobuilder_api::JobEvent) -> bool {
    matches!(
        event,
        autobuilder_api::JobEvent::StateChange {
            to: JobState::Succeeded | JobState::Failed,
            ..
        }
    )
}

/// Run one convergence pass and return its report. Plans on a blocking
/// thread (registry load + stage-repo scan + job query are all I/O),
/// then for each selected recipe mints a single-recipe run and spawns
/// its executor -- the same dispatch + fire-and-forget execute the
/// API's `submit_job` does. `only_registry` scopes the pass to one
/// registry; `None` covers every configured registry. Shared by the
/// daemon driver and `POST /api/v1/converge`.
pub(crate) async fn converge_once(
    app: &AppState,
    only_registry: Option<&str>,
) -> crate::convergence::ConvergeReport {
    let store = app.store.clone();
    let registries = app.registries.clone();
    let stage_repos = app.stage_repos.clone();
    let cfg = app.converge.clone();
    let only = only_registry.map(|s| s.to_string());
    let plan = tokio::task::spawn_blocking(move || {
        compute_pass_plan(&*store, &registries, &stage_repos, &cfg, only.as_deref())
    })
    .await;
    let plan = match plan {
        Ok(p) => p,
        Err(e) => {
            eprintln!("converge: plan task join error: {e}");
            return crate::convergence::ConvergeReport::default();
        }
    };
    let mut report = crate::convergence::ConvergeReport {
        buildable: plan.buildable,
        blocked: plan.blocked,
        built: plan.built,
        dispatched: Vec::new(),
    };
    for (registry, recipe, mode) in plan.dispatch {
        let req = DispatchRequest {
            kind: DispatchKind::Registry {
                registry: registry.clone(),
                recipe: Some(recipe.clone()),
            },
            mode,
            trigger: Trigger::Scheduled,
        };
        match app.scheduler.dispatch_run(req) {
            Ok(run_id) => {
                let exec = app.executor.clone();
                let id = run_id.clone();
                tokio::task::spawn_blocking(move || {
                    if let Err(e) = exec.execute_run(&id) {
                        eprintln!("converge: execute_run({}) failed: {e}", id.as_str());
                    }
                });
                report.dispatched.push(crate::convergence::DispatchedRun {
                    registry: registry.as_str().to_string(),
                    recipe: recipe.as_str().to_string(),
                    run_id: run_id.as_str().to_string(),
                });
            }
            Err(e) => eprintln!("converge: dispatch {} failed: {e}", recipe.as_str()),
        }
    }
    report
}

/// Build the convergence guard for one registry from only the jobs
/// whose run belongs to it (`reg_run_ids`). Scoping here -- rather than
/// partitioning every job store-wide -- is what keeps a _scratch build,
/// or a same-named recipe in another registry, from suppressing or
/// unblocking this registry's convergence.
fn registry_guards(
    jobs: &[autobuilder_api::Job],
    reg_run_ids: &std::collections::BTreeSet<String>,
) -> crate::convergence::JobGuards {
    crate::convergence::partition_jobs(
        jobs.iter()
            .filter(|j| reg_run_ids.contains(j.run_id.as_str()))
            .map(|j| {
                (
                    j.recipe.as_str(),
                    j.version.as_str(),
                    j.release,
                    j.state,
                    j.finished_at.as_deref(),
                )
            }),
    )
}

/// The dispatch list + summary counts for one convergence pass.
struct PassPlan {
    dispatch: Vec<(RegistryName, RecipeName, BuildMode)>,
    buildable: usize,
    blocked: usize,
    built: usize,
}

/// Plan one convergence pass: for each registry (optionally just
/// `only`) run the planner, derive that registry's job guards (scoped
/// to its own runs, so other registries and _scratch builds don't
/// pollute its backoff), accumulate its built/buildable/blocked counts,
/// and select buildable recipes up to the remaining (global) concurrency
/// budget. A registry whose recipes won't load, or whose
/// `default_stage_repo` isn't configured, is logged and skipped -- one
/// bad registry never stalls the others.
fn compute_pass_plan(
    store: &dyn StateStore,
    registries: &[RegistryConfig],
    stage_repos: &[StageRepoConfig],
    cfg: &ConvergeConfig,
    only: Option<&str>,
) -> PassPlan {
    let mut plan = PassPlan {
        dispatch: Vec::new(),
        buildable: 0,
        blocked: 0,
        built: 0,
    };
    let jobs = match store.list_jobs(&JobFilter::default()) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("converge: list_jobs failed: {e}");
            return plan;
        }
    };
    // The concurrency budget is GLOBAL: the worker pool is shared
    // across every registry, so a build in flight anywhere counts
    // against it. The per-recipe guards, by contrast, are computed
    // per-registry below (a _scratch build or a same-named recipe in
    // another registry must not suppress this registry's convergence).
    let mut budget = cfg.max_in_flight.saturating_sub(
        jobs.iter()
            .filter(|j| matches!(j.state, JobState::Pending | JobState::Running))
            .count(),
    );
    for reg in registries {
        if only.is_some_and(|name| name != reg.name) {
            continue;
        }
        let Some(stage) = stage_repos.iter().find(|s| s.name == reg.default_stage_repo) else {
            eprintln!(
                "converge: registry {} default_stage_repo {} is not configured",
                reg.name, reg.default_stage_repo
            );
            continue;
        };
        let registry = match autobuilder_deps::load(&reg.local_path) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("converge: load registry {} failed: {e}", reg.name);
                continue;
            }
        };
        // Guard scoped to THIS registry: the run ids whose `registry`
        // is `reg` (a stage repo may host more than one registry, and
        // _scratch runs can share it). Jobs outside this set -- scratch
        // builds, other registries -- are invisible to the guard, so
        // they can neither suppress nor unblock this registry's
        // convergence.
        let reg_run_ids: std::collections::BTreeSet<String> = store
            .list_runs(&autobuilder_api::StageRepoName::from(
                reg.default_stage_repo.as_str(),
            ))
            .unwrap_or_else(|e| {
                eprintln!("converge: list_runs for {} failed: {e}", reg.name);
                Vec::new()
            })
            .into_iter()
            .filter(|run| run.registry.as_str() == reg.name)
            .map(|run| run.id.as_str().to_string())
            .collect();
        let guards = registry_guards(&jobs, &reg_run_ids);
        let registry_plan = crate::convergence::plan_registry(&registry, &stage.root, &cfg.arch);
        plan.built += registry_plan.built.len();
        plan.buildable += registry_plan.buildable.len();
        plan.blocked += registry_plan.blocked.len();
        for recipe in crate::convergence::select_dispatch(&registry_plan, &guards, budget, |r| {
            registry
                .recipes
                .get(r)
                .map(|rec| (rec.version.as_str(), rec.release))
        }) {
            plan.dispatch.push((
                RegistryName::from(reg.name.as_str()),
                RecipeName::from(recipe.as_str()),
                reg.default_mode,
            ));
            budget -= 1;
        }
    }
    plan
}

/// Reconcile jobs a previous daemon process left non-terminal, then
/// report which runs still have pending work and should be resumed.
///
/// A job found `Running` (the daemon died mid-build) or already
/// `Interrupted` (a graceful-shutdown hook flagged it but the process
/// exited before the next startup) is counted once and either returned
/// to `Pending` for a re-run or, once it has been interrupted more than
/// `cap` times, moved to `Failed` with `failure_kind = Interrupted` so
/// a job that crashes the daemon on every boot cannot wedge the
/// autobuilder. See docs/components/dispatcher.md.
fn reconcile_interrupted_jobs(
    store: &Arc<dyn StateStore>,
    cap: u32,
) -> Result<Vec<RunId>, Error> {
    let mut interrupted = store.list_jobs(&JobFilter {
        state: Some(JobState::Running),
        ..Default::default()
    })?;
    interrupted.extend(store.list_jobs(&JobFilter {
        state: Some(JobState::Interrupted),
        ..Default::default()
    })?);

    for job in &interrupted {
        let count = store.bump_interrupt_count(&job.id)?;
        // Record the interrupt first so a crash mid-reconcile still
        // leaves a non-Running row that the next pass re-processes.
        let _ = store.update_job_state(&job.id, JobState::Interrupted);
        if count <= cap {
            store.update_job_state(&job.id, JobState::Pending)?;
            eprintln!(
                "reconcile: job {} interrupted ({count} <= cap {cap}); will resume",
                job.id.as_str()
            );
        } else {
            store.set_job_failure_kind(&job.id, JobFailureKind::Interrupted)?;
            store.update_job_state(&job.id, JobState::Failed)?;
            eprintln!(
                "reconcile: job {} interrupted {count} times (> cap {cap}); marking failed",
                job.id.as_str()
            );
        }
    }

    // Resume every run that still has pending work and was not already
    // marked finished. Dedup run ids; execute_run only acts on Pending
    // jobs, so resuming a run re-runs exactly the interrupted and
    // not-yet-started jobs and leaves completed ones alone.
    let pending = store.list_jobs(&JobFilter {
        state: Some(JobState::Pending),
        ..Default::default()
    })?;
    let mut runs: Vec<RunId> = Vec::new();
    for job in pending {
        if runs.contains(&job.run_id) {
            continue;
        }
        if let Some(run) = store.get_run(&job.run_id)? {
            if run.finished_at.is_none() {
                runs.push(job.run_id);
            }
        }
    }
    Ok(runs)
}

/// Wait for Ctrl-C (and on Unix, SIGTERM). Resolving this future
/// triggers axum's graceful shutdown.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_sqlite::SqliteStateStore;
    use autobuilder_api::{
        BuildMode, Job, JobId, RecipeName, RegistryName, Run, RunSummary, StageRepoName, Trigger,
    };

    fn store() -> Arc<dyn StateStore> {
        Arc::new(SqliteStateStore::open_in_memory().expect("in-memory"))
    }

    fn make_run(store: &Arc<dyn StateStore>, id: &str, finished: bool) {
        let run = Run {
            id: RunId::from(id),
            trigger: Trigger::Manual {
                operator: "t".into(),
            },
            mode: BuildMode::Release,
            registry: RegistryName::from("native"),
            registry_sha: "deadbeef".into(),
            stage_repo: StageRepoName::from("native"),
            started_at: "2026-05-24T00:00:00Z".into(),
            finished_at: finished.then(|| "2026-05-24T01:00:00Z".into()),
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
        store.create_run(&run).expect("create run");
    }

    fn make_job(store: &Arc<dyn StateStore>, id: &str, run: &str, state: JobState) {
        let job = Job {
            id: JobId::from(id),
            run_id: RunId::from(run),
            recipe: RecipeName::from("gcc"),
            layer: 0,
            state: JobState::Pending,
            started_at: None,
            finished_at: None,
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: String::new(),
            release: 0,
        };
        store.create_job(&job).expect("create job");
        if state != JobState::Pending {
            store.update_job_state(&JobId::from(id), state).expect("set state");
        }
    }

    #[test]
    fn is_build_completion_only_fires_on_terminal_state_change() {
        use autobuilder_api::JobEvent;
        let sc = |to| JobEvent::StateChange {
            ts: "t".into(),
            from: JobState::Running,
            to,
        };
        assert!(is_build_completion(&sc(JobState::Succeeded)));
        assert!(is_build_completion(&sc(JobState::Failed)));
        // A transition that doesn't finish a build doesn't wake convergence.
        assert!(!is_build_completion(&sc(JobState::Running)));
        assert!(!is_build_completion(&sc(JobState::Cancelled)));
        // Non-state-change events never trigger.
        assert!(!is_build_completion(&JobEvent::PhaseStart {
            ts: "t".into(),
            phase: "build".into(),
        }));
    }

    #[test]
    fn registry_guards_scope_to_their_registrys_runs() {
        use autobuilder_api::{JobId, RunId};
        let job = |run: &str, recipe: &str, state: JobState, fin: Option<&str>| autobuilder_api::Job {
            id: JobId::from(format!("J-{run}-{recipe}").as_str()),
            run_id: RunId::from(run),
            recipe: RecipeName::from(recipe),
            layer: 0,
            state,
            started_at: None,
            finished_at: fin.map(|s| s.to_string()),
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: "2.9.0".into(),
            release: 3,
        };
        let jobs = vec![
            // kbd FAILED under a _scratch run...
            job("scratch", "kbd", JobState::Failed, Some("2026-06-01T00:00:00Z")),
            // ...and is merely in flight under the dev run.
            job("dev", "kbd", JobState::Pending, None),
        ];
        // Scoped to the dev run, the scratch failure is invisible -- kbd
        // is not in failure backoff (only in-flight under dev).
        let dev = registry_guards(&jobs, &["dev".to_string()].into_iter().collect());
        assert!(dev.failed.is_empty(), "scratch failure must not pollute dev guard");
        assert!(dev.in_flight.contains("kbd"));
        // Scoped to the scratch run, the failure IS recorded.
        let scratch = registry_guards(&jobs, &["scratch".to_string()].into_iter().collect());
        assert!(scratch.failed.contains_key("kbd"));
    }

    #[test]
    fn reconcile_resumes_a_running_job_under_cap() {
        let store = store();
        make_run(&store, "R1", false);
        make_job(&store, "J1", "R1", JobState::Running);

        let resume = reconcile_interrupted_jobs(&store, 3).expect("reconcile");
        assert_eq!(resume, vec![RunId::from("R1")]);
        let job = store.get_job(&JobId::from("J1")).unwrap().unwrap();
        assert_eq!(job.state, JobState::Pending, "under cap -> back to pending");
    }

    #[test]
    fn reconcile_fails_a_job_once_it_exceeds_the_cap() {
        let store = store();
        make_run(&store, "R1", false);
        make_job(&store, "J1", "R1", JobState::Running);

        // cap = 0: the very first interrupt already exceeds it.
        let resume = reconcile_interrupted_jobs(&store, 0).expect("reconcile");
        assert!(resume.is_empty(), "no pending work, nothing to resume");
        let job = store.get_job(&JobId::from("J1")).unwrap().unwrap();
        assert_eq!(job.state, JobState::Failed);
        assert_eq!(job.failure_kind, Some(JobFailureKind::Interrupted));
    }

    #[test]
    fn reconcile_counts_each_restart_until_the_cap_trips() {
        let store = store();
        make_run(&store, "R1", false);
        make_job(&store, "J1", "R1", JobState::Running);

        // cap = 2: interrupts 1 and 2 resume; the 3rd gives up.
        for _ in 0..2 {
            reconcile_interrupted_jobs(&store, 2).expect("reconcile");
            // Simulate the resumed run putting the job back to Running.
            store
                .update_job_state(&JobId::from("J1"), JobState::Running)
                .unwrap();
        }
        let resume = reconcile_interrupted_jobs(&store, 2).expect("third");
        assert!(resume.is_empty());
        let job = store.get_job(&JobId::from("J1")).unwrap().unwrap();
        assert_eq!(job.state, JobState::Failed);
        assert_eq!(job.failure_kind, Some(JobFailureKind::Interrupted));
    }

    #[test]
    fn reconcile_treats_already_interrupted_jobs_too() {
        let store = store();
        make_run(&store, "R1", false);
        make_job(&store, "J1", "R1", JobState::Running);
        // A graceful-shutdown hook already flagged it before exit.
        store
            .update_job_state(&JobId::from("J1"), JobState::Interrupted)
            .unwrap();

        let resume = reconcile_interrupted_jobs(&store, 3).expect("reconcile");
        assert_eq!(resume, vec![RunId::from("R1")]);
        assert_eq!(
            store.get_job(&JobId::from("J1")).unwrap().unwrap().state,
            JobState::Pending
        );
    }

    #[test]
    fn reconcile_skips_finished_runs_and_leaves_terminal_jobs_alone() {
        let store = store();
        make_run(&store, "R1", true);
        make_job(&store, "J1", "R1", JobState::Succeeded);
        make_run(&store, "R2", false);
        make_job(&store, "J2", "R2", JobState::Pending);

        let resume = reconcile_interrupted_jobs(&store, 3).expect("reconcile");
        // R1 is finished; R2 has genuine pending work to resume.
        assert_eq!(resume, vec![RunId::from("R2")]);
        assert_eq!(
            store.get_job(&JobId::from("J1")).unwrap().unwrap().state,
            JobState::Succeeded
        );
    }
}
