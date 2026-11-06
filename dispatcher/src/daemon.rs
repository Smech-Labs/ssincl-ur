use std::path::PathBuf;
use std::sync::Arc;

use time::OffsetDateTime;
use tokio::net::UnixListener;

use autobuilder_api::{
    BuildMode, JobFailureKind, JobState, RecipeName, RegistryName, RunId, StageRepoName, Trigger,
};

use crate::api::{AppState, routes};
use crate::auth_paseto::PasetoTokenVerifier;
use crate::config::{ConvergeConfig, GcConfig, RegistryConfig, StageRepoConfig, WorkerMode};
use crate::scheduler::{DispatchKind, DispatchRequest};
use crate::state::JobFilter;
use crate::event_bus::{EventBus, EventMessage};
use crate::executor::RunExecutor;
use crate::scheduler_local::LocalScheduler;
use crate::state_sqlite::SqliteStateStore;
use crate::worker::{NoopWorkerHarness, WorkerHarness};
use crate::worker_subprocess::SubprocessWorkerHarness;
use crate::{Config, Error, Scheduler, StateStore, TokenVerifier};

/// Top-level daemon handle: owns the state store, scheduler, token verifier,
/// run executor and worker harness the API serves over its Unix socket.
pub struct Daemon {
    config: Config,
    app_state: AppState,
    alerter: Arc<crate::alerts::Alerter>,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Daemon")
            .field("socket_path", &self.config.socket_path)
            .field("state_dir", &self.config.state_dir)
            .finish_non_exhaustive()
    }
}

/// Blocking threads beyond the build runs (planning, GC, API scans, tokio::fs).
const BLOCKING_HEADROOM: usize = 128;

impl Daemon {
    /// Build a daemon from a validated configuration. Materialises the
    /// SQLite state store under `config.state_dir` (the directory is
    /// expected to exist), the PASETO verifier from the config's hex
    /// key, a [`LocalScheduler`] over the configured registries, and
    /// a [`RunExecutor`] wired to either a [`NoopWorkerHarness`] or
    /// a [`SubprocessWorkerHarness`] depending on
    /// [`Config::worker_mode`].
    ///
    /// `config_path` is the on-disk path the daemon's config was
    /// loaded from. Required only when `worker_mode = Subprocess`
    /// (the worker subcommand re-reads the config); `None` is fine
    /// for `Noop` mode (tests, dev mode).
    pub fn from_config(mut config: Config, config_path: Option<PathBuf>) -> Result<Daemon, Error> {
        config.trust.validate()?;
        let alerter = Arc::new(
            crate::alerts::Alerter::from_config(&config.alerts)
                .map_err(|message| Error::ConfigInvalid { message: format!("[alerts] {message}") })?,
        );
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

        // The store is authoritative once seeded; see docs/design/topology-store.md.
        match store.load_topology()? {
            Some(mut topo) => {
                crate::config::validate_topology(&topo.registries, &topo.stage_repos)?;
                // Seeds the scratch-floor flag from the legacy scalar for a pre-flag store.
                let scratch = config.scratch_buildroot_repo.clone();
                if crate::config::normalize_scratch_floor(&mut topo.stage_repos, &scratch) {
                    store.save_topology(&topo)?;
                }
                // A hand-edit of topology.toml is otherwise a silent no-op.
                let file_repos = crate::config::Topology::from_config(&config);
                for f in &file_repos.stage_repos {
                    match topo.stage_repos.iter().find(|s| s.name == f.name) {
                        Some(s) if s.url != f.url => eprintln!(
                            "topology: {} url differs -- store {:?}, file {:?}. The store \
                             wins; edit through the layout API, or clear the store to \
                             re-seed from the file.",
                            f.name, s.url, f.url
                        ),
                        None => eprintln!(
                            "topology: {} is in the file but not the store. The store \
                             wins; the file edit has no effect until the store is \
                             re-seeded.",
                            f.name
                        ),
                        _ => {}
                    }
                }
                config.registries = topo.registries;
                config.stage_repos = topo.stage_repos;
            }
            None => {
                let mut seed = crate::config::Topology::from_config(&config);
                crate::config::strip_trust_keys(
                    &mut seed.stage_repos,
                    config.trust_key_dir.as_deref(),
                );
                store.save_topology(&seed)?;
            }
        }
        // Signing keys are never stored; they overlay from trust_key_dir on every start.
        crate::config::overlay_trust_keys(
            &mut config.stage_repos,
            config.trust_key_dir.as_deref(),
        )?;

        // Remote federated mirrors are floors-only; coerce their watch flags
        // off so a store-loaded topology matches load_config's file path.
        crate::config::normalize_federated_repos(&mut config.stage_repos);

        // A native stage repo declared in the topology exists on disk from
        // startup -- not lazily on its first publish -- so a build's sysroot
        // assembly never races the first publish to create the root dir.
        crate::publisher_fs::provision_stage_roots(&config.stage_repos);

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
        // Absent on a build-only host, so the endpoints answer "not configured", not "none yet".
        let compositions_root = {
            let root = config.compositions_root();
            if root.is_dir() {
                Some(root)
            } else {
                eprintln!(
                    "compose: {} absent; composition dispatch and the \
                     compositions endpoints are disabled",
                    root.display()
                );
                None
            }
        };

        // Shared harness: cancel_run kills the worker and the executor's wait() records Cancelled.
        let topology: crate::config::SharedTopology = Arc::new(std::sync::RwLock::new(
            crate::config::Topology::from_config(&config),
        ));
        let mut local = LocalScheduler::new(Vec::new(), Vec::new(), store.clone())
            .with_topology(topology.clone())
            .with_harness(harness.clone());
        if let Some(root) = &compositions_root {
            local = local.with_compositions_root(root.clone());
        }
        let scheduler: Arc<dyn Scheduler> = Arc::new(local);
        let run_record_sink: Arc<dyn crate::publisher::StageRepoPublisher> =
            Arc::new(crate::publisher_fs::LiveRunRecordSink::new(topology.clone()));
        let executor = Arc::new(
            RunExecutor::new(store.clone(), harness, bus.clone(), config.max_parallel_builds)
                .with_eager_gc(&config.work_root(), &config.gc)
                .with_run_record_sink(run_record_sink),
        );

        // A derived cache: failing to open it disables search, never startup.
        let search_index = match crate::search_index::SearchIndex::open(
            &config.state_dir,
            topology.clone(),
        ) {
            Ok(si) => Some(Arc::new(si)),
            Err(e) => {
                eprintln!("search-index: disabled (open failed: {e})");
                None
            }
        };

        let app_state = AppState {
            store,
            scheduler,
            verifier,
            executor,
            topology,
            // Without a config path (Noop/dev) layout mutations stay in memory.
            layout: Arc::new(crate::layout::LayoutControl::new(
                config_path
                    .clone()
                    .map(crate::layout::LayoutWriter::new),
            )),
            converge: config.converge.clone(),
            compose: config.compose.clone(),
            compositions_root: compositions_root.clone(),
            compose_assessments: Default::default(),
            images_root: compositions_root.as_ref().map(|_| config.images_root()),
            events: bus,
            state_dir: config.state_dir.clone(),
            source_diff: Arc::new(crate::source_diff::SourceDiffCache::new(
                &config.state_dir,
            )),
            attestation_key_seed_hex: config.attestation_key_seed_hex.clone(),
            search_index,
            trust_key_dir: config.trust_key_dir.clone(),
            sysconf_dir: None,
            freshness: config.trust.freshness(),
            repro_tests: config.repro_tests.clone(),
            package_tests: Arc::new(crate::package_tests::PackageTestsState::new(config.package_tests.clone())),
        };

        Ok(Daemon { config, app_state, alerter })
    }

    /// Where `GET /api/v1/buildroot/floor` reads `buildroot.toml` from.
    pub fn with_sysconf_dir(mut self, dir: PathBuf) -> Self {
        self.app_state.sysconf_dir = Some(dir);
        self
    }

    /// The shared state, for tests that build the router without binding.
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
            .max_blocking_threads(self.config.max_parallel_builds.max(1) + BLOCKING_HEADROOM)
            .build()
            .map_err(|e| Error::State {
                message: format!("tokio runtime: {e}"),
            })?;
        runtime.block_on(self.run_async())
    }

    /// [`Daemon::run`] on the caller's runtime. A stale socket is removed
    /// before bind, a live one refused; the socket is unlinked on shutdown.
    pub async fn run_async(self) -> Result<(), Error> {
        self.run_until(shutdown_signal()).await
    }

    /// [`run_async`](Self::run_async) with the shutdown trigger supplied by
    /// the caller instead of SIGINT/SIGTERM.
    pub async fn run_until<F>(self, shutdown: F) -> Result<(), Error>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let socket_path = self.config.socket_path.clone();
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| Error::State {
                message: format!("mkdir {}: {e}", parent.display()),
            })?;
        }
        match std::os::unix::net::UnixStream::connect(&socket_path) {
            Ok(_) => {
                return Err(Error::State {
                    message: format!(
                        "another dispatch is serving on {}",
                        socket_path.display()
                    ),
                });
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) =>
            {
                let _ = std::fs::remove_file(&socket_path);
            }
            Err(_) => {}
        }

        let listener = UnixListener::bind(&socket_path).map_err(|e| Error::State {
            message: format!("bind UDS {}: {e}", socket_path.display()),
        })?;
        eprintln!(
            "dispatch: serving on unix:{}",
            socket_path.display()
        );
        let client_listener = client_listener()?;

        // Before any loop or request; docs/components/dispatcher.md "Job lifecycle and restart recovery".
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
                self.app_state.executor.spawn_run(run_id, "reconcile");
            }
        }

        if self.config.gc.enabled {
            tokio::spawn(gc_sweep_loop(
                self.app_state.store.clone(),
                self.config.state_dir.clone(),
                self.config.work_root(),
                self.config.test_results_root(),
                self.config.gc.clone(),
            ));
            tokio::spawn(library_refresh_loop(self.app_state.package_tests.clone()));
            tokio::spawn(repro_results_reap_loop(
                self.app_state.store.clone(),
                self.app_state.topology.clone(),
                self.config.repro_results_root(),
                self.config.package_results_root(),
                self.config.gc.sweep_interval_secs,
            ));
            // A burst of crashed scratch compiles can ENOSPC long before the hourly sweep.
            if self.config.gc.min_free_bytes > 0 {
                tokio::spawn(gc_pressure_loop(
                    self.app_state.store.clone(),
                    self.config.state_dir.clone(),
                    self.config.work_root(),
                    self.config.gc.clone(),
                ));
            }
        }

        if self.config.compose.enabled && self.app_state.compositions_root.is_some() {
            tokio::spawn(compose_converge_loop(self.app_state.clone()));
        }

        if self.config.converge.enabled {
            tokio::spawn(converge_loop(self.app_state.clone()));
            // A pin can move with no new build (a re-pin or downgrade).
            tokio::spawn(pins_reconcile_loop(
                self.config.clone(),
                self.app_state.topology.clone(),
            ));
        }

        if !self.config.trust.probe_urls.is_empty() {
            tokio::spawn(trust_probe_loop(
                self.config.clone(),
                self.app_state.topology.clone(),
                self.alerter.clone(),
            ));
        }

        if self.config.trust.heartbeat_interval_secs > 0 {
            tokio::spawn(trust_heartbeat_loop(
                self.config.clone(),
                self.app_state.topology.clone(),
                self.alerter.clone(),
            ));
        }

        if self.config.federation.enabled
            && self.config.stage_repos.iter().any(|s| s.url.is_some())
        {
            tokio::spawn(federation_poll_loop(
                self.config.clone(),
                self.app_state.store.clone(),
                self.app_state.topology.clone(),
            ));
            tokio::spawn(federation_gc_loop(self.config.clone()));
        }

        tokio::spawn(retention_loop(
            self.config.clone(),
            self.app_state.topology.clone(),
            self.app_state.store.clone(),
        ));

        tokio::spawn(event_republish_loop(self.app_state.clone()));

        // The first refresh is the startup backfill, kept off the accept path.
        if let Some(si) = self.app_state.search_index.clone() {
            tokio::spawn(si.clone().serve_refreshes());
            si.request_refresh();
        }

        let router = routes(self.app_state.clone());
        if let Some(l) = client_listener {
            let router = router.clone();
            tokio::spawn(async move {
                if let Err(e) = axum::serve(l, router).await {
                    eprintln!("dispatch: client socket: {e}");
                }
            });
        }
        let serve_result = axum::serve(listener, router)
            .with_graceful_shutdown(shutdown)
            .await
            .map_err(|e| Error::State {
                message: format!("serve: {e}"),
            });

        // Advisory only: the startup reconcile is the guarantee (it also covers SIGKILL).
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

        let _ = std::fs::remove_file(&socket_path);
        serve_result
    }
}

/// The socket dispatcher.socket passes in, if any: the same API at
/// `/run/dispatch-api/dispatch-api.sock`, which systemd binds with
/// `SocketGroup=dispatch-client` so an operator account can reach it without
/// joining `dispatch`. The daemon's own socket stays where its peers expect it.
fn client_listener() -> Result<Option<UnixListener>, Error> {
    let activation = |e: std::io::Error| Error::State {
        message: format!("activation socket: {e}"),
    };
    let Some(l) = uds_http::listener_from_env().map_err(|e| Error::State {
        message: format!("activation socket: {e}"),
    })?
    else {
        return Ok(None);
    };
    // systemd hands the descriptor over without CLOEXEC; every build worker
    // this daemon forks would otherwise inherit a listening API socket.
    rustix::io::fcntl_setfd(&l, rustix::io::FdFlags::CLOEXEC)
        .map_err(|e| activation(e.into()))?;
    l.set_nonblocking(true).map_err(activation)?;
    eprintln!("dispatch: serving on a systemd-passed client socket");
    UnixListener::from_std(l).map(Some).map_err(activation)
}

/// Re-read the test library's index every `library_refresh_secs`, keeping
/// the last one that verified (docs/design/package-test-results.md).
async fn library_refresh_loop(state: Arc<crate::package_tests::PackageTestsState>) {
    if !state.config.missing_library_keys().is_empty() {
        return;
    }
    let period = std::time::Duration::from_secs(state.config.library_refresh_secs.max(1));
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let state = state.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            let before = state.library.current().map(|l| l.index_sha256.clone());
            let r = state.library.refresh(
                &state.config,
                &crate::package_tests::http_fetch,
                &crate::image_tests::utc_now(),
            );
            let after = state.library.current().map(|l| (l.index_sha256.clone(), l.index.revision.clone()));
            (r, before, after)
        })
        .await;
        match outcome {
            Ok((Ok(()), before, Some((sha, rev)))) if before.as_deref() != Some(sha.as_str()) => {
                eprintln!("package-tests: test library revision {rev} (index {})", &sha[..12]);
            }
            Ok((Ok(()), ..)) => {}
            Ok((Err(e), before, _)) => eprintln!(
                "package-tests: test library refresh failed, {}: {e}",
                if before.is_some() { "keeping the last verified index" } else { "no verified index yet" }
            ),
            Err(e) => eprintln!("package-tests: library refresh join error: {e}"),
        }
    }
}

/// Periodic builder GC. Ticks every `gc.sweep_interval_secs`; the
/// first tick fires immediately so a freshly-started daemon reclaims
/// any backlog. Each sweep runs on a blocking thread (it walks the
/// filesystem) and never aborts the loop on error.
/// Results live as long as some repo publishes their build's record
/// (docs/design/repro-testing.md, "Retention"); repo GC is what retires one.
async fn repro_results_reap_loop(
    store: Arc<dyn crate::state::StateStore>,
    topology: crate::config::SharedTopology,
    results_root: PathBuf,
    package_results_root: PathBuf,
    interval_secs: u64,
) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs.max(1)));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let (roots, realizing): (Vec<PathBuf>, Vec<PathBuf>) = {
            let t = topology.read().unwrap_or_else(|e| e.into_inner());
            (
                t.stage_repos.iter().map(|r| r.root.clone()).collect(),
                t.stage_repos
                    .iter()
                    .filter(|r| r.realizes.is_some())
                    .map(|r| r.root.clone())
                    .collect(),
            )
        };
        let store = store.clone();
        let blobs = crate::image_tests::BlobStore::new(&results_root);
        let package_results_root = package_results_root.clone();
        // Findings first: a pin moves without a run, and a reaped record
        // must have its counts taken before its results go.
        let outcome = tokio::task::spawn_blocking(move || {
            if let Err(e) = crate::repro_tests::refresh(&*store, &realizing) {
                eprintln!("repro-tests: refreshing findings failed: {e}");
            }
            let package_blobs = crate::image_tests::BlobStore::new(&package_results_root);
            match crate::package_tests::reap(&*store, &roots, &package_blobs) {
                Ok(0) => {}
                Ok(n) => eprintln!("package-tests: forgot {n} result(s) of retired build(s)"),
                Err(e) => eprintln!("package-tests: reap failed: {e}"),
            }
            crate::repro_tests::reap(&*store, &roots, &blobs)
        })
        .await;
        match outcome {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => eprintln!("repro-tests: forgot the results of {n} retired build(s)"),
            Ok(Err(e)) => eprintln!("repro-tests: reap failed: {e}"),
            Err(e) => eprintln!("repro-tests: reap task join error: {e}"),
        }
    }
}

async fn gc_sweep_loop(
    store: Arc<dyn crate::state::StateStore>,
    state_dir: PathBuf,
    work_root: PathBuf,
    test_results_root: PathBuf,
    gc: GcConfig,
) {
    let period = std::time::Duration::from_secs(gc.sweep_interval_secs.max(1));
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let store = store.clone();
        let state_dir = state_dir.clone();
        let work_root = work_root.clone();
        let gc = gc.clone();
        let blobs = crate::image_tests::BlobStore::new(&test_results_root);
        let outcome = tokio::task::spawn_blocking(move || {
            match crate::image_tests::prune_closure_results(&*store, &blobs) {
                Ok(0) => {}
                Ok(n) => eprintln!("image-tests: forgot the results of {n} reaped closure build(s)"),
                Err(e) => eprintln!("image-tests: closure result prune failed: {e}"),
            }
            crate::gc::run_sweep(&*store, &state_dir, &work_root, &gc, now_utc())
        })
        .await;
        match outcome {
            Ok(Ok(report)) => {
                if report.work_dirs_removed + report.logs_removed > 0 {
                    eprintln!(
                        "gc: sweep reclaimed {} work dir(s), {} log(s), {}",
                        report.work_dirs_removed,
                        report.logs_removed,
                        crate::gc::fmt_bytes(report.bytes_reclaimed)
                    );
                }
            }
            Ok(Err(e)) => eprintln!("gc: sweep failed: {e}"),
            Err(e) => eprintln!("gc: sweep task join error: {e}"),
        }
    }
}

/// A `Config` clone with its registry/repo topology replaced by the live
/// [`SharedTopology`] snapshot. The background reconcilers take `&Config`
/// but only read the topology slice of it; splicing the live topology in
/// each tick lets them follow layout swaps without a restart, while every
/// static field (state_dir, federation, converge) stays the startup value.
fn config_with_topology(base: &Config, topology: &crate::config::SharedTopology) -> Config {
    let topo = topology.read().unwrap_or_else(|e| e.into_inner());
    let mut cfg = base.clone();
    cfg.registries = topo.registries.clone();
    cfg.stage_repos = topo.stage_repos.clone();
    cfg
}

/// Logs every failed base on every tick (silence would read as health) and audits
/// each advanced view as "upstream-fetch" by the synthetic "daemon" subject.
fn record_sync_report(report: &crate::base_sync::SyncReport, store: &dyn crate::state::StateStore) {
    for f in &report.failures {
        eprintln!("federation: {} sync FAILED ({}): {}", f.name, f.url, f.message);
    }
    for r in report.repos.iter().filter(|r| !r.up_to_date) {
        eprintln!(
            "federation: {} v{} synced ({} blob(s) fetched {}, {} reused, {} on demand)",
            r.name,
            r.timestamp_version,
            r.blobs_fetched,
            crate::gc::fmt_bytes(r.bytes_fetched),
            r.blobs_reused,
            r.blobs_deferred,
        );
        let entry = crate::state::AuditEntry {
            ts: crate::clock::now_rfc3339(),
            subject: "daemon".to_string(),
            action: "upstream-fetch".to_string(),
            target: format!("upstream/{}@v{}", r.name, r.timestamp_version),
            token_claims_hash: String::new(),
        };
        if let Err(e) = store.audit_append(&entry) {
            eprintln!("federation: audit append failed: {e}");
        }
    }
}

/// Federated-upstream poll every `federation.poll_interval_secs`, first tick
/// immediate; an unchanged upstream `timestamp.json` makes a pass a no-op.
async fn federation_poll_loop(
    config: Config,
    store: Arc<dyn crate::state::StateStore>,
    topology: crate::config::SharedTopology,
) {
    let period = std::time::Duration::from_secs(config.federation.poll_interval_secs.max(1));
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let cfg = config_with_topology(&config, &topology);
        let outcome =
            tokio::task::spawn_blocking(move || crate::base_sync::sync_all(&cfg, false)).await;
        match outcome {
            Ok(Ok(report)) => record_sync_report(&report, store.as_ref()),
            Ok(Err(e)) => eprintln!("federation: poll failed: {e}"),
            Err(e) => eprintln!("federation: poll task join error: {e}"),
        }
    }
}

/// Periodic upstream-cache GC. Ticks every `federation.gc_interval_secs`;
/// reaps cache blobs no view references (unreferenced past the retention
/// grace, or oldest-first under disk pressure). First tick immediate.
/// Blocking sweep off-reactor; errors logged, never aborts the loop.
async fn federation_gc_loop(config: Config) {
    let period = std::time::Duration::from_secs(config.federation.gc_interval_secs.max(1));
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let cache_root = crate::base_sync::cache_root_for(&config.cache_dir);
        let fed = config.federation.clone();
        let now = now_utc().unix_timestamp();
        let outcome = tokio::task::spawn_blocking(move || {
            crate::federation_gc::sweep_cache(&cache_root, &fed, now)
        })
        .await;
        match outcome {
            Ok(Ok(report)) => {
                if report.blobs_removed > 0 {
                    eprintln!(
                        "federation-gc: reaped {} cache blob(s), {}",
                        report.blobs_removed,
                        crate::gc::fmt_bytes(report.bytes_reclaimed)
                    );
                }
            }
            Ok(Err(e)) => eprintln!("federation-gc: sweep failed: {e}"),
            Err(e) => eprintln!("federation-gc: sweep task join error: {e}"),
        }
    }
}

/// The retention timer (docs/components/dispatcher.md, "Repo retention").
/// The timer as configured is written on startup whether or not it is on, so
/// the TUI never shows a stale one; a pass runs when the log's newest is an
/// interval old, so a restart adds none.
async fn retention_loop(
    config: Config,
    topology: crate::config::SharedTopology,
    store: Arc<dyn crate::state::StateStore>,
) {
    let path = crate::retention::log_path(&config.state_dir);
    let timer = crate::retention::timer(&config.retention);
    let (p, t) = (path.clone(), timer.clone());
    match tokio::task::spawn_blocking(move || repo_server::RetentionLog::record(&p, t, Vec::new())).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("retention: cannot write {}: {e}", path.display()),
        Err(e) => eprintln!("retention: join error: {e}"),
    }
    if !config.retention.enabled || config.retention.repos.is_empty() {
        return;
    }
    let mut interval = tokio::time::interval(crate::retention::WAKE);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let cfg = config_with_topology(&config, &topology);
        let (p, t, store) = (path.clone(), timer.clone(), store.clone());
        let outcome = tokio::task::spawn_blocking(move || {
            let log = repo_server::RetentionLog::read(&p).unwrap_or_default();
            let now = std::time::SystemTime::now();
            let every = std::time::Duration::from_secs(cfg.retention.interval_secs);
            if !crate::retention::due(&log, every, now) {
                return Ok(());
            }
            let passes = crate::retention::run_pass(&cfg, now);
            crate::retention::report(&passes, &*store);
            repo_server::RetentionLog::record(&p, t, passes)
        })
        .await;
        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(e)) => eprintln!("retention: cannot record the pass: {e}"),
            Err(e) => eprintln!("retention: pass task join error: {e}"),
        }
    }
}

/// Re-rolls each registry's primary repo's `provisional_pins.json` on the
/// convergence interval when it differs from the registry's current pins.
async fn pins_reconcile_loop(config: crate::config::Config, topology: crate::config::SharedTopology) {
    let period = std::time::Duration::from_secs(config.converge.interval_secs.max(1));
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        // Splice the live topology so a layout swap (repoint/floor) is
        // followed on the next tick, not frozen at startup.
        let cfg = Arc::new(config_with_topology(&config, &topology));
        // Signers from the live topology too, so a reload-trust clerk swap
        // signs the next tick instead of being refused until a restart.
        let publisher = match crate::publisher_fs::FilesystemPublisher::from_stage_repo_configs(
            &cfg.stage_repos,
        )
        .with_floor_chain_edges(&cfg.stage_repos)
        .with_freshness(cfg.trust.freshness())
        .with_tuf_signers_from_configs(&cfg.stage_repos)
        {
            Ok(p) => p,
            Err(e) => {
                eprintln!("pin-reconcile: signer setup failed, tick skipped: {e}");
                continue;
            }
        };
        let outcome = tokio::task::spawn_blocking(move || {
            // Both registry-derived repo pointers, on one tick: pins (gated to
            // built) and sets (ungated). Each is level-triggered and idempotent.
            let pins = crate::pin_reconcile::reconcile_all(&cfg, &publisher);
            let sets = crate::sets_reconcile::reconcile_all(&cfg, &publisher);
            (pins, sets)
        })
        .await;
        match outcome {
            Ok((stats, set_stats)) => {
                if stats.rerolled > 0 || stats.cleared > 0 || stats.errored > 0 {
                    eprintln!(
                        "pin-reconcile: {} re-rolled, {} cleared, {} unchanged, {} errored",
                        stats.rerolled, stats.cleared, stats.unchanged, stats.errored
                    );
                }
                if set_stats.published > 0 || set_stats.errored > 0 {
                    eprintln!(
                        "sets-reconcile: {} published, {} unchanged, {} skipped, {} errored",
                        set_stats.published,
                        set_stats.unchanged,
                        set_stats.skipped,
                        set_stats.errored
                    );
                }
            }
            Err(e) => eprintln!("reconcile: task join error: {e}"),
        }
    }
}

/// Re-signs every public repo's timestamp on `[trust].heartbeat_interval_secs`
/// (first tick immediate) and sends what goes wrong to `[alerts]`.
async fn trust_heartbeat_loop(
    config: crate::config::Config,
    topology: crate::config::SharedTopology,
    alerter: Arc<crate::alerts::Alerter>,
) {
    let period = std::time::Duration::from_secs(config.trust.heartbeat_interval_secs.max(1));
    blocking_state_loop("trust-heartbeat", period, move |memory: &mut crate::heartbeat::HeartbeatMemory| {
        let cfg = config_with_topology(&config, &topology);
        let t = crate::heartbeat::tick(&cfg.stage_repos, &cfg.trust, std::time::SystemTime::now(), memory);
        for (name, r) in &t.refreshed {
            eprintln!("trust-heartbeat: {name} re-signed ({:?}), timestamp expires {}", r.kind, r.timestamp_expires);
        }
        for alert in &t.alerts {
            alerter.send(alert);
        }
    })
    .await
}

/// Probes each `[trust].probe_urls` public timestamp, so a dead mirror host or
/// a stuck push is noticed from the build host.
async fn trust_probe_loop(
    config: crate::config::Config,
    topology: crate::config::SharedTopology,
    alerter: Arc<crate::alerts::Alerter>,
) {
    let period = std::time::Duration::from_secs(config.trust.probe_interval_secs.max(60));
    let ttl = std::time::Duration::from_secs(config.trust.timestamp_ttl_secs);
    blocking_state_loop("trust-probe", period, move |memory: &mut crate::heartbeat::ProbeMemory| {
        let cfg = config_with_topology(&config, &topology);
        let roots = crate::heartbeat::local_public_roots(&cfg.stage_repos);
        let now = std::time::SystemTime::now();
        let urls = &cfg.trust.probe_urls;
        for alert in crate::heartbeat::probe_pass(urls, &roots, now, ttl, memory, crate::heartbeat::fetch_timestamp) {
            alerter.send(&alert);
        }
    })
    .await
}

/// Runs `pass` on a blocking thread every `period`, first tick immediate,
/// carrying `state` from one pass to the next. A pass that panics loses the
/// state, which only resets its repeat schedule.
async fn blocking_state_loop<S, F>(name: &'static str, period: std::time::Duration, pass: F)
where
    S: Default + Send + 'static,
    F: Fn(&mut S) + Send + Sync + 'static,
{
    let pass = Arc::new(pass);
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut state = S::default();
    loop {
        interval.tick().await;
        let pass = pass.clone();
        let mut held = std::mem::take(&mut state);
        match tokio::task::spawn_blocking(move || {
            pass(&mut held);
            held
        })
        .await
        {
            Ok(held) => state = held,
            Err(e) => eprintln!("{name}: task join error: {e}"),
        }
    }
}

/// Disk-pressure watchdog: one `statvfs` per tick, a full sweep only below
/// `gc.min_free_bytes`.
async fn gc_pressure_loop(
    store: Arc<dyn crate::state::StateStore>,
    state_dir: PathBuf,
    work_root: PathBuf,
    gc: GcConfig,
) {
    let period = std::time::Duration::from_secs(gc.pressure_check_interval_secs.max(1));
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let Some(free) = crate::gc::free_bytes(&work_root) else {
            continue;
        };
        if free >= gc.min_free_bytes {
            continue;
        }
        eprintln!(
            "gc: disk pressure -- {} free below floor {}, sweeping",
            free, gc.min_free_bytes
        );
        let store = store.clone();
        let state_dir = state_dir.clone();
        let work_root = work_root.clone();
        let gc = gc.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            crate::gc::run_sweep(&*store, &state_dir, &work_root, &gc, now_utc())
        })
        .await;
        match outcome {
            Ok(Ok(report)) => eprintln!(
                "gc: pressure sweep reclaimed {} work dir(s), {} log(s), {}",
                report.work_dirs_removed,
                report.logs_removed,
                crate::gc::fmt_bytes(report.bytes_reclaimed)
            ),
            Ok(Err(e)) => eprintln!("gc: pressure sweep failed: {e}"),
            Err(e) => eprintln!("gc: pressure sweep task join error: {e}"),
        }
    }
}

fn now_utc() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

/// One [`converge_once`] pass per `converge.interval_secs` tick or debounced
/// build completion (docs/design/rebuilds.md "Convergence").
async fn converge_loop(app: AppState) {
    let period = std::time::Duration::from_secs(app.converge.interval_secs.max(1));
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut rx = app.events.subscribe();
    loop {
        // Lagged still means some completion happened; Closed is shutdown.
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
        // Log when something was dispatched, or when nothing was but
        // recipes are stuck in backoff -- otherwise a loop quietly
        // sitting on suppressed recipes looks identical to "all done".
        if !report.dispatched.is_empty() || report.suppressed > 0 {
            eprintln!(
                "converge: dispatched {} recipe(s) ({} built, {} blocked, {} suppressed)",
                report.dispatched.len(),
                report.built,
                report.blocked,
                report.suppressed
            );
        }

        // Only a request: awaiting refresh() wedged this loop on its connection lock in the field.
        if let Some(si) = &app.search_index {
            si.request_refresh();
        }
    }
}

/// Composition drift sweep, shaped like [`converge_loop`]: a build completion
/// is exactly when a closure may have moved.
async fn compose_converge_loop(app: AppState) {
    let period = std::time::Duration::from_secs(app.compose.interval_secs.max(1));
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut rx = app.events.subscribe();
    let mut last_logged: Vec<String> = Vec::new();
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            ev = rx.recv() => match ev {
                // A compose completion must not wake the sweep, or a failing one re-dispatches forever.
                Ok(msg) if is_build_completion(&msg.event) => {
                    match app.store.get_job(&msg.job_id) {
                        Ok(Some(j)) if j.kind == autobuilder_api::JobKind::Compose => continue,
                        _ => {}
                    }
                }
                Ok(_) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            }
        }
        tokio::time::sleep(CONVERGE_EVENT_DEBOUNCE).await;
        while rx.try_recv().is_ok() {}

        let Some(report) = compose_converge_pass(&app).await else {
            continue;
        };
        app.compose_assessments.record(
            &report,
            crate::clock::now_epoch(),
        );

        for d in &report.dispatched {
            app.executor.spawn_run(d.run_id.clone(), "compose-converge");
        }

        // Log a dispatch, and also a pass that held something off or could
        // not resolve something -- a loop quietly sitting on a suppressed
        // composition otherwise looks identical to "all done". A pass that
        // only repeats the previous one stays quiet: every build completion
        // wakes this loop.
        let mut lines = Vec::new();
        if !report.dispatched.is_empty()
            || report.held_off > 0
            || report.suppressed > 0
            || report.unresolvable > 0
        {
            lines.push(format!(
                "compose-converge: dispatched {} composition(s) ({} held off, {} suppressed, \
                 {} unresolvable)",
                report.dispatched.len(),
                report.held_off,
                report.suppressed,
                report.unresolvable
            ));
            for a in report.assessed.iter() {
                if let crate::compose_converge::Verdict::Unresolvable { error } = &a.verdict {
                    lines.push(format!(
                        "compose-converge: {} unresolvable: {error}",
                        a.composition
                    ));
                }
            }
        }
        if !report.dispatched.is_empty() || lines != last_logged {
            for l in &lines {
                eprintln!("{l}");
            }
            last_logged = lines;
        }
    }
}

/// One sweep pass, off-reactor.
///
/// The pass resolves a closure per composition by running `pkg compose
/// --dry-run`, which is a subprocess and a filesystem walk -- neither
/// belongs on the async runtime's threads.
async fn compose_converge_pass(app: &AppState) -> Option<crate::compose_converge::Report> {
    let root = app.compositions_root.clone()?;
    let cfg = app.compose.clone();
    let store = app.store.clone();
    let scheduler = app.scheduler.clone();

    // Fill toward the cap rather than firing the whole drifted set: a
    // composition writes gigabytes, and two disk images at once mostly
    // contend for the same disk.
    let in_flight = compose_jobs_in_flight(store.as_ref());
    let budget = compose_pass_budget(cfg.max_in_flight, in_flight)?;

    let now = crate::clock::now_epoch();
    tokio::task::spawn_blocking(move || {
        crate::compose_converge::converge_once(
            &cfg,
            &root,
            store.as_ref(),
            &scheduler,
            &crate::compose_converge::PkgResolver,
            now,
            budget,
        )
    })
    .await
    .map_err(|e| eprintln!("compose-converge: pass task failed: {e}"))
    .ok()
}

/// Compose jobs queued or running. A queued one holds a slot as surely as a
/// running one, only later. A closure compose is requested, never swept, so
/// it does not spend the sweep's budget.
fn compose_jobs_in_flight(store: &dyn StateStore) -> usize {
    [JobState::Pending, JobState::Running]
        .into_iter()
        .map(|state| {
            store
                .list_jobs(&JobFilter {
                    state: Some(state),
                    ..Default::default()
                })
                .map(|jobs| {
                    jobs.iter()
                        .filter(|j| j.kind == autobuilder_api::JobKind::Compose)
                        .filter(|j| !is_closure_compose(store, j))
                        .count()
                })
                .unwrap_or(0)
        })
        .sum()
}

fn is_closure_compose(store: &dyn StateStore, job: &autobuilder_api::Job) -> bool {
    store.get_run(&job.run_id).ok().flatten().is_some_and(|r| {
        r.registry.as_str() == crate::scheduler_local::CLOSURE_COMPOSITION_RUN_REGISTRY
    })
}

/// Compose jobs one pass may dispatch; `None` when the cap is full, and the
/// pass is skipped rather than reported empty.
fn compose_pass_budget(max_in_flight: usize, in_flight: usize) -> Option<usize> {
    Some(max_in_flight.saturating_sub(in_flight)).filter(|&b| b > 0)
}

/// Poll cadence for the event republish loop. Matched to the log-tail
/// poll (200ms) so the phase diagram advances about as promptly as the
/// log it sits above.
const EVENT_REPUBLISH_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);
/// Rows lifted per tail query. A single job emits a handful of phase
/// events; this only matters when a backlog accrues (e.g. a daemon that
/// was busy or many jobs finishing at once). Kept under the bus
/// capacity so one drain can't by itself lag a fresh subscriber.
const EVENT_REPUBLISH_BATCH: usize = 512;

/// Lifts the worker subprocess's persisted events onto the in-process
/// [`EventBus`], skipping `StateChange` (the executor publishes those);
/// docs/components/dispatcher.md "Event fanout".
async fn event_republish_loop(app: AppState) {
    let mut high_water = match app.store.max_event_id() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("event-republish: max_event_id failed at startup: {e}");
            0
        }
    };
    let mut tick = tokio::time::interval(EVENT_REPUBLISH_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        // Drain the backlog within a tick: keep fetching while a full
        // batch comes back, so a burst doesn't trickle out one batch per
        // interval.
        loop {
            let store = app.store.clone();
            let after = high_water;
            let fetched = tokio::task::spawn_blocking(move || {
                store.events_after_global(after, EVENT_REPUBLISH_BATCH)
            })
            .await;
            let rows = match fetched {
                Ok(Ok(rows)) => rows,
                Ok(Err(e)) => {
                    eprintln!("event-republish: tail query failed: {e}");
                    break;
                }
                Err(e) => {
                    eprintln!("event-republish: tail task join error: {e}");
                    break;
                }
            };
            let n = rows.len();
            for (job_id, cursor, event) in rows {
                high_water = high_water.max(cursor);
                if !needs_republish(&event) {
                    continue;
                }
                app.events.publish(EventMessage { job_id, cursor, event });
            }
            if n < EVENT_REPUBLISH_BATCH {
                break;
            }
        }
    }
}

/// Whether the republish loop should lift this event onto the bus.
/// `StateChange` is published in-process by the executor at transition
/// time, so the loop skips it to avoid double-delivery; every other kind
/// originates in the out-of-process worker and reaches the bus only here.
fn needs_republish(event: &autobuilder_api::JobEvent) -> bool {
    !matches!(event, autobuilder_api::JobEvent::StateChange { .. })
}

/// Debounce window for event-triggered convergence: long enough that a
/// burst of jobs finishing within it coalesces into one pass, short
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

/// One convergence pass over `only_registry` (or every registry), shared by
/// the daemon loop and `POST /api/v1/converge`.
pub(crate) async fn converge_once(
    app: &AppState,
    only_registry: Option<&str>,
) -> crate::convergence::ConvergeReport {
    let store = app.store.clone();
    let (registries, stage_repos) = {
        let topo = app.topology();
        (topo.registries.clone(), topo.stage_repos.clone())
    };
    let cfg = app.converge.clone();
    let only = only_registry.map(|s| s.to_string());
    let sysconf = app.sysconf_dir.clone();
    let plan = tokio::task::spawn_blocking(move || {
        let probe_tools =
            crate::buildroot_config::BuildrootConfig::probe_tools_for_planning(sysconf.as_deref());
        compute_pass_plan(&*store, &registries, &stage_repos, &cfg, only.as_deref(), &probe_tools)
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
        suppressed: plan.suppressed,
        dispatched: Vec::new(),
    };
    let scheduler = app.scheduler.clone();
    let store = app.store.clone();
    let dispatched = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for (registry, recipe, mode, fingerprint, stage_repo) in plan.dispatch {
            let req = DispatchRequest {
                kind: DispatchKind::Registry {
                    registry: registry.clone(),
                    recipe: recipe.clone(),
                    stage_repo: Some(stage_repo.clone()),
                },
                mode,
                trigger: Trigger::Scheduled,
                // No journal on this path; see docs/design/upstream-signature-attestation.md.
                attestations: Vec::new(),
            };
            match scheduler.dispatch_run(req) {
                Ok(run_id) => {
                    // Best-effort: a missed stamp leaves it empty, which never freezes.
                    if !fingerprint.is_empty() {
                        if let Ok(jobs) = store.list_jobs(&JobFilter {
                            run_id: Some(run_id.clone()),
                            ..Default::default()
                        }) {
                            for j in &jobs {
                                let _ = store.set_dep_fingerprint(&j.id, &fingerprint);
                            }
                        }
                    }
                    out.push((registry, recipe, stage_repo, run_id));
                }
                Err(e) => eprintln!("converge: dispatch {} failed: {e}", recipe.as_str()),
            }
        }
        out
    })
    .await
    .unwrap_or_else(|e| {
        eprintln!("converge: dispatch task join error: {e}");
        Vec::new()
    });
    for (registry, recipe, stage_repo, run_id) in dispatched {
        app.executor.spawn_run(run_id.clone(), "converge");
        report.dispatched.push(crate::convergence::DispatchedRun {
            registry: registry.as_str().to_string(),
            repo: stage_repo.as_str().to_string(),
            recipe: recipe.as_str().to_string(),
            run_id: run_id.as_str().to_string(),
        });
    }
    report
}

/// `POST /api/v1/round` backend: evaluate one bootstrap rebuild round.
/// Loads the registry, resolves the stage repos, and runs the round
/// driver off the tokio threads (registry load + manifest reads are
/// blocking IO). Returns the outcome; the only side effect is the
/// attestation write on a passing round.
pub(crate) async fn round_once(
    app: &AppState,
    registry_name: &str,
    stage1: &str,
    stage2: &str,
) -> Result<crate::round::RoundOutcome, Error> {
    let (registries, stage_repos) = {
        let topo = app.topology();
        (topo.registries.clone(), topo.stage_repos.clone())
    };
    let arch = app.converge.arch.clone();
    let att_seed = app.attestation_key_seed_hex.clone();
    let registry_name = registry_name.to_string();
    let stage1 = stage1.to_string();
    let stage2 = stage2.to_string();
    tokio::task::spawn_blocking(move || {
        round_blocking(
            &registries,
            &stage_repos,
            &arch,
            att_seed.as_deref(),
            &registry_name,
            &stage1,
            &stage2,
        )
    })
    .await
    .map_err(|e| Error::State {
        message: format!("round task join error: {e}"),
    })?
}

fn round_blocking(
    registries: &[RegistryConfig],
    stage_repos: &[StageRepoConfig],
    arch: &str,
    att_seed_hex: Option<&str>,
    registry_name: &str,
    stage1: &str,
    stage2: &str,
) -> Result<crate::round::RoundOutcome, Error> {
    if stage1 == stage2 {
        return Err(Error::ConfigInvalid {
            message: format!(
                "round: stage1 and stage2 are both {stage1}; a fixed point needs two repos"
            ),
        });
    }
    let reg_cfg = registries
        .iter()
        .find(|r| r.name == registry_name)
        .ok_or_else(|| Error::RegistryUnknown(registry_name.to_string()))?;
    let registry = autobuilder_deps::load(&reg_cfg.local_path)?;
    let registry_sha = git_head_sha(&reg_cfg.local_path).unwrap_or_default();
    let signer = attestation_signer(att_seed_hex)?;
    let attestation_pubkey = signer
        .public_key(crate::signing::SigningKeyRole::Attestation)
        .unwrap_or([0u8; 32]);
    let env = crate::round::DispatcherRoundEnv {
        registry: &registry,
        registry_name,
        registry_sha: &registry_sha,
        stage_repos,
        stage1_repo: stage1,
        stage2_repo: stage2,
        arch,
        signer: &signer,
        attestation_pubkey,
    };
    crate::round::run_round(&env)
}

/// Build the attestation signer from the configured seed. With no seed
/// the service holds no Attestation key: progress / divergence rounds
/// run fine, only the attestation write on a passing round errors with
/// a clear "no key configured" message.
fn attestation_signer(
    seed_hex: Option<&str>,
) -> Result<crate::signing_hot::HotSigningService, Error> {
    let svc = crate::signing_hot::HotSigningService::new();
    match seed_hex {
        None => Ok(svc),
        Some(hex) => {
            let bytes = hex::decode(hex).map_err(|e| Error::ConfigInvalid {
                message: format!("attestation_key_seed_hex: {e}"),
            })?;
            let seed: [u8; 32] = bytes.try_into().map_err(|_| Error::ConfigInvalid {
                message: "attestation_key_seed_hex must be 32 bytes (64 hex chars)".to_string(),
            })?;
            Ok(svc.with_attestation_seed(seed))
        }
    }
}

/// Best-effort `git rev-parse HEAD` for the registry's recipe checkout,
/// recorded in the attestation as provenance. Empty on any failure (not
/// a git repo, git absent) -- the attestation's trust is its signature,
/// not this field.
fn git_head_sha(repo: &std::path::Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

/// Convergence's own in-flight jobs: counting designer scratch or
/// composition runs here let them hold the budget at zero indefinitely.
fn converge_in_flight(rows: &[crate::state::BackoffRow], registries: &[RegistryConfig]) -> usize {
    rows.iter()
        .filter(|r| matches!(r.state, JobState::Pending | JobState::Running))
        .filter(|r| registries.iter().any(|reg| reg.name == r.registry))
        .count()
}

/// Build the convergence guard for one registry from only the backoff
/// rows whose run belongs to it (`reg_run_ids`). Scoping here -- rather
/// than partitioning every job store-wide -- is what keeps a _scratch
/// build, or a same-named recipe in another registry, from suppressing
/// or unblocking this registry's convergence.
fn registry_guards(
    rows: &[crate::state::BackoffRow],
    reg_run_ids: &std::collections::BTreeSet<String>,
) -> crate::convergence::JobGuards {
    crate::convergence::partition_jobs(
        rows.iter()
            .filter(|r| reg_run_ids.contains(r.run_id.as_str()))
            .map(|r| {
                (
                    r.recipe.as_str(),
                    r.version.as_str(),
                    r.release,
                    r.state,
                    r.finished_at.as_deref(),
                    r.dep_fingerprint.as_str(),
                )
            }),
    )
}

/// Build the failure-backoff guard for one registry: all backoff rows,
/// scoped to the runs whose `registry` is this one (so scratch builds
/// and other registries neither suppress nor unblock it). Shared by the
/// convergence driver and the read-only status endpoint so both judge
/// suppression from identical inputs.
pub(crate) fn registry_backoff_guards(
    store: &dyn StateStore,
    registry_name: &str,
    stage_repo: &str,
) -> crate::convergence::JobGuards {
    let rows = store.list_backoff_rows().unwrap_or_default();
    let reg_run_ids: std::collections::BTreeSet<String> = store
        .list_runs(&autobuilder_api::StageRepoName::from(stage_repo))
        .unwrap_or_default()
        .into_iter()
        .filter(|run| run.registry.as_str() == registry_name)
        .map(|run| run.id.as_str().to_string())
        .collect();
    registry_guards(&rows, &reg_run_ids)
}

/// The dispatch list + summary counts for one convergence pass. Each
/// dispatch entry carries the dependency-closure fingerprint computed
/// for it, so the caller can stamp it on the minted job for the failure
/// backoff to compare against later.
struct PassPlan {
    dispatch: Vec<(RegistryName, RecipeName, BuildMode, String, StageRepoName)>,
    buildable: usize,
    blocked: usize,
    built: usize,
    suppressed: usize,
}

/// Non-fatal closed-set warning for a bootstrap registry, resolved against its
/// primary repo (the faithful stage2 buildroot); `None` for release
/// registries and an unpopulated repo. The round driver runs the same gate hard.
fn bootstrap_closed_preflight(
    reg: &RegistryConfig,
    registry: &autobuilder_deps::Registry,
    stage_repos: &[StageRepoConfig],
) -> Option<String> {
    if reg.default_mode != BuildMode::Bootstrap {
        return None;
    }
    let primary = crate::config::primary_repo_for(stage_repos, &reg.name)?;
    match crate::closed_check::check_round_closed(registry, stage_repos, &primary.name) {
        Ok(()) => None,
        // Output repo absent / unpopulated: nothing to check yet.
        Err(crate::Error::ClosedCheck { .. }) => None,
        Err(e) => Some(format!("{e}")),
    }
}

/// Last pre-flight verdict logged, per registry. The pre-flight runs once
/// per registry per convergence pass and a pass runs on every build
/// completion, so mid-round the identical escape set -- a capability whose
/// own recipe is merely still queued or building -- would otherwise be
/// logged hundreds of times over.
static PREFLIGHT_SEEN: std::sync::OnceLock<
    std::sync::Mutex<std::collections::BTreeMap<String, String>>,
> = std::sync::OnceLock::new();

/// Whether this verdict is news for `registry`, recording it as the new
/// baseline either way. Only transitions log: a changed escape set (the
/// round made or lost ground) and the pass where a warning clears. An
/// absent entry reads as closed, so a registry that has been closed since
/// startup stays silent.
fn preflight_verdict_is_news(registry: &str, verdict: Option<&str>) -> bool {
    let mut seen = PREFLIGHT_SEEN
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    preflight_verdict_is_news_in(&mut seen, registry, verdict)
}

fn preflight_verdict_is_news_in(
    seen: &mut std::collections::BTreeMap<String, String>,
    registry: &str,
    verdict: Option<&str>,
) -> bool {
    match verdict {
        Some(w) => seen.insert(registry.to_string(), w.to_string()).as_deref() != Some(w),
        None => seen.remove(registry).is_some(),
    }
}

/// Registries already warned about having no realizing stage repo. The converge
/// loop runs on every build completion, so an unrealized registry (a draft, or
/// one whose realizer was removed) would otherwise log the misconfig on every
/// pass.
static NO_REALIZER_WARNED: std::sync::OnceLock<
    std::sync::Mutex<std::collections::BTreeSet<String>>,
> = std::sync::OnceLock::new();

/// True the first time `registry` is seen with no realizer since it last had
/// one, recording it so repeat passes stay silent. `has_none = false` clears
/// the record, so a realizer that comes and goes again warns once more.
fn no_realizer_is_news(registry: &str, has_none: bool) -> bool {
    let mut seen = NO_REALIZER_WARNED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    no_realizer_is_news_in(&mut seen, registry, has_none)
}

fn no_realizer_is_news_in(
    seen: &mut std::collections::BTreeSet<String>,
    registry: &str,
    has_none: bool,
) -> bool {
    if has_none {
        seen.insert(registry.to_string())
    } else {
        seen.remove(registry);
        false
    }
}

/// Plan one convergence pass up to the global budget; a registry that will
/// not load is logged and skipped so it never stalls the others.
fn compute_pass_plan(
    store: &dyn StateStore,
    registries: &[RegistryConfig],
    stage_repos: &[StageRepoConfig],
    cfg: &ConvergeConfig,
    only: Option<&str>,
    probe_tools: &std::collections::BTreeMap<String, Vec<String>>,
) -> PassPlan {
    let mut plan = PassPlan {
        dispatch: Vec::new(),
        buildable: 0,
        blocked: 0,
        built: 0,
        suppressed: 0,
    };
    let pass_started = std::time::Instant::now();
    let rows = match store.list_backoff_rows() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("converge: list_backoff_rows failed: {e}");
            return plan;
        }
    };
    // The timed-retry clock, sampled once per pass so every recipe's
    // backoff window is judged against the same instant.
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let backoff_cfg = crate::convergence::BackoffCfg {
        retry_base_secs: cfg.retry_base_secs,
        max_auto_retries: cfg.max_auto_retries,
    };
    let mut budget = cfg.max_in_flight.saturating_sub(converge_in_flight(&rows, registries));
    for reg in registries {
        if only.is_some_and(|name| name != reg.name) {
            continue;
        }
        // Each realizing repo (buildroot leg) converges independently.
        let all_realizers = crate::config::repos_realizing_for(stage_repos, &reg.name);
        // Never converge into a remote mirror or a keyless repo (one failed build per recipe).
        let repos: Vec<&crate::config::StageRepoConfig> = all_realizers
            .iter()
            .copied()
            .filter(|s| s.url.is_none())
            .filter(|s| {
                if s.signing_key_seed_hex.is_some() {
                    return true;
                }
                eprintln!(
                    "converge: stage repo {} has no signing key -- cannot publish, \
                     not converging into it",
                    s.name
                );
                false
            })
            .collect();
        // Warn once: this loop runs on every build completion.
        if all_realizers.is_empty() {
            if no_realizer_is_news(&reg.name, true) {
                eprintln!(
                    "converge: registry {} has no realizing stage repo -- dormant until one declares realizes = {}",
                    reg.name, reg.name
                );
            }
        } else {
            no_realizer_is_news(&reg.name, false);
        }
        if repos.is_empty() {
            // Silent when realized only by remote mirrors: a consume-only
            // federated base has nothing to converge locally.
            continue;
        }
        let load_started = std::time::Instant::now();
        let registry = match autobuilder_deps::load(&reg.local_path) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("converge: load registry {} failed: {e}", reg.name);
                continue;
            }
        };
        let load_ms = load_started.elapsed().as_millis();
        let verdict = bootstrap_closed_preflight(reg, &registry, stage_repos);
        if preflight_verdict_is_news(&reg.name, verdict.as_deref()) {
            match verdict.as_deref() {
                Some(warning) => {
                    eprintln!("converge: [closed-set pre-flight] registry {}: {warning}", reg.name)
                }
                None => eprintln!("converge: [closed-set pre-flight] registry {}: closed", reg.name),
            }
        }
        for stage in repos {
            // The overlay closure is per repo: this realizer's own transitive
            // floor chain, matching what the worker resolves against.
            let consumed_roots = crate::config::floor_chain_roots(stage_repos, &stage.name);
            // Guard scoped to this (registry, repo): other registries and _scratch runs share repos.
            let reg_run_ids: std::collections::BTreeSet<String> = store
                .list_runs(&autobuilder_api::StageRepoName::from(stage.name.as_str()))
                .unwrap_or_else(|e| {
                    eprintln!("converge: list_runs for {}/{} failed: {e}", reg.name, stage.name);
                    Vec::new()
                })
                .into_iter()
                .filter(|run| run.registry.as_str() == reg.name)
                .map(|run| run.id.as_str().to_string())
                .collect();
            let guards = registry_guards(&rows, &reg_run_ids);
            let plan_started = std::time::Instant::now();
            let registry_plan = crate::convergence::plan_registry(
                &registry,
                &stage.root,
                &cfg.arch,
                &consumed_roots,
                probe_tools,
            );
            deploy_env::perf_log(&format!(
                "dispatcher: [converge] {}/{} recipes={} load={load_ms} ms plan={} ms",
                reg.name,
                stage.name,
                registry.recipes.len(),
                plan_started.elapsed().as_millis()
            ));
            for cycle in &registry_plan.cycles {
                let mut chain: Vec<&str> = cycle.iter().map(|n| n.as_str()).collect();
                if let Some(first) = chain.first().copied() {
                    chain.push(first);
                }
                eprintln!(
                    "dispatcher: [converge] WARN {}/{} needed-dep cycle (never converges without breaking a link edge): {}",
                    reg.name,
                    stage.name,
                    chain.join(" -> ")
                );
            }
            plan.built += registry_plan.built.len();
            plan.buildable += registry_plan.buildable.len();
            plan.blocked += registry_plan.blocked.len();
            let current_nvr = |r: &autobuilder_deps::RecipeName| {
                registry
                    .recipes
                    .get(r)
                    .map(|rec| (rec.version.clone(), rec.release))
            };
            // Lazily evaluated -- select_dispatch only calls it for a
            // recipe with a same-N-V-R failed guard, so the dep-closure
            // hash runs for suppression candidates, not every buildable.
            let current_fingerprint = |r: &autobuilder_deps::RecipeName| {
                Some(crate::convergence::dep_fingerprint(
                    &registry,
                    r,
                    &stage.root,
                    &cfg.arch,
                ))
            };
            plan.suppressed += crate::convergence::suppressed_recipes(
                &registry_plan,
                &guards,
                now,
                &backoff_cfg,
                current_nvr,
                current_fingerprint,
            )
            .len();
            for recipe in crate::convergence::select_dispatch(
                &registry_plan,
                &guards,
                budget,
                now,
                &backoff_cfg,
                current_nvr,
                current_fingerprint,
            ) {
                // select_dispatch computes no fingerprint for an unguarded recipe.
                let fingerprint = crate::convergence::dep_fingerprint(
                    &registry,
                    &recipe,
                    &stage.root,
                    &cfg.arch,
                );
                plan.dispatch.push((
                    RegistryName::from(reg.name.as_str()),
                    RecipeName::from(recipe.as_str()),
                    reg.default_mode,
                    fingerprint,
                    autobuilder_api::StageRepoName::from(stage.name.as_str()),
                ));
                budget -= 1;
            }
        }
    }
    deploy_env::perf_log(&format!(
        "dispatcher: [converge] pass total={} ms (built={} buildable={} blocked={} suppressed={})",
        pass_started.elapsed().as_millis(),
        plan.built,
        plan.buildable,
        plan.blocked,
        plan.suppressed
    ));
    plan
}

/// Requeue (or, past `cap`, fail) jobs a previous process left Running or
/// Interrupted and return the runs to resume; docs/components/dispatcher.md
/// "Job lifecycle and restart recovery".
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
            if store.get_run(&job.run_id)?.is_some() {
                store.add_run_summary(
                    &job.run_id,
                    &autobuilder_api::RunSummary {
                        recipes_total: 0,
                        recipes_ok: 0,
                        recipes_fail: 1,
                        recipes_skip: 0,
                    },
                )?;
            }
            eprintln!(
                "reconcile: job {} interrupted {count} times (> cap {cap}); marking failed",
                job.id.as_str()
            );
        }
    }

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
            // An older daemon could finish a run whose job its shutdown had
            // just flagged Interrupted; reopen it so the job runs and cancels.
            if run.finished_at.is_some() {
                store.reopen_run(&job.run_id)?;
            }
            runs.push(job.run_id);
        }
    }
    // A run left all-terminal is resumed too, so it still gets finished_at and its run record.
    for job in interrupted {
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
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_state_loop_carries_its_state_into_the_next_pass() {
        let (tx, rx) = std::sync::mpsc::channel();
        let tx = std::sync::Mutex::new(tx);
        let task = tokio::spawn(blocking_state_loop("test", std::time::Duration::from_millis(5), move |n: &mut u32| {
            *n += 1;
            let _ = tx.lock().unwrap().send(*n);
        }));
        let seen: Vec<u32> = (0..3).map(|_| rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap()).collect();
        task.abort();
        assert_eq!(seen, [1, 2, 3]);
    }

    use super::*;
    use crate::state_sqlite::SqliteStateStore;
    use autobuilder_api::{
        BuildMode, Job, JobId, JobKind, RecipeName, RegistryName, Run, RunSummary, StageRepoName, Trigger,
    };

    fn store() -> Arc<dyn StateStore> {
        Arc::new(SqliteStateStore::open_in_memory().expect("in-memory"))
    }

    fn sync_repo(name: &str, version: u64, up_to_date: bool) -> crate::base_sync::RepoSyncReport {
        crate::base_sync::RepoSyncReport {
            name: name.into(),
            url: format!("https://example.invalid/{name}"),
            manifests: 0,
            blobs_fetched: 0,
            blobs_reused: 0,
            blobs_deferred: 0,
            skipped: 0,
            bytes_fetched: 0,
            validate_missing: 0,
            validate_orphan: 0,
            timestamp_version: version,
            up_to_date,
        }
    }

    #[test]
    fn record_sync_report_audits_only_advanced_views() {
        let store = store();
        let report = crate::base_sync::SyncReport {
            repos: vec![sync_repo("Base", 7, false), sync_repo("Common", 3, true)],
            failures: vec![crate::base_sync::RepoSyncFailure {
                name: "Broken".into(),
                url: "https://example.invalid/Broken".into(),
                message: "unreachable".into(),
            }],
        };
        record_sync_report(&report, store.as_ref());
        let audit = store.audit_tail(10).expect("audit tail");
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].subject, "daemon");
        assert_eq!(audit[0].action, "upstream-fetch");
        assert_eq!(audit[0].target, "upstream/Base@v7");
        assert!(audit[0].token_claims_hash.is_empty());
    }

    fn make_run(store: &Arc<dyn StateStore>, id: &str, finished: bool) {
        let run = Run {
            id: RunId::from(id),
            trigger: Trigger::Manual {
                operator: "t".into(),
            },
            mode: BuildMode::Release,
            kind: JobKind::Build,
            registry: RegistryName::from("native"),
            registry_sha: "deadbeef".into(),
            stage_repo: StageRepoName::from("native"),
            started_at: "2026-05-24T00:00:00Z".into(),
            finished_at: finished.then(|| "2026-05-24T01:00:00Z".into()),
            summary: RunSummary {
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
        };
        store.create_job(&job).expect("create job");
        if state != JobState::Pending {
            store.update_job_state(&JobId::from(id), state).expect("set state");
        }
    }

    fn empty_registry() -> autobuilder_deps::Registry {
        autobuilder_deps::Registry {
            root: PathBuf::from("/tmp/reg"),
            manifest: autobuilder_deps::RegistryToml {
                registry: autobuilder_deps::RegistryHeader {
                    name: "bootstrap".into(),
                    description: String::new(),
                    require_pins: false,
                    required_in_closure: None,
                },
                recipes: Vec::new(),
            },
            recipes: std::collections::BTreeMap::new(),
        }
    }

    fn reg_cfg(mode: BuildMode) -> RegistryConfig {
        RegistryConfig {
            name: "bootstrap".into(),
            git_url: "https://example.invalid/b".into(),
            local_path: PathBuf::from("/tmp/b"),
            default_mode: mode,
            closure: None,
        }
    }

    // The bootstrap registry's primary realizing repo, so the preflight
    // resolves against it (`primary_repo_for` finds it).
    fn stage_cfg(name: &str, root: PathBuf) -> StageRepoConfig {
        StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false,
            name: name.into(),
            root,
            url: None,
            trust_root_path: PathBuf::from("/tmp/trust"),
            retention_days: 30,
            kind: crate::config::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: Some("bootstrap".into()),
            primary: true,
            buildroot_repo: None,
            ..Default::default()
        }
    }

    #[test]
    fn preflight_skips_release_registries() {
        assert!(
            bootstrap_closed_preflight(&reg_cfg(BuildMode::Release), &empty_registry(), &[])
                .is_none()
        );
    }

    #[test]
    fn preflight_skips_when_output_repo_unconfigured() {
        // default_stage_repo absent from stage_repos -> nothing to
        // resolve against yet -> skip.
        assert!(
            bootstrap_closed_preflight(&reg_cfg(BuildMode::Bootstrap), &empty_registry(), &[])
                .is_none()
        );
    }

    #[test]
    fn preflight_skips_when_output_repo_unpopulated() {
        let out = tempfile::tempdir().unwrap(); // no pkgs/ dir
        let repos = vec![stage_cfg("bootstrap-stage1", out.path().to_path_buf())];
        assert!(
            bootstrap_closed_preflight(
                &reg_cfg(BuildMode::Bootstrap),
                &empty_registry(),
                &repos,
            )
            .is_none()
        );
    }

    #[test]
    fn preflight_passes_for_closed_registry_against_native_outputs() {
        let out = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(out.path().join("pkgs")).unwrap();
        let repos = vec![stage_cfg("bootstrap-stage1", out.path().to_path_buf())];
        // Empty registry has nothing to escape -> closed.
        assert!(
            bootstrap_closed_preflight(
                &reg_cfg(BuildMode::Bootstrap),
                &empty_registry(),
                &repos,
            )
            .is_none()
        );
    }

    // A registry with a single recipe `foo` that build-deps on `bar`,
    // where `bar` is resolvable from the native repo but is NOT a recipe
    // in the registry: foo's resolved build closure escapes the subset.
    fn write_non_closed_registry(root: &std::path::Path) {
        std::fs::write(
            root.join("registry.toml"),
            "[registry]\nname = \"bootstrap\"\n\n[[recipe]]\npath = \"recipes/foo\"\n",
        )
        .unwrap();
        let d = root.join("recipes/foo");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("recipe.toml"),
            "[recipe]\nname = \"foo\"\nversion = \"1.0\"\nrelease = 1\n\
             license_hint = \"MIT\"\n\n[[source]]\nname = \"main\"\n\
             url = \"https://example.invalid/foo.tar.gz\"\n\
             sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n\
             unpack_to = \".\"\n\n[build_deps]\nneeded = [\"bar\"]\n",
        )
        .unwrap();
    }

    // Place a `bar` pkg-meta under the native repo so the resolver can
    // resolve foo's build-dep `bar` -- and so the repo is populated (an
    // empty repo short-circuits to None before the closure check).
    fn write_bar_pkg_meta(repo_root: &std::path::Path) {
        use pkg_format::{
            Capability, Deps, Drops, License, Manifest, Meta, MultiInstallable, PackageHeader,
            PayloadRef, ProvideAttrs, Signature,
        };
        let m = Manifest {
            package: PackageHeader {
                name: "bar".into(),
                subpkg: "lib".into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "00".repeat(32),
                size: 0,
            },
            deps: Deps {
                requires: std::collections::BTreeMap::new(),
                provides: std::iter::once((Capability::soname("libbar.so.1"), ProvideAttrs::default()))
                    .collect(),
                conflicts: std::collections::BTreeMap::new(),
            },
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License {
                spdx: "MIT".into(),
                files: vec![],
            },
            meta: Meta::default(),
            files: Vec::new(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        };
        let p = repo_layout::pkgs_path(repo_root, "bar", "lib", "1.0", 1, "x86_64").unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, pkg_format::write(&m)).unwrap();
    }

    #[test]
    fn preflight_reports_escape_for_non_closed_bootstrap_registry() {
        // A Bootstrap registry that is not closed against its native
        // outputs must surface the escape as Some(message). Pins the
        // function against the whole-body `-> None` replacement, which
        // every is_none()-only test above would otherwise survive.
        let regdir = tempfile::tempdir().unwrap();
        write_non_closed_registry(regdir.path());
        let registry = autobuilder_deps::load(regdir.path()).unwrap();
        let out = tempfile::tempdir().unwrap();
        write_bar_pkg_meta(out.path());
        let repos = vec![stage_cfg("bootstrap-stage1", out.path().to_path_buf())];
        let got = bootstrap_closed_preflight(&reg_cfg(BuildMode::Bootstrap), &registry, &repos);
        let msg = got.expect("non-closed bootstrap registry must report an escape");
        assert!(msg.contains("bar"), "escape should name the missing capability: {msg}");
    }

    #[test]
    fn preflight_skips_release_even_when_not_closed() {
        // Same non-closed fixture under a Release registry: the mode
        // guard must short-circuit to None before the closure check.
        // Pins `default_mode != Bootstrap` against `!= -> ==` (which
        // would proceed and report the escape for a Release registry).
        let regdir = tempfile::tempdir().unwrap();
        write_non_closed_registry(regdir.path());
        let registry = autobuilder_deps::load(regdir.path()).unwrap();
        let out = tempfile::tempdir().unwrap();
        write_bar_pkg_meta(out.path());
        let repos = vec![stage_cfg("bootstrap-stage1", out.path().to_path_buf())];
        assert!(
            bootstrap_closed_preflight(&reg_cfg(BuildMode::Release), &registry, &repos)
                .is_none()
        );
    }

    #[test]
    fn preflight_logs_only_transitions() {
        let mut seen = std::collections::BTreeMap::new();
        // Closed since startup: nothing to say.
        assert!(!preflight_verdict_is_news_in(&mut seen, "bootstrap", None));
        // First escape, then the same escape set pass after pass.
        assert!(preflight_verdict_is_news_in(&mut seen, "bootstrap", Some("2 escape(s): a; b")));
        assert!(!preflight_verdict_is_news_in(&mut seen, "bootstrap", Some("2 escape(s): a; b")));
        assert!(!preflight_verdict_is_news_in(&mut seen, "bootstrap", Some("2 escape(s): a; b")));
        // The round made ground: a different set is news again.
        assert!(preflight_verdict_is_news_in(&mut seen, "bootstrap", Some("1 escape(s): a")));
        // Cleared: logged once, then silent.
        assert!(preflight_verdict_is_news_in(&mut seen, "bootstrap", None));
        assert!(!preflight_verdict_is_news_in(&mut seen, "bootstrap", None));
    }

    #[test]
    fn preflight_dedup_is_per_registry() {
        // One registry's steady-state warning must not mask another's.
        let mut seen = std::collections::BTreeMap::new();
        assert!(preflight_verdict_is_news_in(&mut seen, "bootstrap", Some("escape")));
        assert!(preflight_verdict_is_news_in(&mut seen, "common", Some("escape")));
        assert!(!preflight_verdict_is_news_in(&mut seen, "bootstrap", Some("escape")));
    }

    #[test]
    fn no_realizer_warns_once_then_again_after_recovery() {
        let mut seen = std::collections::BTreeSet::new();
        // First sighting warns; repeat passes stay silent.
        assert!(no_realizer_is_news_in(&mut seen, "buildroot", true));
        assert!(!no_realizer_is_news_in(&mut seen, "buildroot", true));
        // A recovered realizer clears the record (never itself a warning)...
        assert!(!no_realizer_is_news_in(&mut seen, "buildroot", false));
        // ...so a later loss warns once more. Per-registry, like the preflight dedup.
        assert!(no_realizer_is_news_in(&mut seen, "buildroot", true));
        assert!(no_realizer_is_news_in(&mut seen, "base", true));
        assert!(!no_realizer_is_news_in(&mut seen, "buildroot", true));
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
    fn needs_republish_skips_state_change_lifts_worker_events() {
        use autobuilder_api::JobEvent;
        // StateChange is published in-process; the loop must not re-lift it.
        assert!(!needs_republish(&JobEvent::StateChange {
            ts: "t".into(),
            from: JobState::Running,
            to: JobState::Succeeded,
        }));
        // Worker-written phase boundaries reach the bus only via the loop.
        assert!(needs_republish(&JobEvent::PhaseStart {
            ts: "t".into(),
            phase: "build1".into(),
        }));
        assert!(needs_republish(&JobEvent::PhaseEnd {
            ts: "t".into(),
            phase: "build1".into(),
            duration_s: 3,
        }));
    }

    #[test]
    fn converge_in_flight_ignores_scratch_and_composition_runs() {
        let row = |registry: &str, state: JobState| crate::state::BackoffRow {
            run_id: "r".into(),
            registry: registry.into(),
            recipe: "zlib".into(),
            version: "1".into(),
            release: 1,
            state,
            finished_at: None,
            dep_fingerprint: String::new(),
        };
        let mut rows: Vec<_> = (0..6).map(|_| row("_scratch", JobState::Running)).collect();
        rows.push(row("_composition", JobState::Pending));
        rows.push(row("bootstrap", JobState::Running));
        rows.push(row("bootstrap", JobState::Succeeded));
        assert_eq!(converge_in_flight(&rows, &[reg_cfg(BuildMode::Release)]), 1);
    }

    #[test]
    fn registry_guards_scope_to_their_registrys_runs() {
        let row = |run: &str, recipe: &str, state: JobState, fin: Option<&str>| {
            crate::state::BackoffRow {
                run_id: run.to_string(),
                registry: run.to_string(),
                recipe: recipe.to_string(),
                version: "2.9.0".into(),
                release: 3,
                state,
                finished_at: fin.map(|s| s.to_string()),
                dep_fingerprint: String::new(),
            }
        };
        let rows = vec![
            // kbd FAILED under a _scratch run...
            row("scratch", "kbd", JobState::Failed, Some("2026-06-01T00:00:00Z")),
            // ...and is merely in flight under the dev run.
            row("dev", "kbd", JobState::Pending, None),
        ];
        // Scoped to the dev run, the scratch failure is invisible -- kbd
        // is not in failure backoff (only in-flight under dev).
        let dev = registry_guards(&rows, &["dev".to_string()].into_iter().collect());
        assert!(dev.failed.is_empty(), "scratch failure must not pollute dev guard");
        assert!(dev.in_flight.contains("kbd"));
        // Scoped to the scratch run, the failure IS recorded.
        let scratch = registry_guards(&rows, &["scratch".to_string()].into_iter().collect());
        assert!(scratch.failed.contains_key("kbd"));
    }

    #[test]
    fn a_round_over_one_repo_on_both_legs_is_refused() {
        let err = round_blocking(&[], &[], "x86_64", None, "native", "s1", "s1")
            .expect_err("stage1 == stage2 must be refused");
        assert!(matches!(err, Error::ConfigInvalid { .. }), "{err}");
    }

    #[test]
    fn a_round_for_an_unknown_registry_is_refused() {
        let err = round_blocking(&[], &[], "x86_64", None, "ghost", "s1", "s2").unwrap_err();
        assert!(matches!(&err, Error::RegistryUnknown(r) if r == "ghost"), "{err}");
    }

    #[test]
    fn the_attestation_signer_takes_only_a_32_byte_hex_seed() {
        use crate::signing::SigningKeyRole::Attestation;
        assert!(attestation_signer(None).unwrap().public_key(Attestation).is_none());
        assert!(attestation_signer(Some(&"11".repeat(32))).unwrap().public_key(Attestation).is_some());
        for bad in ["zz", "1111"] {
            let err = attestation_signer(Some(bad)).unwrap_err();
            assert!(
                matches!(&err, Error::ConfigInvalid { message } if message.contains("attestation_key_seed_hex")),
                "{err}"
            );
        }
    }

    #[test]
    fn git_head_sha_is_none_outside_a_git_checkout() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(git_head_sha(&d.path().join("missing")), None);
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
        assert_eq!(resume, vec![RunId::from("R1")], "resumed only to be finished");
        let job = store.get_job(&JobId::from("J1")).unwrap().unwrap();
        assert_eq!(job.state, JobState::Failed);
        assert_eq!(job.failure_kind, Some(JobFailureKind::Interrupted));
        let run = store.get_run(&RunId::from("R1")).unwrap().unwrap();
        assert_eq!(run.summary.recipes_fail, 1);
    }

    #[test]
    fn a_run_whose_only_job_capped_out_is_finished_on_resume() {
        let store = store();
        make_run(&store, "R1", false);
        make_job(&store, "J1", "R1", JobState::Running);

        let resume = reconcile_interrupted_jobs(&store, 0).expect("reconcile");
        let exec = crate::executor::RunExecutor::new(
            store.clone(),
            Arc::new(crate::worker::NoopWorkerHarness),
            Arc::new(crate::event_bus::EventBus::new(16)),
            1,
        );
        for run_id in &resume {
            exec.execute_run(run_id).expect("execute");
        }
        let run = store.get_run(&RunId::from("R1")).unwrap().unwrap();
        assert!(run.finished_at.is_some(), "a capped-out run must be finished");
        assert_eq!(run.summary.recipes_fail, 1);
        assert_eq!(run.summary.recipes_ok, 0);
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
        assert_eq!(resume, vec![RunId::from("R1")]);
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

    /// The worker dies in a graceful shutdown that already flagged its job
    /// Interrupted, so the executor's Running -> Cancelled is refused.
    struct ShutdownMidBuild(Arc<dyn StateStore>);

    impl crate::worker::WorkerHarness for ShutdownMidBuild {
        fn spawn(&self, job_id: &JobId) -> Result<crate::worker::WorkerHandle, Error> {
            Ok(crate::worker::WorkerHandle { job_id: job_id.clone(), pid: 0 })
        }
        fn cancel(&self, _: &JobId) -> Result<bool, Error> {
            Ok(false)
        }
        fn wait(&self, h: crate::worker::WorkerHandle) -> Result<crate::worker::WorkerExit, Error> {
            self.0.update_job_state(&h.job_id, JobState::Interrupted)?;
            Ok(crate::worker::WorkerExit::Killed { signal: 15 })
        }
    }

    fn executor(store: &Arc<dyn StateStore>, harness: Arc<dyn crate::worker::WorkerHarness>) -> crate::executor::RunExecutor {
        crate::executor::RunExecutor::new(store.clone(), harness, Arc::new(crate::event_bus::EventBus::new(16)), 1)
    }

    #[test]
    fn a_job_interrupted_by_shutdown_keeps_its_run_open_and_resumes() {
        let store = store();
        make_run(&store, "R1", false);
        make_job(&store, "J1", "R1", JobState::Pending);

        executor(&store, Arc::new(ShutdownMidBuild(store.clone())))
            .execute_run(&RunId::from("R1"))
            .expect("execute");
        assert!(store.get_run(&RunId::from("R1")).unwrap().unwrap().finished_at.is_none());

        let resume = reconcile_interrupted_jobs(&store, 3).expect("reconcile");
        assert_eq!(resume, vec![RunId::from("R1")]);
        executor(&store, Arc::new(crate::worker::NoopWorkerHarness))
            .execute_run(&RunId::from("R1"))
            .expect("resume");
        assert_eq!(store.get_job(&JobId::from("J1")).unwrap().unwrap().state, JobState::Succeeded);
        assert!(store.get_run(&RunId::from("R1")).unwrap().unwrap().finished_at.is_some());
    }

    #[test]
    fn reconcile_reopens_a_finished_run_stranding_a_pending_job() {
        let store = store();
        make_run(&store, "R1", true);
        make_job(&store, "J1", "R1", JobState::Pending);

        let resume = reconcile_interrupted_jobs(&store, 3).expect("reconcile");
        assert_eq!(resume, vec![RunId::from("R1")]);
        assert!(store.get_run(&RunId::from("R1")).unwrap().unwrap().finished_at.is_none());
    }

    #[test]
    fn a_full_compose_cap_skips_the_pass_instead_of_reporting_it_empty() {
        assert_eq!(compose_pass_budget(2, 2), None);
        assert_eq!(compose_pass_budget(2, 5), None);
        assert_eq!(compose_pass_budget(0, 0), None);
        assert_eq!(compose_pass_budget(3, 1), Some(2));
    }

    /// Counting only Running let every pass see a free slot while its last
    /// dispatch still sat queued: three live-usb composes ran at a cap of one.
    #[test]
    fn a_queued_compose_holds_a_slot_and_a_build_does_not() {
        let store = store();
        make_run(&store, "R1", false);
        for (id, kind, state) in [
            ("C1", JobKind::Compose, JobState::Pending),
            ("C2", JobKind::Compose, JobState::Running),
            ("C3", JobKind::Compose, JobState::Succeeded),
            ("B1", JobKind::Build, JobState::Pending),
            ("B2", JobKind::Build, JobState::Running),
        ] {
            store
                .create_job(&Job {
                    id: JobId::from(id),
                    run_id: RunId::from("R1"),
                    recipe: RecipeName::from("live-usb"),
                    kind,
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
            if state != JobState::Pending {
                store.update_job_state(&JobId::from(id), JobState::Running).unwrap();
                store.update_job_state(&JobId::from(id), state).unwrap();
            }
        }
        assert_eq!(compose_jobs_in_flight(store.as_ref()), 2);

        // A closure compose is requested, never swept, so it spends none of
        // the sweep's budget.
        store
            .create_run(&Run {
                id: RunId::from("R2"),
                registry: RegistryName::from(crate::scheduler_local::CLOSURE_COMPOSITION_RUN_REGISTRY),
                kind: JobKind::Compose,
                ..store.get_run(&RunId::from("R1")).unwrap().unwrap()
            })
            .unwrap();
        store
            .create_job(&Job {
                id: JobId::from("C4"),
                run_id: RunId::from("R2"),
                ..store.get_job(&JobId::from("C1")).unwrap().unwrap()
            })
            .unwrap();
        assert_eq!(compose_jobs_in_flight(store.as_ref()), 2);
    }
}
