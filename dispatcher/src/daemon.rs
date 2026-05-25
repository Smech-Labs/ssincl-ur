use std::path::PathBuf;
use std::sync::Arc;

use tokio::net::UnixListener;

use crate::api::{AppState, routes};
use crate::auth_paseto::PasetoTokenVerifier;
use crate::config::{GcConfig, WorkerMode};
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

        let router = routes(self.app_state);
        let serve_result = axum::serve(listener, router)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .map_err(|e| Error::State {
                message: format!("serve: {e}"),
            });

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
