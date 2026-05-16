use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;

use crate::api::{AppState, routes};
use crate::auth_paseto::PasetoTokenVerifier;
use crate::event_bus::EventBus;
use crate::executor::LayerExecutor;
use crate::scheduler_local::LocalScheduler;
use crate::state_sqlite::SqliteStateStore;
use crate::worker::NoopWorkerHarness;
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
    /// a [`LayerExecutor`] wired to a [`NoopWorkerHarness`].
    pub fn from_config(config: Config) -> Result<Daemon, Error> {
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
        let executor = Arc::new(LayerExecutor::new(
            store.clone(),
            Arc::new(NoopWorkerHarness),
            bus.clone(),
        ));

        let app_state = AppState {
            store,
            scheduler,
            verifier,
            executor,
            registries: Arc::new(config.registries.clone()),
            events: bus,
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
    pub async fn run_async(self) -> Result<(), Error> {
        // v0 bind: 127.0.0.1:0 -- ephemeral port; the config's
        // socket_path is reserved for the eventual UDS migration. Real
        // operators should bind through a reverse proxy until the UDS
        // path lands.
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let listener = TcpListener::bind(addr).await.map_err(|e| Error::State {
            message: format!("bind {addr}: {e}"),
        })?;
        let bound = listener.local_addr().map_err(|e| Error::State {
            message: format!("local_addr: {e}"),
        })?;
        eprintln!("pr-autobuilder-runner: serving on http://{bound}");

        let router = routes(self.app_state);
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .map_err(|e| Error::State {
                message: format!("serve: {e}"),
            })?;
        Ok(())
    }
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
