//! HTTP server: serves the static SPA at `/` and (later) proxies
//! `/api/v1/*` + SSE endpoints to the dispatcher's UDS.
//!
//! Scaffold phase: only the static-asset path is wired. The proxy
//! responds with 501 Not Implemented so the surface is visible but
//! not yet functional.

use std::sync::Arc;

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};

use crate::assets;
use crate::config::Config;
use crate::error::Error;

pub struct Server {
    config: Config,
}

impl Server {
    pub fn from_config(config: Config) -> Result<Self, Error> {
        Ok(Self { config })
    }

    /// Synchronous entrypoint. Builds a tokio runtime and runs the
    /// server to completion (graceful shutdown on SIGINT/SIGTERM).
    pub fn run(self) -> Result<(), Error> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Server(format!("build runtime: {e}")))?;
        rt.block_on(self.run_async())
    }

    pub async fn run_async(self) -> Result<(), Error> {
        let config = Arc::new(self.config);
        let app = router(config.clone());

        let listener = tokio::net::TcpListener::bind(config.listen)
            .await
            .map_err(|e| Error::Server(format!("bind {}: {e}", config.listen)))?;
        eprintln!(
            "dispatch-web: serving on http://{} (proxying to unix:{})",
            config.listen,
            config.socket_path.display()
        );
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .map_err(|e| Error::Server(format!("serve: {e}")))
    }
}

fn router(_config: Arc<Config>) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/api/v1/{*rest}", any(proxy_not_implemented))
        .fallback(get(not_found))
}

async fn serve_index() -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static(assets::INDEX_HTML_CONTENT_TYPE),
        )],
        assets::INDEX_HTML,
    )
        .into_response()
}

async fn proxy_not_implemented() -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        "dispatch-web: API proxy not yet implemented (scaffold phase)\n",
    )
        .into_response()
}

async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "not found\n").into_response()
}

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
        _ = ctrl_c => {}
        _ = term => {}
    }
}
