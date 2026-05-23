//! HTTP server: serves the static SPA at `/` and reverse-proxies
//! `/api/v1/*` (including SSE endpoints) to the dispatcher's UDS.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use serde::Deserialize;

use crate::assets;
use crate::catalog::{LocalCatalog, load_view as load_catalog_view};
use crate::config::Config;
use crate::designer::{
    LocalDesigner, load_target_detail as load_designer_target_detail,
    load_view as load_designer_view,
};
use crate::error::Error;
use crate::packages::{LocalPackages, load_view as load_packages_view};
use crate::proxy::{self, ProxyTarget};
use crate::recipe_nvr::load_nvr as load_recipe_nvr;
use crate::repos::{
    LocalRepos, load_detail as load_repo_detail, load_runs_view, load_view as load_repos_view,
};
use crate::scratch::{LocalScratch, load_view as load_scratch_view};
use crate::trust::{LocalTrust, load_view as load_trust_view};

pub struct Server {
    config: Config,
    viewer_token: Option<Arc<String>>,
    local_catalog: LocalCatalog,
    local_designer: LocalDesigner,
    local_packages: LocalPackages,
    local_repos: LocalRepos,
    local_scratch: LocalScratch,
    local_trust: LocalTrust,
}

impl Server {
    pub fn from_config(config: Config) -> Result<Self, Error> {
        let viewer_token = match config.viewer_token_path.as_deref() {
            Some(p) => Some(Arc::new(read_viewer_token(p)?)),
            None => None,
        };
        Ok(Self {
            config,
            viewer_token,
            local_catalog: LocalCatalog::default(),
            local_designer: LocalDesigner::default(),
            local_packages: LocalPackages::default(),
            local_repos: LocalRepos::default(),
            local_scratch: LocalScratch::default(),
            local_trust: LocalTrust::default(),
        })
    }

    /// Constructor for the trivial-startup path: caller has already
    /// resolved the viewer token (in-process mint, pre-minted file,
    /// or `None`). Bypasses `config.viewer_token_path`.
    pub fn with_token(config: Config, viewer_token: Option<String>) -> Self {
        Self {
            config,
            viewer_token: viewer_token.map(Arc::new),
            local_catalog: LocalCatalog::default(),
            local_designer: LocalDesigner::default(),
            local_packages: LocalPackages::default(),
            local_repos: LocalRepos::default(),
            local_scratch: LocalScratch::default(),
            local_trust: LocalTrust::default(),
        }
    }

    /// Attach a local catalog root and owner key path. When both are
    /// `Some`, `GET /local/catalog` reads + validates the on-disk
    /// catalog. When either is `None`, the endpoint returns 404.
    pub fn with_local_catalog(mut self, lc: LocalCatalog) -> Self {
        self.local_catalog = lc;
        self
    }

    /// Attach a local designer journal path. When `Some`,
    /// `GET /local/designer` opens the journal read-only and
    /// projects a snapshot. When `None`, the endpoint returns 404.
    pub fn with_local_designer(mut self, ld: LocalDesigner) -> Self {
        self.local_designer = ld;
        self
    }

    /// Attach a local stage-repo metadata dir. When `Some`,
    /// `GET /local/packages` reads `targets.json` and projects a
    /// grouped wire shape. When `None`, the endpoint returns 404.
    pub fn with_local_packages(mut self, lp: LocalPackages) -> Self {
        self.local_packages = lp;
        self
    }

    /// Attach a local TUF metadata dir. When `Some`,
    /// `GET /local/trust` reads root + snapshot + timestamp +
    /// targets and projects expiry / version / role / key info.
    /// When `None`, the endpoint returns 404.
    pub fn with_local_trust(mut self, lt: LocalTrust) -> Self {
        self.local_trust = lt;
        self
    }

    /// Attach a local repo root. When `Some`, `GET /local/repos`
    /// enumerates each immediate child of `<repo_root>` carrying
    /// a `metadata/targets.json` and returns a summary list. When
    /// `None`, the endpoint returns 404.
    pub fn with_local_repos(mut self, lr: LocalRepos) -> Self {
        self.local_repos = lr;
        self
    }

    /// Attach a local scratch-publish root. When `Some`,
    /// `GET /local/scratch` walks `<scratch_root>/<job-id>/pkgs/...`
    /// and projects a per-attempt list of published pkg-meta files.
    /// When `None`, the endpoint returns 404.
    pub fn with_local_scratch(mut self, ls: LocalScratch) -> Self {
        self.local_scratch = ls;
        self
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
        let token_note = if self.viewer_token.is_some() {
            " (viewer token loaded)"
        } else {
            ""
        };
        let target = ProxyTarget {
            socket_path: Arc::new(self.config.socket_path.clone()),
            viewer_token: self.viewer_token,
        };
        let config = Arc::new(self.config);
        let app = router(
            target,
            self.local_catalog,
            self.local_designer,
            self.local_packages,
            self.local_repos,
            self.local_scratch,
            self.local_trust,
        );

        let listener = tokio::net::TcpListener::bind(config.listen)
            .await
            .map_err(|e| Error::Server(format!("bind {}: {e}", config.listen)))?;
        eprintln!(
            "dispatch-web: serving on http://{} (proxying to unix:{}){token_note}",
            config.listen,
            config.socket_path.display()
        );
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .map_err(|e| Error::Server(format!("serve: {e}")))
    }
}

fn read_viewer_token(p: &Path) -> Result<String, Error> {
    let raw = fs::read_to_string(p).map_err(|e| {
        Error::Server(format!("read viewer token {}: {e}", p.display()))
    })?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(Error::Server(format!(
            "viewer token file {} is empty",
            p.display()
        )));
    }
    Ok(trimmed)
}

fn router(
    target: ProxyTarget,
    local_catalog: LocalCatalog,
    local_designer: LocalDesigner,
    local_packages: LocalPackages,
    local_repos: LocalRepos,
    local_scratch: LocalScratch,
    local_trust: LocalTrust,
) -> Router {
    let api = Router::new()
        .route("/api/v1/{*rest}", any(proxy::handler))
        .with_state(target);
    let local_cat = Router::new()
        .route("/local/catalog", get(serve_local_catalog))
        .with_state(local_catalog);
    let local_des = Router::new()
        .route("/local/designer", get(serve_local_designer))
        .route(
            "/local/designer/targets/{id}",
            get(serve_local_designer_target),
        )
        .with_state(local_designer);
    let local_pkg = Router::new()
        .route("/local/packages", get(serve_local_packages))
        .route(
            "/local/packages/{name}/{version}/{release}/contents",
            get(serve_local_package_contents),
        )
        .with_state(local_packages);
    let local_scr = Router::new()
        .route("/local/scratch", get(serve_local_scratch))
        .with_state(local_scratch);
    let local_tst = Router::new()
        .route("/local/trust", get(serve_local_trust))
        .with_state(local_trust);
    let local_rep = Router::new()
        .route("/local/repos", get(serve_local_repos))
        .route("/local/repos/{name}", get(serve_local_repo_detail))
        .route("/local/runs", get(serve_local_runs))
        .with_state(local_repos);
    let local_rnvr = Router::new()
        .route("/local/recipe-nvr", get(serve_local_recipe_nvr));
    Router::new()
        .route("/", get(serve_index))
        .route("/bundle.js", get(serve_bundle_js))
        .route("/style.css", get(serve_style_css))
        .merge(api)
        .merge(local_cat)
        .merge(local_des)
        .merge(local_pkg)
        .merge(local_rep)
        .merge(local_scr)
        .merge(local_tst)
        .merge(local_rnvr)
        .fallback(get(not_found))
}

async fn serve_local_catalog(State(lc): State<LocalCatalog>) -> Response {
    let (Some(root), Some(key)) = (lc.catalog_root.as_deref(), lc.owner_key_path.as_deref()) else {
        return json_error_static(
            StatusCode::NOT_FOUND,
            "local catalog not configured",
            "dispatch-web was launched without a data-dir, or <data-dir>/catalog/catalog.toml is missing, or no owner public key was found under <data-dir>/keys/",
        );
    };
    match load_catalog_view(root, key) {
        Ok(v) => json_ok(&v),
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "catalog", &reason),
    }
}

async fn serve_local_designer(State(ld): State<LocalDesigner>) -> Response {
    let Some(journal) = ld.journal_path.as_deref() else {
        return json_error_static(
            StatusCode::NOT_FOUND,
            "local designer not configured",
            "dispatch-web was launched without a data-dir and no --designer-dir override, or no journal at <data-dir>/designer/journal.sqlite (is designer initialised?)",
        );
    };
    match load_designer_view(journal) {
        Ok(v) => json_ok(&v),
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "designer", &reason),
    }
}

async fn serve_local_designer_target(
    State(ld): State<LocalDesigner>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    let Some(journal) = ld.journal_path.as_deref() else {
        return json_error_static(
            StatusCode::NOT_FOUND,
            "local designer not configured",
            "dispatch-web was launched without a data-dir and no --designer-dir override, or no journal at <data-dir>/designer/journal.sqlite (is designer initialised?)",
        );
    };
    match load_designer_target_detail(journal, &id) {
        Ok(v) => json_ok(&v),
        Err(reason) if reason.starts_with("target not found:") => {
            json_error(StatusCode::NOT_FOUND, "designer-target", &reason)
        }
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "designer-target", &reason),
    }
}

async fn serve_local_packages(State(lp): State<LocalPackages>) -> Response {
    let Some(metadata_dir) = lp.metadata_dir.as_deref() else {
        return json_error_static(
            StatusCode::NOT_FOUND,
            "local packages not configured",
            "dispatch-web was launched without a data-dir and no --stage-repo override, or no targets.json at <data-dir>/repo/stage-dev/metadata/ (has the stage repo been populated?)",
        );
    };
    match load_packages_view(metadata_dir) {
        Ok(v) => json_ok(&v),
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "packages", &reason),
    }
}

async fn serve_local_package_contents(
    State(lp): State<LocalPackages>,
    axum::extract::Path((name, version, release)): axum::extract::Path<(String, String, String)>,
) -> Response {
    let Some(metadata_dir) = lp.metadata_dir.as_deref() else {
        return json_error_static(
            StatusCode::NOT_FOUND,
            "local packages not configured",
            "dispatch-web was launched without a data-dir and no --stage-repo override, or no targets.json at <data-dir>/repo/stage-dev/metadata/ (has the stage repo been populated?)",
        );
    };
    // pkg-meta files live alongside `metadata/` under the stage
    // root: <stage>/pkgs/<name>/... The contents renderer takes the
    // stage_root, so peel one segment off the configured metadata_dir.
    let Some(stage_root) = metadata_dir.parent() else {
        return json_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "package-contents",
            &format!("metadata dir {} has no parent", metadata_dir.display()),
        );
    };
    let Ok(release_n) = release.parse::<u32>() else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "package-contents",
            &format!("release '{release}' is not a u32"),
        );
    };
    let (_title, body) = pkg_format::contents::build_contents_view_filtered(
        stage_root,
        &name,
        Some((&version, release_n)),
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"))],
        body,
    )
        .into_response()
}

async fn serve_local_scratch(State(ls): State<LocalScratch>) -> Response {
    let Some(root) = ls.root.as_deref() else {
        return json_error_static(
            StatusCode::NOT_FOUND,
            "local scratch not configured",
            "dispatch-web was launched without a data-dir and no --scratch-root override, or no scratch directory at <data-dir>/repo/scratch/ (have any designer/scratch builds published yet?)",
        );
    };
    match load_scratch_view(root) {
        Ok(v) => json_ok(&v),
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "scratch", &reason),
    }
}

#[derive(Debug, Deserialize)]
struct RecipeNvrQuery {
    path: String,
}

/// GET /local/recipe-nvr?path=<absolute dir> -- read recipe.toml
/// under <path> and return its `[recipe] name / version / release`.
/// Pairs with the dispatcher's `GET /api/v1/runs/{id}` -- the SPA
/// passes the Run's `recipe_path` here so a scratch-dispatched
/// recipe (which is by definition not in any registry) can still
/// be rendered as `name-version-release` on the build-detail page.
async fn serve_local_recipe_nvr(Query(q): Query<RecipeNvrQuery>) -> Response {
    let p = Path::new(&q.path);
    match load_recipe_nvr(p) {
        Ok(v) => json_ok(&v),
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "recipe-nvr", &reason),
    }
}

async fn serve_local_repos(State(lr): State<LocalRepos>) -> Response {
    let Some(repo_root) = lr.repo_root.as_deref() else {
        return json_error_static(
            StatusCode::NOT_FOUND,
            "local repos not configured",
            "dispatch-web was launched without a data-dir, or <data-dir>/repo/ does not exist (has the dispatcher published any stage repos yet?)",
        );
    };
    match load_repos_view(repo_root) {
        Ok(v) => json_ok(&v),
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "repos", &reason),
    }
}

async fn serve_local_repo_detail(
    State(lr): State<LocalRepos>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    let Some(repo_root) = lr.repo_root.as_deref() else {
        return json_error_static(
            StatusCode::NOT_FOUND,
            "local repos not configured",
            "dispatch-web was launched without a data-dir, or <data-dir>/repo/ does not exist (has the dispatcher published any stage repos yet?)",
        );
    };
    match load_repo_detail(repo_root, &name) {
        Ok(v) => json_ok(&v),
        Err(reason) if reason.starts_with("not found:") => {
            json_error(StatusCode::NOT_FOUND, "repo-detail", &reason)
        }
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "repo-detail", &reason),
    }
}

async fn serve_local_runs(State(lr): State<LocalRepos>) -> Response {
    let Some(repo_root) = lr.repo_root.as_deref() else {
        return json_error_static(
            StatusCode::NOT_FOUND,
            "local repos not configured",
            "dispatch-web was launched without a data-dir, or <data-dir>/repo/ does not exist (has the dispatcher published any stage repos yet?)",
        );
    };
    match load_runs_view(repo_root) {
        Ok(v) => json_ok(&v),
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "runs", &reason),
    }
}

async fn serve_local_trust(State(lt): State<LocalTrust>) -> Response {
    let Some(metadata_dir) = lt.metadata_dir.as_deref() else {
        return json_error_static(
            StatusCode::NOT_FOUND,
            "local trust not configured",
            "dispatch-web was launched without a data-dir and no --stage-repo override, or no TUF metadata at <data-dir>/repo/stage-dev/metadata/ (has the stage repo been populated?)",
        );
    };
    match load_trust_view(metadata_dir) {
        Ok(v) => json_ok(&v),
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "trust", &reason),
    }
}

fn json_ok<T: serde::Serialize>(v: &T) -> Response {
    match serde_json::to_vec(v) {
        Ok(body) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            body,
        )
            .into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "encode", &e.to_string()),
    }
}

fn json_error(status: StatusCode, kind: &str, reason: &str) -> Response {
    let body = serde_json::json!({ "error": kind, "reason": reason }).to_string();
    (
        status,
        [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        body,
    )
        .into_response()
}

fn json_error_static(status: StatusCode, kind: &'static str, reason: &'static str) -> Response {
    let body = serde_json::json!({ "error": kind, "reason": reason }).to_string();
    (
        status,
        [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        body,
    )
        .into_response()
}

async fn serve_index() -> Response {
    static_asset(assets::INDEX_HTML, assets::INDEX_HTML_CONTENT_TYPE)
}

async fn serve_bundle_js() -> Response {
    static_asset(assets::BUNDLE_JS, assets::BUNDLE_JS_CONTENT_TYPE)
}

async fn serve_style_css() -> Response {
    static_asset(assets::STYLE_CSS, assets::STYLE_CSS_CONTENT_TYPE)
}

fn static_asset(bytes: &'static [u8], content_type: &'static str) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, HeaderValue::from_static(content_type))],
        bytes,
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
