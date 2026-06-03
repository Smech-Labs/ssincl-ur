//! HTTP server: serves the static SPA at `/` and reverse-proxies
//! `/api/v1/*` (including SSE endpoints) to the dispatcher's UDS.

use std::fs;
use std::path::{Path, PathBuf};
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
use crate::diskfree::{LocalDiskFree, load_diskfree};
use crate::designer::{
    LocalDesigner, load_run_index as load_designer_run_index,
    load_target_detail as load_designer_target_detail, load_view as load_designer_view,
};
use crate::error::Error;
use crate::packages::{
    LocalPackages, RepoSpec, load_view as load_packages_view, name_from_metadata_dir,
};
use crate::proxy::{self, ProxyTarget};
use crate::recipe_nvr::{load_nvr as load_recipe_nvr, load_recipe_bundle, load_recipe_toml};
use crate::repos::{
    LocalRepos, load_detail as load_repo_detail, load_runs_view, load_view as load_repos_view,
};
use crate::scratch::{LocalScratch, load_view as load_scratch_view};
use crate::stages::{LocalStages, load_view as load_stages_view};
use crate::trust::{LocalTrust, load_view as load_trust_view};

pub struct Server {
    config: Config,
    viewer_token: Option<Arc<String>>,
    /// Unix socket of the designer-api process. When `Some`, the
    /// `/designer/v1/*` approval surface is proxied there. Unlike the
    /// dispatcher proxy, the operator's bearer token is forwarded
    /// unchanged (no viewer-token injection) -- designer decisions
    /// require a real per-user token.
    designer_api_socket: Option<PathBuf>,
    /// Unix socket of the license-api process. When `Some`, the
    /// `/license/v1/*` corpus-review surface is proxied there with the
    /// operator's bearer token forwarded unchanged -- same model as
    /// `designer_api_socket`.
    license_api_socket: Option<PathBuf>,
    local_catalog: LocalCatalog,
    local_designer: LocalDesigner,
    local_packages: LocalPackages,
    local_repos: LocalRepos,
    local_scratch: LocalScratch,
    local_stages: LocalStages,
    local_trust: LocalTrust,
    local_diskfree: LocalDiskFree,
}

impl Server {
    pub fn from_config(config: Config) -> Result<Self, Error> {
        let viewer_token = match config.viewer_token_path.as_deref() {
            Some(p) => Some(Arc::new(read_viewer_token(p)?)),
            None => None,
        };
        let designer_api_socket = config.designer_api_socket.clone();
        let license_api_socket = config.license_api_socket.clone();
        Ok(Self {
            config,
            viewer_token,
            designer_api_socket,
            license_api_socket,
            local_catalog: LocalCatalog::default(),
            local_designer: LocalDesigner::default(),
            local_packages: LocalPackages::default(),
            local_repos: LocalRepos::default(),
            local_scratch: LocalScratch::default(),
            local_stages: LocalStages::default(),
            local_trust: LocalTrust::default(),
            local_diskfree: LocalDiskFree::default(),
        })
    }

    /// Constructor for the trivial-startup path: caller has already
    /// resolved the viewer token (in-process mint, pre-minted file,
    /// or `None`). Bypasses `config.viewer_token_path`.
    pub fn with_token(config: Config, viewer_token: Option<String>) -> Self {
        Self {
            config,
            viewer_token: viewer_token.map(Arc::new),
            designer_api_socket: None,
            license_api_socket: None,
            local_catalog: LocalCatalog::default(),
            local_designer: LocalDesigner::default(),
            local_packages: LocalPackages::default(),
            local_repos: LocalRepos::default(),
            local_scratch: LocalScratch::default(),
            local_stages: LocalStages::default(),
            local_trust: LocalTrust::default(),
            local_diskfree: LocalDiskFree::default(),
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

    /// Attach the designer-api Unix socket. When `Some`, the
    /// `/designer/v1/*` approval surface is proxied there with the
    /// operator's bearer token forwarded unchanged. When `None`, the
    /// route is not mounted (requests fall through to 404).
    pub fn with_designer_api(mut self, socket: Option<PathBuf>) -> Self {
        self.designer_api_socket = socket;
        self
    }

    /// Attach the license-api Unix socket. When `Some`, the
    /// `/license/v1/*` corpus-review surface is proxied there with the
    /// operator's bearer token forwarded unchanged. When `None`, the
    /// route is not mounted (requests fall through to 404).
    pub fn with_license_api(mut self, socket: Option<PathBuf>) -> Self {
        self.license_api_socket = socket;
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

    /// Attach the catalog + repo roots used to derive the bootstrap
    /// stage chain. When at least one root is set, `GET /local/stages`
    /// projects the stage0 -> stage1 -> ... chain plus fixed-point
    /// status. When both are `None`, the endpoint returns 404.
    pub fn with_local_stages(mut self, ls: LocalStages) -> Self {
        self.local_stages = ls;
        self
    }

    /// Attach the data-dir to stat for the header disk-free
    /// indicator. When `Some`, `GET /local/diskfree` returns free /
    /// total bytes on the backing filesystem. When `None` (explicit-
    /// config startup), the endpoint returns 404 and the header
    /// indicator stays hidden.
    pub fn with_local_diskfree(mut self, df: LocalDiskFree) -> Self {
        self.local_diskfree = df;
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
        // The operator's own bearer token is forwarded unchanged to
        // the designer-api -- no viewer-token injection. Designer
        // decisions are RBAC-gated and must carry a real per-user
        // token; an unauthenticated request gets a clean 401 from
        // designer-api rather than a silent Viewer downgrade.
        let designer_target = self.designer_api_socket.map(|p| ProxyTarget {
            socket_path: Arc::new(p),
            viewer_token: None,
        });
        // Same model as designer-api: the operator's own token is
        // forwarded unchanged; license-api RBAC-gates the decision.
        let license_target = self.license_api_socket.map(|p| ProxyTarget {
            socket_path: Arc::new(p),
            viewer_token: None,
        });
        let config = Arc::new(self.config);
        let app = router(
            target,
            designer_target,
            license_target,
            self.local_catalog,
            self.local_designer,
            self.local_packages,
            self.local_repos,
            self.local_scratch,
            self.local_stages,
            self.local_trust,
            self.local_diskfree,
        );

        let listener = tokio::net::TcpListener::bind(config.listen)
            .await
            .map_err(|e| Error::Server(format!("bind {}: {e}", config.listen)))?;
        let bound = listener
            .local_addr()
            .map_err(|e| Error::Server(format!("local_addr: {e}")))?;
        eprintln!(
            "dispatch-web: serving on http://{bound} (proxying to unix:{}){token_note}",
            config.socket_path.display()
        );
        // Two-phase shutdown so a stalled in-flight request (e.g. a
        // dispatcher proxy call hanging on the UDS) can never block
        // the process past TimeoutStopSec and earn a SIGABRT. Phase
        // 1 serves until SIGTERM / SIGINT fires; phase 2 triggers
        // axum's graceful drain and races it against a fixed
        // deadline -- whichever finishes first wins.
        let (drain_tx, drain_rx) = tokio::sync::oneshot::channel::<()>();
        let serve_fut = std::future::IntoFuture::into_future(
            axum::serve(listener, app).with_graceful_shutdown(async move {
                let _ = drain_rx.await;
            }),
        );
        tokio::pin!(serve_fut);
        let sig_fut = shutdown_signal();
        tokio::pin!(sig_fut);
        tokio::select! {
            res = &mut serve_fut => {
                return res.map_err(|e| Error::Server(format!("serve: {e}")));
            }
            _ = &mut sig_fut => {}
        }
        eprintln!("dispatch-web: shutdown signal received, draining (max 5s)");
        let _ = drain_tx.send(());
        match tokio::time::timeout(std::time::Duration::from_secs(5), serve_fut).await {
            Ok(res) => res.map_err(|e| Error::Server(format!("serve: {e}"))),
            Err(_) => {
                eprintln!("dispatch-web: drain deadline exceeded, forcing exit");
                Ok(())
            }
        }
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

#[allow(clippy::too_many_arguments)]
fn router(
    target: ProxyTarget,
    designer_target: Option<ProxyTarget>,
    license_target: Option<ProxyTarget>,
    local_catalog: LocalCatalog,
    local_designer: LocalDesigner,
    local_packages: LocalPackages,
    local_repos: LocalRepos,
    local_scratch: LocalScratch,
    local_stages: LocalStages,
    local_trust: LocalTrust,
    local_diskfree: LocalDiskFree,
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
            "/local/designer/run-index",
            get(serve_local_designer_run_index),
        )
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
    let local_stg = Router::new()
        .route("/local/stages", get(serve_local_stages))
        .with_state(local_stages);
    let local_tst = Router::new()
        .route("/local/trust", get(serve_local_trust))
        .with_state(local_trust);
    let local_rep = Router::new()
        .route("/local/repos", get(serve_local_repos))
        .route("/local/repos/{name}", get(serve_local_repo_detail))
        .route("/local/runs", get(serve_local_runs))
        .with_state(local_repos);
    let local_rnvr = Router::new()
        .route("/local/recipe-nvr", get(serve_local_recipe_nvr))
        .route("/local/recipe-toml", get(serve_local_recipe_toml))
        .route("/local/recipe-files", get(serve_local_recipe_files));
    let local_df = Router::new()
        .route("/local/diskfree", get(serve_local_diskfree))
        .with_state(local_diskfree);
    let designer_api = designer_target.map(|t| {
        Router::new()
            .route("/designer/v1/{*rest}", any(proxy::handler))
            .with_state(t)
    });
    let license_api = license_target.map(|t| {
        Router::new()
            .route("/license/v1/{*rest}", any(proxy::handler))
            .with_state(t)
    });
    let mut app = Router::new()
        .route("/", get(serve_index))
        .route("/bundle.js", get(serve_bundle_js))
        .route("/style.css", get(serve_style_css))
        .merge(api)
        .merge(local_cat)
        .merge(local_des)
        .merge(local_pkg)
        .merge(local_rep)
        .merge(local_scr)
        .merge(local_stg)
        .merge(local_tst)
        .merge(local_rnvr)
        .merge(local_df);
    if let Some(designer_api) = designer_api {
        app = app.merge(designer_api);
    }
    if let Some(license_api) = license_api {
        app = app.merge(license_api);
    }
    app.fallback(get(not_found))
}

async fn serve_local_diskfree(State(df): State<LocalDiskFree>) -> Response {
    let Some(dir) = df.data_dir.as_deref() else {
        return json_error_static(
            StatusCode::NOT_FOUND,
            "disk free not configured",
            "dispatch-web was launched without a data-dir, so it has no data tree to report free space for",
        );
    };
    match load_diskfree(dir) {
        Ok(v) => json_ok(&v),
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "diskfree", &reason),
    }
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

async fn serve_local_designer_run_index(State(ld): State<LocalDesigner>) -> Response {
    let Some(journal) = ld.journal_path.as_deref() else {
        return json_error_static(
            StatusCode::NOT_FOUND,
            "local designer not configured",
            "dispatch-web was launched without a data-dir and no --designer-dir override, or no journal at <data-dir>/designer/journal.sqlite (is designer initialised?)",
        );
    };
    match load_designer_run_index(journal) {
        Ok(v) => json_ok(&v),
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "designer-run-index", &reason),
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

#[derive(Debug, Deserialize)]
struct PackagesQuery {
    /// Narrow the multi-repo aggregate to this single repo by name
    /// (matches the directory under `<data-dir>/repo/`). Ignored in
    /// the legacy `--stage-repo` override flow, which already pins
    /// to a single repo.
    repo: Option<String>,
}

async fn serve_local_packages(
    State(lp): State<LocalPackages>,
    Query(q): Query<PackagesQuery>,
) -> Response {
    // Decision order:
    //   1. multi-repo enumeration when repo_root is set
    //      (with optional ?repo= filter),
    //   2. legacy single-repo override (--stage-repo),
    //   3. 404 if neither is wired.
    if let Some(repo_root) = lp.repo_root.as_deref() {
        let metadata_dirs = match enumerate_repo_metadata_dirs(repo_root, q.repo.as_deref()) {
            Ok(dirs) if dirs.is_empty() => {
                return json_ok(&crate::packages::PackagesView {
                    repos_included: vec![],
                    packages: vec![],
                    totals: Default::default(),
                    skipped_targets: 0,
                });
            }
            Ok(dirs) => dirs,
            Err(reason) if reason.starts_with("not found:") => {
                return json_error(StatusCode::NOT_FOUND, "packages", &reason);
            }
            Err(reason) => {
                return json_error(StatusCode::UNPROCESSABLE_ENTITY, "packages", &reason);
            }
        };
        let specs: Vec<RepoSpec> = metadata_dirs
            .iter()
            .map(|(name, dir)| RepoSpec {
                name: name.as_str(),
                metadata_dir: dir.as_path(),
            })
            .collect();
        return match load_packages_view(&specs) {
            Ok(v) => json_ok(&v),
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "packages", &reason),
        };
    }
    let Some(metadata_dir) = lp.metadata_dir.as_deref() else {
        return json_error_static(
            StatusCode::NOT_FOUND,
            "local packages not configured",
            "dispatch-web was launched without a data-dir and no --stage-repo override, or no targets.json at <data-dir>/repo/<name>/metadata/ (has any stage repo been populated?)",
        );
    };
    let repo_name = name_from_metadata_dir(metadata_dir);
    match load_packages_view(&[RepoSpec {
        name: &repo_name,
        metadata_dir,
    }]) {
        Ok(v) => json_ok(&v),
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "packages", &reason),
    }
}

/// Map `lp.repo_root` + optional `?repo=` filter to one or more
/// (repo_name, metadata_dir) pairs. Filter to a missing repo gets a
/// `not found:` error so the handler can 404 it.
fn enumerate_repo_metadata_dirs(
    repo_root: &Path,
    filter: Option<&str>,
) -> Result<Vec<(String, PathBuf)>, String> {
    let summary = crate::repos::load_view(repo_root)
        .map_err(|e| format!("read repo root {}: {e}", repo_root.display()))?;
    let mut out: Vec<(String, PathBuf)> = summary
        .repos
        .into_iter()
        .map(|r| (r.name, PathBuf::from(r.metadata_dir)))
        .collect();
    if let Some(want) = filter {
        let before = out.len();
        out.retain(|(n, _)| n == want);
        if out.is_empty() {
            return Err(format!(
                "not found: no repo '{want}' among {before} enumerated under {}",
                repo_root.display()
            ));
        }
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
struct ContentsQuery {
    /// Pick which repo to read the pkg-meta from. Falls back to the
    /// legacy `metadata_dir` override when absent.
    repo: Option<String>,
    /// Narrow the listing to a single subpackage by name (e.g.
    /// `main`, `doc`, `lang/bg`). When set, the body is post-filtered
    /// to keep only that subpackage's section; other shards of the
    /// same n-v-r are dropped so an operator can audit one slice
    /// without scrolling past unrelated content.
    subpkg: Option<String>,
    /// Read pkg-meta from the scratch repo at
    /// `<scratch_root>/<job_id>/` instead of any stage repo. Used by
    /// the designer target view: a pending promotion proposal's
    /// outputs live in scratch only, not in any stage repo, so the
    /// usual `?repo=` path can't reach them. Wins over `repo` /
    /// `metadata_dir` when set.
    scratch: Option<String>,
}

async fn serve_local_package_contents(
    State(lp): State<LocalPackages>,
    axum::extract::Path((name, version, release)): axum::extract::Path<(String, String, String)>,
    Query(q): Query<ContentsQuery>,
) -> Response {
    // Resolve the stage_root that holds `<stage>/pkgs/<name>/...`.
    // Priority: explicit ?scratch=<job_id> > ?repo=<name> (multi-repo
    // aware) > legacy single-repo metadata_dir.parent(). The scratch
    // path is used by the designer target view to see a proposal's
    // outputs before promotion copies them into a stage repo.
    let stage_root_owned: PathBuf;
    let stage_root: &Path = if let Some(job_id) = q.scratch.as_deref() {
        if !is_safe_job_id(job_id) {
            return json_error(
                StatusCode::BAD_REQUEST,
                "package-contents",
                &format!("invalid job_id '{job_id}'"),
            );
        }
        let Some(scratch_root) = lp.scratch_root.as_deref() else {
            return json_error_static(
                StatusCode::NOT_FOUND,
                "local scratch not configured",
                "dispatch-web was launched without a data-dir, or no scratch directory at <data-dir>/repo/scratch/ (have any designer/scratch builds published yet?)",
            );
        };
        stage_root_owned = scratch_root.join(job_id);
        stage_root_owned.as_path()
    } else {
        match (q.repo.as_deref(), lp.repo_root.as_deref(), lp.metadata_dir.as_deref()) {
            (Some(repo_name), Some(repo_root), _) => {
                if !is_safe_repo_name(repo_name) {
                    return json_error(
                        StatusCode::NOT_FOUND,
                        "package-contents",
                        &format!("not found: invalid repo name '{repo_name}'"),
                    );
                }
                stage_root_owned = repo_root.join(repo_name);
                stage_root_owned.as_path()
            }
            (None, _, Some(metadata_dir)) => {
                let Some(p) = metadata_dir.parent() else {
                    return json_error(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "package-contents",
                        &format!("metadata dir {} has no parent", metadata_dir.display()),
                    );
                };
                p
            }
            _ => {
                return json_error_static(
                    StatusCode::NOT_FOUND,
                    "local packages not configured",
                    "dispatch-web was launched without a data-dir and no --stage-repo override, or the requested repo was not found",
                );
            }
        }
    };
    if !is_safe_pkg_component(&name) || !is_safe_pkg_component(&version) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "package-contents",
            &format!("invalid package coordinate '{name}'/'{version}'"),
        );
    }
    let Ok(release_n) = release.parse::<u32>() else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "package-contents",
            &format!("release '{release}' is not a u32"),
        );
    };
    let body = match q.subpkg.as_deref() {
        Some(sub) => {
            if !is_safe_subpkg(sub) {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "package-contents",
                    &format!("invalid subpkg '{sub}'"),
                );
            }
            render_subpkg_contents(stage_root, &name, sub, &version, release_n)
        }
        None => {
            let (_title, body) = pkg_format::contents::build_contents_view_filtered(
                stage_root,
                &name,
                Some((&version, release_n)),
            );
            body
        }
    };
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"))],
        body,
    )
        .into_response()
}

/// Validate the *logical* subpkg name (e.g. `lang/en@boldquot`).
/// Allow letters / digits / `-` / `_` / `.` / `@` (the gettext
/// locale-modifier separator) and the single `/` used for
/// `lang/<locale>` slices. Reject `..` traversal, leading dot,
/// backslash, etc. The on-disk path is the [`repo_layout`]-encoded
/// form; `render_subpkg_contents` re-encodes before touching the
/// filesystem.
fn is_safe_subpkg(s: &str) -> bool {
    if s.is_empty() || s.contains("..") || s.contains('\\') || s.starts_with('.') || s.starts_with('/') || s.ends_with('/') {
        return false;
    }
    s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '@'))
}

/// Render the contents listing for one specific subpackage at one
/// n-v-r. Bypasses `pkg_format::contents::build_contents_view_filtered`,
/// whose walk only knows about single-segment subpackage names and
/// therefore misses multi-segment slices like `lang/af` (whose
/// pkg-meta lives at `pkgs/<name>/lang/af/<v>/<r>/<arch>/pkg-meta`,
/// two segments deep). Output format mirrors the upstream renderer
/// so the SPA's `<pre>` block looks identical across slice types.
fn render_subpkg_contents(
    stage_root: &Path,
    name: &str,
    sub: &str,
    version: &str,
    release: u32,
) -> String {
    // `sub` is the logical name; the directory on disk carries the
    // encoded form (lang/en@boldquot -> lang/en\x40boldquot). Encode
    // before joining so locale-modifier slices resolve. Identity for
    // the common safe names (main, lang/af, ...).
    let sub_dir = stage_root
        .join("pkgs")
        .join(name)
        .join(repo_layout::encode_subpkg_path(sub))
        .join(version)
        .join(release.to_string());
    if !sub_dir.is_dir() {
        return format!(
            "(no pkg-meta found -- {} does not exist or is not a directory)\n",
            sub_dir.display()
        );
    }
    let mut paths: Vec<PathBuf> = Vec::new();
    collect_pkg_meta_paths(&sub_dir, &mut paths);
    paths.sort();
    let mut manifests: Vec<pkg_format::Manifest> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for p in &paths {
        match std::fs::read(p) {
            Ok(bytes) => match pkg_format::parse(&bytes) {
                Ok(m) => manifests.push(m),
                Err(e) => errors.push(format!("parse {}: {e}", p.display())),
            },
            Err(e) => errors.push(format!("read {}: {e}", p.display())),
        }
    }
    if manifests.is_empty() {
        let mut body = format!(
            "(no parseable pkg-meta found under {})\n",
            sub_dir.display()
        );
        for e in &errors {
            body.push_str(&format!("  {e}\n"));
        }
        return body;
    }
    manifests.sort_by(|a, b| a.package.arch.cmp(&b.package.arch));
    let sub_width = sub.len().max(4);
    let mut body = String::new();
    for m in &manifests {
        body.push_str(&format!(
            "[{:width$}]  {} {}-{}.{}  ({} files, {} payload bytes)\n",
            m.package.subpkg,
            m.package.name,
            m.package.version,
            m.package.release,
            m.package.arch,
            m.files.len(),
            m.payload.size,
            width = sub_width,
        ));
        body.push_str(&render_pkg_meta_block(m));
        for entry in &m.files {
            body.push_str(&render_file_entry(&m.package.subpkg, entry, sub_width));
            body.push('\n');
        }
        body.push('\n');
    }
    if !errors.is_empty() {
        body.push_str("errors:\n");
        for e in &errors {
            body.push_str(&format!("  {e}\n"));
        }
    }
    body
}

/// Render the license + dependency block that sits under each
/// arch-manifest's header, before its file listing. The data is in
/// every pkg-meta but the file-table renderer dropped it; an operator
/// auditing a subpackage needs its SPDX expression and its
/// requires/provides/conflicts (the runtime linkage relations) without
/// shelling out to read the raw manifest. Labels align at a fixed
/// column so the `<pre>` block stays scannable.
fn render_pkg_meta_block(m: &pkg_format::Manifest) -> String {
    let spdx = if m.license.spdx.is_empty() {
        "(unset)".to_string()
    } else {
        m.license.spdx.clone()
    };
    let requires = join_constraints(&m.deps.requires);
    let provides = if m.deps.provides.is_empty() {
        "(none)".to_string()
    } else {
        m.deps.provides.keys().map(|c| c.to_string()).collect::<Vec<_>>().join(", ")
    };
    let conflicts = join_constraints(&m.deps.conflicts);
    format!(
        "  license:   {spdx}\n  requires:  {requires}\n  provides:  {provides}\n  conflicts: {conflicts}\n"
    )
}

/// Join a `name -> version-constraint` map into `name constraint`
/// pairs (bare `name` when the constraint is empty), comma-separated.
/// Empty map renders `(none)`.
fn join_constraints(m: &std::collections::BTreeMap<pkg_format::Capability, String>) -> String {
    if m.is_empty() {
        return "(none)".to_string();
    }
    m.iter()
        .map(|(cap, c)| if c.is_empty() { cap.to_string() } else { format!("{cap} {c}") })
        .collect::<Vec<_>>()
        .join(", ")
}

fn collect_pkg_meta_paths(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_pkg_meta_paths(&p, out);
        } else if p.file_name().and_then(|n| n.to_str()) == Some("pkg-meta") {
            out.push(p);
        }
    }
}

fn render_file_entry(subpkg: &str, e: &pkg_format::FileEntry, width: usize) -> String {
    use pkg_format::FileEntry;
    match e {
        FileEntry::Regular(r) => format!(
            "[{:width$}]  {} {}:{} {:>10}  {}",
            subpkg,
            format_mode(r.mode, '-'),
            r.uid,
            r.gid,
            r.size,
            r.path,
            width = width,
        ),
        FileEntry::Directory(d) => format!(
            "[{:width$}]  {} {}:{} {:>10}  {}",
            subpkg,
            format_mode(d.mode, 'd'),
            d.uid,
            d.gid,
            "-",
            d.path,
            width = width,
        ),
        FileEntry::Symlink(s) => format!(
            "[{:width$}]  {} {}:{} {:>10}  {} -> {}",
            subpkg,
            "lrwxrwxrwx",
            s.uid,
            s.gid,
            "-",
            s.path,
            s.target,
            width = width,
        ),
    }
}

fn format_mode(mode: u32, kind: char) -> String {
    let mut s = String::with_capacity(10);
    s.push(kind);
    let setuid = mode & 0o4000 != 0;
    let setgid = mode & 0o2000 != 0;
    let sticky = mode & 0o1000 != 0;
    s.push(if mode & 0o400 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o200 != 0 { 'w' } else { '-' });
    s.push(match (mode & 0o100 != 0, setuid) {
        (true, true) => 's',
        (false, true) => 'S',
        (true, false) => 'x',
        (false, false) => '-',
    });
    s.push(if mode & 0o040 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o020 != 0 { 'w' } else { '-' });
    s.push(match (mode & 0o010 != 0, setgid) {
        (true, true) => 's',
        (false, true) => 'S',
        (true, false) => 'x',
        (false, false) => '-',
    });
    s.push(if mode & 0o004 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o002 != 0 { 'w' } else { '-' });
    s.push(match (mode & 0o001 != 0, sticky) {
        (true, true) => 't',
        (false, true) => 'T',
        (true, false) => 'x',
        (false, false) => '-',
    });
    s
}

/// Guard for the `?scratch=<job_id>` query param. Job IDs are ULIDs
/// (26 chars, Crockford base32) so anything outside ASCII alphanum
/// is bogus; we keep the check loose enough to also accept any
/// dispatcher that swaps the ID scheme later, but tight enough to
/// reject path traversal.
fn is_safe_job_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Mirror of repos::is_valid_repo_name. Server-side guard for the
/// `?repo=` query param: refuse traversal, hidden, and empty names.
fn is_safe_repo_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && name != "."
        && name != ".."
        && !name.starts_with('.')
}

/// Server-side guard for the `{name}` / `{version}` URL path segments,
/// which axum percent-decodes before this handler sees them. Refuse
/// traversal, separators, hidden, and empty so the raw segments cannot
/// escape stage_root in the `pkgs/<name>/.../<version>/...` joins.
fn is_safe_pkg_component(s: &str) -> bool {
    !s.is_empty()
        && !s.contains('/')
        && !s.contains('\\')
        && s != "."
        && s != ".."
        && !s.starts_with('.')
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

async fn serve_local_stages(State(ls): State<LocalStages>) -> Response {
    // Need at least one root to derive anything. The catalog gives
    // declared stages; the repo root gives built ones plus the
    // attestation. With neither, there is nothing to project.
    if ls.catalog_root.is_none() && ls.repo_root.is_none() {
        return json_error_static(
            StatusCode::NOT_FOUND,
            "local stages not configured",
            "dispatch-web was launched without a data-dir, so it has neither a catalog nor a repo tree to derive the bootstrap stage chain from",
        );
    }
    let view = load_stages_view(
        ls.catalog_root.as_deref().map(|p| p.as_path()),
        ls.owner_key_path.as_deref().map(|p| p.as_path()),
        ls.repo_root.as_deref().map(|p| p.as_path()),
    );
    json_ok(&view)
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

/// GET /local/recipe-toml?path=<absolute dir> -- read recipe.toml
/// under <path> and return it verbatim as text/plain. The SPA's
/// build-detail inspector calls this so a scratch / designer
/// dispatch (whose recipe lives outside any registry) can still be
/// read in full from the page, the same way the registry recipe
/// detail view shows recipe.toml.
async fn serve_local_recipe_toml(Query(q): Query<RecipeNvrQuery>) -> Response {
    let p = Path::new(&q.path);
    match load_recipe_toml(p) {
        Ok(text) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"))],
            text,
        )
            .into_response(),
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "recipe-toml", &reason),
    }
}

/// GET /local/recipe-files?path=<absolute dir> -- read every file
/// under a candidate / recipe directory (recipe.toml, patches/*,
/// upstream-key.asc, ...) and return them as JSON for the designer
/// target page's proposal inspector. The SPA can't read the
/// dispatch host's filesystem itself; a designer proposal's recipe
/// lives under data/designer/candidates/ outside any registry, so
/// this is the only way to review it in full.
async fn serve_local_recipe_files(Query(q): Query<RecipeNvrQuery>) -> Response {
    let p = Path::new(&q.path);
    match load_recipe_bundle(p) {
        Ok(v) => json_ok(&v),
        Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "recipe-files", &reason),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_repo_name_accepts_plain_names() {
        assert!(is_safe_repo_name("myrepo"));
        assert!(is_safe_repo_name("repo-1"));
        assert!(is_safe_repo_name("foo.bar")); // dot allowed mid-name
    }

    #[test]
    fn safe_repo_name_rejects_traversal_and_hidden() {
        assert!(!is_safe_repo_name(""));
        assert!(!is_safe_repo_name("a/b"));
        assert!(!is_safe_repo_name("a\\b"));
        assert!(!is_safe_repo_name("."));
        assert!(!is_safe_repo_name(".."));
        assert!(!is_safe_repo_name(".hidden"));
    }

    #[test]
    fn safe_pkg_component_accepts_names_and_versions() {
        assert!(is_safe_pkg_component("gawk"));
        assert!(is_safe_pkg_component("lib-foo_bar"));
        assert!(is_safe_pkg_component("1.2.3"));
        assert!(is_safe_pkg_component("4.5.2-1+git")); // typical version forms
    }

    #[test]
    fn safe_pkg_component_rejects_traversal_and_separators() {
        assert!(!is_safe_pkg_component(""));
        assert!(!is_safe_pkg_component(".."));
        assert!(!is_safe_pkg_component("../../etc"));
        assert!(!is_safe_pkg_component("a/b"));
        assert!(!is_safe_pkg_component("a\\b"));
        assert!(!is_safe_pkg_component("."));
        assert!(!is_safe_pkg_component(".hidden"));
    }

    #[test]
    fn safe_subpkg_accepts_lang_locale_segments() {
        assert!(is_safe_subpkg("main"));
        assert!(is_safe_subpkg("lang/af"));
        assert!(is_safe_subpkg("lang/zh_CN.UTF-8"));
        assert!(is_safe_subpkg("dev-tools"));
        // gettext locale-modifier slices carry an `@` in the logical
        // name (the on-disk dir is the \x40-encoded form).
        assert!(is_safe_subpkg("lang/en@boldquot"));
        assert!(is_safe_subpkg("lang/en_US.UTF-8@boldquot"));
    }

    #[test]
    fn safe_subpkg_rejects_traversal_and_weird_shapes() {
        assert!(!is_safe_subpkg(""));
        assert!(!is_safe_subpkg(".."));
        assert!(!is_safe_subpkg("../etc"));
        assert!(!is_safe_subpkg("lang/.."));
        assert!(!is_safe_subpkg("/main"));
        assert!(!is_safe_subpkg("main/"));
        assert!(!is_safe_subpkg(".hidden"));
        assert!(!is_safe_subpkg("a\\b"));
        assert!(!is_safe_subpkg("space subpkg"));
    }

    fn pkg_meta_for(subpkg: &str, name: &str, version: &str, release: u32) -> String {
        format!(
            r#"[package]
name    = "{name}"
subpkg  = "{subpkg}"
version = "{version}"
release = {release}
arch    = "x86_64"

[payload]
algorithm = "tar.zst"
sha256    = "0000000000000000000000000000000000000000000000000000000000000000"
size      = 2907

[deps.requires]
[deps.provides]
[deps.conflicts]

[multi-installable]
enabled = false

[drops.sysusers]
[drops.tmpfiles]
[drops.preset]

[license]
spdx  = "NOASSERTION"
files = []

[[files]]
type = "regular"
mode = "0644"
path = "/usr/share/locale/af/LC_MESSAGES/bash.mo"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
size = 1122

[signature]
algorithm  = "ed25519"
public_key = "0000000000000000000000000000000000000000000000000000000000000000"
value      = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
"#
        )
    }

    #[test]
    fn render_subpkg_contents_walks_multi_segment_lang_slice() {
        // The bug we are routing around: a `lang/af` slice lives at
        // pkgs/<name>/lang/af/<v>/<r>/<arch>/pkg-meta, two segments
        // deep -- pkg_format::contents walks only single-segment
        // subpkg dirs and silently misses it. Our targeted walker
        // joins the full subpkg path before iterating.
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp
            .path()
            .join("pkgs")
            .join("bash")
            .join("lang")
            .join("af")
            .join("5.3")
            .join("1")
            .join("x86_64");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("pkg-meta"), pkg_meta_for("lang/af", "bash", "5.3", 1)).unwrap();

        let body = render_subpkg_contents(tmp.path(), "bash", "lang/af", "5.3", 1);
        assert!(body.contains("[lang/af]"), "header missing: {body}");
        assert!(body.contains("/usr/share/locale/af"), "path missing: {body}");
        assert!(body.contains("bash 5.3-1.x86_64"), "ident missing: {body}");
        // The license + dependency block renders even for an empty
        // manifest: unset SPDX and (none) relations, not absent.
        assert!(body.contains("license:   NOASSERTION"), "license line missing: {body}");
        assert!(body.contains("requires:  (none)"), "requires line missing: {body}");
        assert!(body.contains("provides:  (none)"), "provides line missing: {body}");
        assert!(body.contains("conflicts: (none)"), "conflicts line missing: {body}");
    }

    #[test]
    fn render_subpkg_contents_encodes_locale_modifier_to_on_disk_dir() {
        // The reported elfutils bug: the logical slice lang/en@boldquot
        // lives on disk under the repo_layout-encoded directory
        // lang/en\x40boldquot. The renderer must encode the logical
        // name before joining, or it looks for a literal `@` dir that
        // does not exist and reports the slice missing.
        let tmp = tempfile::tempdir().unwrap();
        let on_disk = repo_layout::encode_subpkg_path("lang/en@boldquot");
        assert_eq!(on_disk, "lang/en\\x40boldquot");
        let p = tmp
            .path()
            .join("pkgs")
            .join("elfutils")
            .join(&on_disk)
            .join("0.190")
            .join("1")
            .join("noarch");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(
            p.join("pkg-meta"),
            pkg_meta_for("lang/en@boldquot", "elfutils", "0.190", 1),
        )
        .unwrap();

        let body = render_subpkg_contents(tmp.path(), "elfutils", "lang/en@boldquot", "0.190", 1);
        assert!(body.contains("[lang/en@boldquot]"), "header missing: {body}");
        assert!(body.contains("elfutils 0.190-1"), "ident missing: {body}");
        assert!(
            !body.contains("does not exist"),
            "slice reported missing despite encoded dir present: {body}"
        );
    }

    #[test]
    fn render_subpkg_contents_surfaces_license_and_deps() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp
            .path()
            .join("pkgs")
            .join("acl")
            .join("main")
            .join("2.3.2")
            .join("1")
            .join("x86_64");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("pkg-meta"), pkg_meta_with_deps()).unwrap();

        let body = render_subpkg_contents(tmp.path(), "acl", "main", "2.3.2", 1);
        assert!(body.contains("license:   GPL-2.0-or-later"), "spdx missing: {body}");
        assert!(body.contains("requires:  package:glibc/main >= 2.39, package:libattr/main = 2.5"), "requires missing: {body}");
        assert!(body.contains("provides:  package:libacl/main"), "provides missing: {body}");
        assert!(body.contains("conflicts: package:acl-legacy/main"), "conflicts missing: {body}");
    }

    fn pkg_meta_with_deps() -> String {
        r#"[package]
name    = "acl"
subpkg  = "main"
version = "2.3.2"
release = 1
arch    = "x86_64"

[payload]
algorithm = "tar.zst"
sha256    = "0000000000000000000000000000000000000000000000000000000000000000"
size      = 4096

[deps.requires.package]
"glibc/main" = ">= 2.39"
"libattr/main" = "= 2.5"

[deps.provides.package]
"libacl/main" = {}

[deps.conflicts.package]
"acl-legacy/main" = ""

[multi-installable]
enabled = false

[drops.sysusers]
[drops.tmpfiles]
[drops.preset]

[license]
spdx  = "GPL-2.0-or-later"
files = []

[[files]]
type = "regular"
mode = "0755"
path = "/usr/bin/getfacl"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
size = 12345

[signature]
algorithm  = "ed25519"
public_key = "0000000000000000000000000000000000000000000000000000000000000000"
value      = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
"#
        .to_string()
    }

    #[test]
    fn render_subpkg_contents_reports_missing_subpkg_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let body = render_subpkg_contents(tmp.path(), "bash", "lang/zz", "5.3", 1);
        assert!(body.contains("does not exist"), "got: {body}");
    }
}
