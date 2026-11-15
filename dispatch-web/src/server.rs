//! HTTP server: serves the static SPA at `/` and reverse-proxies
//! `/api/v1/*` (including SSE endpoints) to the dispatcher's UDS.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use serde::Deserialize;

use autobuilder_api::Role;
use dispatch_token::verify::{AuthorizationDecision, authorize};

use crate::assets;
use crate::catalog::{LocalCatalog, load_view as load_catalog_view};
use crate::images::LocalImages;
use crate::config::Config;
use crate::diskfree::{LocalDiskFree, load_volumes};
use crate::upstreams::{
    AssignBody, DisableBody, LocalUpstreams, TrackBody, TrackCheckBody, assign_upstream, check_track,
    disable_upstream, request_regenerate, set_track, load_upstream_events, load_upstreams,
    now_unix as upstreams_now,
};
use crate::designer::{
    LocalDesigner, load_candidates as load_designer_candidates,
    load_run_index as load_designer_run_index,
    attach_baselines, load_target_detail as load_designer_target_detail,
    load_view as load_designer_view,
};
use crate::error::Error;
use crate::package_tests::{LocalTests, load_tests_view};
use crate::packages::{
    LocalPackages, RepoSpec, load_view as load_packages_view, name_from_metadata_dir,
};
use crate::paths::{LocalPaths, load_view as load_paths_view};
use crate::proxy::{self, ProxyTarget};
use crate::recipe_nvr::{
    RecipeRoots, Refusal, load_nvr as load_recipe_nvr, load_recipe_bundle, load_recipe_toml,
};
use crate::repos::{
    LocalRepos, load_detail as load_repo_detail, load_runs_view, load_view as load_repos_view,
};
use crate::scratch::{
    LocalScratch, load_view as load_scratch_view,
    load_view_for_closure_nvr as load_scratch_view_for_closure_nvr,
    load_view_for_job as load_scratch_view_for_job,
};
use crate::search::{LocalSearch, SearchError, load_search_view};
use crate::sets::{LocalSets, load_view as load_sets_view};
use crate::federation::{LocalFederation, load_view as load_federation_view};
use crate::blessed::{LocalBlessed, load_view as load_blessed_view};
use crate::stages::{LocalStages, load_view as load_stages_view};
use crate::trust::{LocalTrust, load_keys as load_trust_keys, load_view as load_trust_view};

/// The read-side state of every `/local/*` route, set by the `with_local_*` builders.
#[derive(Default)]
struct Locals {
    catalog: LocalCatalog,
    designer: LocalDesigner,
    packages: LocalPackages,
    images: LocalImages,
    paths: LocalPaths,
    repos: LocalRepos,
    scratch: LocalScratch,
    stages: LocalStages,
    blessed: LocalBlessed,
    federation: LocalFederation,
    trust: LocalTrust,
    diskfree: LocalDiskFree,
    upstreams: LocalUpstreams,
    search: LocalSearch,
    sets: LocalSets,
    tests: LocalTests,
}

pub struct Server {
    config: Config,
    viewer_token: Option<Arc<crate::mint::ViewerToken>>,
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
    /// Unix socket of the cve-api process. When `Some`, the `/cve/v1/*`
    /// CVE-review surface is proxied there with the operator's bearer token
    /// forwarded unchanged -- same model as `license_api_socket`.
    cve_api_socket: Option<PathBuf>,
    /// Unix socket of the malware-api process. When `Some`, the
    /// `/malware/v1/*` review surface is proxied there.
    malware_api_socket: Option<PathBuf>,
    locals: Locals,
}

impl Server {
    pub fn from_config(config: Config) -> Result<Self, Error> {
        let viewer_token = match config.viewer_token_path.as_deref() {
            Some(p) => Some(Arc::new(crate::mint::ViewerToken::fixed(read_viewer_token(p)?))),
            None => None,
        };
        let designer_api_socket = config.designer_api_socket.clone();
        let license_api_socket = config.license_api_socket.clone();
        let cve_api_socket = config.cve_api_socket.clone();
        let malware_api_socket = config.malware_api_socket.clone();
        Ok(Self {
            config,
            viewer_token,
            designer_api_socket,
            license_api_socket,
            cve_api_socket,
            malware_api_socket,
            locals: Locals::default(),
        })
    }

    /// Constructor for the trivial-startup path: caller has already
    /// resolved the viewer token (in-process mint, pre-minted file,
    /// or `None`). Bypasses `config.viewer_token_path`.
    pub fn with_token(config: Config, viewer_token: Option<crate::mint::ViewerToken>) -> Self {
        Self {
            config,
            viewer_token: viewer_token.map(Arc::new),
            designer_api_socket: None,
            license_api_socket: None,
            cve_api_socket: None,
            malware_api_socket: None,
            locals: Locals::default(),
        }
    }

    /// Attach a local catalog root and owner key path. When both are
    /// `Some`, `GET /local/catalog` reads + validates the on-disk
    /// catalog. When either is `None`, the endpoint returns 404.
    pub fn with_local_catalog(mut self, lc: LocalCatalog) -> Self {
        self.locals.catalog = lc;
        self
    }

    /// Attach a local designer journal path. When `Some`,
    /// `GET /local/designer` opens the journal read-only and
    /// projects a snapshot. When `None`, the endpoint returns 404.
    pub fn with_local_designer(mut self, ld: LocalDesigner) -> Self {
        self.locals.designer = ld;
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

    /// Attach the cve-api Unix socket. When `Some`, the `/cve/v1/*`
    /// CVE-review surface is proxied there with the operator's bearer token
    /// forwarded unchanged. When `None`, the route is not mounted (requests
    /// fall through to 404).
    pub fn with_cve_api(mut self, socket: Option<PathBuf>) -> Self {
        self.cve_api_socket = socket;
        self
    }

    /// Attach the malware-api Unix socket. When `Some`, the
    /// `/malware/v1/*` review surface is proxied there with the
    /// operator's bearer token forwarded unchanged. When `None`, the
    /// route is not mounted (requests fall through to 404).
    pub fn with_malware_api(mut self, socket: Option<PathBuf>) -> Self {
        self.malware_api_socket = socket;
        self
    }

    /// Attach a local stage-repo metadata dir. When `Some`,
    /// `GET /local/packages` reads `targets.json` and projects a
    /// grouped wire shape. When `None`, the endpoint returns 404.
    pub fn with_local_packages(mut self, lp: LocalPackages) -> Self {
        self.locals.packages = lp;
        self
    }

    /// Attach the published image store. When `Some`, `GET /local/images`
    /// and `GET /local/images/{composition}/{build}` project it. When
    /// `None`, both return 404 -- the store is a directory the dispatcher
    /// creates, so its absence means "this host publishes no images", which
    /// an empty list could not distinguish from "none published yet".
    pub fn with_local_images(mut self, li: LocalImages) -> Self {
        self.locals.images = li;
        self
    }

    /// Attach a local TUF metadata dir. When `Some`,
    /// `GET /local/trust` reads root + snapshot + timestamp +
    /// targets and projects expiry / version / role / key info.
    /// When `None`, the endpoint returns 404.
    pub fn with_local_trust(mut self, lt: LocalTrust) -> Self {
        self.locals.trust = lt;
        self
    }

    /// Attach a local repo root. When `Some`, `GET /local/repos`
    /// enumerates each immediate child of `<repo_root>` carrying
    /// a `metadata/targets.json` and returns a summary list. When
    /// `None`, the endpoint returns 404.
    pub fn with_local_repos(mut self, lr: LocalRepos) -> Self {
        self.locals.repos = lr;
        self
    }

    /// Attach a local scratch-publish root. When `Some`,
    /// `GET /local/scratch` walks `<scratch_root>/<job-id>/pkgs/...`
    /// and projects a per-attempt list of published pkg-meta files.
    /// When `None`, the endpoint returns 404.
    pub fn with_local_scratch(mut self, ls: LocalScratch) -> Self {
        self.locals.scratch = ls;
        self
    }

    /// Attach the catalog + repo roots used to derive the bootstrap
    /// stage chain. When at least one root is set, `GET /local/stages`
    /// projects the stage0 -> stage1 -> ... chain plus fixed-point
    /// status. When both are `None`, the endpoint returns 404.
    pub fn with_local_stages(mut self, ls: LocalStages) -> Self {
        self.locals.stages = ls;
        self
    }

    /// Attach the blessed-bases record read by `GET /local/blessed` (and
    /// by the stage chain, to know which repo each generation blessed).
    pub fn with_local_blessed(mut self, lb: LocalBlessed) -> Self {
        self.locals.blessed = lb;
        self
    }

    /// Attach the federated-upstream view + cache roots used by
    /// `GET /local/federation` (the topology "federation" subtab). When
    /// `upstream_root` is unset the endpoint reports no bases.
    pub fn with_local_federation(mut self, lf: LocalFederation) -> Self {
        self.locals.federation = lf;
        self
    }

    /// Attach the data-dir to stat for the header disk-free
    /// indicator. When `Some`, `GET /local/diskfree` returns free /
    /// total bytes on the backing filesystem. When `None` (explicit-
    /// config startup), the endpoint returns 404 and the header
    /// indicator stays hidden.
    pub fn with_local_diskfree(mut self, df: LocalDiskFree) -> Self {
        self.locals.diskfree = df;
        self
    }

    /// Attach a data-dir for the upstream-watcher view. When `Some` and
    /// the watch DB (`state/upstream-watcher/upstreams.db`) exists, `GET
    /// /local/upstreams` reports the watched rows + the rows needing a
    /// curator decision + state counts; otherwise 404.
    pub fn with_local_upstreams(mut self, up: LocalUpstreams) -> Self {
        self.locals.upstreams = up;
        self
    }

    /// Attach the repo-search index path. When `Some` (and the index exists
    /// at `<data-dir>/state/search.sqlite`), `GET /local/search` opens it
    /// read-only and projects grouped hits. When `None`, the endpoint
    /// returns 404.
    pub fn with_local_search(mut self, ls: LocalSearch) -> Self {
        self.locals.search = ls;
        self
    }

    /// Attach the deployment layout. When `Some`, `GET /local/paths`
    /// reports the conventional repo / recipes / trust directories the
    /// topology editor suggests into; otherwise 404.
    pub fn with_local_paths(mut self, lp: LocalPaths) -> Self {
        self.locals.paths = lp;
        self
    }

    pub fn with_local_sets(mut self, ls: LocalSets) -> Self {
        self.locals.sets = ls;
        self
    }

    /// Attach the per-package test sources. When `db_path` is `Some` (and
    /// `<data-dir>/state/orchestrator.db` exists), `GET /local/tests` projects
    /// each package's latest checked build, the delta to the prior one, and any
    /// curator verdict from the designer journal. When `None`, the endpoint
    /// returns 404.
    pub fn with_local_tests(mut self, lt: LocalTests) -> Self {
        self.locals.tests = lt;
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
        let listener = tokio::net::TcpListener::bind(self.config.listen)
            .await
            .map_err(|e| Error::Server(format!("bind {}: {e}", self.config.listen)))?;
        self.serve_on(listener, shutdown_signal()).await
    }

    pub(crate) async fn serve_on(
        self,
        listener: tokio::net::TcpListener,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> Result<(), Error> {
        let token_note = if self.viewer_token.is_some() {
            " (viewer token loaded)"
        } else {
            ""
        };
        let viewer_token = self.viewer_token;
        let target = ProxyTarget {
            socket_path: Arc::new(self.config.socket_path.clone()),
            viewer_token: viewer_token.clone(),
        };
        // The operator's own bearer token is forwarded unchanged to
        // the designer-api -- no viewer-token injection. Designer
        // decisions are RBAC-gated and must carry a real per-user
        // token; an unauthenticated request gets a clean 401 from
        // designer-api rather than a silent Viewer downgrade.
        let designer_socket = self.designer_api_socket.map(Arc::new);
        let designer_target = designer_socket.clone().map(|socket_path| ProxyTarget {
            socket_path,
            viewer_token: None,
        });
        // Exception: the read-only review-diff endpoints are Viewer-gated
        // in designer-api. They are view-only and must not require an
        // operator token, so the viewer token is injected here on the
        // same trust-bridge as the dispatcher proxy. A Viewer token can
        // never satisfy the Curator/Admin decision endpoints, so this
        // grants no write capability.
        let designer_diff_target = designer_socket.map(|socket_path| ProxyTarget {
            socket_path,
            viewer_token: viewer_token.clone(),
        });
        let license_target = self.license_api_socket.map(|p| ProxyTarget {
            socket_path: Arc::new(p),
            viewer_token: None,
        });
        let cve_target = self.cve_api_socket.map(|p| ProxyTarget {
            socket_path: Arc::new(p),
            viewer_token: None,
        });
        let malware_target = self.malware_api_socket.map(|p| ProxyTarget {
            socket_path: Arc::new(p),
            viewer_token: None,
        });
        let config = Arc::new(self.config);
        let app = router(
            target,
            designer_target,
            designer_diff_target,
            license_target,
            cve_target,
            malware_target,
            self.locals,
        )
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(crate::host_guard::HostAllowlist::new(&config.allowed_hosts)),
            crate::host_guard::check,
        ));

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
        let sig_fut = shutdown;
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

fn router(
    target: ProxyTarget,
    designer_target: Option<ProxyTarget>,
    designer_diff_target: Option<ProxyTarget>,
    license_target: Option<ProxyTarget>,
    cve_target: Option<ProxyTarget>,
    malware_target: Option<ProxyTarget>,
    locals: Locals,
) -> Router {
    let Locals {
        catalog: local_catalog,
        designer: local_designer,
        packages: local_packages,
        images: local_images,
        paths: local_paths,
        repos: local_repos,
        scratch: local_scratch,
        stages: local_stages,
        blessed: local_blessed,
        federation: local_federation,
        trust: local_trust,
        diskfree: local_diskfree,
        upstreams: local_upstreams,
        search: local_search,
        sets: local_sets,
        tests: local_tests,
    } = locals;
    let api = Router::new()
        .route("/api/v1/{*rest}", any(proxy::handler))
        .with_state(target);
    let local_cat = Router::new()
        .route("/local/catalog", get(serve_local_catalog))
        .with_state(local_catalog);
    let local_des = Router::new()
        .route("/local/designer", get(serve_local_designer))
        .route("/local/candidates", get(serve_local_candidates))
        .route(
            "/local/designer/run-index",
            get(serve_local_designer_run_index),
        )
        .route(
            "/local/designer/targets/{id}",
            get(serve_local_designer_target),
        )
        .route(
            "/local/designer/soname-providers",
            get(serve_local_soname_providers),
        )
        .route(
            "/local/designer/closures/{name}/images",
            get(serve_local_closure_images),
        )
        .route(
            "/local/designer/closures/{name}/packages",
            get(serve_local_closure_packages),
        )
        .route(
            "/local/designer/closures/{name}/images/{composition}/{build}",
            get(serve_local_closure_image_build),
        )
        .with_state(local_designer.clone());
    let local_pkg = Router::new()
        .route("/local/packages", get(serve_local_packages))
        .route(
            "/local/packages/{name}/{version}/{release}/contents",
            get(serve_local_package_contents),
        )
        .with_state(local_packages.clone());
    // Straddles two states: the rustlib: graph comes from the same stage
    // repos /local/packages reads, and the wave heads from the same
    // journal /local/designer reads. One view, so one route with both.
    let local_supply = Router::new()
        .route("/local/supply-chain", get(serve_local_supply_chain))
        .with_state(LocalSupplyChain {
            packages: local_packages,
            designer: local_designer.clone(),
            paths: local_paths.clone(),
        });

    // Read locally: the daemon knows nothing a build's own manifest does not.
    let local_img = Router::new()
        .route("/local/images", get(serve_local_images))
        .route(
            "/local/images/{composition}/{build}",
            get(serve_local_image_build),
        )
        .with_state(local_images);
    let local_scr = Router::new()
        .route("/local/scratch", get(serve_local_scratch))
        .with_state(local_scratch);
    let local_stg = Router::new()
        .route("/local/stages", get(serve_local_stages))
        .with_state(local_stages);
    let local_bls = Router::new()
        .route("/local/blessed", get(serve_local_blessed))
        .with_state(local_blessed);
    let local_fed = Router::new()
        .route("/local/federation", get(serve_local_federation))
        .route("/local/federated-repos", get(serve_local_federated_repos))
        .with_state(local_federation);
    let local_tst = Router::new()
        .route("/local/trust", get(serve_local_trust))
        .route("/local/trust/keys", get(serve_local_trust_keys))
        .with_state(local_trust);
    let local_rep = Router::new()
        .route("/local/repos", get(serve_local_repos))
        .route("/local/repos/{name}", get(serve_local_repo_detail))
        .route("/local/runs", get(serve_local_runs))
        .with_state(local_repos);
    let recipe_roots = RecipeRoots::new(
        local_paths.layout.as_deref(),
        local_designer.journal_path.as_deref().map(|p| p.as_path()),
    );
    let local_rnvr = Router::new()
        .route("/local/recipe-nvr", get(serve_local_recipe_nvr))
        .route("/local/recipe-toml", get(serve_local_recipe_toml))
        .route("/local/recipe-files", get(serve_local_recipe_files))
        .with_state(recipe_roots);
    let local_df = Router::new()
        .route("/local/diskfree", get(serve_local_diskfree))
        .with_state(local_diskfree);
    let local_ups = Router::new()
        .route("/local/upstreams", get(serve_local_upstreams))
        .route("/local/upstreams/{name}/events", get(serve_upstream_events))
        .route("/local/upstreams/{name}/disable", post(serve_upstream_disable))
        .route("/local/upstreams/{name}/assign", post(serve_upstream_assign))
        .route("/local/upstreams/{name}/track", post(serve_upstream_track))
        .route("/local/upstreams/{name}/track/check", post(serve_upstream_track_check))
        .route(
            "/local/upstreams/{name}/regenerate",
            post(serve_upstream_regenerate),
        )
        .with_state(local_upstreams);
    let local_srch = Router::new()
        .route("/local/search", get(serve_local_search))
        .with_state(local_search);
    let local_set = Router::new()
        .route("/local/sets", get(serve_local_sets))
        .with_state(local_sets);
    let local_pth = Router::new()
        .route("/local/paths", get(serve_local_paths))
        .with_state(local_paths);
    let local_tst2 = Router::new()
        .route("/local/tests", get(serve_local_tests))
        .with_state(local_tests);
    let designer_api = designer_target.map(|t| {
        Router::new()
            .route("/designer/v1/{*rest}", any(proxy::bounded_handler))
            .with_state(t)
    });
    // Read-only review-diff routes, mounted ahead of the catch-all
    // designer proxy with the viewer token injected. More specific than
    // `/designer/v1/{*rest}`, so matchit routes these here first.
    let designer_diff_api: Option<Router> = designer_diff_target.map(|t| {
        Router::new()
            .route("/designer/v1/attempts/{id}/diff", any(proxy::bounded_handler))
            .route("/designer/v1/proposals/{id}/diff", any(proxy::bounded_handler))
            .with_state(t)
    });
    let license_api = license_target.map(|t| {
        Router::new()
            .route("/license/v1/{*rest}", any(proxy::bounded_handler))
            .with_state(t)
    });
    let cve_api = cve_target.map(|t| {
        Router::new()
            .route("/cve/v1/{*rest}", any(proxy::bounded_handler))
            .with_state(t)
    });
    let malware_api = malware_target.map(|t| {
        Router::new()
            .route("/malware/v1/{*rest}", any(proxy::bounded_handler))
            .with_state(t)
    });
    let mut app = Router::new()
        .route("/", get(serve_index))
        .route("/bundle.js", get(serve_bundle_js))
        .route("/editor.js", get(serve_editor_js))
        .route("/recipe-schema.json", get(serve_recipe_schema))
        .route("/reference.json", get(serve_reference))
        .route("/style.css", get(serve_style_css))
        .merge(api)
        .merge(local_cat)
        .merge(local_des)
        .merge(local_pkg)
        .merge(local_supply)
        .merge(local_img)
        .merge(local_rep)
        .merge(local_scr)
        .merge(local_stg)
        .merge(local_bls)
        .merge(local_fed)
        .merge(local_tst)
        .merge(local_rnvr)
        .merge(local_df)
        .merge(local_ups)
        .merge(local_srch)
        .merge(local_set)
        .merge(local_pth)
        .merge(local_tst2);
    if let Some(designer_diff_api) = designer_diff_api {
        app = app.merge(designer_diff_api);
    }
    if let Some(designer_api) = designer_api {
        app = app.merge(designer_api);
    }
    if let Some(license_api) = license_api {
        app = app.merge(license_api);
    }
    if let Some(cve_api) = cve_api {
        app = app.merge(cve_api);
    }
    if let Some(malware_api) = malware_api {
        app = app.merge(malware_api);
    }
    app.fallback(get(not_found))
        .layer(axum::middleware::from_fn(time_request))
        .layer(axum::middleware::from_fn(security_headers))
}

/// The SPA holds an Admin-capable bearer in localStorage and renders a lot
/// of upstream-chosen text; everything going through `h()` as text is the
/// only defence in the page itself. These make a slip a refused load
/// rather than a token theft. Only added when absent, so a proxied
/// artifact keeps the dispatcher's own `sandbox` policy.
const SECURITY_HEADERS: [(&str, &str); 4] = [
    (
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
         frame-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    ),
    ("x-frame-options", "DENY"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
];

async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let artifact = is_test_artifact(req.uri().path());
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    if artifact && sandboxed(headers) && !headers.contains_key("x-frame-options") {
        headers.insert("x-frame-options", HeaderValue::from_static("SAMEORIGIN"));
    }
    for (name, value) in SECURITY_HEADERS {
        if !headers.contains_key(name) {
            headers.insert(name, HeaderValue::from_static(value));
        }
    }
    resp
}

/// The test report popups frame a run's HTML report, so a test run's
/// artifact route (image, repro or package) may be framed by this origin --
/// and only while the dispatcher's own `sandbox` policy keeps the report
/// scriptless and originless.
fn is_test_artifact(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    matches!(
        parts.as_slice(),
        ["", "api", "v1", "image-tests" | "repro-tests" | "package-tests", "runs", run, "artifacts", name]
            if !run.is_empty() && !name.is_empty()
    )
}

fn sandboxed(headers: &axum::http::HeaderMap) -> bool {
    headers.get_all("content-security-policy").iter().any(|v| {
        v.to_str()
            .is_ok_and(|v| v.split(';').any(|d| d.split_whitespace().next() == Some("sandbox")))
    })
}

/// Stderr per-request timing: method, path+query, status, wall-clock ms.
/// Wraps every route (local handlers and the dispatcher/designer/license
/// proxies alike), so a slow page localizes to one endpoint before
/// drilling into whether the cost is a local journal read or the proxied
/// upstream. Read-only profiling; never touches the response. Routed to the
/// out-of-band perf sink (deploy_env::perf_log), not stderr. Only requests at
/// or above SLOW_REQUEST_MS are logged -- fast polls (slots, diskfree) would
/// otherwise drown the perf log once the warm path is fast.
const SLOW_REQUEST_MS: u128 = 250;

fn is_slow(elapsed_ms: u128) -> bool {
    elapsed_ms >= SLOW_REQUEST_MS
}

async fn time_request(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let method = req.method().clone();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let started = std::time::Instant::now();
    let resp = next.run(req).await;
    let elapsed = started.elapsed().as_millis();
    if is_slow(elapsed) {
        deploy_env::perf_log(&format!(
            "dispatch-web: [req] {method} {path} -> {} {elapsed} ms",
            resp.status().as_u16(),
        ));
    }
    resp
}

/// Runs a handler's disk and SQLite reads on the blocking pool, so a slow
/// one holds a blocking thread rather than an async worker.
async fn blocking(kind: &'static str, f: impl FnOnce() -> Response + Send + 'static) -> Response {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| json_error(StatusCode::INTERNAL_SERVER_ERROR, kind, &e.to_string()))
}

async fn serve_local_tests(State(lt): State<LocalTests>) -> Response {
    blocking("tests", move || {
        let Some(db) = lt.db_path.as_deref() else {
            return json_error(
                StatusCode::NOT_FOUND,
                "tests not configured",
                "dispatch-web was launched without a data-dir",
            );
        };
        if !db.is_file() {
            return json_error(
                StatusCode::NOT_FOUND,
                "tests not recorded yet",
                &format!("no {} yet: the dispatcher creates it when it first starts", db.display()),
            );
        }
        match load_tests_view(db, lt.journal_path.as_deref().map(|p| p.as_path())) {
            Ok(v) => json_ok(&v),
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "tests", &reason),
        }
    })
    .await
}

async fn serve_local_upstreams(State(up): State<LocalUpstreams>) -> Response {
    blocking("upstreams", move || {
        let Some(dir) = up.data_dir.as_deref() else {
            return json_error(
                StatusCode::NOT_FOUND,
                "upstreams not configured",
                "dispatch-web was launched without a data-dir, so it has no upstream-watch config to report",
            );
        };
        match load_upstreams(dir, upstreams_now()) {
            Ok(Some(v)) => json_ok(&v),
            Ok(None) => json_error(
                StatusCode::NOT_FOUND,
                "no watch DB",
                "no state/upstream-watcher/upstreams.db under the data tree -- run `upstream-watcher reconcile`",
            ),
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "upstreams", &reason),
        }
    })
    .await
}

async fn serve_upstream_events(
    State(up): State<LocalUpstreams>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    blocking("upstream-events", move || {
        let Some(dir) = up.data_dir.as_deref() else {
            return json_error(
                StatusCode::NOT_FOUND,
                "upstreams not configured",
                "dispatch-web was launched without a data-dir",
            );
        };
        match load_upstream_events(dir, &name) {
            Ok(Some(v)) => json_ok(&v),
            Ok(None) => json_error(
                StatusCode::NOT_FOUND,
                "no watch DB",
                "no state/upstream-watcher/upstreams.db under the data tree",
            ),
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "upstream-events", &reason),
        }
    })
    .await
}

/// Authenticate + authorize a Curator for an upstream curation write,
/// returning the watch DB path. Fails closed: no verifier configured ->
/// 503; bad/absent token -> 401/403.
/// Curator, scoped to the registry of the row being written (rbac.md). A row
/// whose registry cannot be told needs an unrestricted token.
fn curate_guard(up: &LocalUpstreams, headers: &HeaderMap, name: &str) -> Result<PathBuf, Box<Response>> {
    let Some(verifier) = up.verifier.as_deref() else {
        return Err(Box::new(json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "curation disabled",
            "dispatch-web was launched without --auth-verify-key-file; upstream curation writes are disabled",
        )));
    };
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|b| !b.is_empty());
    let Some(bearer) = bearer else {
        return Err(Box::new(json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing Authorization header",
        )));
    };
    let claims = match verifier.verify(bearer) {
        Ok(c) => c,
        Err(e) => {
            return Err(Box::new(json_error(StatusCode::UNAUTHORIZED, "unauthorized", &e.to_string())));
        }
    };
    let db_path = up.db_path().ok_or_else(|| {
        Box::new(json_error(
            StatusCode::NOT_FOUND,
            "no data-dir",
            "dispatch-web was launched without a data-dir",
        ))
    })?;
    let registry = crate::upstreams::row_registry(&db_path, name)
        .map_err(|e| Box::new(json_error(StatusCode::UNPROCESSABLE_ENTITY, "upstream", &e)))?;
    // Only "*" matches a name no registry can have.
    let target = registry.as_deref().unwrap_or("(unknown registry)");
    match authorize(&claims, Role::Curator, Some(target), None) {
        AuthorizationDecision::Granted => Ok(db_path),
        AuthorizationDecision::Denied { reason } => {
            Err(Box::new(json_error(StatusCode::FORBIDDEN, "forbidden", &reason)))
        }
    }
}

async fn serve_upstream_disable(
    State(up): State<LocalUpstreams>,
    headers: HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    axum::Json(body): axum::Json<DisableBody>,
) -> Response {
    blocking("upstream-disable", move || {
        let db_path = match curate_guard(&up, &headers, &name) {
            Ok(p) => p,
            Err(r) => return *r,
        };
        match disable_upstream(&db_path, &name, body.reason.as_deref().unwrap_or("")) {
            Ok(true) => StatusCode::NO_CONTENT.into_response(),
            Ok(false) => json_error(StatusCode::NOT_FOUND, "not found", &format!("no upstream named {name:?}")),
            Err(e) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "disable", &e),
        }
    })
    .await
}

async fn serve_upstream_assign(
    State(up): State<LocalUpstreams>,
    headers: HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    axum::Json(body): axum::Json<AssignBody>,
) -> Response {
    blocking("upstream-assign", move || {
        let db_path = match curate_guard(&up, &headers, &name) {
            Ok(p) => p,
            Err(r) => return *r,
        };
        match assign_upstream(&db_path, &name, &body) {
            Ok(true) => StatusCode::NO_CONTENT.into_response(),
            Ok(false) => json_error(StatusCode::NOT_FOUND, "not found", &format!("no upstream named {name:?}")),
            Err(e) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "assign", &e),
        }
    })
    .await
}

/// Read-only: what a draft track would decide for this row. No token --
/// it writes nothing, and the Lua runs in the capped sandbox.
async fn serve_upstream_track_check(
    State(up): State<LocalUpstreams>,
    axum::extract::Path(name): axum::extract::Path<String>,
    axum::Json(body): axum::Json<TrackCheckBody>,
) -> Response {
    blocking("upstream-track-check", move || {
        let Some(db_path) = up.db_path() else {
            return json_error(StatusCode::NOT_FOUND, "no data-dir", "dispatch-web was launched without a data-dir");
        };
        match check_track(&db_path, up.topology_path.as_deref().map(PathBuf::as_path), &name, &body.track) {
            Ok(Some(v)) => json_ok(&v),
            Ok(None) => json_error(StatusCode::NOT_FOUND, "not found", &format!("no upstream named {name:?}")),
            Err(e) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "track", &e),
        }
    })
    .await
}

async fn serve_upstream_track(
    State(up): State<LocalUpstreams>,
    headers: HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    axum::Json(body): axum::Json<TrackBody>,
) -> Response {
    blocking("upstream-track", move || {
        let db_path = match curate_guard(&up, &headers, &name) {
            Ok(p) => p,
            Err(r) => return *r,
        };
        match set_track(&db_path, &name, body.track.as_deref()) {
            Ok(true) => StatusCode::NO_CONTENT.into_response(),
            Ok(false) => json_error(
                StatusCode::NOT_FOUND,
                "not found",
                &format!("no upstream named {name:?}"),
            ),
            Err(e) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "track", &e),
        }
    })
    .await
}

async fn serve_upstream_regenerate(
    State(up): State<LocalUpstreams>,
    headers: HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    blocking("upstream-regenerate", move || {
        let db_path = match curate_guard(&up, &headers, &name) {
            Ok(p) => p,
            Err(r) => return *r,
        };
        match request_regenerate(&db_path, &name) {
            Ok(true) => StatusCode::NO_CONTENT.into_response(),
            Ok(false) => json_error(
                StatusCode::NOT_FOUND,
                "not found",
                &format!("no upstream named {name:?}"),
            ),
            Err(e) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "regenerate", &e),
        }
    })
    .await
}

async fn serve_local_diskfree(State(df): State<LocalDiskFree>) -> Response {
    blocking("diskfree", move || {
        let Some(dir) = df.data_dir.as_deref() else {
            return json_error(
                StatusCode::NOT_FOUND,
                "disk free not configured",
                "dispatch-web was launched without a data-dir, so it has no data tree to report free space for",
            );
        };
        let extra: Vec<&std::path::Path> = df.cache_dir.as_deref().map(PathBuf::as_path).into_iter().collect();
        match load_volumes(dir, &extra) {
            Ok(v) => json_ok(&v),
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "diskfree", &reason),
        }
    })
    .await
}

async fn serve_local_catalog(State(lc): State<LocalCatalog>) -> Response {
    blocking("catalog", move || {
        let (Some(root), Some(key)) = (lc.catalog_root.as_deref(), lc.owner_key_path.as_deref()) else {
            return json_error(
                StatusCode::NOT_FOUND,
                "local catalog not configured",
                "dispatch-web was launched without a data-dir",
            );
        };
        // A catalog is optional: most nodes have none, and the SPA renders this
        // 404 as an empty state rather than an error.
        if !root.join("catalog.toml").is_file() {
            return json_error(
                StatusCode::NOT_FOUND,
                "no catalog",
                &format!("this node has no catalog ({} is absent)", root.join("catalog.toml").display()),
            );
        }
        if !key.is_file() {
            return json_error(
                StatusCode::NOT_FOUND,
                "no catalog owner key",
                &format!("a catalog is present but its owner key {} is not", key.display()),
            );
        }
        match load_catalog_view(root, key) {
            Ok(v) => json_ok(&v),
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "catalog", &reason),
        }
    })
    .await
}

/// The journal, if it exists now. It is created by `designer init`, which
/// designer-run and designer-api run as they start, often after this server.
fn designer_journal(ld: &LocalDesigner) -> Result<&Path, Box<Response>> {
    let Some(journal) = ld.journal_path.as_deref() else {
        return Err(Box::new(json_error(
            StatusCode::NOT_FOUND,
            "local designer not configured",
            "dispatch-web was launched without a data-dir and no --designer-dir override",
        )));
    };
    if !journal.is_file() {
        return Err(Box::new(json_error(
            StatusCode::NOT_FOUND,
            "designer journal not created yet",
            &format!(
                "no journal at {} yet: designer-run creates it when it starts",
                journal.display()
            ),
        )));
    }
    Ok(journal)
}

async fn serve_local_designer(State(ld): State<LocalDesigner>) -> Response {
    blocking("designer", move || {
        let journal = match designer_journal(&ld) {
            Ok(j) => j,
            Err(resp) => return *resp,
        };
        match load_designer_view(journal) {
            Ok(mut v) => {
                attach_baselines(&mut v, journal, ld.topology_path.as_deref().map(|p| p.as_path()));
                if let Some(root) = ld.closures_root.as_deref() {
                    let names: Vec<String> =
                        v.closures.iter().map(|c| c.name.clone()).collect();
                    let footprints = crate::scratch::closure_footprints(root, &names);
                    for c in v.closures.iter_mut() {
                        if let Some(&(pkgs, bytes)) = footprints.get(&c.name) {
                            c.pkgs = pkgs;
                            c.disk_bytes = bytes;
                        }
                    }
                }
                json_ok(&v)
            }
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "designer", &reason),
        }
    })
    .await
}

async fn serve_local_candidates(State(ld): State<LocalDesigner>) -> Response {
    blocking("candidates", move || {
        let journal = match designer_journal(&ld) {
            Ok(j) => j,
            Err(resp) => return *resp,
        };
        match load_designer_candidates(journal) {
            Ok(v) => json_ok(&v),
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "candidates", &reason),
        }
    })
    .await
}

#[derive(Debug, Deserialize)]
struct SonameProvidersQuery {
    /// The closure whose store to read. Required: the map is only
    /// meaningful per closure ("is the provider in *this* batch"), and a
    /// union across every closure on disk would walk gigabytes to answer
    /// a question nobody asked.
    closure: Option<String>,
}

/// `GET /local/designer/soname-providers?closure=<name>` -- soname -> the
/// recipes in that closure whose candidate build ships it.
///
/// Read by the review surface when the soname-abi gate has already
/// refused a candidate, to turn the soname the refusal names into a link
/// to the proposal that would clear it. It reports who provides what and
/// nothing else: the verdict stays designer's, from its own gate chain.
async fn serve_local_soname_providers(
    State(ld): State<LocalDesigner>,
    Query(q): Query<SonameProvidersQuery>,
) -> Response {
    blocking("soname-providers", move || {
        // The parameter is checked before the configuration, unlike the
        // routes above: a malformed request is malformed whatever this server
        // was launched with, and answering `?closure=../../etc` with a 404
        // would tell whoever sent it that the closure merely does not exist.
        let Some(closure) = q.closure.as_deref() else {
            return json_error(
                StatusCode::BAD_REQUEST,
                "closure required",
                "pass ?closure=<name>: the provider map is per closure store",
            );
        };
        if !repo_layout::is_safe_path_component(closure) {
            return json_error(
                StatusCode::BAD_REQUEST,
                "bad closure name",
                "the closure name is joined onto the closures root, so it must be a single safe path component",
            );
        }
        let Some(root) = ld.closures_root.as_deref() else {
            return json_error(
                StatusCode::NOT_FOUND,
                "local designer not configured",
                "dispatch-web was launched without a data-dir, so there is no <data-dir>/designer/closures/ to read candidate manifests from",
            );
        };
        let providers = crate::sonames::cached_closure_soname_providers(root, closure);
        json_ok(&serde_json::json!({ "closure": closure, "providers": providers }))
    })
    .await
}

async fn serve_local_designer_run_index(State(ld): State<LocalDesigner>) -> Response {
    blocking("designer-run-index", move || {
        let journal = match designer_journal(&ld) {
            Ok(j) => j,
            Err(resp) => return *resp,
        };
        match load_designer_run_index(journal) {
            Ok(mut v) => {
                // Best-effort: the build list falls back to the image store
                // for a compose it cannot name a closure for.
                if let Some(db) = ld.orchestrator_db.as_deref() {
                    match crate::designer::load_closure_composes(db) {
                        Ok(c) => v.composes = c,
                        Err(e) => eprintln!("dispatch-web: closure composes: {e}"),
                    }
                }
                json_ok(&v)
            }
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "designer-run-index", &reason),
        }
    })
    .await
}

async fn serve_local_designer_target(
    State(ld): State<LocalDesigner>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    blocking("designer-target", move || {
        let journal = match designer_journal(&ld) {
            Ok(j) => j,
            Err(resp) => return *resp,
        };
        match load_designer_target_detail(journal, ld.topology_path.as_deref().map(|p| p.as_path()), &id) {
            Ok(v) => json_ok(&v),
            Err(reason) if reason.starts_with("target not found:") => {
                json_error(StatusCode::NOT_FOUND, "designer-target", &reason)
            }
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "designer-target", &reason),
        }
    })
    .await
}

/// A closure's directory (its image store, docs/design/image-store.md,
/// "Closure images", sits under it), or the 400/404 that stands in for it. `name` comes off the URL and
/// becomes a path segment, so it is validated before the join.
fn closure_dir(ld: &LocalDesigner, name: &str) -> Result<PathBuf, Box<Response>> {
    let Some(root) = ld.closures_root.as_deref() else {
        return Err(Box::new(json_error(
            StatusCode::NOT_FOUND,
            "closure images not configured",
            "dispatch-web was launched without a designer closures root",
        )));
    };
    if !repo_layout::is_safe_path_component(name) {
        return Err(Box::new(json_error(
            StatusCode::BAD_REQUEST,
            "closure-images",
            "closure must be a single safe path component",
        )));
    }
    Ok(root.join(name))
}

fn closure_images_root(ld: &LocalDesigner, name: &str) -> Result<PathBuf, Box<Response>> {
    Ok(closure_dir(ld, name)?.join("images"))
}

/// GET /local/designer/closures/{name}/images -- the closure's composed
/// images, in the `/local/images` shape. A closure that has composed nothing
/// is the common case, so an absent store is an empty list, not a 404.
async fn serve_local_closure_images(
    State(ld): State<LocalDesigner>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    blocking("closure-images", move || {
        let root = match closure_images_root(&ld, &name) {
            Ok(r) => r,
            Err(resp) => return *resp,
        };
        if !root.is_dir() {
            return json_ok(&crate::images::ImagesView::empty());
        }
        match crate::images::load_view(&root) {
            Ok(v) => json_ok(&v),
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "closure-images", &reason),
        }
    })
    .await
}

/// GET /local/designer/closures/{name}/packages -- every package name the
/// closure's store has published. No store yet is an empty list.
async fn serve_local_closure_packages(
    State(ld): State<LocalDesigner>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    blocking("closure-packages", move || {
        let dir = match closure_dir(&ld, &name) {
            Ok(d) => d,
            Err(resp) => return *resp,
        };
        let names = crate::scratch::closure_package_names(&dir.join("store"));
        json_ok(&serde_json::json!({ "closure": name, "names": names }))
    })
    .await
}

/// GET /local/designer/closures/{name}/images/{composition}/{build}
async fn serve_local_closure_image_build(
    State(ld): State<LocalDesigner>,
    axum::extract::Path((name, composition, build)): axum::extract::Path<(String, String, String)>,
) -> Response {
    blocking("closure-image-build", move || {
        let root = match closure_images_root(&ld, &name) {
            Ok(r) => r,
            Err(resp) => return *resp,
        };
        if ![&composition, &build].iter().all(|c| repo_layout::is_safe_path_component(c)) {
            return json_error(
                StatusCode::BAD_REQUEST,
                "closure-images",
                "composition and build must be single safe path components",
            );
        }
        match crate::images::load_build(&root, &composition, &build) {
            Ok(d) => json_ok(&d),
            Err(reason) => json_error(StatusCode::NOT_FOUND, "closure-images", &reason),
        }
    })
    .await
}

#[derive(Debug, Deserialize)]
struct SearchQuery {
    /// The search text. Tokenized by repo-search's path/soname-aware matcher;
    /// a trailing `*` is a prefix query.
    q: Option<String>,
    /// Narrow to one document kind (file|provides|requires|recipe_name|
    /// recipe_flag|source_url|patch|package). Omitted == all kinds, grouped.
    kind: Option<String>,
    /// Scope to one repo by name. Omitted == all repos.
    repo: Option<String>,
    /// Cap the hit count (clamped server-side). Omitted == default. Only
    /// meaningful with `kind=` (the paged, scoped view).
    limit: Option<usize>,
    /// Rows to skip -- the paging cursor for a `kind=`-scoped view. Omitted ==
    /// first page. Inert for the all-kinds summary.
    offset: Option<usize>,
}

async fn serve_local_search(
    State(ls): State<LocalSearch>,
    Query(q): Query<SearchQuery>,
) -> Response {
    blocking("search", move || {
        let Some(db) = ls.db_path.as_deref() else {
            return json_error(
                StatusCode::NOT_FOUND,
                "local search not configured",
                "dispatch-web was launched without a data-dir",
            );
        };
        if !db.is_file() {
            return json_error(
                StatusCode::NOT_FOUND,
                "search index not built yet",
                &format!("no index at {} yet: the dispatcher builds it once it is running", db.display()),
            );
        }
        let text = q.q.unwrap_or_default();
        let text = text.trim();
        if text.is_empty() {
            return json_error(
                StatusCode::BAD_REQUEST,
                "empty query",
                "provide a non-empty ?q= search term",
            );
        }
        let started = std::time::Instant::now();
        let result =
            load_search_view(db, text, q.kind.as_deref(), q.repo.as_deref(), q.limit, q.offset);
        match result {
            Ok(v) => {
                // Record the served-search timing to <state>/search-timings.log
                // (best-effort, never affects the response).
                crate::search::append_timing(
                    db,
                    text,
                    q.kind.as_deref(),
                    q.repo.as_deref(),
                    v.total,
                    v.index_sources,
                    started.elapsed(),
                );
                json_ok(&v)
            }
            Err(SearchError::EmptyQuery) => json_error(
                StatusCode::BAD_REQUEST,
                "empty query",
                "the query tokenized to nothing; try a different term",
            ),
            Err(SearchError::BadKind(k)) => {
                json_error(StatusCode::BAD_REQUEST, "search", &format!("unknown kind {k:?}"))
            }
            Err(SearchError::Backend(reason)) => {
                json_error(StatusCode::UNPROCESSABLE_ENTITY, "search", &reason)
            }
        }
    })
    .await
}

/// GET /local/images -- the published image store.
async fn serve_local_images(State(li): State<LocalImages>) -> Response {
    blocking("images", move || {
        let Some(root) = li.images_root.as_deref() else {
            return json_error(
                StatusCode::NOT_FOUND,
                "local images not configured",
                "dispatch-web was launched without a data-dir, so there is no \
                 <data-dir>/images to read",
            );
        };
        match crate::images::load_view(root) {
            Ok(v) => json_ok(&v),
            // An absent store is 404 with the path in the reason, not an empty
            // list: on a host that has never composed anything, "no images yet"
            // and "the store is somewhere else" look identical from a page, and
            // only one of them is worth acting on.
            Err(reason) => json_error(
                StatusCode::NOT_FOUND,
                "images",
                &format!("{reason} (has anything been composed on this host?)"),
            ),
        }
    })
    .await
}

/// GET /local/images/{composition}/{build} -- one build's manifest.
async fn serve_local_image_build(
    State(li): State<LocalImages>,
    axum::extract::Path((composition, build)): axum::extract::Path<(String, String)>,
) -> Response {
    blocking("image-build", move || {
        let Some(root) = li.images_root.as_deref() else {
            return json_error(
                StatusCode::NOT_FOUND,
                "local images not configured",
                "dispatch-web was launched without a data-dir, so there is no \
                 <data-dir>/images to read",
            );
        };
        // Validated before any join. Both components come straight off the URL
        // and both become path segments; `..` in either would walk out of the
        // store and hand back an arbitrary file.
        if ![&composition, &build].iter().all(|c| repo_layout::is_safe_path_component(c)) {
            return json_error(
                StatusCode::BAD_REQUEST,
                "images",
                "composition and build must be single safe path components",
            );
        }
        match crate::images::load_build(root, &composition, &build) {
            Ok(d) => json_ok(&d),
            Err(reason) => json_error(StatusCode::NOT_FOUND, "images", &reason),
        }
    })
    .await
}

#[derive(Debug, Deserialize)]
struct PackagesQuery {
    /// Narrow the multi-repo aggregate to this single repo by name
    /// (matches the directory under `<data-dir>/repos/`). Ignored in
    /// the legacy `--stage-repo` override flow, which already pins
    /// to a single repo.
    repo: Option<String>,
    /// Narrow to the one package of this name; the job view reads its
    /// output sizes this way instead of pulling a whole repo.
    #[serde(default)]
    name: Option<String>,
}

async fn serve_local_packages(
    State(lp): State<LocalPackages>,
    Query(q): Query<PackagesQuery>,
) -> Response {
    blocking("packages", move || {
        // Decision order:
        //   1. multi-repo enumeration when repo_root is set
        //      (with optional ?repo= filter),
        //   2. legacy single-repo override (--stage-repo),
        //   3. 404 if neither is wired.
        if let Some(repo_root) = lp.repo_root.as_deref() {
            let metadata_dirs = match enumerate_repo_metadata_dirs(repo_root, q.repo.as_deref()) {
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
                Ok(v) => json_ok(&narrow_packages(v, q.name.as_deref())),
                Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "packages", &reason),
            };
        }
        let Some(metadata_dir) = lp.metadata_dir.as_deref() else {
            return json_error(
                StatusCode::NOT_FOUND,
                "local packages not configured",
                "dispatch-web was launched without a data-dir and no --stage-repo override, or no targets.json at <data-dir>/repos/<name>/metadata/ (has any stage repo been populated?)",
            );
        };
        let repo_name = name_from_metadata_dir(metadata_dir);
        match load_packages_view(&[RepoSpec {
            name: &repo_name,
            metadata_dir,
        }]) {
            Ok(v) => json_ok(&narrow_packages(v, q.name.as_deref())),
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "packages", &reason),
        }
    })
    .await
}

fn narrow_packages(mut v: crate::packages::PackagesView, name: Option<&str>) -> crate::packages::PackagesView {
    if let Some(name) = name {
        v.retain_name(name);
    }
    v
}

/// State for `/local/supply-chain`: the stage repos the `rustlib:` graph
/// is read from, and the designer journal the wave heads come from. The
/// view answers one question across both, so it holds both rather than
/// making the SPA join two endpoints.
#[derive(Clone)]
struct LocalSupplyChain {
    packages: LocalPackages,
    designer: LocalDesigner,
    /// Recipe-registry root, for the drift gate. `None` when
    /// dispatch-web was launched without a data-dir; drift then reports
    /// unavailable and coherence still answers.
    paths: LocalPaths,
}

/// `GET /local/supply-chain` -- the `rustlib:` coherence gate plus wave
/// heads.
///
/// Uses the same repo enumeration as `/local/packages`: identical input
/// (a set of stage-repo metadata dirs), different projection. The
/// single-repo `--stage-repo` override is honored for the same reason it
/// is there. A missing journal degrades to repos-only rather than 404 --
/// coherence is answerable without it.
async fn serve_local_supply_chain(
    State(st): State<LocalSupplyChain>,
    Query(q): Query<PackagesQuery>,
) -> Response {
    let lp = st.packages;
    let journal = st.designer.journal_path.as_deref().cloned();
    let recipes_root = st.paths.layout.as_ref().map(|l| l.recipes());
    let repos: Vec<(String, PathBuf)> = if let Some(repo_root) = lp.repo_root.as_deref() {
        match enumerate_repo_metadata_dirs(repo_root, q.repo.as_deref()) {
            Ok(dirs) => dirs,
            Err(reason) if reason.starts_with("not found:") => {
                return json_error(StatusCode::NOT_FOUND, "supply-chain", &reason);
            }
            Err(reason) => {
                return json_error(StatusCode::UNPROCESSABLE_ENTITY, "supply-chain", &reason);
            }
        }
    } else if let Some(metadata_dir) = lp.metadata_dir.as_deref() {
        vec![(name_from_metadata_dir(metadata_dir), metadata_dir.to_path_buf())]
    } else {
        return json_error(
            StatusCode::NOT_FOUND,
            "local supply chain not configured",
            "dispatch-web was launched without a data-dir and no --stage-repo override, so there is no stage repo to read metadata/resolve-index from",
        );
    };
    // The drift pass reads a recipe bundle per package: seconds, not milliseconds.
    let view = tokio::task::spawn_blocking(move || {
        let specs: Vec<crate::supply_chain::RepoSpec> = repos
            .iter()
            .map(|(name, dir)| crate::supply_chain::RepoSpec {
                name: name.as_str(),
                metadata_dir: dir.as_path(),
            })
            .collect();
        crate::supply_chain::load_view(&specs, journal.as_deref(), recipes_root.as_deref())
    })
    .await;
    match view {
        Ok(v) => json_ok(&v),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "supply-chain", &e.to_string()),
    }
}

/// Map `lp.repo_root` + optional `?repo=` filter to one or more
/// (repo_name, metadata_dir) pairs. Filter to a missing repo gets a
/// `not found:` error so the handler can 404 it.
fn enumerate_repo_metadata_dirs(
    repo_root: &Path,
    filter: Option<&str>,
) -> Result<Vec<(String, PathBuf)>, String> {
    // Names and metadata dirs only -- whether a repo is still declared
    // does not change which one `?repo=` resolves to, and a retired
    // repo's packages stay readable.
    let summary = crate::repos::load_view(repo_root, None)
        .map_err(|e| format!("read repo root {}: {e}", repo_root.display()))?;
    match filter {
        // Explicit `?repo=<name>`: retain by name even when pending, so an
        // operator asking for a freshly-wired-but-unbuilt repo gets the
        // informative "is the stage repo populated?" error from load_view
        // rather than a bare "not found".
        Some(want) => {
            let before = summary.repos.len();
            let out: Vec<(String, PathBuf)> = summary
                .repos
                .into_iter()
                .filter(|r| r.name == want)
                .map(|r| (r.name, PathBuf::from(r.metadata_dir)))
                .collect();
            if out.is_empty() {
                return Err(format!(
                    "not found: no repo '{want}' among {before} enumerated under {}",
                    repo_root.display()
                ));
            }
            Ok(out)
        }
        // Aggregate: keep only repos this view can actually read, i.e. ones
        // with a targets.json. Including any other makes load_view fail hard
        // and sinks the whole multi-repo catalog.
        //
        // Test that condition directly rather than trusting `pending`: a
        // federated mirror is not pending (it holds thousands of verified
        // packages) yet has no targets.json of its own, since base-sync
        // filters what it mirrors and must not borrow upstream's signatures.
        // Reading `pending` as a proxy for "has metadata" 422ed this endpoint
        // the moment mirrors started reporting their real state.
        None => Ok(summary
            .repos
            .into_iter()
            .filter(|r| Path::new(&r.metadata_dir).join("targets.json").is_file())
            .map(|r| (r.name, PathBuf::from(r.metadata_dir)))
            .collect()),
    }
}

/// Resolve which stage repo under `repo_root` the `/contents` view
/// should read. A usable `repo_filter` (matched against the real
/// on-disk repo names, exact then case-insensitive) wins; otherwise --
/// or when the filter names nothing that exists -- pick whichever repo
/// holds `<name>-<version>-<release>`. Matching against enumerated names
/// (never a raw path join) neutralises traversal in `?repo=` and papers
/// over the `base` vs `Base` case drift left by the Seed/Buildroot/Base
/// rename. The same N-V-R is reproducible across repos, so any copy
/// renders identically.
fn resolve_contents_stage_root(
    repo_root: &Path,
    repo_filter: Option<&str>,
    name: &str,
    version: &str,
    release: u32,
) -> Option<PathBuf> {
    let repos = enumerate_repo_metadata_dirs(repo_root, None).ok()?;
    if let Some(want) = repo_filter {
        if let Some((_n, md)) = repos
            .iter()
            .find(|(n, _)| n == want)
            .or_else(|| repos.iter().find(|(n, _)| n.eq_ignore_ascii_case(want)))
        {
            if let Some(p) = md.parent() {
                return Some(p.to_path_buf());
            }
        }
    }
    for (_n, md) in &repos {
        if let Some(sr) = md.parent() {
            if stage_root_holds_nvr(sr, name, version, release) {
                return Some(sr.to_path_buf());
            }
        }
    }
    None
}

/// True when `<stage_root>/pkgs/<name>/<subpkg>/<version>/<release>`
/// exists for at least one subpkg. Cheap presence probe over the repo
/// tree; no pkg-meta parse.
fn stage_root_holds_nvr(stage_root: &Path, name: &str, version: &str, release: u32) -> bool {
    let pkg_dir = stage_root.join("pkgs").join(name);
    let Ok(rd) = std::fs::read_dir(&pkg_dir) else {
        return false;
    };
    let rel = release.to_string();
    for ent in rd.flatten() {
        if ent.path().join(version).join(&rel).is_dir() {
            return true;
        }
    }
    false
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
    blocking("package-contents", move || {
        // Resolve the stage_root that holds `<stage>/pkgs/<name>/...`.
        // Priority: explicit ?scratch=<job_id> > ?repo=<name> (multi-repo
        // aware) > legacy single-repo metadata_dir.parent(). The scratch
        // path is used by the designer target view to see a proposal's
        // outputs before promotion copies them into a stage repo.
        if ![&name, &version].iter().all(|c| repo_layout::is_safe_path_component(c)) {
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
        let stage_root_owned: PathBuf;
        let stage_root: &Path = if let Some(job_id) = q.scratch.as_deref() {
            if !is_safe_job_id(job_id) {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "package-contents",
                    &format!("invalid job_id '{job_id}'"),
                );
            }
            if lp.scratch_root.is_none() && lp.closures_root.is_none() {
                return json_error(
                    StatusCode::NOT_FOUND,
                    "local scratch not configured",
                    "dispatch-web was launched without a data-dir, or no scratch directory at /var/cache/dispatcher/scratch-repos/ (have any designer/scratch builds published yet?)",
                );
            }
            // A closure member's output is keyed by N-V-R in its per-closure
            // store, not under the per-job scratch dir, so resolve against
            // both (validated coordinate already in hand above).
            let Some(root) = lp.scratch_contents_root(job_id, &name, &version, release_n) else {
                return json_error(
                    StatusCode::NOT_FOUND,
                    "local scratch not configured",
                    "no scratch root and no closure store hold this job's outputs",
                );
            };
            stage_root_owned = root;
            stage_root_owned.as_path()
        } else if let Some(repo_root) = lp.repo_root.as_deref() {
            // Multi-repo tree. Resolve `?repo=` against the real on-disk repo
            // names (exact then case-insensitive -- the dispatcher records
            // some stage names in a different case than the repo dir after
            // the Seed/Buildroot/Base rename, e.g. `base` vs `Base`). With no
            // usable `?repo=` (the job-detail view carries none), fall back to
            // whichever repo holds this N-V-R. The legacy stage-dev pin was
            // retired, so metadata_dir no longer resolves here.
            let Some(dir) =
                resolve_contents_stage_root(repo_root, q.repo.as_deref(), &name, &version, release_n)
            else {
                return json_error(
                    StatusCode::NOT_FOUND,
                    "package-contents",
                    &format!(
                        "not found: no stage repo under {} holds {name}-{version}-{release_n}",
                        repo_root.display()
                    ),
                );
            };
            stage_root_owned = dir;
            stage_root_owned.as_path()
        } else if let Some(metadata_dir) = lp.metadata_dir.as_deref() {
            // Legacy single-repo pin.
            let Some(p) = metadata_dir.parent() else {
                return json_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "package-contents",
                    &format!("metadata dir {} has no parent", metadata_dir.display()),
                );
            };
            p
        } else {
            return json_error(
                StatusCode::NOT_FOUND,
                "local packages not configured",
                "dispatch-web was launched without a data-dir and no --stage-repo override, or the requested repo was not found",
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
                pkg_format::contents::build_subpkg_contents_view(
                    stage_root, &name, sub, &version, release_n,
                )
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
    })
    .await
}

/// Validate the *logical* subpkg name (e.g. `lang/en@boldquot`).
/// Subpkg names legitimately contain `/` as the namespace
/// separator, so each `/`-separated SEGMENT routes through the
/// shared [`repo_layout::is_safe_path_component`] predicate, plus
/// a stricter domain charset (letters / digits / `-` / `_` / `.`
/// / `@`, the gettext locale-modifier separator). The `..`
/// substring check is layered on top: it also rejects interior
/// dot-dots like `a..b` that the per-segment predicate would
/// allow. The on-disk path is the [`repo_layout`]-encoded form;
/// the pkg-format renderer re-encodes before touching the
/// filesystem.
fn is_safe_subpkg(s: &str) -> bool {
    !s.is_empty()
        && !s.contains("..")
        && s.split('/').all(|seg| {
            repo_layout::is_safe_path_component(seg)
                && seg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
        })
}

/// Guard for the `?scratch=<job_id>` query param. Routes through
/// the shared traversal predicate, then layers the stricter
/// domain charset on top: job IDs are ULIDs (26 chars, Crockford
/// base32), so a 64-byte cap and ASCII-alphanumeric-only keep
/// room for a future ID scheme while staying tighter than the
/// shared rule.
fn is_safe_job_id(s: &str) -> bool {
    repo_layout::is_safe_path_component(s)
        && s.len() <= 64
        && s.chars().all(|c| c.is_ascii_alphanumeric())
}

#[derive(Debug, Deserialize)]
struct ScratchQuery {
    /// Narrow the view to a single attempt's directory. The designer
    /// target page and the job-detail size join only ever need one
    /// job; without the filter they paid a full walk of every
    /// attempt under the scratch root.
    job: Option<String>,
    /// Closure-member fallback coordinate. A closure build publishes by
    /// N-V-R into a per-closure store, never under the per-job scratch
    /// dir, so when `?job=` finds nothing and all three are supplied
    /// the view is filled from the closure store holding this N-V-R.
    name: Option<String>,
    version: Option<String>,
    release: Option<String>,
}

async fn serve_local_scratch(
    State(ls): State<LocalScratch>,
    Query(q): Query<ScratchQuery>,
) -> Response {
    blocking("scratch", move || {
        let Some(job_id) = q.job.as_deref() else {
            // Whole-tree listing: requires the scratch root (the listing is
            // job-id-keyed, and the closure store carries no job-id, so a
            // closure-only tree has nothing to enumerate here).
            let Some(root) = ls.root.as_deref() else {
                return json_error(
                    StatusCode::NOT_FOUND,
                    "local scratch not configured",
                    "dispatch-web was launched without a data-dir and no --scratch-root override, or no scratch directory at /var/cache/dispatcher/scratch-repos/ (have any designer/scratch builds published yet?)",
                );
            };
            return match load_scratch_view(root) {
                Ok(v) => json_ok(&v),
                Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "scratch", &reason),
            };
        };

        if !is_safe_job_id(job_id) {
            return json_error(
                StatusCode::BAD_REQUEST,
                "scratch",
                &format!("invalid job_id '{job_id}'"),
            );
        }

        // Per-job scratch dir first (a bare scratch dispatch publishes
        // there). Hold the view so an empty one can still render after the
        // closure fallback declines.
        let per_job = match ls.root.as_deref() {
            Some(root) => match load_scratch_view_for_job(root, job_id) {
                Ok(v) => Some(v),
                Err(reason) => {
                    return json_error(StatusCode::UNPROCESSABLE_ENTITY, "scratch", &reason);
                }
            },
            None => None,
        };
        if let Some(v) = per_job.as_ref().filter(|v| v.totals.pkg_metas > 0) {
            return json_ok(v);
        }

        // Closure-member fallback: a closure build's output is N-V-R-keyed
        // in a per-closure store, so fill the view from there when the
        // caller supplies the coordinate.
        if let (Some(closures), Some(name), Some(version), Some(release)) = (
            ls.closures_root.as_deref(),
            q.name.as_deref(),
            q.version.as_deref(),
            q.release.as_deref(),
        ) {
            if !repo_layout::is_safe_path_component(name) || !repo_layout::is_safe_path_component(version) {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "scratch",
                    &format!("invalid package coordinate '{name}'/'{version}'"),
                );
            }
            let Ok(release_n) = release.parse::<u32>() else {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "scratch",
                    &format!("release '{release}' is not a u32"),
                );
            };
            return match load_scratch_view_for_closure_nvr(closures, job_id, name, version, release_n) {
                Ok(v) => json_ok(&v),
                Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "scratch", &reason),
            };
        }

        match per_job {
            Some(v) => json_ok(&v),
            None => json_error(
                StatusCode::NOT_FOUND,
                "local scratch not configured",
                "dispatch-web was launched without a data-dir and no --scratch-root override, or no scratch directory at /var/cache/dispatcher/scratch-repos/ (have any designer/scratch builds published yet?)",
            ),
        }
    })
    .await
}

async fn serve_local_blessed(State(lb): State<LocalBlessed>) -> Response {
    blocking("blessed", move || {
        // Always 200: a tree with nothing blessed yet is an empty list, not a
        // missing endpoint -- the SPA badges nothing and says so.
        json_ok(&load_blessed_view(lb.path.as_deref().map(|p| p.as_path())))
    })
    .await
}

async fn serve_local_stages(State(ls): State<LocalStages>) -> Response {
    blocking("stages", move || {
        // Need at least one root to derive anything. The catalog gives
        // declared stages; the repo root gives built ones plus the
        // attestation. With neither, there is nothing to project.
        if ls.catalog_root.is_none() && ls.repo_root.is_none() {
            return json_error(
                StatusCode::NOT_FOUND,
                "local stages not configured",
                "dispatch-web was launched without a data-dir, so it has neither a catalog nor a repo tree to derive the bootstrap stage chain from",
            );
        }
        let blessed = load_blessed_view(ls.blessed_path.as_deref().map(|p| p.as_path()));
        let declared = crate::topology::Declared::read(ls.topology_path.as_deref().map(|p| p.as_path()));
        let view = load_stages_view(
            ls.catalog_root.as_deref().map(|p| p.as_path()),
            ls.owner_key_path.as_deref().map(|p| p.as_path()),
            ls.repo_root.as_deref().map(|p| p.as_path()),
            &blessed.blessed,
            declared.as_ref(),
        );
        json_ok(&view)
    })
    .await
}

async fn serve_local_sets(State(ls): State<LocalSets>) -> Response {
    blocking("sets", move || {
        let Some(root) = ls.recipes_root.as_deref() else {
            return json_error(
                StatusCode::NOT_FOUND,
                "local sets not configured",
                "dispatch-web was launched without a data-dir, so it has no recipes tree to read package sets from",
            );
        };
        let view = load_sets_view(root.as_path());
        json_ok(&view)
    })
    .await
}

/// GET /local/paths -- where a repo, a trust anchor and a registry belong on
/// this deployment. Compiled-in constants, so no disk read and no existence
/// check: a create form needs the convention, not the inventory.
async fn serve_local_paths(State(lp): State<LocalPaths>) -> Response {
    let Some(layout) = lp.layout.as_deref() else {
        return json_error(
            StatusCode::NOT_FOUND,
            "local paths not configured",
            "dispatch-web was launched without a data-dir, so it has no layout to report",
        );
    };
    json_ok(&load_paths_view(layout))
}

async fn serve_local_federation(State(lf): State<LocalFederation>) -> Response {
    blocking("federation", move || {
        // Pure local read; an instance that consumes no federated base just
        // reports an empty base list (not a 404) so the subtab can render a
        // clean empty state.
        let view = load_federation_view(
            lf.upstream_root.as_deref().map(|p| p.as_path()),
            lf.upstream_cache_root.as_deref().map(|p| p.as_path()),
            lf.topology.as_deref().map(|p| p.as_path()),
        );
        json_ok(&view)
    })
    .await
}

/// GET /local/federated-repos -- the names of every federated (url-bearing)
/// stage repo, so the SPA can color a repo name as a synced remote base
/// (cyan) rather than a local repo (green) wherever it appears. One shared
/// source of truth read from `dispatch.toml`; empty when none are consumed.
async fn serve_local_federated_repos(State(lf): State<LocalFederation>) -> Response {
    blocking("federated-repos", move || {
        let names = crate::federation::federated_repo_names(
            lf.topology.as_deref().map(|p| p.as_path()),
        );
        json_ok(&serde_json::json!({ "names": names }))
    })
    .await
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
async fn serve_local_recipe_nvr(
    State(roots): State<RecipeRoots>,
    Query(q): Query<RecipeNvrQuery>,
) -> Response {
    blocking("recipe-nvr", move || {
        let p = match roots.confine_recipe_toml(Path::new(&q.path)) {
            Ok(p) => p,
            Err(r) => return refusal_response("recipe-nvr", r),
        };
        match load_recipe_nvr(&p) {
            Ok(v) => json_ok(&v),
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "recipe-nvr", &reason),
        }
    })
    .await
}

/// GET /local/recipe-toml?path=<absolute dir> -- read recipe.toml
/// under <path> and return it verbatim as text/plain. The SPA's
/// build-detail inspector calls this so a scratch / designer
/// dispatch (whose recipe lives outside any registry) can still be
/// read in full from the page, the same way the registry recipe
/// detail view shows recipe.toml.
async fn serve_local_recipe_toml(
    State(roots): State<RecipeRoots>,
    Query(q): Query<RecipeNvrQuery>,
) -> Response {
    blocking("recipe-toml", move || {
        let p = match roots.confine_recipe_toml(Path::new(&q.path)) {
            Ok(p) => p,
            Err(r) => return refusal_response("recipe-toml", r),
        };
        match load_recipe_toml(&p) {
            Ok(text) => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"))],
                text,
            )
                .into_response(),
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "recipe-toml", &reason),
        }
    })
    .await
}

/// GET /local/recipe-files?path=<absolute dir> -- read every file
/// under a candidate / recipe directory (recipe.toml, patches/*,
/// upstream-key.asc, ...) and return them as JSON for the designer
/// target page's proposal inspector. The SPA can't read the
/// dispatch host's filesystem itself; a designer proposal's recipe
/// lives under data/designer/candidates/ outside any registry, so
/// this is the only way to review it in full.
async fn serve_local_recipe_files(
    State(roots): State<RecipeRoots>,
    Query(q): Query<RecipeNvrQuery>,
) -> Response {
    let p = match roots.confine(Path::new(&q.path)) {
        Ok(p) => p,
        Err(r) => return refusal_response("recipe-files", r),
    };
    match tokio::task::spawn_blocking(move || load_recipe_bundle(&p)).await {
        Ok(Ok(v)) => json_ok(&v),
        Ok(Err(reason)) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "recipe-files", &reason),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "recipe-files", &e.to_string()),
    }
}

fn refusal_response(kind: &str, r: Refusal) -> Response {
    match r {
        Refusal::Invalid(m) => json_error(StatusCode::UNPROCESSABLE_ENTITY, kind, &m),
        Refusal::Missing(m) => json_error(StatusCode::NOT_FOUND, kind, &m),
        Refusal::Outside(m) => json_error(StatusCode::FORBIDDEN, kind, &m),
    }
}

async fn serve_local_repos(State(lr): State<LocalRepos>) -> Response {
    blocking("repos", move || {
        let Some(repo_root) = lr.repo_root.as_deref() else {
            return json_error(
                StatusCode::NOT_FOUND,
                "local repos not configured",
                "dispatch-web was launched without a data-dir, or <data-dir>/repos/ does not exist (has the dispatcher published any stage repos yet?)",
            );
        };
        let declared = crate::topology::Declared::read(lr.topology_path.as_deref().map(|p| p.as_path()));
        match load_repos_view(repo_root, declared.as_ref()) {
            Ok(v) => json_ok(&v),
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "repos", &reason),
        }
    })
    .await
}

async fn serve_local_repo_detail(
    State(lr): State<LocalRepos>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    blocking("repo-detail", move || {
        let Some(repo_root) = lr.repo_root.as_deref() else {
            return json_error(
                StatusCode::NOT_FOUND,
                "local repos not configured",
                "dispatch-web was launched without a data-dir, or <data-dir>/repos/ does not exist (has the dispatcher published any stage repos yet?)",
            );
        };
        let declared = crate::topology::Declared::read(lr.topology_path.as_deref().map(|p| p.as_path()));
        match load_repo_detail(repo_root, &name, declared.as_ref()) {
            Ok(v) => json_ok(&v),
            Err(reason) if reason.starts_with("not found:") => {
                json_error(StatusCode::NOT_FOUND, "repo-detail", &reason)
            }
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "repo-detail", &reason),
        }
    })
    .await
}

async fn serve_local_runs(State(lr): State<LocalRepos>) -> Response {
    blocking("runs", move || {
        let Some(repo_root) = lr.repo_root.as_deref() else {
            return json_error(
                StatusCode::NOT_FOUND,
                "local repos not configured",
                "dispatch-web was launched without a data-dir, or <data-dir>/repos/ does not exist (has the dispatcher published any stage repos yet?)",
            );
        };
        match load_runs_view(repo_root) {
            Ok(v) => json_ok(&v),
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "runs", &reason),
        }
    })
    .await
}

#[derive(Debug, Deserialize)]
struct TrustQuery {
    repo: Option<String>,
}

async fn serve_local_trust(
    State(lt): State<LocalTrust>,
    Query(q): Query<TrustQuery>,
) -> Response {
    blocking("trust", move || {
        let metadata_dir = match q.repo.as_deref() {
            Some(name) => match lt.resolve_repo(name) {
                Ok(dir) => dir,
                Err(reason) => return json_error(StatusCode::NOT_FOUND, "trust", &reason),
            },
            None => match lt.resolve() {
                Some(dir) => dir,
                None => {
                    let root = lt
                        .repo_root
                        .as_deref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "(no repo root)".into());
                    return json_error(
                        StatusCode::NOT_FOUND,
                        "local trust not configured",
                        &format!(
                            "no stage repo under {root} has published TUF metadata yet, and no --stage-repo override was given (has anything been built and promoted?)"
                        ),
                    );
                }
            },
        };
        match load_trust_view(&metadata_dir) {
            Ok(mut v) => {
                v.repo = lt.repo_name(&metadata_dir);
                json_ok(&v)
            }
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "trust", &reason),
        }
    })
    .await
}

async fn serve_local_trust_keys(State(lt): State<LocalTrust>) -> Response {
    blocking("trust-keys", move || {
        let Some(repo_root) = lt.repo_root.as_deref() else {
            return json_error(
                StatusCode::NOT_FOUND,
                "local trust not configured",
                "dispatch-web was launched without a data-dir, so there are no repos to compare",
            );
        };
        match load_trust_keys(repo_root) {
            Ok(v) => json_ok(&v),
            Err(reason) => json_error(StatusCode::UNPROCESSABLE_ENTITY, "trust-keys", &reason),
        }
    })
    .await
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

async fn serve_index() -> Response {
    static_asset(assets::INDEX_HTML, assets::INDEX_HTML_CONTENT_TYPE)
}

async fn serve_bundle_js() -> Response {
    static_asset(assets::BUNDLE_JS, assets::BUNDLE_JS_CONTENT_TYPE)
}

async fn serve_editor_js() -> Response {
    static_asset(assets::EDITOR_JS, assets::EDITOR_JS_CONTENT_TYPE)
}

async fn serve_recipe_schema() -> Response {
    static_asset(
        assets::RECIPE_SCHEMA_JSON,
        assets::RECIPE_SCHEMA_JSON_CONTENT_TYPE,
    )
}

async fn serve_style_css() -> Response {
    static_asset(assets::STYLE_CSS, assets::STYLE_CSS_CONTENT_TYPE)
}

// The recipe-author reference library: the docs/design/*.md set embedded by
// the reference module, as a JSON index the SPA renders client-side. Served
// unauthenticated like the schema -- it is static, public design text.
async fn serve_reference() -> Response {
    let body = serde_json::to_vec(&crate::reference::index_json())
        .expect("reference index serializes");
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
        ],
        body,
    )
        .into_response()
}

fn static_asset(bytes: &'static [u8], content_type: &'static str) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            // No validators were sent at all, so browsers cached the
            // bundle heuristically and UI fixes appeared (or not) at
            // the whim of the cache. This is a LAN-local operator
            // tool whose assets change on every `make restart`:
            // always revalidate, never serve stale.
            (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
        ],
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
    fn safe_job_id_layers_charset_on_shared_predicate() {
        assert!(is_safe_job_id("01KSZPWW6CYB0K53MC1QRTWEQ2"));
        assert!(!is_safe_job_id(""));
        assert!(!is_safe_job_id("a/b"));
        assert!(!is_safe_job_id(".."));
        // Stricter than the shared predicate: charset + length.
        assert!(!is_safe_job_id("job-id")); // '-' not alphanumeric
        assert!(!is_safe_job_id("a.b")); // '.' not alphanumeric
        assert!(!is_safe_job_id(&"a".repeat(65))); // over the cap
    }

    #[test]
    fn safe_subpkg_accepts_lang_locale_segments() {
        assert!(is_safe_subpkg("bin"));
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
        assert!(!is_safe_subpkg("/bin"));
        assert!(!is_safe_subpkg("main/"));
        assert!(!is_safe_subpkg(".hidden"));
        assert!(!is_safe_subpkg("a\\b"));
        assert!(!is_safe_subpkg("space subpkg"));
        // Layered local check: interior `..` stays rejected even
        // though each segment alone would pass the shared predicate.
        assert!(!is_safe_subpkg("a..b"));
        // Per-segment routing through the shared predicate tightens
        // shapes the old single-string check let through.
        assert!(!is_safe_subpkg("lang/.hidden"));
        assert!(!is_safe_subpkg("lang/."));
        assert!(!is_safe_subpkg("a//b"));
    }

    fn write_empty_repo(root: &Path, name: &str) {
        let meta = root.join(name).join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(
            meta.join("targets.json"),
            r#"{"signed":{"_type":"targets","version":1,"expires":"2099-01-01T00:00:00Z","targets":{}},"signatures":[]}"#,
        )
        .unwrap();
    }

    #[test]
    fn enumerate_repo_metadata_dirs_lists_all_sorted() {
        let d = tempfile::tempdir().unwrap();
        write_empty_repo(d.path(), "bootstrap-stage1");
        write_empty_repo(d.path(), "bootstrap-stage0");
        let all = enumerate_repo_metadata_dirs(d.path(), None).unwrap();
        let names: Vec<&str> = all.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["bootstrap-stage0", "bootstrap-stage1"]);
        assert!(all[0].1.ends_with("bootstrap-stage0/metadata"), "got {:?}", all[0].1);
    }

    #[test]
    fn enumerate_repo_metadata_dirs_skips_pending_in_aggregate() {
        let d = tempfile::tempdir().unwrap();
        write_empty_repo(d.path(), "Base");
        // A freshly-wired repo: metadata/ dir exists, no targets.json yet.
        std::fs::create_dir_all(d.path().join("Common").join("metadata")).unwrap();
        let all = enumerate_repo_metadata_dirs(d.path(), None).unwrap();
        let names: Vec<&str> = all.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["Base"], "pending Common must not sink the aggregate");
    }

    #[test]
    fn enumerate_repo_metadata_dirs_filter_keeps_pending_repo() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("Common").join("metadata")).unwrap();
        // Explicit filter retains the pending repo so load_view can emit
        // the informative "is the stage repo populated?" error downstream.
        let one = enumerate_repo_metadata_dirs(d.path(), Some("Common")).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].0, "Common");
    }

    #[test]
    fn enumerate_repo_metadata_dirs_filters_to_one_repo() {
        let d = tempfile::tempdir().unwrap();
        write_empty_repo(d.path(), "bootstrap-stage0");
        write_empty_repo(d.path(), "bootstrap-stage1");
        let one = enumerate_repo_metadata_dirs(d.path(), Some("bootstrap-stage1")).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].0, "bootstrap-stage1");
    }

    #[test]
    fn enumerate_repo_metadata_dirs_missing_filter_is_not_found() {
        let d = tempfile::tempdir().unwrap();
        write_empty_repo(d.path(), "bootstrap-stage0");
        let err = enumerate_repo_metadata_dirs(d.path(), Some("nope")).unwrap_err();
        assert!(err.contains("not found:"), "got {err}");
    }

    // --- async handler harness: assert HTTP status for the local
    // file-system endpoints, exercising the not-configured / not-found
    // / proceed control flow directly (no live socket). ---

    fn arc(p: &Path) -> Option<Arc<PathBuf>> {
        Some(Arc::new(p.to_path_buf()))
    }

    fn lp_with_root(repo_root: Option<Arc<PathBuf>>) -> LocalPackages {
        LocalPackages {
            metadata_dir: None,
            repo_root,
            scratch_root: None,
            closures_root: None,
        }
    }

    fn contents_query(
        scratch: Option<&str>,
        repo: Option<&str>,
        subpkg: Option<&str>,
    ) -> ContentsQuery {
        ContentsQuery {
            repo: repo.map(String::from),
            subpkg: subpkg.map(String::from),
            scratch: scratch.map(String::from),
        }
    }

    fn path3(a: &str, b: &str, c: &str) -> axum::extract::Path<(String, String, String)> {
        axum::extract::Path((a.into(), b.into(), c.into()))
    }

    #[tokio::test]
    async fn not_found_handler_is_404() {
        assert_eq!(not_found().await.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn local_upstreams_without_data_dir_is_404() {
        let r = serve_local_upstreams(State(LocalUpstreams { data_dir: None, verifier: None, topology_path: None })).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn local_tests_without_data_dir_is_404() {
        let r = serve_local_tests(State(LocalTests::default())).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn local_runs_without_root_is_404() {
        let r = serve_local_runs(State(LocalRepos { repo_root: None, topology_path: None })).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn local_repo_detail_without_root_is_404() {
        let r = serve_local_repo_detail(
            State(LocalRepos { repo_root: None, topology_path: None }),
            axum::extract::Path("x".into()),
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn local_repo_detail_missing_repo_is_404() {
        let d = tempfile::tempdir().unwrap();
        let r = serve_local_repo_detail(
            State(LocalRepos { repo_root: arc(d.path()), topology_path: None }),
            axum::extract::Path("nope".into()),
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn local_repo_detail_malformed_metadata_is_422() {
        let d = tempfile::tempdir().unwrap();
        let meta = d.path().join("bootstrap-stage0").join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("targets.json"), "{ not valid json").unwrap();
        let r = serve_local_repo_detail(
            State(LocalRepos { repo_root: arc(d.path()), topology_path: None }),
            axum::extract::Path("bootstrap-stage0".into()),
        )
        .await;
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn local_packages_missing_filter_is_404() {
        let d = tempfile::tempdir().unwrap();
        write_empty_repo(d.path(), "bootstrap-stage0");
        let r = serve_local_packages(
            State(lp_with_root(arc(d.path()))),
            Query(PackagesQuery { repo: Some("nope".into()), name: None }),
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn local_packages_of_a_missing_root_is_empty() {
        let r = serve_local_packages(
            State(lp_with_root(Some(Arc::new("/no/such/repo/root".into())))),
            Query(PackagesQuery { repo: None, name: None }),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn local_packages_unreadable_root_is_422() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("repos");
        std::fs::write(&file, "").unwrap();
        let r = serve_local_packages(
            State(lp_with_root(arc(&file))),
            Query(PackagesQuery { repo: None, name: None }),
        )
        .await;
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn package_contents_rejects_unsafe_name() {
        let r = serve_local_package_contents(
            State(lp_with_root(None)),
            path3("../etc", "1.0", "1"),
            Query(contents_query(None, None, None)),
        )
        .await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn package_contents_valid_scratch_job_unconfigured_is_404() {
        let r = serve_local_package_contents(
            State(lp_with_root(None)),
            path3("gawk", "5.3", "1"),
            Query(contents_query(Some("01KSZPWW6CYB0K53MC1QRTWEQ2"), None, None)),
        )
        .await;
        // A valid job_id passes the guard; scratch is just not wired.
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn package_contents_with_scratch_root_proceeds() {
        let d = tempfile::tempdir().unwrap();
        let r = serve_local_package_contents(
            State(LocalPackages {
                metadata_dir: None,
                repo_root: None,
                scratch_root: arc(d.path()),
                closures_root: None,
            }),
            path3("gawk", "5.3", "1"),
            Query(contents_query(Some("01KSZPWW6CYB0K53MC1QRTWEQ2"), None, None)),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
    }

    // Write an enumerable repo carrying one N-V-R subpkg dir, so the
    // multi-repo resolver's presence probe and enumeration both see it.
    fn write_repo_with_nvr(
        root: &Path,
        repo: &str,
        name: &str,
        subpkg: &str,
        version: &str,
        release: u32,
    ) {
        write_empty_repo(root, repo);
        let vr = root
            .join(repo)
            .join("pkgs")
            .join(name)
            .join(subpkg)
            .join(version)
            .join(release.to_string());
        std::fs::create_dir_all(&vr).unwrap();
    }

    #[tokio::test]
    async fn package_contents_with_repo_root_proceeds() {
        let d = tempfile::tempdir().unwrap();
        write_empty_repo(d.path(), "bootstrap-stage0");
        let r = serve_local_package_contents(
            State(lp_with_root(arc(d.path()))),
            path3("gawk", "5.3", "1"),
            Query(contents_query(None, Some("bootstrap-stage0"), None)),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn package_contents_valid_subpkg_proceeds() {
        let d = tempfile::tempdir().unwrap();
        write_empty_repo(d.path(), "bootstrap-stage0");
        let r = serve_local_package_contents(
            State(lp_with_root(arc(d.path()))),
            path3("gawk", "5.3", "1"),
            Query(contents_query(None, Some("bootstrap-stage0"), Some("bin"))),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
    }

    // Jobs-view path: no ?repo=, no ?scratch=. The resolver must scan the
    // multi-repo tree and find whichever repo holds the N-V-R.
    #[tokio::test]
    async fn package_contents_no_repo_scans_for_nvr() {
        let d = tempfile::tempdir().unwrap();
        write_repo_with_nvr(d.path(), "Base", "libpsl", "lib", "0.22.0", 2);
        let r = serve_local_package_contents(
            State(lp_with_root(arc(d.path()))),
            path3("libpsl", "0.22.0", "2"),
            Query(contents_query(None, None, Some("lib"))),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
    }

    // No ?repo= and the N-V-R is nowhere in the tree -> 404.
    #[tokio::test]
    async fn package_contents_no_repo_missing_nvr_is_404() {
        let d = tempfile::tempdir().unwrap();
        write_repo_with_nvr(d.path(), "Base", "libpsl", "lib", "0.22.0", 2);
        let r = serve_local_package_contents(
            State(lp_with_root(arc(d.path()))),
            path3("ghost", "9.9", "9"),
            Query(contents_query(None, None, None)),
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    // The dispatcher records `base` but the repo dir is `Base`: the
    // resolver matches case-insensitively rather than 404ing.
    #[tokio::test]
    async fn package_contents_repo_filter_matches_case_insensitively() {
        let d = tempfile::tempdir().unwrap();
        write_repo_with_nvr(d.path(), "Base", "libpsl", "lib", "0.22.0", 2);
        let r = serve_local_package_contents(
            State(lp_with_root(arc(d.path()))),
            path3("libpsl", "0.22.0", "2"),
            Query(contents_query(None, Some("base"), Some("lib"))),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
    }

    #[test]
    fn resolve_stage_root_prefers_exact_over_case_insensitive() {
        let d = tempfile::tempdir().unwrap();
        write_repo_with_nvr(d.path(), "base", "libpsl", "lib", "0.22.0", 2);
        write_repo_with_nvr(d.path(), "Base", "libpsl", "lib", "0.22.0", 2);
        let got = resolve_contents_stage_root(d.path(), Some("base"), "libpsl", "0.22.0", 2)
            .expect("resolves");
        assert!(got.ends_with("base"), "exact match wins, got {got:?}");
    }

    #[test]
    fn stage_root_holds_nvr_detects_presence() {
        let d = tempfile::tempdir().unwrap();
        write_repo_with_nvr(d.path(), "Base", "libpsl", "lib", "0.22.0", 2);
        let sr = d.path().join("Base");
        assert!(stage_root_holds_nvr(&sr, "libpsl", "0.22.0", 2));
        assert!(!stage_root_holds_nvr(&sr, "libpsl", "0.22.0", 3));
        assert!(!stage_root_holds_nvr(&sr, "nope", "0.22.0", 2));
    }

    fn designer_journal_with_empty_targets(dir: &Path) -> PathBuf {
        let p = dir.join("journal.sqlite");
        let conn = rusqlite::Connection::open(&p).unwrap();
        conn.execute_batch(
            "CREATE TABLE targets (id TEXT, name TEXT, state TEXT, topo_rank INTEGER,
                                   upstream TEXT, recipe_path TEXT, attempts_used INTEGER,
                                   blocked_on TEXT, created_at TEXT, updated_at TEXT);",
        )
        .unwrap();
        p
    }

    #[tokio::test]
    async fn designer_target_without_journal_is_404() {
        let r = serve_local_designer_target(
            State(LocalDesigner { journal_path: None, ..Default::default() }),
            axum::extract::Path("t1".into()),
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn designer_target_missing_row_is_404() {
        let d = tempfile::tempdir().unwrap();
        let p = designer_journal_with_empty_targets(d.path());
        let r = serve_local_designer_target(
            State(LocalDesigner { journal_path: arc(&p), ..Default::default() }),
            axum::extract::Path("nonesuch".into()),
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn designer_target_open_error_is_422() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("not-a-db.sqlite");
        std::fs::write(&p, "this is not a sqlite database").unwrap();
        let r = serve_local_designer_target(
            State(LocalDesigner { journal_path: arc(&p), ..Default::default() }),
            axum::extract::Path("anything".into()),
        )
        .await;
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    fn designer_journal_with_one_closure(dir: &Path, closure: &str) -> PathBuf {
        let p = dir.join("journal.sqlite");
        rusqlite::Connection::open(&p)
            .unwrap()
            .execute_batch(&format!(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (16, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT, registry TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0, recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0, blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, recipe_path TEXT);
                 INSERT INTO closures VALUES ('c1', '{closure}', 'active', 't0', 't0', NULL, 'dev');
                 INSERT INTO targets (id, closure_id, name, state, recipe_path) VALUES ('t1', 'c1', 'zlib', 'proposed', '/no/such/cand');"
            ))
            .unwrap();
        p
    }

    fn garbage_journal(dir: &Path) -> PathBuf {
        let p = dir.join("journal.sqlite");
        std::fs::write(&p, "this is not a sqlite database").unwrap();
        p
    }

    #[tokio::test]
    async fn local_designer_overlays_the_closure_footprint() {
        // The footprint cache is keyed by closure name alone: keep it unique.
        let closure = "server-test-footprint";
        let d = tempfile::tempdir().unwrap();
        let journal = designer_journal_with_one_closure(d.path(), closure);
        let closures = d.path().join("closures");
        let meta = closures.join(closure).join("store/pkgs/zlib/lib/1.3/1/x86_64");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("pkg-meta"), "").unwrap();
        let ld = LocalDesigner { journal_path: arc(&journal), closures_root: arc(&closures), ..Default::default() };
        let r = serve_local_designer(State(ld)).await;
        assert_eq!(r.status(), StatusCode::OK);
        let v = body_json(r).await;
        assert_eq!(v["closures"][0]["name"], closure);
        assert_eq!(v["closures"][0]["pkgs"], 1, "closure store footprint not overlaid: {v}");
    }

    #[tokio::test]
    async fn local_designer_and_candidates_on_a_garbage_journal_are_422() {
        let d = tempfile::tempdir().unwrap();
        let ld = LocalDesigner { journal_path: arc(&garbage_journal(d.path())), ..Default::default() };
        assert_eq!(serve_local_designer(State(ld.clone())).await.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(serve_local_candidates(State(ld)).await.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn local_candidates_lists_recipe_path_targets() {
        let d = tempfile::tempdir().unwrap();
        let journal = designer_journal_with_one_closure(d.path(), "edit-zlib");
        let r = serve_local_candidates(State(LocalDesigner { journal_path: arc(&journal), ..Default::default() })).await;
        assert_eq!(r.status(), StatusCode::OK);
        let v = body_json(r).await;
        assert_eq!(v["candidates"][0]["name"], "zlib");
        assert_eq!(v["candidates"][0]["closure"], "edit-zlib");
    }

    #[tokio::test]
    async fn local_designer_without_journal_is_404() {
        let d = tempfile::tempdir().unwrap();
        let none = LocalDesigner::default();
        assert_eq!(serve_local_designer(State(none.clone())).await.status(), StatusCode::NOT_FOUND);
        let absent = LocalDesigner { journal_path: arc(&d.path().join("journal.sqlite")), ..Default::default() };
        assert_eq!(serve_local_candidates(State(absent)).await.status(), StatusCode::NOT_FOUND);
    }

    fn soname_query(closure: Option<&str>) -> Query<SonameProvidersQuery> {
        Query(SonameProvidersQuery { closure: closure.map(String::from) })
    }

    #[tokio::test]
    async fn soname_providers_checks_the_closure_before_the_config() {
        let none = LocalDesigner::default();
        let r = serve_local_soname_providers(State(none.clone()), soname_query(None)).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let r = serve_local_soname_providers(State(none.clone()), soname_query(Some(".."))).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let r = serve_local_soname_providers(State(none), soname_query(Some("c1"))).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn soname_providers_of_a_closure_is_a_map() {
        let d = tempfile::tempdir().unwrap();
        let ld = LocalDesigner { closures_root: arc(d.path()), ..Default::default() };
        let r = serve_local_soname_providers(State(ld), soname_query(Some("server-test-sonames"))).await;
        assert_eq!(r.status(), StatusCode::OK);
        let v = body_json(r).await;
        assert_eq!(v["closure"], "server-test-sonames");
        assert!(v["providers"].is_object(), "{v}");
    }

    #[tokio::test]
    async fn closure_image_routes_refuse_traversal_before_the_join() {
        let d = tempfile::tempdir().unwrap();
        let ld = LocalDesigner { closures_root: arc(d.path()), ..Default::default() };
        for name in ["..", "a/b", "/etc"] {
            let r = serve_local_closure_images(State(ld.clone()), axum::extract::Path(name.into())).await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "closure {name:?}");
            let r = serve_local_closure_image_build(State(ld.clone()), path3(name, "c", "b")).await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "closure {name:?}");
            let r = serve_local_closure_packages(State(ld.clone()), axum::extract::Path(name.into())).await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "closure {name:?}");
        }
        let r = serve_local_closure_packages(State(ld.clone()), axum::extract::Path("x".into())).await;
        assert_eq!(body_json(r).await["names"], serde_json::json!([]), "no store is no names");
        for (c, b) in [("..", "b"), ("c", ".."), ("c", "a/b")] {
            let r = serve_local_closure_image_build(State(ld.clone()), path3("x", c, b)).await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{c:?}/{b:?}");
        }
        let r = serve_local_closure_images(State(ld.clone()), axum::extract::Path("x".into())).await;
        assert_eq!(r.status(), StatusCode::OK, "a closure that composed nothing is an empty list");
        let r = serve_local_closure_image_build(State(ld), path3("x", "c", "b")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        let r = serve_local_closure_images(State(LocalDesigner::default()), axum::extract::Path("x".into())).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "no closures root configured");
    }

    fn search_query(q: &str, kind: Option<&str>) -> Query<SearchQuery> {
        Query(SearchQuery { q: Some(q.into()), kind: kind.map(String::from), repo: None, limit: None, offset: None })
    }

    #[tokio::test]
    async fn local_search_maps_each_outcome_to_its_status() {
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("search.sqlite");
        let ls = || LocalSearch { db_path: arc(&db) };
        let r = serve_local_search(State(LocalSearch { db_path: None }), search_query("zlib", None)).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "not configured");
        let r = serve_local_search(State(ls()), search_query("zlib", None)).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "index not built");

        std::fs::write(&db, "this is not a sqlite database").unwrap();
        let r = serve_local_search(State(ls()), search_query(" ", None)).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "blank query");
        let r = serve_local_search(State(ls()), search_query("zlib", Some("bogus"))).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "unknown kind");
        let r = serve_local_search(State(ls()), search_query("zlib", None)).await;
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY, "unreadable index");

        std::fs::remove_file(&db).unwrap();
        repo_search::open_or_init(&db).unwrap();
        let r = serve_local_search(State(ls()), search_query("zlib", None)).await;
        assert_eq!(r.status(), StatusCode::OK);
        let log = std::fs::read_to_string(crate::search::timing_log_path(&db)).unwrap();
        assert!(log.contains("q=zlib"), "no timing line: {log}");
    }

    async fn body_json(r: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    const CURATE_SEED: &str = "21a0d63be9b11875478252cc443b5bdd9759b214f0df92e160a9b7a7ec6ca933";
    const CURATE_PUB: &str = "7974986891bf636304abb85b1b9a88c080bc470b1233f97d50ddc23a5371364c";

    fn watch_db(root: &Path) -> PathBuf {
        let p = root.join("state/upstream-watcher/upstreams.db");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let conn = rusqlite::Connection::open(&p).unwrap();
        for sql in [
            include_str!("../../upstream-watcher/migrations/0001_initial.sql"),
            include_str!("../../upstream-watcher/migrations/0002_events.sql"),
            include_str!("../../upstream-watcher/migrations/0003_regeneration.sql"),
            include_str!("../../upstream-watcher/migrations/0004_base_release.sql"),
            include_str!("../../upstream-watcher/migrations/0008_last_success.sql"),
        ] {
            conn.execute_batch(sql).unwrap();
        }
        conn.execute(
            "INSERT INTO upstreams (name, state, backend, backend_param, recipe_dir, added_at) \
             VALUES ('zlib', 'watched', 'github', 'madler/zlib', '/r/zlib', 'now')",
            [],
        )
        .unwrap();
        p
    }

    fn curation(root: Option<&Path>, verifier: bool) -> LocalUpstreams {
        LocalUpstreams {
            data_dir: root.map(|r| Arc::new(r.to_path_buf())),
            verifier: verifier.then(|| {
                Arc::new(dispatch_token::verify::PasetoVerifier::from_hex_key(CURATE_PUB).unwrap())
            }),
            topology_path: None,
        }
    }

    fn bearer(role: Role) -> HeaderMap {
        let t = dispatch_token::mint_token(CURATE_SEED, role, "tester", 600).unwrap();
        auth_header(&format!("Bearer {t}"))
    }

    fn auth_header(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, HeaderValue::from_str(v).unwrap());
        h
    }

    fn row_state(db: &Path) -> (String, Option<String>, i64) {
        let conn = rusqlite::Connection::open(db).unwrap();
        conn.query_row(
            "SELECT state, track, regenerate_requested FROM upstreams WHERE name = 'zlib'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    }

    /// Every curation write, so the gate is asserted on each handler.
    async fn each_write(up: &LocalUpstreams, headers: &HeaderMap, name: &str) -> Vec<StatusCode> {
        let n = || axum::extract::Path(name.to_string());
        vec![
            serve_upstream_disable(
                State(up.clone()),
                headers.clone(),
                n(),
                axum::Json(DisableBody { reason: Some("r".into()) }),
            )
            .await
            .status(),
            serve_upstream_assign(
                State(up.clone()),
                headers.clone(),
                n(),
                axum::Json(AssignBody {
                    github: Some("madler/zlib".into()),
                    anitya: None,
                    index: None,
                    distro: None,
                    pattern: None,
                    track: Some("return true".into()),
                }),
            )
            .await
            .status(),
            serve_upstream_track(
                State(up.clone()),
                headers.clone(),
                n(),
                axum::Json(TrackBody { track: Some("return true".into()) }),
            )
            .await
            .status(),
            serve_upstream_regenerate(State(up.clone()), headers.clone(), n()).await.status(),
        ]
    }

    #[tokio::test]
    async fn curation_writes_are_refused_without_a_verifier() {
        let d = tempfile::tempdir().unwrap();
        let db = watch_db(d.path());
        let got = each_write(&curation(Some(d.path()), false), &bearer(Role::Admin), "zlib").await;
        assert_eq!(got, vec![StatusCode::SERVICE_UNAVAILABLE; 4]);
        assert_eq!(row_state(&db), ("watched".into(), None, 0));
    }

    #[tokio::test]
    async fn curation_writes_are_refused_without_a_valid_token() {
        let d = tempfile::tempdir().unwrap();
        let db = watch_db(d.path());
        let up = curation(Some(d.path()), true);
        for h in [HeaderMap::new(), auth_header("   "), auth_header("Bearer v4.public.garbage")] {
            assert_eq!(each_write(&up, &h, "zlib").await, vec![StatusCode::UNAUTHORIZED; 4]);
        }
        let other = "Bearer v4.public.".to_string() + &"A".repeat(120);
        assert_eq!(each_write(&up, &auth_header(&other), "zlib").await, vec![StatusCode::UNAUTHORIZED; 4]);
        assert_eq!(row_state(&db), ("watched".into(), None, 0));
    }

    #[tokio::test]
    async fn curation_writes_are_forbidden_below_curator() {
        let d = tempfile::tempdir().unwrap();
        let db = watch_db(d.path());
        let up = curation(Some(d.path()), true);
        for role in [Role::Viewer, Role::Operator] {
            assert_eq!(each_write(&up, &bearer(role), "zlib").await, vec![StatusCode::FORBIDDEN; 4]);
        }
        assert_eq!(row_state(&db), ("watched".into(), None, 0));
    }

    #[tokio::test]
    async fn a_curator_writes_and_an_unknown_row_is_404() {
        let d = tempfile::tempdir().unwrap();
        let db = watch_db(d.path());
        let up = curation(Some(d.path()), true);
        let h = bearer(Role::Curator);
        assert_eq!(each_write(&up, &h, "ghost").await, vec![StatusCode::NOT_FOUND; 4]);
        assert_eq!(each_write(&up, &h, "zlib").await, vec![StatusCode::NO_CONTENT; 4]);
        let (state, track, regen) = row_state(&db);
        assert_eq!(state, "watched", "assign re-watches after disable");
        assert_eq!(track.as_deref(), Some("return true"));
        assert_eq!(regen, 1);
    }

    fn scoped(registries: &[&str]) -> HeaderMap {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let claims = autobuilder_api::TokenClaims {
            sub: "tester".into(),
            role: Role::Curator,
            scope: autobuilder_api::Scope {
                registries: registries.iter().map(|r| r.to_string()).collect(),
                stage_repos: vec!["*".into()],
            },
            iat: now - 30,
            exp: now + 600,
            aud: autobuilder_api::TOKEN_AUDIENCE.into(),
            name: None,
            email: None,
        };
        auth_header(&format!("Bearer {}", dispatch_token::mint_with_claims(CURATE_SEED, &claims).unwrap()))
    }

    /// A Curator scoped to one registry curates only that registry's rows; a
    /// row whose registry cannot be told needs an unrestricted token.
    #[tokio::test]
    async fn curation_honours_the_tokens_registry_scope() {
        let d = tempfile::tempdir().unwrap();
        let db = watch_db(d.path());
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute(
                "INSERT INTO upstreams (name, state, backend, backend_param, recipe_dir, added_at) \
                 VALUES ('acl', 'watched', 'github', 'x/acl', '/reg/common/recipes/acl', 'now')",
                [],
            )
            .unwrap();
        let up = curation(Some(d.path()), true);
        assert_eq!(each_write(&up, &scoped(&["base"]), "acl").await, vec![StatusCode::FORBIDDEN; 4]);
        assert_eq!(each_write(&up, &scoped(&["common"]), "acl").await, vec![StatusCode::NO_CONTENT; 4]);
        // zlib's recipe_dir (/r/zlib) names no registry.
        assert_eq!(each_write(&up, &scoped(&["common"]), "zlib").await, vec![StatusCode::FORBIDDEN; 4]);
        assert_eq!(each_write(&up, &scoped(&["*"]), "zlib").await, vec![StatusCode::NO_CONTENT; 4]);
    }

    #[tokio::test]
    async fn a_curator_without_a_data_dir_is_404() {
        let up = curation(None, true);
        assert_eq!(each_write(&up, &bearer(Role::Curator), "zlib").await, vec![StatusCode::NOT_FOUND; 4]);
    }

    fn supply(repo_root: Option<Arc<PathBuf>>) -> State<LocalSupplyChain> {
        State(LocalSupplyChain {
            packages: lp_with_root(repo_root),
            designer: LocalDesigner::default(),
            paths: LocalPaths::default(),
        })
    }

    fn repo_query(repo: Option<&str>) -> Query<PackagesQuery> {
        Query(PackagesQuery { repo: repo.map(str::to_string), name: None })
    }

    #[tokio::test]
    async fn supply_chain_without_a_data_dir_is_404() {
        let r = serve_local_supply_chain(supply(None), repo_query(None)).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn supply_chain_for_a_missing_repo_is_404() {
        let d = tempfile::tempdir().unwrap();
        write_repo_with_package(d.path(), "Base");
        let r = serve_local_supply_chain(supply(arc(d.path())), repo_query(Some("Missing"))).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert_eq!(body_json(r).await["error"], "supply-chain");
    }

    #[tokio::test]
    async fn supply_chain_over_an_unreadable_root_is_422() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("not-a-dir");
        std::fs::write(&file, "x").unwrap();
        let r = serve_local_supply_chain(supply(arc(&file)), repo_query(None)).await;
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn supply_chain_over_a_populated_root_is_200() {
        let d = tempfile::tempdir().unwrap();
        write_repo_with_package(d.path(), "Base");
        let r = serve_local_supply_chain(supply(arc(d.path())), repo_query(Some("Base"))).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert!(body_json(r).await.is_object());
    }

    fn recipe_query(path: &str) -> Query<RecipeNvrQuery> {
        Query(RecipeNvrQuery { path: path.to_string() })
    }

    #[tokio::test]
    async fn recipe_routes_answer_bad_paths_with_json_errors() {
        let roots = || State(RecipeRoots::default());
        for (path, want) in [
            ("relative/dir", StatusCode::UNPROCESSABLE_ENTITY),
            ("/etc/../etc", StatusCode::UNPROCESSABLE_ENTITY),
            ("/etc", StatusCode::FORBIDDEN),
        ] {
            let rs = [
                ("recipe-toml", serve_local_recipe_toml(roots(), recipe_query(path)).await),
                ("recipe-nvr", serve_local_recipe_nvr(roots(), recipe_query(path)).await),
                ("recipe-files", serve_local_recipe_files(roots(), recipe_query(path)).await),
            ];
            for (kind, r) in rs {
                assert_eq!(r.status(), want, "{kind} {path}");
                assert_eq!(body_json(r).await["error"], kind);
            }
        }
    }

    #[tokio::test]
    async fn reference_json_serves_the_doc_index() {
        let r = serve_reference().await;
        assert_eq!(r.status(), StatusCode::OK);
        let ct = r.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap().to_string();
        assert!(ct.starts_with("application/json"), "{ct}");
        assert!(body_json(r).await["docs"].is_array());
    }

    #[tokio::test]
    async fn local_trust_404_names_the_configured_repo_root() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("custom-repos");
        let r = serve_local_trust(
            State(LocalTrust { metadata_dir: None, repo_root: Some(Arc::new(root.clone())) }),
            Query(TrustQuery { repo: None }),
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        let v = body_json(r).await;
        let reason = v["reason"].as_str().unwrap();
        assert!(reason.contains(root.to_str().unwrap()), "{reason}");
        assert!(!reason.contains("/var/lib/dispatcher/repo/"), "{reason}");
    }

    #[tokio::test]
    async fn local_trust_serves_the_named_repo_and_404s_an_unknown_one() {
        let d = tempfile::tempdir().unwrap();
        write_repo_with_package(d.path(), "Sandcastle/Base");
        write_repo_with_package(d.path(), "Sandcastle/Common");
        std::fs::write(
            d.path().join("Sandcastle/Common/metadata/1.root.json"),
            r#"{"signed":{"version":1,"roles":{"root":{"threshold":1,"keyids":["cc"]}},"keys":{}},"signatures":[]}"#,
        )
        .unwrap();
        for f in ["snapshot.json", "timestamp.json"] {
            std::fs::write(
                d.path().join("Sandcastle/Common/metadata").join(f),
                r#"{"signed":{"version":1},"signatures":[]}"#,
            )
            .unwrap();
        }
        let lt = LocalTrust { metadata_dir: None, repo_root: arc(d.path()) };
        let r = serve_local_trust(
            State(lt.clone()),
            Query(TrustQuery { repo: Some("Sandcastle/Common".into()) }),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
        let v = body_json(r).await;
        assert_eq!(v["repo"], "Sandcastle/Common");
        assert_eq!(v["root"]["roles"][0]["keyids"][0], "cc");

        let r = serve_local_trust(State(lt.clone()), Query(TrustQuery { repo: Some("Nope".into()) })).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        let r = serve_local_trust_keys(State(lt)).await;
        assert_eq!(r.status(), StatusCode::OK);
        let v = body_json(r).await;
        assert_eq!(v["repos"][0]["name"], "Sandcastle/Base");
        assert!(v["repos"][0]["error"].as_str().unwrap().contains("no <N>.root.json"));
        assert_eq!(v["repos"][1]["root"]["roles"][0]["keyids"][0], "cc");
        assert_eq!(serve_local_trust_keys(State(LocalTrust::default())).await.status(), StatusCode::NOT_FOUND);
    }

    fn write_repo_with_package(root: &Path, name: &str) {
        let meta = root.join(name).join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(
            meta.join("targets.json"),
            r#"{"signed":{"_type":"targets","version":1,"expires":"2099-01-01T00:00:00Z","targets":{"pkgs/hello/bin/1.0.0/1/x86_64/pkg-meta":{"length":1,"hashes":{"sha256":"aa"}}}},"signatures":[]}"#,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn local_packages_with_populated_repo_lists_packages() {
        let d = tempfile::tempdir().unwrap();
        write_repo_with_package(d.path(), "bootstrap-stage0");
        let r = serve_local_packages(
            State(lp_with_root(arc(d.path()))),
            Query(PackagesQuery { repo: None, name: None }),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
        let v = body_json(r).await;
        assert!(
            !v["packages"].as_array().unwrap().is_empty(),
            "non-empty enumeration must surface packages, got {v}"
        );
    }

    #[tokio::test]
    async fn local_packages_name_filter_keeps_one_package() {
        let d = tempfile::tempdir().unwrap();
        write_repo_with_package(d.path(), "bootstrap-stage0");
        for (name, want) in [("hello", 1), ("nope", 0)] {
            let r = serve_local_packages(
                State(lp_with_root(arc(d.path()))),
                Query(PackagesQuery { repo: None, name: Some(name.into()) }),
            )
            .await;
            assert_eq!(r.status(), StatusCode::OK);
            let v = body_json(r).await;
            assert_eq!(v["packages"].as_array().unwrap().len(), want, "{name}: {v}");
            assert_eq!(v["totals"]["packages"], want, "{name}: {v}");
        }
    }

    const SCRATCH_JOB: &str = "01KSZPWW6CYB0K53MC1QRTWEQ2";

    fn scratch_query(
        job: Option<&str>,
        name: Option<&str>,
        version: Option<&str>,
        release: Option<&str>,
    ) -> ScratchQuery {
        ScratchQuery {
            job: job.map(String::from),
            name: name.map(String::from),
            version: version.map(String::from),
            release: release.map(String::from),
        }
    }

    #[tokio::test]
    async fn scratch_closure_fallback_rejects_unsafe_coordinate() {
        let d = tempfile::tempdir().unwrap();
        let r = serve_local_scratch(
            State(LocalScratch { root: None, closures_root: arc(d.path()) }),
            Query(scratch_query(Some(SCRATCH_JOB), Some("../x"), Some("5.3"), Some("1"))),
        )
        .await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn scratch_closure_fallback_accepts_safe_coordinate() {
        let d = tempfile::tempdir().unwrap();
        let r = serve_local_scratch(
            State(LocalScratch { root: None, closures_root: arc(d.path()) }),
            Query(scratch_query(Some(SCRATCH_JOB), Some("gawk"), Some("5.3"), Some("1"))),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn scratch_per_job_with_packages_short_circuits_closure_fallback() {
        let root = tempfile::tempdir().unwrap();
        let clo = tempfile::tempdir().unwrap();
        let pkg = root
            .path()
            .join(SCRATCH_JOB)
            .join("pkgs/gawk/bin/5.3/1/x86_64/pkg-meta");
        std::fs::create_dir_all(pkg.parent().unwrap()).unwrap();
        std::fs::write(&pkg, "x").unwrap();
        // The closure coordinate is unsafe; reaching its validation would
        // 400. A non-empty per-job view must short-circuit to 200 first.
        let r = serve_local_scratch(
            State(LocalScratch { root: arc(root.path()), closures_root: arc(clo.path()) }),
            Query(scratch_query(Some(SCRATCH_JOB), Some("../x"), Some("5.3"), Some("1"))),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn scratch_empty_per_job_falls_through_to_closure_validation() {
        let root = tempfile::tempdir().unwrap();
        let clo = tempfile::tempdir().unwrap();
        // Job dir exists but holds no pkg-meta -> pkg_metas == 0, so the
        // per-job view must NOT short-circuit; the bad coordinate 400s.
        std::fs::create_dir_all(root.path().join(SCRATCH_JOB)).unwrap();
        let r = serve_local_scratch(
            State(LocalScratch { root: arc(root.path()), closures_root: arc(clo.path()) }),
            Query(scratch_query(Some(SCRATCH_JOB), Some("../x"), Some("5.3"), Some("1"))),
        )
        .await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_slow_blocking_read_does_not_hold_the_only_worker() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let slow = tokio::spawn(blocking("slow", move || {
            let _ = rx.recv_timeout(std::time::Duration::from_secs(10));
            StatusCode::NO_CONTENT.into_response()
        }));
        let quick = tokio::spawn(async { StatusCode::OK });
        assert_eq!(quick.await.unwrap(), StatusCode::OK);
        tx.send(()).unwrap();
        assert_eq!(slow.await.unwrap().status(), StatusCode::NO_CONTENT);
    }

    struct Running {
        addr: std::net::SocketAddr,
        stop: tokio::sync::oneshot::Sender<()>,
        task: tokio::task::JoinHandle<Result<(), Error>>,
    }

    async fn start(server: Server) -> Running {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(server.serve_on(listener, async {
            let _ = rx.await;
        }));
        Running { addr, stop, task }
    }

    impl Running {
        async fn shutdown(self) {
            let _ = self.stop.send(());
            self.task.await.unwrap().unwrap();
        }
    }

    async fn http(addr: std::net::SocketAddr, method: &str, path: &str, host: &str) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        let status = text.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        (status, text)
    }

    async fn raw(addr: std::net::SocketAddr, req: &[u8]) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        text.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
    }

    async fn get_local(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
        http(addr, "GET", path, "localhost").await
    }

    fn unwired(tmp: &Path) -> Server {
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            socket_path: tmp.join("absent-api.sock"),
            designer_api_socket: Some(tmp.join("absent-designer.sock")),
            license_api_socket: Some(tmp.join("absent-license.sock")),
            cve_api_socket: Some(tmp.join("absent-cve.sock")),
            malware_api_socket: Some(tmp.join("absent-malware.sock")),
            ..Config::default()
        };
        Server::from_config(config).unwrap()
    }

    #[tokio::test]
    async fn the_built_router_serves_assets_and_proxies_to_absent_sockets() {
        let tmp = tempfile::tempdir().unwrap();
        let app = start(unwired(tmp.path())).await;
        for (path, kind) in [
            ("/", "text/html"),
            ("/bundle.js", "javascript"),
            ("/editor.js", "javascript"),
            ("/style.css", "text/css"),
            ("/recipe-schema.json", "application/json"),
            ("/reference.json", "application/json"),
        ] {
            let (status, text) = get_local(app.addr, path).await;
            assert_eq!(status, 200, "{path}");
            assert!(text.to_ascii_lowercase().contains(kind), "{path}: no {kind}");
        }
        for path in [
            "/api/v1/jobs",
            "/designer/v1/closures",
            "/designer/v1/proposals/p1/diff",
            "/license/v1/x",
            "/cve/v1/x",
            "/malware/v1/x",
        ] {
            assert_eq!(get_local(app.addr, path).await.0, 502, "{path}");
        }
        assert_eq!(get_local(app.addr, "/no/such/route").await.0, 404);
        assert_eq!(http(app.addr, "GET", "/", "evil.example").await.0, 421);
        app.shutdown().await;
    }

    #[tokio::test]
    async fn the_host_guard_passes_no_host_and_stops_a_bad_one_before_the_proxy() {
        let tmp = tempfile::tempdir().unwrap();
        let app = start(unwired(tmp.path())).await;
        assert_eq!(raw(app.addr, b"GET / HTTP/1.0\r\n\r\n").await, 200);
        let bad = b"GET / HTTP/1.1\r\nHost: \xff\xfe\r\nConnection: close\r\n\r\n";
        assert_eq!(raw(app.addr, bad).await, 421);
        assert_eq!(http(app.addr, "POST", "/api/v1/jobs", "evil.example").await.0, 421);
        assert_eq!(http(app.addr, "POST", "/api/v1/jobs", "localhost").await.0, 502);
        app.shutdown().await;
    }

    #[tokio::test]
    async fn every_local_read_is_404_without_a_data_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let app = start(unwired(tmp.path())).await;
        for path in [
            "/local/catalog",
            "/local/designer",
            "/local/candidates",
            "/local/packages",
            "/local/supply-chain",
            "/local/images",
            "/local/repos",
            "/local/runs",
            "/local/scratch",
            "/local/stages",
            "/local/trust",
            "/local/trust/keys",
            "/local/diskfree",
            "/local/upstreams",
            "/local/search?q=x",
            "/local/sets",
            "/local/paths",
            "/local/tests",
        ] {
            let (status, text) = get_local(app.addr, path).await;
            assert_eq!(status, 404, "{path}: {text}");
        }
        for path in ["/local/blessed", "/local/federation", "/local/federated-repos"] {
            assert_eq!(get_local(app.addr, path).await.0, 200, "{path}");
        }
        app.shutdown().await;
    }

    #[test]
    fn a_request_is_slow_from_the_threshold_on() {
        assert!(!is_slow(SLOW_REQUEST_MS - 1));
        assert!(is_slow(SLOW_REQUEST_MS));
        assert!(is_slow(SLOW_REQUEST_MS + 1));
    }

    #[test]
    fn the_viewer_token_is_trimmed_and_must_be_present_and_non_empty() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("viewer.token");
        let missing = read_viewer_token(&p).unwrap_err().to_string();
        assert!(missing.contains("read viewer token"), "{missing}");
        std::fs::write(&p, " \n").unwrap();
        let empty = read_viewer_token(&p).unwrap_err().to_string();
        assert!(empty.contains("is empty"), "{empty}");
        std::fs::write(&p, "  v4.public.tok\n").unwrap();
        assert_eq!(read_viewer_token(&p).unwrap(), "v4.public.tok");
    }

    #[test]
    fn only_a_sandbox_directive_counts_as_sandboxed() {
        let csp = |vals: &[&'static str]| {
            let mut h = HeaderMap::new();
            for v in vals {
                h.append("content-security-policy", HeaderValue::from_static(v));
            }
            sandboxed(&h)
        };
        assert!(!csp(&[]));
        assert!(!csp(&["default-src 'self'"]));
        assert!(!csp(&["sandboxed"]));
        assert!(!csp(&["default-src sandbox"]));
        assert!(csp(&["sandbox"]));
        assert!(csp(&["default-src 'none'; sandbox allow-downloads"]));
        assert!(csp(&["default-src 'self'", "sandbox"]));
    }

    async fn framed_head(csp: Option<&'static str>, path: &str) -> String {
        let app = Router::new()
            .fallback(move || async move {
                match csp {
                    Some(v) => ([("content-security-policy", v)], "x").into_response(),
                    None => "x".into_response(),
                }
            })
            .layer(axum::middleware::from_fn(security_headers));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, app).await });
        let head = get_local(addr, path).await.1.to_ascii_lowercase();
        task.abort();
        head
    }

    #[tokio::test]
    async fn only_a_sandboxed_test_artifact_may_be_framed_by_this_origin() {
        for kind in ["image-tests", "repro-tests", "package-tests"] {
            let head = framed_head(Some("sandbox"), &format!("/api/v1/{kind}/runs/R1/artifacts/report.html")).await;
            assert!(head.contains("x-frame-options: sameorigin"), "{kind}: {head}");
            assert!(!head.contains("script-src"), "{kind}: {head}");
        }
        let head = framed_head(Some("sandbox"), "/api/v1/builds/runs/R1/artifacts/report.html").await;
        assert!(head.contains("x-frame-options: deny"), "{head}");
        let artifact = "/api/v1/package-tests/runs/R1/artifacts/report.html";
        let head = framed_head(None, artifact).await;
        assert!(head.contains("x-frame-options: deny"), "{head}");
        assert!(head.contains("frame-ancestors 'none'"), "{head}");
        let head = framed_head(Some("default-src 'self'"), artifact).await;
        assert!(head.contains("x-frame-options: deny"), "{head}");
        let head = framed_head(Some("sandbox"), "/api/v1/image-tests/runs/R1/report.html").await;
        assert!(head.contains("x-frame-options: deny"), "{head}");
        let head = framed_head(None, "/").await;
        for want in [
            "x-frame-options: deny",
            "x-content-type-options: nosniff",
            "referrer-policy: no-referrer",
            "content-security-policy: default-src 'self'",
        ] {
            assert!(head.contains(want), "{want}: {head}");
        }
    }

    #[tokio::test]
    async fn upstream_events_and_track_check_need_a_data_dir_and_a_watch_db() {
        let none = LocalUpstreams { data_dir: None, verifier: None, topology_path: None };
        let name = || axum::extract::Path("zlib".to_string());
        let r = serve_upstream_events(State(none.clone()), name()).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert_eq!(body_json(r).await["error"], "upstreams not configured");
        let body = || axum::Json(crate::upstreams::TrackCheckBody { track: String::new() });
        let r = serve_upstream_track_check(State(none), name(), body()).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert_eq!(body_json(r).await["error"], "no data-dir");
        let d = tempfile::tempdir().unwrap();
        let empty = LocalUpstreams { data_dir: arc(d.path()), verifier: None, topology_path: None };
        let r = serve_upstream_events(State(empty), name()).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert_eq!(body_json(r).await["error"], "no watch DB");
    }

    #[tokio::test]
    async fn a_catalog_404_says_which_of_catalog_and_key_is_absent() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("catalog");
        std::fs::create_dir_all(&root).unwrap();
        let key = d.path().join("owner.pub");
        let lc = || LocalCatalog { catalog_root: arc(&root), owner_key_path: arc(&key) };
        let r = serve_local_catalog(State(lc())).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert_eq!(body_json(r).await["error"], "no catalog");
        std::fs::write(root.join("catalog.toml"), "").unwrap();
        let r = serve_local_catalog(State(lc())).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert_eq!(body_json(r).await["error"], "no catalog owner key");
    }

    #[tokio::test]
    async fn stages_need_only_one_of_the_catalog_and_the_repo_root() {
        let d = tempfile::tempdir().unwrap();
        let ls = |catalog: bool, repo: bool| LocalStages {
            catalog_root: if catalog { arc(d.path()) } else { None },
            owner_key_path: None,
            repo_root: if repo { arc(d.path()) } else { None },
            blessed_path: None,
            topology_path: None,
        };
        assert_eq!(serve_local_stages(State(ls(true, false))).await.status(), StatusCode::OK);
        assert_eq!(serve_local_stages(State(ls(false, true))).await.status(), StatusCode::OK);
        assert_eq!(serve_local_stages(State(ls(false, false))).await.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn an_unfederated_node_reports_empty_federation_shapes() {
        let lf = || LocalFederation { upstream_root: None, upstream_cache_root: None, topology: None };
        let v = body_json(serve_local_federation(State(lf())).await).await;
        assert_eq!(v["bases"], serde_json::json!([]));
        assert!(v["cache"].is_object(), "{v}");
        let v = body_json(serve_local_federated_repos(State(lf())).await).await;
        assert_eq!(v, serde_json::json!({ "names": [] }));
    }
}
