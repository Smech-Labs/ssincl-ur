//! HTTP+JSON+SSE API: PASETO bearer tokens via [`TokenVerifier`], a role checked
//! per endpoint by [`require_role`], wire types from `autobuilder-api`.
//! Tests drive the router with `tower::ServiceExt::oneshot`, no listener.

use registry_layout::RegistryLayout;
use std::sync::Arc;

use autobuilder_api::{
    ApiError, BuildMode, CompositionDetail, CompositionSummary, ERR_BAD_REQUEST, ERR_CONFLICT,
    ERR_FORBIDDEN, ERR_INTERNAL, ERR_NOT_FOUND, ERR_NOT_IMPLEMENTED, ERR_SOURCE_NOT_CACHED,
    ERR_UNAUTHORIZED, ImageBuildSummary, Job, JobState, JobSubmitRequest,
    RecipeDetail, RecipeFile, RecipeName, RecipeSummary, RegistryName, RegistrySummary, Role, Run,
    RunId, SourceDiffFile, SourceDiffStat, TokenClaims,
    Trigger,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event, Sse},
    },
    routing::{get, post},
};
use std::convert::Infallible;
use tokio_stream::{Stream, StreamExt as _};
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::clock::now_rfc3339;
use crate::auth::{AuthorizationDecision, TokenVerifier};
use crate::config::{ConvergeConfig, RegistryConfig, StageRepoConfig, StageRepoKind};
use crate::executor::RunExecutor;
use crate::scheduler::{DispatchRequest, Scheduler};
use crate::state::{JobFilter, StateStore};

mod image_tests;
mod repro_keep;
mod repro_tests;
mod package_tests;
mod tests_upload;
mod log_replay;

/// Application state shared with every handler. All fields are
/// reference-counted; `AppState` clones are cheap.
#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn StateStore>,
    pub scheduler: Arc<dyn Scheduler>,
    pub verifier: Arc<dyn TokenVerifier>,
    pub executor: Arc<RunExecutor>,
    /// The live registry/repo topology, hot-swappable via the layout
    /// API. Read through [`AppState::topology`]; the convergence planner
    /// and every read handler observe swaps without a restart.
    pub topology: crate::config::SharedTopology,
    /// Layout-mutation control: serializes mutations and persists a swap
    /// to the worker-facing config file. See [`crate::layout`].
    pub layout: Arc<crate::layout::LayoutControl>,
    /// Convergence policy (arch + concurrency cap) shared by the
    /// daemon driver and the `POST /api/v1/converge` one-shot.
    pub converge: ConvergeConfig,
    /// Composition drift-sweep policy plus the image-store roots, shared by
    /// the daemon's sweep and the `/api/v1/compositions` handlers.
    pub compose: crate::config::ComposeConfig,
    /// `<state_dir>/../compositions`. `None` on a build-only host, where
    /// the compositions endpoints answer "not configured".
    pub compositions_root: Option<std::path::PathBuf>,
    /// The drift sweep's latest verdicts, read by the compositions listing.
    pub compose_assessments: Arc<crate::compose_converge::AssessmentCache>,
    /// `<state_dir>/../images`. `None` for the same reason.
    pub images_root: Option<std::path::PathBuf>,
    pub events: Arc<crate::event_bus::EventBus>,
    /// State directory root. The `/jobs/{id}/log` handler reads
    /// `<state_dir>/logs/<job-id>.log` from here -- the same path
    /// the SubprocessWorkerHarness writes to.
    pub state_dir: std::path::PathBuf,
    /// Materializer for the `/source-diff/*` endpoints: unpacks cached
    /// tarball pairs into an LRU-bounded scratch root and diffs them.
    pub source_diff: Arc<crate::source_diff::SourceDiffCache>,
    /// Hex attestation-key seed for `POST /api/v1/round` (dev-mode).
    /// `None` -> a passing round cannot be attested; progress and
    /// divergence outcomes still return. See [`crate::config::Config`].
    pub attestation_key_seed_hex: Option<String>,
    /// repo-search index writer. `None` when the index could not be opened
    /// (logged at startup); a derived cache, so its absence is non-fatal.
    pub search_index: Option<Arc<crate::search_index::SearchIndex>>,
    /// Gated directory holding per-repo signing seeds, when the deployment
    /// uses one. The layout API never writes here -- it only re-reads it on
    /// `POST /api/v1/layout/reload-trust`, and strips seeds back out before
    /// anything it persists. See [`crate::config::Config::trust_key_dir`].
    pub trust_key_dir: Option<std::path::PathBuf>,
    /// The operator config dir holding `buildroot.toml`, re-read per
    /// request like the worker does per job. `None` -> `/buildroot/floor`
    /// answers "not configured".
    pub sysconf_dir: Option<std::path::PathBuf>,
    /// `[trust]` TTLs, for the rolls an API call signs (install-root).
    pub freshness: repo_server::Freshness,
    /// What `GET /api/v1/repro-tests/next` hands test hosts.
    pub repro_tests: crate::config::ReproTestsConfig,
    /// The test library, `next`'s policy, and its in-memory holds.
    pub package_tests: Arc<crate::package_tests::PackageTestsState>,
}

impl AppState {
    /// A read guard over the live [`crate::config::Topology`]. Poison-
    /// tolerant (matching the state-store Mutex convention). Callers must
    /// not hold the guard across an `.await`: clone out (`.registries.clone()`)
    /// or finish the read within a single statement.
    pub(crate) fn topology(&self) -> std::sync::RwLockReadGuard<'_, crate::config::Topology> {
        self.topology.read().unwrap_or_else(|e| e.into_inner())
    }
}

/// Build the API router with all v1 endpoints attached.
pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/jobs", get(list_jobs).post(submit_job))
        .route("/api/v1/check-result", get(get_check_result))
        .route("/api/v1/converge", post(converge))
        .route("/api/v1/converge/status", get(converge_status))
        .route("/api/v1/round", post(round))
        .route("/api/v1/closed-check", get(closed_check))
        .route("/api/v1/slots", get(slots_status))
        .route("/api/v1/jobs/{id}", get(get_job).delete(cancel_job))
        .route("/api/v1/jobs/{id}/events", get(job_events_stream))
        .route("/api/v1/jobs/{id}/log", get(job_log_stream))
        .route("/api/v1/runs", get(list_runs))
        .route("/api/v1/runs/{id}", get(get_run))
        .route("/api/v1/layout", get(get_layout))
        .route("/api/v1/layout/audit", get(layout_audit))
        .route("/api/v1/layout/batch", post(layout_batch))
        .route("/api/v1/layout/reload-trust", post(reload_trust))
        .route("/api/v1/layout/registries", post(create_registry))
        .route(
            "/api/v1/layout/registries/{name}",
            axum::routing::patch(patch_registry).delete(delete_registry),
        )
        .route(
            "/api/v1/layout/registries/{name}/primary",
            post(set_primary),
        )
        .route(
            "/api/v1/layout/scratch-floor",
            post(set_scratch_floor),
        )
        .route("/api/v1/layout/repos", post(create_repo))
        .route(
            "/api/v1/layout/repos/{name}",
            axum::routing::patch(patch_repo).delete(delete_repo),
        )
        .route("/api/v1/layout/repos/{name}/trust-root", post(pin_trust_root))
        .route(
            "/api/v1/layout/repos/{name}/install-root",
            post(install_root).layer(axum::extract::DefaultBodyLimit::max(ROOT_BODY_LIMIT)),
        )
        .route("/api/v1/compositions", get(list_compositions))
        .route("/api/v1/compositions/{name}", get(get_composition))
        .route("/api/v1/compositions/{name}/compose", post(compose_now))
        .route("/api/v1/closure-images/gc", post(closure_images_gc))
        .route("/api/v1/registries", get(list_registries))
        .route(
            "/api/v1/registries/{name}/recipes",
            get(list_registry_recipes),
        )
        .route(
            "/api/v1/registries/{name}/recipes/{recipe}",
            get(get_registry_recipe),
        )
        .route(
            "/api/v1/registries/{name}/refresh",
            axum::routing::post(refresh_registry),
        )
        .route("/api/v1/buildroot/floor", get(get_build_floor))
        .route("/api/v1/audit", get(audit_tail))
        .route("/api/v1/source-diff/stat", get(source_diff_stat))
        .route("/api/v1/source-diff/file", get(source_diff_file))
        .merge(image_tests::routes())
        .merge(repro_tests::routes())
        .merge(repro_keep::routes())
        .merge(tests_upload::routes())
        .merge(package_tests::routes())
        .with_state(state)
}

// -- Error mapping --------------------------------------------------

/// Wire-level error envelope returned for every non-2xx response.
#[derive(Debug)]
pub struct ApiErr {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiErr {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        ApiErr {
            status,
            code,
            message: message.into(),
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, ERR_UNAUTHORIZED, message)
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, ERR_FORBIDDEN, message)
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, ERR_BAD_REQUEST, message)
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        let body = ApiError {
            status: self.status.as_u16(),
            code: self.code.to_string(),
            message: self.message,
            details: None,
        };
        (self.status, Json(body)).into_response()
    }
}

impl From<Error> for ApiErr {
    fn from(e: Error) -> Self {
        match e {
            Error::JobNotFound(_) | Error::RunNotFound(_) => {
                ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, e.to_string())
            }
            Error::RegistryUnknown(_)
            | Error::StageRepoUnknown(_)
            | Error::CompositionUnknown(_) => {
                ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, e.to_string())
            }
            // Present but unusable, so 422 rather than 404 or 400: the name
            // resolved, the descriptor is the problem, and "not found"
            // would send someone hunting for a directory that is right there.
            Error::CompositionInvalid { .. } => ApiErr::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                ERR_BAD_REQUEST,
                e.to_string(),
            ),
            Error::SourceDiffPathMissing { .. } => {
                ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, e.to_string())
            }
            Error::SourceNotCached { .. } => {
                ApiErr::new(StatusCode::NOT_FOUND, ERR_SOURCE_NOT_CACHED, e.to_string())
            }
            Error::SourceDiffPathInvalid { .. } => ApiErr::bad_request(e.to_string()),
            Error::Unauthorized { message } => ApiErr::unauthorized(message),
            Error::Conflict { message } => {
                ApiErr::new(StatusCode::CONFLICT, ERR_CONFLICT, message)
            }
            Error::ConfigInvalid { message } => ApiErr::bad_request(message),
            Error::NotImplemented => ApiErr::new(
                StatusCode::NOT_IMPLEMENTED,
                ERR_NOT_IMPLEMENTED,
                "not implemented",
            ),
            other => ApiErr::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                ERR_INTERNAL,
                other.to_string(),
            ),
        }
    }
}

// -- Auth helper ----------------------------------------------------

/// Verify the bearer token in the request headers and check that its
/// role satisfies the named requirement. Returns the parsed claims on
/// success; an [`ApiErr`] with the right HTTP status on failure.
///
/// Scope checks (target_registry / target_stage_repo) are performed
/// inline in handlers where the targets are known after request
/// parsing.
fn require_role(
    state: &AppState,
    headers: &HeaderMap,
    role: Role,
) -> Result<TokenClaims, ApiErr> {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiErr::unauthorized("missing Authorization header"))?;

    let claims = state
        .verifier
        .verify(bearer)
        .map_err(ApiErr::from)?;

    match state.verifier.authorize(&claims, role, None, None) {
        AuthorizationDecision::Granted => Ok(claims),
        AuthorizationDecision::Denied { reason } => Err(ApiErr::forbidden(reason)),
    }
}

/// Append an [`AuditEntry`] for a successful privileged action.
/// Audit failures (state store hiccup) are logged via eprintln but
/// do NOT fail the request -- the action itself already succeeded
/// at this point; refusing to return a 2xx because the audit insert
/// failed would be worse for the operator than a dropped audit row.
fn audit_action(
    state: &AppState,
    claims: &TokenClaims,
    action: &str,
    target: &str,
) {
    let entry = crate::state::AuditEntry {
        ts: now_rfc3339(),
        subject: claims.sub.clone(),
        action: action.to_string(),
        target: target.to_string(),
        token_claims_hash: token_claims_hash(claims),
    };
    if let Err(e) = state.store.audit_append(&entry) {
        eprintln!(
            "audit append failed (action={action}, target={target}): {e}"
        );
    }
}

/// Stable 16-hex-char fingerprint per minted token. The (sub, iat)
/// pair is unique per mint by construction; the same token shows
/// the same hash across audit entries so operators can correlate
/// "this user did A then B" without revealing the bearer.
fn token_claims_hash(claims: &TokenClaims) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(claims.sub.as_bytes());
    h.update(b":");
    h.update(claims.iat.to_string().as_bytes());
    let full = hex::encode(h.finalize());
    full[..16].to_string()
}


fn require_scope(
    state: &AppState,
    claims: &TokenClaims,
    target_registry: Option<&str>,
    target_stage_repo: Option<&str>,
) -> Result<(), ApiErr> {
    // We re-issue the authorize call against the claims's role; the
    // earlier role check already passed, so this call's role check is
    // a no-op tautology -- the function is the right place for the
    // scope match.
    match state
        .verifier
        .authorize(claims, claims.role, target_registry, target_stage_repo)
    {
        AuthorizationDecision::Granted => Ok(()),
        AuthorizationDecision::Denied { reason } => Err(ApiErr::forbidden(reason)),
    }
}

// -- Handlers -------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct JobFilterQuery {
    run_id: Option<String>,
    state: Option<String>,
    registry: Option<String>,
    limit: Option<usize>,
}

/// Default / ceiling for `?limit=` on GET /jobs. The job table grows
/// without bound (one row per recipe build, forever), and the
/// dashboard fetched it whole -- ~1.9KB per job on the wire, so
/// multi-MB responses once build churn accumulates. Like audit's
/// `?limit=`, but jobs default high enough that today's consumers
/// see no truncation.
const JOBS_DEFAULT_LIMIT: usize = 1000;
const JOBS_MAX_LIMIT: usize = 10_000;

async fn list_jobs(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<JobFilterQuery>,
) -> Result<Json<Vec<Job>>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;

    let state = q
        .state
        .as_deref()
        .map(parse_job_state)
        .transpose()
        .map_err(|e| ApiErr::bad_request(e.to_string()))?;

    let filter = JobFilter {
        run_id: q.run_id.map(RunId::from),
        state,
        registry: q.registry.map(RegistryName::from),
        limit: Some(q.limit.unwrap_or(JOBS_DEFAULT_LIMIT).min(JOBS_MAX_LIMIT)),
    };
    let store = app.store.clone();
    let mut jobs =
        tokio::task::spawn_blocking(move || store.list_jobs(&filter).map_err(ApiErr::from))
            .await
            .map_err(|e| ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, e.to_string()))??;
    for job in jobs.iter_mut() {
        annotate_log_path(&app, job);
    }
    Ok(Json(jobs))
}

#[derive(Debug, Default, Deserialize)]
struct CheckResultQuery {
    recipe: Option<String>,
    version: Option<String>,
    release: Option<u64>,
    registry: Option<String>,
}

#[derive(Debug, Serialize)]
struct CheckResultResponse {
    recipe: String,
    version: String,
    release: u64,
    registry: Option<String>,
    job_id: Option<String>,
    check: Option<autobuilder_api::CheckCounts>,
}

/// GET /api/v1/check-result?recipe=&version=&release=&registry= -- the
/// newest recorded package-check result for one exact N-V-R. Powers the
/// designer review surface's baseline lookup (the repo build a candidate
/// would replace; `registry -> repo` is 1:1). `check: null` (HTTP 200)
/// means no matching job recorded a check -- distinct from a transport
/// or auth error.
async fn get_check_result(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CheckResultQuery>,
) -> Result<Json<CheckResultResponse>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let recipe = q
        .recipe
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiErr::bad_request("recipe is required"))?;
    let version = q
        .version
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiErr::bad_request("version is required"))?;
    let release = q
        .release
        .ok_or_else(|| ApiErr::bad_request("release is required"))?;
    let found = app
        .store
        .latest_check_result(&recipe, &version, release, q.registry.as_deref())
        .map_err(ApiErr::from)?;
    let (job_id, check) = match found {
        Some(row) => (Some(row.job_id), Some(row.check)),
        None => (None, None),
    };
    Ok(Json(CheckResultResponse {
        recipe,
        version,
        release,
        registry: q.registry,
        job_id,
        check,
    }))
}

async fn get_job(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Job>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let job_id = autobuilder_api::JobId::from(id.as_str());
    let mut job = app
        .store
        .get_job(&job_id)
        .map_err(ApiErr::from)?
        .ok_or_else(|| ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, format!("job {id}")))?;
    annotate_log_path(&app, &mut job);
    Ok(Json(job))
}

/// GET /api/v1/runs -- list every run (all stage repos), newest
/// first.
///
/// dispatch-web's builds list joins this onto `/api/v1/jobs` to label
/// each build's target: convergence runs carry the registry +
/// stage_repo; scratch/closure dispatches carry the `_scratch`
/// registry sentinel and a `recipe_path`.
async fn list_runs(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<Run>>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let runs = app.store.list_all_runs().map_err(ApiErr::from)?;
    Ok(Json(runs))
}

/// GET /api/v1/runs/{id} -- return one Run record.
///
/// Scratch builds carry a `recipe_path` pointing at the directory
/// the dispatcher read `recipe.toml` from. dispatch-web uses this
/// to resolve a recipe's name-version-release when it isn't yet
/// in any registry (the registry-recipes API is the SPA's normal
/// NVR fallback, so scratch dispatches would otherwise display
/// as a bare recipe name).
async fn get_run(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Run>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let run_id = RunId::from(id.as_str());
    let run = app
        .store
        .get_run(&run_id)
        .map_err(ApiErr::from)?
        .ok_or_else(|| ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, format!("run {id}")))?;
    Ok(Json(run))
}

/// Fill `job.log_path` with the on-disk path the worker
/// subprocess writes its combined stdout+stderr to. The store
/// layer doesn't know the dispatcher's `state_dir`, so the API
/// handler is the right place for this synthesis.
fn annotate_log_path(app: &AppState, job: &mut Job) {
    let path = crate::worker_subprocess::log_path_for_job(&app.state_dir, &job.id);
    job.log_path = Some(path.to_string_lossy().into_owned());
}

/// DELETE /api/v1/jobs/{id} -- cancel the job's parent run.
///
/// Per OpenAPI, {id} is a JobId. Semantically the operation cancels
/// the dispatched unit (the Run) that contains this job. Returns
/// 204 on success, 404 if the job is unknown, 409 if the run is
/// already finished.
async fn cancel_job(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiErr> {
    let claims = require_role(&app, &headers, Role::Operator)?;
    let job_id = autobuilder_api::JobId::from(id.as_str());
    let job = app
        .store
        .get_job(&job_id)
        .map_err(ApiErr::from)?
        .ok_or_else(|| ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, format!("job {id}")))?;
    app.scheduler
        .cancel_run(&job.run_id)
        .map_err(ApiErr::from)?;
    audit_action(
        &app,
        &claims,
        "cancel",
        &format!("run/{}", job.run_id.as_str()),
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn submit_job(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<JobSubmitRequest>,
) -> Result<(StatusCode, Json<Run>), ApiErr> {
    let claims = require_role(&app, &headers, Role::Operator)?;

    // Two valid shapes: registry dispatch or scratch dispatch.
    // Mixing fields or omitting required ones is a 400.
    let (audit_target, kind) = match (&req.registry, &req.recipe_path) {
        (Some(reg), None) => {
            let recipe = req.recipe.clone().ok_or_else(|| {
                ApiErr::new(
                    StatusCode::BAD_REQUEST,
                    ERR_BAD_REQUEST,
                    "registry dispatch requires `recipe`",
                )
            })?;
            require_scope(&app, &claims, Some(reg.as_str()), req.stage_repo.as_ref().map(|s| s.as_str()))?;
            let target = format!("registry/{}", reg.as_str());
            (
                target,
                crate::scheduler::DispatchKind::Registry {
                    registry: reg.clone(),
                    recipe,
                    stage_repo: req.stage_repo.clone(),
                },
            )
        }
        (None, Some(path)) => {
            let stage_repo = req.stage_repo.as_ref().ok_or_else(|| {
                ApiErr::new(
                    StatusCode::BAD_REQUEST,
                    ERR_BAD_REQUEST,
                    "scratch dispatch requires `stage_repo`",
                )
            })?;
            if req.recipe.is_some() {
                return Err(ApiErr::new(
                    StatusCode::BAD_REQUEST,
                    ERR_BAD_REQUEST,
                    "scratch dispatch must not set `recipe` (the recipe \
                     identity comes from `recipe.toml` at `recipe_path`)",
                ));
            }
            require_scope(&app, &claims, None, Some(stage_repo.as_str()))?;
            let target = format!("scratch/{}", path);
            (
                target,
                crate::scheduler::DispatchKind::Scratch {
                    recipe_path: std::path::PathBuf::from(path),
                    stage_repo: stage_repo.clone(),
                    closure_store: req.closure_store.clone().map(std::path::PathBuf::from),
                },
            )
        }
        (Some(_), Some(_)) => {
            return Err(ApiErr::new(
                StatusCode::BAD_REQUEST,
                ERR_BAD_REQUEST,
                "dispatch request must set exactly one of `registry` or \
                 `recipe_path`, not both",
            ));
        }
        (None, None) => {
            return Err(ApiErr::new(
                StatusCode::BAD_REQUEST,
                ERR_BAD_REQUEST,
                "dispatch request must set either `registry` or `recipe_path`",
            ));
        }
    };

    let dispatch = DispatchRequest {
        kind,
        mode: req.mode,
        trigger: Trigger::Manual {
            operator: claims.sub.clone(),
        },
        attestations: req.attestations.clone(),
    };
    let run_id = app
        .scheduler
        .dispatch_run(dispatch)
        .map_err(ApiErr::from)?;

    audit_action(&app, &claims, "dispatch", &audit_target);

    app.executor.spawn_run(run_id.clone(), "submit");

    let run = app
        .store
        .get_run(&run_id)
        .map_err(ApiErr::from)?
        .ok_or_else(|| {
            ApiErr::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                ERR_INTERNAL,
                "dispatched run vanished",
            )
        })?;
    Ok((StatusCode::ACCEPTED, Json(run)))
}

#[derive(Debug, Default, Deserialize)]
struct ConvergeRequest {
    /// Converge a single registry. Omit to converge every configured
    /// registry in one pass.
    #[serde(default)]
    registry: Option<String>,
}

/// POST /api/v1/converge -- run one convergence pass on demand and
/// return what it dispatched plus the planner's built/buildable/
/// blocked counts. The autonomous daemon driver runs the same pass on
/// a timer; this is the operator/`dispatch-cli converge` entry for a
/// manual kick or to observe the plan. Operator role; scoped to the
/// named registry (or, for converge-all, to every configured registry).
async fn converge(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ConvergeRequest>,
) -> Result<Json<crate::convergence::ConvergeReport>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Operator)?;
    let audit_target = match req.registry.as_deref() {
        Some(reg) => {
            require_scope(&app, &claims, Some(reg), None)?;
            if !app.topology().registries.iter().any(|r| r.name == reg) {
                return Err(ApiErr::new(
                    StatusCode::NOT_FOUND,
                    ERR_NOT_FOUND,
                    format!("registry {reg}"),
                ));
            }
            format!("converge/{reg}")
        }
        None => {
            for r in &app.topology().registries {
                require_scope(&app, &claims, Some(r.name.as_str()), None)?;
            }
            "converge/*".to_string()
        }
    };
    audit_action(&app, &claims, "converge", &audit_target);
    let report = crate::daemon::converge_once(&app, req.registry.as_deref()).await;
    Ok(Json(report))
}

#[derive(Debug, Deserialize)]
struct RoundRequest {
    /// The bootstrap registry whose recipes both legs build.
    registry: String,
    /// Earlier stage's output repo (e.g. `bootstrap-stage1`).
    stage1: String,
    /// Witness stage's output repo (e.g. `bootstrap-stage2`).
    stage2: String,
}

/// POST /api/v1/round -- evaluate one bootstrap rebuild round on
/// demand. Gates stage2 on stage1 being complete and closed, then
/// fixed-point-checks stage1 == stage2 and, on a pass, emits a signed
/// attestation. The building itself is convergence's job; this verifies
/// and attests. Operator role, scoped to the registry. Idempotent:
/// until both legs converge it just reports progress, so an operator
/// can poll it. See `docs/design/bootstrap-rebuild.md`.
async fn round(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RoundRequest>,
) -> Result<Json<crate::round::RoundOutcome>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Operator)?;
    require_scope(&app, &claims, Some(&req.registry), None)?;
    if !app.topology().registries.iter().any(|r| r.name == req.registry) {
        return Err(ApiErr::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            format!("registry {}", req.registry),
        ));
    }
    audit_action(&app, &claims, "round", &format!("round/{}", req.registry));
    let outcome = crate::daemon::round_once(&app, &req.registry, &req.stage1, &req.stage2)
        .await
        .map_err(ApiErr::from)?;
    Ok(Json(outcome))
}

#[derive(Debug, Deserialize)]
struct ClosedCheckQuery {
    /// Recipe registry whose build closure to resolve.
    registry: String,
    /// Stage repo to resolve against (its native outputs). Defaults to
    /// the registry's `default_stage_repo`.
    repo: Option<String>,
}

/// GET /api/v1/closed-check?registry=&repo= -- resolve a registry's
/// build-time closure against one stage repo's native outputs and report
/// whether it is closed (self-hosting) or which capabilities escape.
/// Read-only diagnostic; Viewer role. This is the same keystone the P1
/// pre-flight and P2 round gate sit on, run on demand against any
/// registry/repo pair rather than only a bootstrap leg.
async fn closed_check(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ClosedCheckQuery>,
) -> Result<Json<crate::ClosedReport>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let (local_path, repo, stage_repos) = {
        let topo = app.topology();
        let reg = topo
            .registries
            .iter()
            .find(|r| r.name == q.registry)
            .ok_or_else(|| {
                ApiErr::new(
                    StatusCode::NOT_FOUND,
                    ERR_NOT_FOUND,
                    format!("registry {}", q.registry),
                )
            })?;
        let repo = match q.repo.clone() {
            Some(r) => r,
            None => crate::config::primary_repo_for(&topo.stage_repos, &reg.name)
                .map(|s| s.name.clone())
                .ok_or_else(|| {
                    ApiErr::new(
                        StatusCode::NOT_FOUND,
                        ERR_NOT_FOUND,
                        format!("registry {} has no primary stage repo", q.registry),
                    )
                })?,
        };
        (reg.local_path.clone(), repo, topo.stage_repos.clone())
    };
    let report = tokio::task::spawn_blocking(move || {
        let registry = autobuilder_deps::load(&local_path)?;
        crate::report_round_closed(&registry, &stage_repos, &repo)
    })
    .await
    .map_err(|e| ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, e.to_string()))?
    .map_err(ApiErr::from)?;
    Ok(Json(report))
}

/// GET /api/v1/converge/status -- read-only convergence status for
/// every configured registry: built / buildable / blocked (with the
/// build-deps each blocked recipe waits on). Reuses the convergence
/// planner, so the view matches what the daemon driver does; no
/// dispatch, no side effects. Viewer role. A registry that fails to
/// load is reported with an `error` rather than failing the whole
/// response.
async fn converge_status(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<crate::convergence::ConvergenceStatus>>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let (registries, stage_repos) = {
        let topo = app.topology();
        (topo.registries.clone(), topo.stage_repos.clone())
    };
    let arch = app.converge.arch.clone();
    let store = app.store.clone();
    let backoff = crate::convergence::BackoffCfg {
        retry_base_secs: app.converge.retry_base_secs,
        max_auto_retries: app.converge.max_auto_retries,
    };
    let sysconf = app.sysconf_dir.clone();
    let out = tokio::task::spawn_blocking(move || {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let probe_tools =
            crate::buildroot_config::BuildrootConfig::probe_tools_for_planning(sysconf.as_deref());
        registries
            .iter()
            .flat_map(|reg| {
                let repos = crate::config::repos_realizing_for(&stage_repos, &reg.name);
                if repos.is_empty() {
                    return vec![crate::convergence::ConvergenceStatus {
                        registry: reg.name.clone(),
                        unrealized: true,
                        error: Some(format!(
                            "no stage repo realizes registry '{}'",
                            reg.name
                        )),
                        ..Default::default()
                    }];
                }
                // A keyless realizer cannot publish, and the driver skips it,
                // so report that rather than a partition of work that will
                // never be dispatched.
                if let Some(keyless) =
                    repos.iter().find(|s| s.signing_key_seed_hex.is_none() && s.url.is_none())
                {
                    return vec![crate::convergence::ConvergenceStatus {
                        registry: reg.name.clone(),
                        repo: keyless.name.clone(),
                        unsigned_repo: true,
                        error: Some(format!(
                            "stage repo '{}' has no signing key, so it cannot publish",
                            keyless.name
                        )),
                        ..Default::default()
                    }];
                }
                // Load the registry once; every realizing repo shares it,
                // partitioning against its own outputs. The overlay closure,
                // though, is per repo -- each realizer's own transitive floor
                // chain, matching what the worker resolves against.
                let loaded = autobuilder_deps::load(&reg.local_path);
                repos
                    .iter()
                    .map(|stage| match &loaded {
                        Ok(registry) => {
                            let consumed_roots =
                                crate::config::floor_chain_roots(&stage_repos, &stage.name);
                            let guards = crate::daemon::registry_backoff_guards(
                                &*store,
                                &reg.name,
                                &stage.name,
                            );
                            crate::convergence::convergence_status(
                                &reg.name,
                                &stage.name,
                                registry,
                                &stage.root,
                                &arch,
                                &guards,
                                now,
                                &backoff,
                                &consumed_roots,
                                &probe_tools,
                            )
                        }
                        Err(e) => crate::convergence::ConvergenceStatus {
                            registry: reg.name.clone(),
                            repo: stage.name.clone(),
                            error: Some(e.to_string()),
                            ..Default::default()
                        },
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|e| {
        ApiErr::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_INTERNAL,
            format!("converge status: {e}"),
        )
    })?;
    Ok(Json(out))
}

/// Worker-slot saturation snapshot. `capacity` is the daemon's
/// `max_parallel_builds` (the build gate's permit count); `running`
/// and `pending` count jobs across every run in those states. The
/// header gauge in dispatch-web draws one circle per slot from this.
#[derive(Debug, Serialize)]
struct SlotsStatus {
    capacity: usize,
    running: usize,
    pending: usize,
}

/// GET /api/v1/slots -- read-only worker-slot saturation. Viewer role.
async fn slots_status(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SlotsStatus>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let count = |state| {
        app.store
            .list_jobs(&JobFilter {
                run_id: None,
                state: Some(state),
                ..JobFilter::default()
            })
            .map(|jobs| jobs.len())
    };
    let running = count(JobState::Running).map_err(ApiErr::from)?;
    let pending = count(JobState::Pending).map_err(ApiErr::from)?;
    Ok(Json(SlotsStatus {
        capacity: app.executor.capacity(),
        running,
        pending,
    }))
}

#[derive(Debug, Default, Deserialize)]
struct EventsQuery {
    after: Option<i64>,
    limit: Option<usize>,
}

/// SSE stream of a job's events: replay of the persisted events past
/// `?after` (or a reconnect's `Last-Event-ID`), then live-tail any events that arrive after.
///
/// `limit` is the replay page size, not a cap: a full page is followed
/// by the next one until a short page, so a replay never stops short
/// of what the live filter (cursor > last replayed) would skip. A page
/// read that fails closes the stream; the client resumes with `?after`.
///
/// Subscribe-before-replay order is load-bearing: the subscriber
/// captures any in-flight publish while we read the snapshot, so no
/// event is dropped. The replay's last cursor de-duplicates messages
/// that appear in both.
///
/// Lagged broadcast subscribers (slow consumers, capacity overflow)
/// have their `Lagged` results silently filtered; clients reconnect
/// with `?after=<last-cursor>` to recover via the replay path.
async fn job_events_stream(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<EventsQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let job_id = autobuilder_api::JobId::from(id.as_str());

    let exists = app.store.get_job(&job_id).map_err(ApiErr::from)?.is_some();
    if !exists {
        return Err(ApiErr::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            format!("job {id}"),
        ));
    }

    let mut receiver = app.events.subscribe();

    let after = q.after.or_else(|| last_event_id(&headers));
    let limit = q.limit.unwrap_or(1000).clamp(1, 10_000);
    let first = app
        .store
        .list_events(&job_id, after, limit)
        .map_err(ApiErr::from)?;

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(64);
    let store = app.store.clone();
    let mut replay_max = after.unwrap_or(0);
    tokio::spawn(async move {
        let mut page = first;
        loop {
            let full = page.len() == limit;
            for (cursor, event) in page {
                replay_max = cursor;
                if tx.send(Ok(make_sse_event(cursor, &event))).await.is_err() {
                    return;
                }
            }
            if !full {
                break;
            }
            let (store, job_id) = (store.clone(), job_id.clone());
            page = match tokio::task::spawn_blocking(move || {
                store.list_events(&job_id, Some(replay_max), limit).ok()
            })
            .await
            {
                Ok(Some(p)) => p,
                _ => return,
            };
        }
        loop {
            let msg = tokio::select! {
                _ = tx.closed() => return,
                m = receiver.recv() => m,
            };
            match msg {
                Ok(m) if m.job_id == job_id && m.cursor > replay_max => {
                    if tx.send(Ok(make_sse_event(m.cursor, &m.event))).await.is_err() {
                        return;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                _ => {}
            }
        }
    });
    Ok(Sse::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
}

/// The cursor a reconnecting `EventSource` sends back. An explicit
/// `?after` wins; without either the stream starts from the top.
fn last_event_id<T: std::str::FromStr>(headers: &HeaderMap) -> Option<T> {
    headers.get("last-event-id")?.to_str().ok()?.trim().parse().ok()
}

fn make_sse_event(cursor: i64, event: &autobuilder_api::JobEvent) -> Event {
    let json = serde_json::to_string(event).unwrap_or_else(|_| String::from("{}"));
    Event::default().id(cursor.to_string()).data(json)
}

#[derive(Debug, Default, Deserialize)]
struct LogQuery {
    /// Resume cursor: a byte offset from a prior stream's last event
    /// id. Lines whose start offset is <= `after` are skipped.
    after: Option<u64>,
    limit: Option<usize>,
    /// Whether to live-tail after the replay snapshot. Default
    /// `false` -- the stream closes when the replay is exhausted,
    /// so callers asking "what is in the file now" don't end up
    /// holding a long-lived connection. UIs that want live tail
    /// pass `?live=true`; the connection then stays open and the
    /// file is polled every 200ms for new bytes.
    #[serde(default)]
    live: bool,
}

/// SSE stream of a job's captured stdout+stderr log file: a bounded
/// replay snapshot at connect time, then (with `?live=true`) a live
/// tail via a 200ms file-growth poll.
///
/// Each emitted SSE event has `id` = byte offset of the line start
/// (resume with `?after=<id>`) and `data` = the line, UTF-8-lossy,
/// trailing `\n` stripped. A reconnect's `Last-Event-ID` stands in
/// for a missing `?after`, so the browser's retry resumes forward.
///
/// Replay reads at most `REPLAY_MAX_BYTES` of the file. Without
/// `?after` it is the last `limit` lines, led by a `meta` event
/// `{"skipped_bytes":N}` when earlier output was left out. With
/// `?after` it is at most `limit` lines past the cursor, in order. The
/// live tail starts at the byte just past the last line replayed, so a
/// truncated forward replay continues without a gap. A trailing partial
/// line is replayed only by a non-live stream; a live stream holds it
/// back and emits it once, complete. A line longer than
/// `REPLAY_MAX_BYTES` is cut into pieces of that size, each its own
/// event, so a cursor always moves forward.
async fn job_log_stream(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<LogQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let job_id = autobuilder_api::JobId::from(id.as_str());

    let exists = app.store.get_job(&job_id).map_err(ApiErr::from)?.is_some();
    if !exists {
        return Err(ApiErr::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            format!("job {id}"),
        ));
    }

    let path = crate::worker_subprocess::log_path_for_job(&app.state_dir, &job_id);
    let limit = q.limit.unwrap_or(10_000).clamp(1, 100_000);
    let (after, live) = (q.after.or_else(|| last_event_id(&headers)), q.live);
    let read_path = path.clone();
    let replay = tokio::task::spawn_blocking(move || {
        let mut f = match std::fs::File::open(&read_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(log_replay::Replay {
                    resume: after.unwrap_or(0),
                    ..Default::default()
                });
            }
            Err(e) => return Err(e),
        };
        let len = f.metadata()?.len();
        log_replay::replay(&mut f, len, after, limit, !live, log_replay::REPLAY_MAX_BYTES)
    })
    .await
    .map_err(|e| ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, e.to_string()))?
    .map_err(|e| {
        ApiErr::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_INTERNAL,
            format!("read log {}: {e}", path.display()),
        )
    })?;

    let mut events = Vec::with_capacity(replay.lines.len() + 1);
    // A named event never reaches the default `onmessage` log sink, so
    // it can't be mistaken for log output.
    if after.is_none() && replay.skipped_bytes > 0 {
        events.push(
            Event::default()
                .event("meta")
                .data(format!("{{\"skipped_bytes\":{}}}", replay.skipped_bytes)),
        );
    }
    for (offset, text) in replay.lines {
        events.push(Event::default().id(offset.to_string()).data(text));
    }
    let replay_stream = tokio_stream::iter(events.into_iter().map(Ok::<_, Infallible>));

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(64);
    if live {
        let resume = replay.resume;
        tokio::spawn(async move {
            live_tail_task(path, resume, after, tx, log_replay::REPLAY_MAX_BYTES).await;
        });
    }
    // When not live, tx is dropped here and the stream ends after the
    // replay; the chain is identical in both shapes so the type unifies.
    let live_stream = tokio_stream::wrappers::ReceiverStream::new(rx);
    Ok(Sse::new(replay_stream.chain(live_stream)))
}

const LIVE_TAIL_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(200);
const LIVE_TAIL_READ_MAX: u64 = 1 << 20;

/// Background task: poll a log file for new bytes and send a
/// complete-line SSE event per `\n`-terminated line at or after
/// `offset`, dropping lines that start at or before `after`. Partial
/// bytes stay buffered until their newline arrives or they reach `cap`. Reads at most
/// `LIVE_TAIL_READ_MAX` per step and catches up without waiting for the
/// next tick. Exits as soon as the receiver is dropped.
async fn live_tail_task(
    path: std::path::PathBuf,
    mut offset: u64,
    after: Option<u64>,
    tx: tokio::sync::mpsc::Sender<Result<Event, Infallible>>,
    cap: usize,
) {
    let mut buf: Vec<u8> = Vec::new();
    let mut interval = tokio::time::interval(LIVE_TAIL_POLL_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut behind = false;
    loop {
        if behind {
            if tx.is_closed() {
                return;
            }
            tokio::task::yield_now().await;
        } else {
            tokio::select! {
                _ = tx.closed() => return,
                _ = interval.tick() => {}
            }
        }
        let absorbed = offset.saturating_add(buf.len() as u64);
        let new = read_log_from(&path, absorbed, LIVE_TAIL_READ_MAX).await.unwrap_or_default();
        behind = new.len() as u64 == LIVE_TAIL_READ_MAX;
        if new.is_empty() {
            continue;
        }
        buf.extend_from_slice(&new);

        let (emitted, consumed) = next_complete_lines(&buf, offset, cap);
        for (cursor, text) in emitted {
            if after.is_some_and(|a| cursor <= a) {
                continue;
            }
            let ev = Event::default().id(cursor.to_string()).data(text);
            if tx.send(Ok(ev)).await.is_err() {
                return;
            }
        }
        buf.drain(..consumed);
        offset += consumed as u64;
    }
}

/// At most `max` bytes of `path` past `from`; empty when the file has
/// not grown.
async fn read_log_from(path: &std::path::Path, from: u64, max: u64) -> std::io::Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
    let mut f = tokio::fs::File::open(path).await?;
    if f.metadata().await?.len() <= from {
        return Ok(Vec::new());
    }
    f.seek(std::io::SeekFrom::Start(from)).await?;
    let mut out = Vec::new();
    f.take(max).read_to_end(&mut out).await?;
    Ok(out)
}

/// Walk `buf` (bytes starting at `start_offset` in the log file),
/// yielding `(cursor, text)` for each newline-terminated line, and
/// cutting a line that reaches `cap` bytes without a newline into a
/// `cap`-sized piece (the cut `log_replay` makes), so the carried
/// partial never grows past `cap`. Returns the emitted pairs and the
/// number of buffer bytes consumed; the rest stays for the next call.
fn next_complete_lines(buf: &[u8], start_offset: u64, cap: usize) -> (Vec<(u64, String)>, usize) {
    let mut out = Vec::new();
    let mut line_start = 0;
    for i in 0..buf.len() {
        let newline = buf[i] == b'\n';
        if newline || i + 1 - line_start >= cap {
            let line_bytes = &buf[line_start..if newline { i } else { i + 1 }];
            let text = String::from_utf8_lossy(line_bytes).into_owned();
            out.push((start_offset + line_start as u64, text));
            line_start = i + 1;
        }
    }
    let consumed = line_start;
    (out, consumed)
}

// -- source-diff ----------------------------------------------------

#[derive(Debug, Deserialize)]
struct SourceDiffStatQuery {
    old: String,
    new: String,
}

#[derive(Debug, Deserialize)]
struct SourceDiffFileQuery {
    old: String,
    new: String,
    path: String,
}

/// 64 lowercase-hex chars -- the shape `[[source]].sha256` parsing
/// already enforces upstream. A malformed sha is a client error, not
/// an internal one.
fn validate_source_sha(label: &str, sha: &str) -> Result<(), ApiErr> {
    let ok = sha.len() == 64
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if ok {
        Ok(())
    } else {
        Err(ApiErr::bad_request(format!(
            "{label} must be a 64-char lowercase-hex sha256"
        )))
    }
}

/// Every stage repo root; a tarball the cache lost is read from its
/// `sources/` store.
fn source_store_roots(app: &AppState) -> Vec<std::path::PathBuf> {
    app.topology().stage_repos.iter().map(|r| r.root.clone()).collect()
}

/// Cheap diffstat between two cached source tarballs. Always-rendered
/// review surface; never the full per-file diffs.
async fn source_diff_stat(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SourceDiffStatQuery>,
) -> Result<Json<SourceDiffStat>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    validate_source_sha("old", &q.old)?;
    validate_source_sha("new", &q.new)?;

    let cache = app.source_diff.clone();
    let roots = source_store_roots(&app);
    let stat = tokio::task::spawn_blocking(move || cache.stat(&q.old, &q.new, &roots))
        .await
        .map_err(|e| ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, e.to_string()))?
        .map_err(ApiErr::from)?;
    Ok(Json(stat))
}

/// On-demand unified diff for exactly one path between two cached
/// source tarballs.
async fn source_diff_file(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SourceDiffFileQuery>,
) -> Result<Json<SourceDiffFile>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    validate_source_sha("old", &q.old)?;
    validate_source_sha("new", &q.new)?;

    let cache = app.source_diff.clone();
    let roots = source_store_roots(&app);
    let file = tokio::task::spawn_blocking(move || cache.file(&q.old, &q.new, &q.path, &roots))
        .await
        .map_err(|e| ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, e.to_string()))?
        .map_err(ApiErr::from)?;
    Ok(Json(file))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closure_images_gc_keeps_n_or_removes_whole_compositions() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("closures/gnome/store");
        let images = tmp.path().join("closures/gnome/images");
        for (comp, ids) in [("live-usb", ["j-1", "j-2"]), ("generic-iso", ["j-3", "j-4"])] {
            for id in ids {
                let b = images.join(comp).join("builds").join(id);
                std::fs::create_dir_all(&b).unwrap();
                let m = serde_json::json!({
                    "schema": 1, "composition": comp, "type": "disk", "build_id": id,
                    "run_id": "r", "started_at": "t", "finished_at": format!("2026-10-16T0{}:00:00Z", &id[2..]),
                    "composition_sha256": "x", "artifact": "a", "files": [], "total_bytes": 0,
                    "repos": [], "closure": [],
                });
                std::fs::write(b.join("image.json"), m.to_string()).unwrap();
            }
        }
        let req = |composition: Option<&str>, build_id: Option<&str>| autobuilder_api::ClosureImagesGcRequest {
            closure_store: store.display().to_string(),
            composition: composition.map(str::to_string),
            build_id: build_id.map(str::to_string),
            keep: None,
        };
        let ids = |v: Vec<autobuilder_api::RemovedImage>| {
            v.into_iter().map(|r| format!("{}/{}", r.composition, r.build_id)).collect::<Vec<_>>()
        };

        let one = closure_images_remove(&req(Some("live-usb"), Some("j-1")), &store, 5).unwrap();
        assert_eq!(ids(one), ["live-usb/j-1"]);
        let kept = closure_images_remove(&req(None, None), &store, 1).unwrap();
        assert_eq!(ids(kept), ["generic-iso/j-3"]);
        let all = closure_images_remove(&req(None, None), &store, 0).unwrap();
        assert_eq!(ids(all), ["generic-iso/j-4", "live-usb/j-2"]);
        assert!(std::fs::read_dir(&images).unwrap().next().is_none());
    }

    #[test]
    fn a_compose_body_is_empty_or_a_whole_closure_overlay() {
        assert_eq!(closure_overlay(b"").unwrap(), None);
        assert_eq!(closure_overlay(b" {} ").unwrap(), None);
        let full = br#"{"closure":"gnome","closure_store":"/d/closures/gnome/store","stage_repo":"Common"}"#;
        let o = closure_overlay(full).unwrap().unwrap();
        assert_eq!(o.closure, "gnome");
        assert_eq!(o.store, std::path::PathBuf::from("/d/closures/gnome/store"));
        assert_eq!(o.stage_repo.as_str(), "Common");
        assert_eq!(o.patch, None);
        let patched = br#"{"closure":"gnome","closure_store":"/s/store","stage_repo":"C","patch":"[packages.append]"}"#;
        assert_eq!(closure_overlay(patched).unwrap().unwrap().patch.as_deref(), Some("[packages.append]"));
        for half in [
            &br#"{"closure":"gnome"}"#[..],
            br#"{"closure_store":"/s","stage_repo":"C"}"#,
            br#"{"patch":"[packages.append]"}"#,
            b"[1]",
        ] {
            assert!(closure_overlay(half).is_err(), "{}", String::from_utf8_lossy(half));
        }
    }

    #[tokio::test]
    async fn live_tail_streams_appended_lines_from_the_offset() {
        use std::io::Write as _;
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("j.log");
        std::fs::write(&path, b"old\n").unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let task = tokio::spawn(live_tail_task(path.clone(), 4, None, tx, log_replay::REPLAY_MAX_BYTES));
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"new").unwrap();
        tokio::time::sleep(LIVE_TAIL_POLL_INTERVAL * 2).await;
        f.write_all(b" line\nnext\n").unwrap();
        let wait = std::time::Duration::from_secs(5);
        for _ in 0..2 {
            let _ = tokio::time::timeout(wait, rx.recv()).await.unwrap().unwrap().unwrap();
        }
        drop(rx);
        tokio::time::timeout(wait, task).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn live_tail_cuts_an_unterminated_write_at_the_cap() {
        use std::io::Write as _;
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("j.log");
        std::fs::write(&path, b"").unwrap();
        let cap = LIVE_TAIL_READ_MAX as usize;
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let task = tokio::spawn(live_tail_task(path.clone(), 0, None, tx, cap));
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(&vec![b'z'; 3 * cap]).unwrap();
        f.write_all(b"\nshort\n").unwrap();
        let wait = std::time::Duration::from_secs(10);
        let mut got = Vec::new();
        while got.last().is_none_or(|t: &String| !t.contains("short")) {
            let ev = tokio::time::timeout(wait, rx.recv()).await.unwrap().unwrap().unwrap();
            got.push(format!("{ev:?}"));
        }
        assert_eq!(got.len(), 5, "three pieces, the empty rest, then short");
        for (i, ev) in got[..4].iter().enumerate() {
            assert!(ev.contains(&format!("id: {}\\n", i * cap)), "{}", &ev[..60]);
            assert!(ev.len() < cap + 200);
        }
        drop(rx);
        tokio::time::timeout(wait, task).await.unwrap().unwrap();
    }

    #[test]
    fn next_complete_lines_never_carries_more_than_the_cap() {
        let mut buf = b"ok\n".to_vec();
        buf.extend(std::iter::repeat_n(b'q', 25));
        let (events, consumed) = next_complete_lines(&buf, 7, 10);
        assert_eq!(events.iter().map(|(o, _)| *o).collect::<Vec<_>>(), [7, 10, 20]);
        assert_eq!(events[1].1, "q".repeat(10));
        assert_eq!(buf.len() - consumed, 5);
        let (events, consumed) = next_complete_lines(b"0123456789\n", 0, 10);
        assert_eq!(events, [(0, "0123456789".into()), (10, String::new())]);
        assert_eq!(consumed, 11);
    }

    #[tokio::test]
    async fn live_tail_exits_when_the_client_leaves_an_idle_log() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("j.log");
        std::fs::write(&path, b"done\n").unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let task = tokio::spawn(live_tail_task(path, 5, None, tx, log_replay::REPLAY_MAX_BYTES));
        tokio::time::sleep(LIVE_TAIL_POLL_INTERVAL).await;
        drop(rx);
        tokio::time::timeout(std::time::Duration::from_secs(5), task).await.unwrap().unwrap();
    }

    #[test]
    fn read_log_from_returns_only_the_tail() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("j.log");
        std::fs::write(&path, b"0123456789").unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        assert_eq!(rt.block_on(read_log_from(&path, 6, 99)).unwrap(), b"6789");
        assert_eq!(rt.block_on(read_log_from(&path, 2, 3)).unwrap(), b"234");
        assert!(rt.block_on(read_log_from(&path, 10, 99)).unwrap().is_empty());
        assert!(rt.block_on(read_log_from(&path, 99, 99)).unwrap().is_empty());
    }

    #[test]
    fn next_complete_lines_empty_buf() {
        let (events, consumed) = next_complete_lines(&[], 0, usize::MAX);
        assert!(events.is_empty());
        assert_eq!(consumed, 0);
    }

    #[test]
    fn validate_recipe_name_accepts_plain_and_rejects_traversal() {
        assert!(validate_recipe_name("hello").is_ok());
        assert!(validate_recipe_name("lib-foo.2").is_ok());
        // One bad reason per case so each `||` clause is exercised.
        assert!(validate_recipe_name("").is_err());
        assert!(validate_recipe_name(".").is_err());
        assert!(validate_recipe_name("..").is_err());
        assert!(validate_recipe_name("a/b").is_err());
        assert!(validate_recipe_name("a\\b").is_err());
        assert!(validate_recipe_name("a\0b").is_err());
    }

    #[test]
    fn parse_job_state_round_trips_every_arm() {
        assert!(matches!(parse_job_state("pending"), Ok(JobState::Pending)));
        assert!(matches!(parse_job_state("running"), Ok(JobState::Running)));
        assert!(matches!(
            parse_job_state("succeeded"),
            Ok(JobState::Succeeded)
        ));
        assert!(matches!(parse_job_state("failed"), Ok(JobState::Failed)));
        assert!(matches!(parse_job_state("skipped"), Ok(JobState::Skipped)));
        assert!(matches!(
            parse_job_state("cancelled"),
            Ok(JobState::Cancelled)
        ));
        assert!(matches!(
            parse_job_state("interrupted"),
            Ok(JobState::Interrupted)
        ));
        assert!(parse_job_state("bogus").is_err());
    }

    #[test]
    fn validate_source_sha_requires_64_lowercase_hex() {
        assert!(validate_source_sha("s", &"a".repeat(64)).is_ok());
        assert!(validate_source_sha("s", &"0123456789abcdef".repeat(4)).is_ok());
        // Right length but a non-hex byte: the length and charset clauses
        // are an AND, so this must fail.
        assert!(validate_source_sha("s", &"g".repeat(64)).is_err());
        // Uppercase hex is rejected (lowercase only).
        assert!(validate_source_sha("s", &"A".repeat(64)).is_err());
        // Wrong length, all hex.
        assert!(validate_source_sha("s", &"a".repeat(63)).is_err());
        assert!(validate_source_sha("s", &"a".repeat(65)).is_err());
    }

    #[test]
    fn max_recipe_file_bytes_is_256_kib() {
        assert_eq!(MAX_RECIPE_FILE_BYTES, 256 * 1024);
        assert_eq!(MAX_RECIPE_FILE_BYTES, 262_144);
    }

    #[test]
    fn read_recipe_file_inlines_a_file_exactly_at_the_cap() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(
            root.join("at-cap.txt"),
            vec![b'a'; MAX_RECIPE_FILE_BYTES as usize],
        )
        .unwrap();
        let f = read_recipe_file(root, &root.join("at-cap.txt")).unwrap();
        assert_eq!(f.bytes, MAX_RECIPE_FILE_BYTES);
        assert!(f.text.is_some(), "a file exactly at the cap must inline");
        assert!(f.note.is_none());
    }

    #[test]
    fn next_complete_lines_no_newline() {
        let (events, consumed) = next_complete_lines(b"partial-no-newline", 0, usize::MAX);
        assert!(events.is_empty(), "partial line must not emit");
        assert_eq!(consumed, 0);
    }

    #[test]
    fn next_complete_lines_one_complete_line() {
        let (events, consumed) = next_complete_lines(b"hello\n", 100, usize::MAX);
        assert_eq!(events, vec![(100u64, "hello".to_string())]);
        assert_eq!(consumed, 6);
    }

    #[test]
    fn next_complete_lines_multiple_with_trailing_partial() {
        let (events, consumed) = next_complete_lines(b"a\nbb\nccc", 50, usize::MAX);
        assert_eq!(
            events,
            vec![(50u64, "a".to_string()), (52u64, "bb".to_string())]
        );
        // "a\n" (2) + "bb\n" (3) = 5 bytes consumed; "ccc" remains.
        assert_eq!(consumed, 5);
    }

    #[test]
    fn next_complete_lines_starts_at_arbitrary_offset() {
        let (events, _) = next_complete_lines(b"x\ny\n", 1000, usize::MAX);
        assert_eq!(events[0].0, 1000);
        assert_eq!(events[1].0, 1002);
    }

    #[test]
    fn read_recipe_files_collects_patches_and_skips_rendered_recipe_toml() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("recipe.toml"), "x").unwrap();
        std::fs::create_dir(root.join("patches")).unwrap();
        std::fs::write(root.join("patches").join("0001-a.patch"), "--- a\n+++ b\n").unwrap();
        std::fs::create_dir(root.join("source")).unwrap();
        std::fs::write(root.join("source").join("Makefile"), "all:\n").unwrap();

        let files = read_recipe_files(root);
        let names: Vec<&str> = files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["patches/0001-a.patch", "source/Makefile"]);
        let patch = files.iter().find(|f| f.name == "patches/0001-a.patch").unwrap();
        assert_eq!(patch.text.as_deref(), Some("--- a\n+++ b\n"));
        assert!(patch.note.is_none());
    }

    #[test]
    fn read_recipe_file_notes_binary_and_too_large() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("blob.bin"), [0xFFu8, 0xFE, 0x00]).unwrap();
        std::fs::write(root.join("big.txt"), vec![b'a'; (MAX_RECIPE_FILE_BYTES + 1) as usize])
            .unwrap();

        let bin = read_recipe_file(root, &root.join("blob.bin")).unwrap();
        assert!(bin.text.is_none());
        assert!(bin.note.unwrap().contains("binary"));

        let big = read_recipe_file(root, &root.join("big.txt")).unwrap();
        assert!(big.text.is_none());
        assert!(big.note.unwrap().contains("too large"));
    }

    #[test]
    fn read_recipe_file_excludes_rendered_tomls() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("recipe.toml"), "x").unwrap();
        assert!(read_recipe_file(root, &root.join("recipe.toml")).is_none());
    }

    #[test]
    fn build_layout_snapshot_maps_topology_and_never_serializes_the_signing_seed() {
        use crate::config::{RegistryConfig, StageRepoConfig, StageRepoKind};
        use std::path::PathBuf;

        let seed = "ab".repeat(32);
        let registries = vec![RegistryConfig {
            name: "common".into(),
            git_url: "file:///data/recipes/common".into(),
            local_path: PathBuf::from("/data/recipes/common"),
            default_mode: BuildMode::Release,
            closure: None,
        }];
        let repos = vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: false, watch_malware: true, scratch_floor: false,
            name: "Common".into(),
            root: PathBuf::from("/data/repo/Common"),
            url: None,
            trust_root_path: PathBuf::from("/data/catalog/trust/Common.root.json"),
            retention_days: 30,
            kind: StageRepoKind::Native,
            signing_key_seed_hex: Some(seed.clone()),
            realizes: Some("common".into()),
            primary: true,
            buildroot_repo: None,
            ..Default::default()
        }];

        let snap = build_layout_snapshot(&registries, &repos, Some(std::path::Path::new("/t/keys")));
        assert_eq!(snap.registries.len(), 1);
        assert_eq!(snap.repos[0].realizes.as_deref(), Some("common"));
        assert!(snap.repos[0].primary);
        assert!(snap.repos[0].trust.has_signing_key);
        assert!(snap.repos[0].watch.upstream);
        assert!(snap.repos[0].watch.cve);
        assert!(!snap.repos[0].watch.bump);

        // The signing seed must be reported only as a boolean, never emitted.
        let json = serde_json::to_string(&snap).expect("serialize layout");
        assert!(!json.contains(&seed), "signing seed leaked into layout: {json}");
        assert!(json.contains("\"has_signing_key\":true"), "{json}");
        assert_eq!(
            snap.repos[0].trust.signing_key_path.as_deref(),
            Some("/t/keys/Common.seed")
        );
    }

    #[test]
    fn next_complete_lines_handles_invalid_utf8_via_lossy() {
        // 0xFF is not valid UTF-8; lossy conversion replaces it.
        let buf = [b'a', 0xFFu8, b'\n'];
        let (events, consumed) = next_complete_lines(&buf, 0, usize::MAX);
        assert_eq!(consumed, 3);
        assert_eq!(events.len(), 1);
        // The replacement char (U+FFFD) is non-empty after the 'a'.
        assert!(events[0].1.starts_with('a'));
        assert!(events[0].1.len() > 1);
    }
}

/// POST /api/v1/registries/{name}/refresh -- re-validate a registry
/// from disk. v0 has no in-memory cache to invalidate; this endpoint
/// is effectively a `is the registry still parseable?` health check.
/// Returns 202 Accepted on success.
///
/// role = Operator. Token must scope to the named registry.
async fn refresh_registry(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiErr> {
    let claims = require_role(&app, &headers, Role::Operator)?;
    require_scope(&app, &claims, Some(name.as_str()), None)?;

    let local_path = {
        let topo = app.topology();
        topo.registries
            .iter()
            .find(|r| r.name == name)
            .map(|r| r.local_path.clone())
            .ok_or_else(|| {
                ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, format!("registry {name}"))
            })?
    };

    // autobuilder_deps::load parses registry.toml + every recipe's
    // recipe.toml and cross-checks; an error here means the on-disk
    // registry is malformed. The multi-file synchronous scan runs on
    // spawn_blocking so it never stalls the async executor.
    tokio::task::spawn_blocking(move || {
        autobuilder_deps::load(&local_path)
            .map_err(|e| ApiErr::from(Error::from(e)))
    })
    .await
    .map_err(|e| {
        ApiErr::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_INTERNAL,
            format!("registry refresh: {e}"),
        )
    })??;
    audit_action(
        &app,
        &claims,
        "registry-refresh",
        &format!("registry/{name}"),
    );
    Ok(StatusCode::ACCEPTED)
}

// -- Layout (topology) read surface --------------------------------

/// Read-only projection of the dispatcher's live registry/repo
/// topology -- the graph the layout editor loads. The mutation half
/// (docs/design/topology-layout-api.md) lands in a later slice; this
/// is the GET half, backed by the same in-memory config the daemon
/// planner and workers already resolve against.
#[derive(Debug, Serialize)]
struct LayoutSnapshot {
    registries: Vec<LayoutRegistry>,
    repos: Vec<LayoutRepo>,
}

#[derive(Debug, Serialize)]
struct LayoutRegistry {
    name: String,
    git_url: String,
    local_path: String,
    default_mode: BuildMode,
    /// Resolved closure watcher-filed candidates for this registry route into
    /// (explicit or the default `<name>-bumps`), so the node editor and the
    /// watchers see the effective value.
    closure: String,
}

#[derive(Debug, Serialize)]
struct LayoutRepo {
    name: String,
    root: String,
    kind: StageRepoKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    realizes: Option<String>,
    primary: bool,
    /// The single repo scratch/designer builds floor on -- rendered as a badge
    /// like `primary`, moved via POST /api/v1/layout/scratch-floor.
    scratch_floor: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    buildroot_repo: Option<String>,
    watch: LayoutWatch,
    trust: LayoutTrust,
}

/// Per-watcher opt-out flags surfaced as node properties for the editor.
#[derive(Debug, Serialize)]
struct LayoutWatch {
    upstream: bool,
    cve: bool,
    bump: bool,
    /// Malware scanning. Unlike its three siblings this gates a
    /// *criterion* rather than a watcher: false opts the repo's
    /// recipes out of the pre-build scan and the promotion gate.
    malware: bool,
}

/// Trust material is read-only metadata here -- never the signing seed,
/// only whether one is configured. The phase-5 routing/trust split moves
/// these fields off the mutation path entirely.
#[derive(Debug, Serialize)]
struct LayoutTrust {
    trust_root_path: String,
    has_signing_key: bool,
    /// Whether `trust_root_path` exists on disk. A federated base whose
    /// operator-pinned anchor is missing is configured but inert: `base_sync`
    /// reads the anchor before anything else, so the mirror can never
    /// populate and its floor can never assemble. Nothing used to say so --
    /// the repo simply looked complete in the topology and failed hourly in
    /// the log. Same spirit as `signing_key_path`: name the gated step the
    /// API cannot perform for you, rather than leaving it to be remembered.
    trust_root_present: bool,
    /// Where this repo's signing seed must be installed for it to publish,
    /// when the deployment gates keys through a `trust_key_dir`. Telling the
    /// operator the exact path is the whole UI for a gated step the API
    /// deliberately cannot perform.
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_key_path: Option<String>,
}

fn build_layout_snapshot(
    registries: &[RegistryConfig],
    stage_repos: &[StageRepoConfig],
    trust_key_dir: Option<&std::path::Path>,
) -> LayoutSnapshot {
    LayoutSnapshot {
        registries: registries
            .iter()
            .map(|r| LayoutRegistry {
                name: r.name.clone(),
                git_url: r.git_url.clone(),
                local_path: r.local_path.display().to_string(),
                default_mode: r.default_mode,
                closure: r.closure(),
            })
            .collect(),
        repos: stage_repos
            .iter()
            .map(|s| LayoutRepo {
                name: s.name.clone(),
                root: s.root.display().to_string(),
                kind: s.kind,
                url: s.url.clone(),
                realizes: s.realizes.clone(),
                primary: s.primary,
                scratch_floor: s.scratch_floor,
                buildroot_repo: s.buildroot_repo.clone(),
                watch: LayoutWatch {
                    upstream: s.watch_upstream,
                    cve: s.watch_cve,
                    bump: s.watch_bump,
                    malware: s.watch_malware,
                },
                trust: LayoutTrust {
                    trust_root_path: s.trust_root_path.display().to_string(),
                    has_signing_key: s.signing_key_seed_hex.is_some(),
                    trust_root_present: s.trust_root_path.exists(),
                    signing_key_path: trust_key_dir
                        .filter(|_| s.url.is_none())
                        .map(|d| crate::config::signing_key_path(d, &s.name).display().to_string()),
                },
            })
            .collect(),
    }
}

/// GET /api/v1/layout -- the live topology snapshot. role = Viewer.
async fn get_layout(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<LayoutSnapshot>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let topo = app.topology();
    Ok(Json(build_layout_snapshot(&topo.registries, &topo.stage_repos, app.trust_key_dir.as_deref())))
}

/// The build floor every native build starts from, plus the tools a winning
/// probe injects on top.
#[derive(Debug, Serialize)]
pub struct BuildFloorView {
    /// The repo `[floor].base` resolves against: the target repo's
    /// `buildroot_repo`, else the scratch floor. `None` when neither exists.
    pub buildroot_repo: Option<String>,
    /// The entire buildroot repo is the floor: a seed-kind buildroot, or an
    /// empty `[floor].base`.
    pub wholesale: bool,
    pub base: Vec<crate::buildroot_config::FloorEntry>,
    /// The build-relevant subpackages the floor chain carries for each floor
    /// package, at its newest build in the first chain repo that has it --
    /// what a bare `[build_deps]` name would stage. Where the floor already
    /// stages all of them, restating the name adds nothing. A package the
    /// chain lacks is absent.
    pub chain_subpkgs: std::collections::BTreeMap<String, Vec<String>>,
    pub probe_tools: std::collections::BTreeMap<String, Vec<String>>,
    /// What a bare floor, host_only or probe-tool name stages.
    pub host_subpkgs: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct BuildFloorQuery {
    /// The stage repo a build publishes to. Absent -> the scratch floor.
    repo: Option<String>,
}

/// GET /api/v1/buildroot/floor[?repo=] -- `buildroot.toml` as the worker
/// reads it, resolved against the floor chain a build targeting `repo`
/// sees, so a recipe author can tell what never belongs in `[build_deps]`.
/// role = Viewer.
async fn get_build_floor(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<BuildFloorQuery>,
) -> Result<Json<BuildFloorView>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let dir = app.sysconf_dir.clone().ok_or_else(|| {
        ApiErr::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            "no operator config dir on this daemon; buildroot.toml is not readable here",
        )
    })?;
    let (buildroot_repo, seed, chain) = {
        let topo = app.topology();
        let repos = &topo.stage_repos;
        let scratch = repos.iter().find(|s| s.scratch_floor).map(|s| s.name.clone());
        let floor_name = match q.repo.as_deref() {
            Some(name) => repos
                .iter()
                .find(|s| s.name == name)
                .ok_or_else(|| Error::StageRepoUnknown(name.to_string()))?
                .buildroot_repo
                .clone()
                .or(scratch),
            None => scratch,
        };
        match floor_name.as_deref().and_then(|n| repos.iter().find(|s| s.name == n)) {
            Some(floor) => {
                let mut chain = vec![floor.root.clone()];
                for root in crate::config::floor_chain_roots(repos, &floor.name) {
                    if !chain.contains(&root) {
                        chain.push(root);
                    }
                }
                (Some(floor.name.clone()), matches!(floor.kind, StageRepoKind::Seed), chain)
            }
            None => (floor_name, false, Vec::new()),
        }
    };
    let cfg = crate::buildroot_config::BuildrootConfig::load(&dir)?;
    let base = cfg.floor_entries();
    let packages: Vec<String> = base.iter().map(|e| e.package.clone()).collect();
    let chain_subpkgs = tokio::task::spawn_blocking(move || {
        let mut out = std::collections::BTreeMap::new();
        for name in packages {
            if out.contains_key(&name) {
                continue;
            }
            for root in &chain {
                let subs = pkg_sysroot::subpackages_of(root, &name, None)?;
                if !subs.is_empty() {
                    let subs: Vec<String> = subs
                        .into_iter()
                        .filter(|s| pkg_sysroot::is_build_relevant_subpkg(s))
                        .collect();
                    out.insert(name.clone(), subs);
                    break;
                }
            }
        }
        Ok::<_, Error>(out)
    })
    .await
    .map_err(|e| ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, format!("floor walk: {e}")))??;
    Ok(Json(BuildFloorView {
        buildroot_repo,
        wholesale: seed || cfg.floor.base.is_empty(),
        base,
        chain_subpkgs,
        probe_tools: cfg.probe_tools,
        host_subpkgs: crate::buildroot_config::HOST_SUBPKGS.iter().map(|s| s.to_string()).collect(),
    }))
}

/// Validate a candidate topology, persist it to the worker-facing config
/// file, swap it in live, and audit -- the shared tail of every layout
/// mutation. The caller must already hold `app.layout.lock`. Persist
/// happens BEFORE the swap: if the write fails, the daemon keeps the old
/// topology and a worker never reads a half-applied file.
async fn apply_topology(
    app: &AppState,
    mut candidate: crate::config::Topology,
    claims: &TokenClaims,
    action: &str,
    target: &str,
    allow_converging: bool,
) -> Result<Json<LayoutSnapshot>, ApiErr> {
    // A remote federated mirror is floors-only: coerce its watch flags off
    // before validate/persist so every write path agrees with load_config.
    crate::config::normalize_federated_repos(&mut candidate.stage_repos);
    candidate
        .validate()
        .map_err(|e| ApiErr::new(StatusCode::CONFLICT, ERR_CONFLICT, e.to_string()))?;

    // Converge gate: a mutation that changes what a build resolves against is
    // refused while a repo in its blast radius is converging, so in-flight and
    // fresh builds cannot land mixed-lineage output in one repo. `override`
    // (allow_converging) is the bring-up escape hatch. See crate::converge_gate.
    if !allow_converging {
        let affected = {
            let before_topo = app.topology();
            crate::converge_gate::affected_repos(&before_topo, &candidate)
        };
        if !affected.is_empty() {
            let store = app.store.clone();
            let blockers = tokio::task::spawn_blocking(move || {
                crate::converge_gate::in_flight_blockers(store.as_ref(), &affected)
            })
            .await
            .map_err(|e| {
                ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, format!("gate join: {e}"))
            })?
            .map_err(ApiErr::from)?;
            if !blockers.is_empty() {
                return Err(ApiErr::new(
                    StatusCode::CONFLICT,
                    ERR_CONFLICT,
                    crate::converge_gate::blocked_message(&blockers),
                ));
            }
        }
    }

    // Sanitized before/after snapshots for the layout-audit (the projection
    // never carries the signing seed).
    let before = {
        let t = app.topology();
        build_layout_snapshot(&t.registries, &t.stage_repos, app.trust_key_dir.as_deref())
    };
    let after = build_layout_snapshot(&candidate.registries, &candidate.stage_repos, app.trust_key_dir.as_deref());
    let audit = crate::state::LayoutAuditEntry {
        rev: 0,
        at: now_rfc3339(),
        actor: claims.sub.clone(),
        action: action.to_string(),
        target: target.to_string(),
        before_json: serde_json::to_string(&before).ok(),
        after_json: serde_json::to_string(&after).ok(),
    };

    // Persist BEFORE swapping memory: the sqlite store is the source of truth,
    // then the worker-facing config file is regenerated. If either fails the
    // daemon keeps the old topology. Off-reactor on a blocking thread.
    let store = app.store.clone();
    let layout = app.layout.clone();
    // Memory keeps the resolved keys (the publisher needs them); neither the
    // store nor the generated file gets a second copy, so the gated directory
    // stays the only place a key lives and revoking one is one `rm`.
    let mut to_persist = candidate.clone();
    crate::config::strip_trust_keys(&mut to_persist.stage_repos, app.trust_key_dir.as_deref());
    tokio::task::spawn_blocking(move || -> Result<(), crate::Error> {
        store.save_topology(&to_persist)?;
        store.append_layout_audit(&audit)?;
        if let Some(writer) = &layout.writer {
            writer.persist(&to_persist)?;
        }
        // A repo created or repointed live exists on disk immediately, so a
        // build never races the first publish to create its root. Idempotent
        // and best-effort; runs on every mutation to keep disk and topology
        // in step.
        crate::publisher_fs::provision_stage_roots(&to_persist.stage_repos);
        Ok(())
    })
    .await
    .map_err(|e| {
        ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, format!("persist join: {e}"))
    })?
    .map_err(ApiErr::from)?;

    *app.topology.write().unwrap_or_else(|e| e.into_inner()) = candidate;
    audit_action(app, claims, action, target);
    Ok(Json(after))
}

/// Distinguish "field absent" from "field present and null" in a sparse
/// patch. Plain `Option<T>` collapses the two, which makes a nullable field
/// un-clearable: there is no body that means "unset this". The outer Option
/// is absence, the inner is the value.
fn double_option<'de, D, T>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Deserialize::deserialize(de).map(Some)
}

/// Query flag on every layout mutation: `?override=true` bypasses the
/// converge gate (crate::converge_gate), forcing a change through even while
/// an affected repo is building. Absent = gated (the safe default).
#[derive(Debug, Default, Deserialize)]
struct GateQuery {
    #[serde(default, rename = "override")]
    force: bool,
}

/// Sparse patch of one registry. A present field is applied; an absent
/// field is left unchanged.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryPatch {
    #[serde(default)]
    default_mode: Option<BuildMode>,
    /// Nullable: `null` clears the explicit closure back to the default
    /// `<name>-bumps`.
    #[serde(default, deserialize_with = "double_option")]
    closure: Option<Option<String>>,
}

/// PATCH /api/v1/layout/registries/{name} -- mutate one registry's
/// default mode and bump closure, validated against the whole topology
/// and applied live. role = Admin, scoped to the registry.
async fn patch_registry(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(gate): Query<GateQuery>,
    Json(patch): Json<RegistryPatch>,
) -> Result<Json<LayoutSnapshot>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Admin)?;
    require_scope(&app, &claims, Some(name.as_str()), None)?;

    let _guard = app.layout.lock.lock().await;

    let mut candidate = app.topology().clone();
    mutate_registry(&mut candidate, &name, patch)?;

    apply_topology(&app, candidate, &claims, "layout-patch-registry", &format!("registry/{name}"), gate.force)
        .await
}

/// Apply one registry patch to a candidate topology. See `mutate_repo`.
fn mutate_registry(
    candidate: &mut crate::config::Topology,
    name: &str,
    patch: RegistryPatch,
) -> Result<(), ApiErr> {
    let reg = candidate
        .registries
        .iter_mut()
        .find(|r| r.name == name)
        .ok_or_else(|| {
            ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, format!("registry {name}"))
        })?;
    if let Some(m) = patch.default_mode {
        reg.default_mode = m;
    }
    if let Some(c) = patch.closure {
        reg.closure = c;
    }
    Ok(())
}

/// Sparse patch of one stage repo's routing. A present field is applied;
/// an absent (or null) field is left unchanged. Trust material (signing
/// key, trust root) and identity (name, root, url) are not patchable here
/// -- the routing side is live, the trust side is gated.
#[derive(Debug, Deserialize)]
struct RepoPatch {
    /// Nullable: `null` detaches the repo from its registry.
    #[serde(default, deserialize_with = "double_option")]
    realizes: Option<Option<String>>,
    #[serde(default)]
    primary: Option<bool>,
    /// Nullable: `null` clears the floor.
    #[serde(default, deserialize_with = "double_option")]
    buildroot_repo: Option<Option<String>>,
    #[serde(default)]
    kind: Option<StageRepoKind>,
    #[serde(default)]
    watch_upstream: Option<bool>,
    #[serde(default)]
    watch_cve: Option<bool>,
    #[serde(default)]
    watch_bump: Option<bool>,
    #[serde(default)]
    watch_malware: Option<bool>,
}

/// PATCH /api/v1/layout/repos/{name} -- mutate one stage repo's routing
/// (realizes / primary / floor / kind), validated against the whole
/// topology and applied live: persisted to the worker-facing config file,
/// then swapped in memory. role = Admin, scoped to the stage repo.
async fn patch_repo(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(gate): Query<GateQuery>,
    Json(patch): Json<RepoPatch>,
) -> Result<Json<LayoutSnapshot>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Admin)?;
    require_scope(&app, &claims, None, Some(name.as_str()))?;

    // Serialize every mutation: one read-modify-validate-persist-swap at a
    // time so two concurrent PATCHes cannot race the swap.
    let _guard = app.layout.lock.lock().await;

    let mut candidate = app.topology().clone();
    mutate_repo(&mut candidate, &name, patch)?;

    apply_topology(&app, candidate, &claims, "layout-patch-repo", &format!("repo/{name}"), gate.force).await
}

/// Apply one repo patch to a candidate topology. Split out from the handler
/// so the batch endpoint can fold several mutations into a single candidate
/// and validate once at the end.
fn mutate_repo(
    candidate: &mut crate::config::Topology,
    name: &str,
    patch: RepoPatch,
) -> Result<(), ApiErr> {
    let repo = candidate
        .stage_repos
        .iter_mut()
        .find(|s| s.name == name)
        .ok_or_else(|| {
            ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, format!("stage repo {name}"))
        })?;
    if let Some(r) = patch.realizes {
        repo.realizes = r;
    }
    if let Some(p) = patch.primary {
        repo.primary = p;
    }
    if let Some(b) = patch.buildroot_repo {
        repo.buildroot_repo = b;
    }
    if let Some(k) = patch.kind {
        repo.kind = k;
    }
    if let Some(w) = patch.watch_upstream {
        repo.watch_upstream = w;
    }
    if let Some(w) = patch.watch_cve {
        repo.watch_cve = w;
    }
    if let Some(w) = patch.watch_bump {
        repo.watch_bump = w;
    }
    if let Some(w) = patch.watch_malware {
        repo.watch_malware = w;
    }
    if repo.url.is_some() {
        federated_floors_only(repo.realizes.as_deref(), repo.primary)?;
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct SetPrimary {
    /// The stage repo to make the sole primary realizer of the registry.
    repo: String,
}

/// POST /api/v1/layout/registries/{name}/primary -- atomically make `repo`
/// the sole primary realizer of the registry, demoting whatever was
/// primary. This is the wave "promote" op; it cannot be expressed as
/// single-repo PATCHes (both-primary and zero-primary are both invalid
/// intermediate states). role = Admin, scoped to the registry and `repo`.
async fn set_primary(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(gate): Query<GateQuery>,
    Json(req): Json<SetPrimary>,
) -> Result<Json<LayoutSnapshot>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Admin)?;
    require_scope(&app, &claims, Some(name.as_str()), Some(req.repo.as_str()))?;

    let _guard = app.layout.lock.lock().await;
    let mut candidate = app.topology().clone();
    mutate_set_primary(&mut candidate, &name, &req.repo)?;
    apply_topology(&app, candidate, &claims, "layout-set-primary", &format!("registry/{name}"), gate.force).await
}

/// Make `repo` the sole primary realizer of `registry` in a candidate
/// topology. See `mutate_repo`.
fn mutate_set_primary(
    candidate: &mut crate::config::Topology,
    registry: &str,
    repo: &str,
) -> Result<(), ApiErr> {
    if !candidate
        .stage_repos
        .iter()
        .any(|s| s.name == repo && s.realizes.as_deref() == Some(registry))
    {
        return Err(ApiErr::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            format!("stage repo {repo} does not realize registry {registry}"),
        ));
    }
    for s in &mut candidate.stage_repos {
        if s.realizes.as_deref() == Some(registry) {
            s.primary = s.name == repo;
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct SetScratchFloor {
    /// The stage repo to make the sole scratch floor -- the default floor for
    /// scratch/designer builds that name no target repo.
    repo: String,
}

/// POST /api/v1/layout/scratch-floor -- atomically make `repo` the sole scratch
/// floor, clearing the flag on every other repo. This is the buildroot-rollover
/// gesture ("point scratch builds at the new generation tip"), applied live,
/// replacing a hand-edit + restart of the `scratch_buildroot_repo` scalar.
async fn set_scratch_floor(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(gate): Query<GateQuery>,
    Json(req): Json<SetScratchFloor>,
) -> Result<Json<LayoutSnapshot>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Admin)?;
    require_scope(&app, &claims, None, Some(req.repo.as_str()))?;

    let _guard = app.layout.lock.lock().await;
    let mut candidate = app.topology().clone();
    mutate_set_scratch_floor(&mut candidate, &req.repo)?;
    apply_topology(
        &app,
        candidate,
        &claims,
        "layout-set-scratch-floor",
        &format!("repo/{}", req.repo),
        gate.force,
    )
    .await
}

/// Make `repo` the sole scratch floor in a candidate topology.
fn mutate_set_scratch_floor(
    candidate: &mut crate::config::Topology,
    repo: &str,
) -> Result<(), ApiErr> {
    if !candidate.stage_repos.iter().any(|s| s.name == repo) {
        return Err(ApiErr::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            format!("stage repo {repo} does not exist"),
        ));
    }
    for s in &mut candidate.stage_repos {
        s.scratch_floor = s.name == repo;
    }
    Ok(())
}

/// One staged edit in a batch.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
enum LayoutOp {
    PatchRepo { name: String, patch: RepoPatch },
    PatchRegistry { name: String, patch: RegistryPatch },
    SetPrimary { registry: String, repo: String },
}

impl LayoutOp {
    /// (registry, repo) this op touches, for the per-op scope check.
    fn scope(&self) -> (Option<&str>, Option<&str>) {
        match self {
            LayoutOp::PatchRepo { name, .. } => (None, Some(name.as_str())),
            LayoutOp::PatchRegistry { name, .. } => (Some(name.as_str()), None),
            LayoutOp::SetPrimary { registry, .. } => (Some(registry.as_str()), None),
        }
    }
}

#[derive(Debug, Deserialize)]
struct LayoutBatch {
    ops: Vec<LayoutOp>,
}

/// POST /api/v1/layout/batch -- apply several edits as ONE transition.
///
/// The point is atomicity, not convenience. Every single-op endpoint
/// validates the whole topology, so a sequence of individually-valid edits
/// can still be impossible to express one at a time: repointing a primary
/// passes through both-primary and zero-primary, and each is rejected on its
/// own. Folding the ops into one candidate and validating once at the end
/// means only the FINAL state has to be legal -- intermediates never exist.
///
/// It also means a staged edit set cannot half-land: either every op applies
/// or none does, leaving one audit entry rather than a partial trail.
/// role = Admin, scoped per op.
async fn layout_batch(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(gate): Query<GateQuery>,
    Json(req): Json<LayoutBatch>,
) -> Result<Json<LayoutSnapshot>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Admin)?;
    if req.ops.is_empty() {
        return Err(ApiErr::new(
            StatusCode::BAD_REQUEST,
            ERR_BAD_REQUEST,
            "batch has no ops".to_string(),
        ));
    }
    for op in &req.ops {
        let (registry, repo) = op.scope();
        require_scope(&app, &claims, registry, repo)?;
    }

    let _guard = app.layout.lock.lock().await;
    let mut candidate = app.topology().clone();
    for op in req.ops {
        match op {
            LayoutOp::PatchRepo { name, patch } => mutate_repo(&mut candidate, &name, patch)?,
            LayoutOp::PatchRegistry { name, patch } => {
                mutate_registry(&mut candidate, &name, patch)?
            }
            LayoutOp::SetPrimary { registry, repo } => {
                mutate_set_primary(&mut candidate, &registry, &repo)?
            }
        }
    }
    apply_topology(&app, candidate, &claims, "layout-batch", "topology", gate.force).await
}

/// POST /api/v1/layout/reload-trust -- re-read the gated signing-key
/// directory and apply it to the live topology. role = Admin.
///
/// This is the deliberate reload the routing/trust split calls for: the API
/// cannot mint or edit key material, so installing a key is `install -m 600`
/// into `trust_key_dir` and revoking one is `rm`, and this endpoint is how
/// either takes effect without restarting the daemon. It regenerates the
/// worker-facing config file, so in-flight workers spawned after it see the
/// change too. Without a `trust_key_dir` there is nothing to reload.
async fn reload_trust(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<LayoutSnapshot>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Admin)?;
    let Some(dir) = app.trust_key_dir.clone() else {
        return Err(ApiErr::new(
            StatusCode::CONFLICT,
            ERR_CONFLICT,
            "no `trust_key_dir` is configured; signing keys come from the config file".to_string(),
        ));
    };

    let _guard = app.layout.lock.lock().await;
    let mut candidate = app.topology().clone();
    crate::config::overlay_trust_keys(&mut candidate.stage_repos, Some(&dir))
        .map_err(|e| ApiErr::new(StatusCode::CONFLICT, ERR_CONFLICT, e.to_string()))?;
    // Trust reload changes signing material, not routing -- it can never
    // create mixed-lineage output, so it is not converge-gated.
    apply_topology(&app, candidate, &claims, "reload-trust", "topology", true).await
}

/// Body of `POST /api/v1/layout/repos/{name}/trust-root`.
#[derive(Debug, Deserialize)]
struct TrustRootPin {
    /// The sha256 the operator obtained through a channel INDEPENDENT of this
    /// fetch, of any root in the upstream's chain. Omit to preview: the chain
    /// is walked and described, nothing is written. Present and matching is
    /// the only way bytes reach disk.
    #[serde(default)]
    expect_sha256: Option<String>,
}

/// One root walked from `1.root.json`, oldest first.
#[derive(Debug, Serialize)]
struct ChainRoot {
    version: u64,
    sha256: String,
}

/// What the upstream's newest root turned out to be, plus whether it was pinned.
#[derive(Debug, Serialize)]
struct TrustRootView {
    repo: String,
    url: String,
    /// Where a pin would land (the repo's own configured `trust_root_path`).
    path: String,
    /// sha256 of the newest root's bytes -- what a pin writes.
    sha256: String,
    size: usize,
    /// Root metadata of the newest root, for a human eyeballing what they are
    /// about to trust. Absent when `1.root.json` does not parse as a TUF root.
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires: Option<String>,
    /// Key ids in the `root` role, and how many signatures it demands.
    key_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    threshold: Option<u32>,
    /// Every root walked, oldest first. Compare a fingerprint you got
    /// elsewhere against ANY of these: each hop is signed by the one before.
    chain: Vec<ChainRoot>,
    /// The chain version the caller's `expect_sha256` matched, on a pin.
    #[serde(skip_serializing_if = "Option::is_none")]
    matched_version: Option<u64>,
    /// Whether `1.root.json` is a well-formed root signed by its OWN listed
    /// keys at threshold (and so the walk could start). Necessary, never
    /// sufficient: a forged root is trivially self-consistent. Identity comes
    /// only from a chain sha256 matching a fingerprint you got elsewhere.
    self_consistent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    parse_error: Option<String>,
    /// True when the bytes were written to `path`.
    written: bool,
    /// The equivalent shell, so the gated step stays doable without this API.
    hint: String,
}

/// POST /api/v1/layout/repos/{name}/trust-root -- walk a federated base's
/// root chain from `metadata/1.root.json` to the newest root and, only when
/// the caller supplies an `expect_sha256` matching some root in that chain,
/// pin the NEWEST root at the repo's configured `trust_root_path`.
/// role = Admin, scoped to the stage repo.
///
/// This does NOT authenticate the upstream and cannot: the anchor arrives
/// from the server it would authenticate, over a base URL that is routinely
/// plain http. `docs/design/federation.md` puts the handoff in a human's
/// hands -- "a human who fetches the upstream root through a trusted channel
/// and hashes it" -- and that stays true here. What moves into the API is the
/// fetching and the comparison, not the judgement: with no `expect_sha256`
/// this is a read-only preview, and a mismatch is refused. The operator still
/// has to know the fingerprint by other means.
///
/// Deliberately takes neither a URL nor a path from the caller. Both come
/// from the named repo's own config, so this is not an SSRF lever and not an
/// arbitrary-file-write lever; it can only ever touch an anchor an admin
/// already declared in the topology.
async fn pin_trust_root(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<TrustRootPin>,
) -> Result<Json<TrustRootView>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Admin)?;
    require_scope(&app, &claims, None, Some(name.as_str()))?;

    let (url, path) = {
        let topo = app.topology();
        let repo = topo
            .stage_repos
            .iter()
            .find(|s| s.name == name)
            .ok_or_else(|| {
                ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, format!("stage repo {name}"))
            })?;
        let url = repo.url.clone().ok_or_else(|| {
            ApiErr::new(
                StatusCode::CONFLICT,
                ERR_CONFLICT,
                format!(
                    "stage repo {name} is local (no `url`), so it has no upstream anchor to pin"
                ),
            )
        })?;
        (url, repo.trust_root_path.clone())
    };

    // The newest root is pinned, never 1.root.json: a machine anchored at an
    // old root trusts whatever a retired root key signs as its successor.
    let fetch_url = url.clone();
    let fetched = tokio::task::spawn_blocking(move || {
        let first = pkg_fetch_blob::fetch_trust_root(&fetch_url)?;
        if pkg_tuf::verify_root(&first, None).is_err() {
            return Ok(vec![first]);
        }
        pkg_fetch_blob::walk_root_chain(&fetch_url, first)
    })
    .await
    .map_err(|e| {
        ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, format!("fetch join: {e}"))
    })?;
    let chain = match fetched {
        Ok(chain) => chain,
        Err(e @ pkg_fetch_blob::Error::TufChain(_)) => {
            return Err(ApiErr::new(
                StatusCode::CONFLICT,
                ERR_CONFLICT,
                format!("{name}: root chain of {url} does not verify ({e}); refusing it, nothing written"),
            ));
        }
        Err(e) => {
            return Err(ApiErr::new(
                StatusCode::BAD_GATEWAY,
                ERR_CONFLICT,
                format!("walk the root chain of {url}: {e}"),
            ));
        }
    };
    let bytes = chain.last().expect("a chain holds at least 1.root.json");

    let sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes));
    let parsed = pkg_tuf::verify_root(bytes, None);
    let mut view = TrustRootView {
        repo: name.clone(),
        url: url.clone(),
        path: path.display().to_string(),
        sha256: sha256.clone(),
        size: bytes.len(),
        version: None,
        expires: None,
        key_ids: Vec::new(),
        threshold: None,
        chain: Vec::new(),
        matched_version: None,
        self_consistent: parsed.is_ok(),
        parse_error: parsed.as_ref().err().map(|e| e.to_string()),
        written: false,
        hint: String::new(),
    };
    if let Ok(root) = &parsed {
        view.version = Some(root.version);
        view.expires = Some(root.expires.clone());
        if let Some(entry) = root.roles.get("root") {
            view.key_ids = entry.keyids.clone();
            view.threshold = Some(entry.threshold);
        }
        // walk_root_chain checked every hop is one version newer than the last.
        let first = root.version - (chain.len() as u64 - 1);
        view.chain = (first..)
            .zip(&chain)
            .map(|(version, b)| ChainRoot {
                version,
                sha256: hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b)),
            })
            .collect();
    }
    let newest = view.version.unwrap_or(1);
    view.hint = format!("curl -o {} {}metadata/{newest}.root.json", path.display(), url);

    let Some(expect) = body.expect_sha256.as_deref().map(str::trim).filter(|e| !e.is_empty())
    else {
        return Ok(Json(view));
    };
    // A root that does not verify against itself is never worth pinning, even
    // if the operator's fingerprint matches it -- that just means they were
    // handed the same broken blob.
    if let Err(e) = &parsed {
        return Err(ApiErr::new(
            StatusCode::CONFLICT,
            ERR_CONFLICT,
            format!("{name}: upstream anchor is not a valid self-signed TUF root ({e}); refusing to pin"),
        ));
    }
    let Some(matched) = view.chain.iter().find(|r| expect.eq_ignore_ascii_case(&r.sha256)) else {
        return Err(ApiErr::new(
            StatusCode::CONFLICT,
            ERR_CONFLICT,
            format!(
                "{name}: anchor fingerprint mismatch -- upstream's newest root is version {newest} \
                 with sha256 {sha256}, and no root in its chain hashes to {}, the one you expected. \
                 Nothing written. Either the fingerprint is not this repo's or the fetch was \
                 tampered with; re-check it through your trusted channel.",
                expect.to_ascii_lowercase(),
            ),
        ));
    };
    view.matched_version = Some(matched.version);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            ApiErr::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                ERR_INTERNAL,
                format!("create {}: {e}", parent.display()),
            )
        })?;
    }
    // Verbatim bytes, atomically: the pinned file must hash to exactly the
    // sha the chain reported, and a half-written anchor must never be
    // readable by a concurrent sync.
    repo_layout::atomic_write(&path, bytes).map_err(|e| {
        ApiErr::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_INTERNAL,
            format!("write {}: {e}", path.display()),
        )
    })?;
    view.written = true;
    audit_action(&app, &claims, "trust-root-pin", &format!("repo/{name}@v{newest}:sha256:{sha256}"));
    Ok(Json(view))
}

/// A TUF root is about a kilobyte; the cap only stops a body nobody signed.
const ROOT_BODY_LIMIT: usize = 64 * 1024;

#[derive(Debug, Serialize)]
struct RootInstalled {
    repo: String,
    version: u64,
    sha256: String,
    expires: String,
    /// Whether the repo now signs under an offline root (real expiry).
    public: bool,
}

/// Install a ceremony-signed `N.root.json` and re-sign the repo under it
/// (docs/design/trust.md, "Installing a root"). Not a trust boundary:
/// [`repo_server::Repo::install_root`] takes only a root the repo's newest one
/// verifies, so the caller's role gates when, never what. No key material in.
async fn install_root(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<RootInstalled>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Admin)?;
    require_scope(&app, &claims, None, Some(name.as_str()))?;
    let conflict = |m: String| ApiErr::new(StatusCode::CONFLICT, ERR_CONFLICT, m);
    let (root, seed) = {
        let topo = app.topology();
        let repo = topo.stage_repos.iter().find(|s| s.name == name).ok_or_else(|| {
            ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, format!("stage repo {name}"))
        })?;
        if repo.url.is_some() {
            return Err(conflict(format!(
                "stage repo {name} is federated; its roots are its publisher's to sign"
            )));
        }
        let seed = repo.signing_key_seed_hex.clone().ok_or_else(|| {
            conflict(format!("stage repo {name} has no signing key to re-sign under the new root"))
        })?;
        (repo.root.clone(), seed)
    };
    let signer = crate::publisher_fs::signer_from_seed_hex(&seed).map_err(|e| {
        ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, e.to_string())
    })?;
    let sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&body));
    let freshness = app.freshness;
    let installed = tokio::task::spawn_blocking(move || {
        let repo = repo_server::Repo::open(&root)?.with_freshness(freshness);
        let version = repo.install_root(&body, &signer)?;
        let newest = repo_server::latest_trusted_root(&root.join("metadata"))?;
        let public = repo_server::is_public(&newest, &signer);
        Ok::<_, repo_server::Error>((version, newest.expires, public))
    })
    .await
    .map_err(|e| {
        ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, format!("install join: {e}"))
    })?;
    let (version, expires, public) = installed.map_err(|e| match e {
        repo_server::Error::RootRefused { .. } | repo_server::Error::SignerNotEnrolled { .. } => {
            conflict(format!("{name}: {e}; nothing written"))
        }
        other => ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, format!("{name}: {other}")),
    })?;
    audit_action(&app, &claims, "root-install", &format!("repo/{name}@v{version}:sha256:{sha256}"));
    Ok(Json(RootInstalled { repo: name, version, sha256, expires, public }))
}

/// Create a stage repo. Trust material is not accepted: the node is born a
/// draft with no signing key.
#[derive(Debug, Deserialize)]
struct RepoCreate {
    name: String,
    root: std::path::PathBuf,
    trust_root_path: std::path::PathBuf,
    #[serde(default)]
    realizes: Option<String>,
    #[serde(default)]
    primary: bool,
    #[serde(default)]
    buildroot_repo: Option<String>,
    #[serde(default)]
    kind: StageRepoKind,
    #[serde(default)]
    url: Option<String>,
    #[serde(default = "default_watch")]
    watch_upstream: bool,
    #[serde(default = "default_watch")]
    watch_cve: bool,
    #[serde(default = "default_watch")]
    watch_bump: bool,
}

fn default_watch() -> bool {
    true
}

/// A remote federated mirror (url-bearing repo) is floors-only. Reject an
/// attempt to give it a `realizes` binding or `primary` flag with a clear
/// 400 -- the same invariant `validate_topology` enforces, surfaced early so
/// the node editor gets a routing error, not a whole-graph conflict.
fn federated_floors_only(realizes: Option<&str>, primary: bool) -> Result<(), ApiErr> {
    if realizes.is_some() {
        return Err(ApiErr::new(
            StatusCode::BAD_REQUEST,
            ERR_BAD_REQUEST,
            "a remote federated mirror (has `url`) is floors-only and cannot `realizes` a registry",
        ));
    }
    if primary {
        return Err(ApiErr::new(
            StatusCode::BAD_REQUEST,
            ERR_BAD_REQUEST,
            "a remote federated mirror (has `url`) is floors-only and cannot be a `primary` realizer",
        ));
    }
    Ok(())
}

/// POST /api/v1/layout/repos -- create a stage repo. Gated-create (option
/// a): the node is created live with routing only and NO signing key -- a
/// draft that appears in the graph and can be a build target, but cannot
/// publish until a signing key is added via the gated file edit + reload.
/// The API never mints trust material. role = Admin, scoped to the repo.
async fn create_repo(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(gate): Query<GateQuery>,
    Json(new): Json<RepoCreate>,
) -> Result<Json<LayoutSnapshot>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Admin)?;
    require_scope(&app, &claims, None, Some(new.name.as_str()))?;

    let _guard = app.layout.lock.lock().await;
    let mut candidate = app.topology().clone();
    if candidate.stage_repos.iter().any(|s| s.name == new.name) {
        return Err(ApiErr::new(
            StatusCode::CONFLICT,
            ERR_CONFLICT,
            format!("stage repo {} already exists", new.name),
        ));
    }
    if new.url.is_some() {
        federated_floors_only(new.realizes.as_deref(), new.primary)?;
    }
    candidate.stage_repos.push(StageRepoConfig {
        name: new.name.clone(),
        root: new.root,
        url: new.url,
        trust_root_path: new.trust_root_path,
        // Matches StageRepoConfig's serde default; retention is not part of
        // the routing surface and is tuned via the config, not this API.
        retention_days: 30,
        kind: new.kind,
        // Draft: no signing key. Publishing needs a key added via the gated
        // file edit + reload -- the "bless" step.
        signing_key_seed_hex: None,
        realizes: new.realizes,
        primary: new.primary,
        buildroot_repo: new.buildroot_repo,
        watch_malware: true,
        watch_upstream: new.watch_upstream,
        watch_cve: new.watch_cve,
        watch_bump: new.watch_bump,
        scratch_floor: false,
        ..Default::default()
    });
    apply_topology(&app, candidate, &claims, "layout-create-repo", &format!("repo/{}", new.name), gate.force).await
}

/// Create a registry. It may be created standalone with no realizing repo
/// yet -- a draft, inert until a repo realizes it (validation permits a
/// registry with zero realizers).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryCreate {
    name: String,
    git_url: String,
    local_path: std::path::PathBuf,
    #[serde(default = "crate::config::default_mode")]
    default_mode: BuildMode,
    /// Explicit bump closure; omit for the default `<name>-bumps`.
    #[serde(default)]
    closure: Option<String>,
    /// `[registry].description` in the scaffolded `registry.toml`.
    #[serde(default)]
    description: String,
}

/// What `scaffold_registry` laid down, so a refused topology write can
/// take back exactly that and nothing the operator already had.
enum Scaffolded {
    Nothing,
    Manifest,
    Dir,
}

/// Lay down `<local_path>/recipes/` and a `registry.toml` naming the
/// registry. Every reconcile pass loads the manifest and errors on a
/// missing one. An existing manifest is the registry's own and is kept.
fn scaffold_registry(new: &RegistryCreate) -> Result<Scaffolded, ApiErr> {
    let io = |what: &str, p: &std::path::Path, e: std::io::Error| {
        ApiErr::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_INTERNAL,
            format!("{what} {}: {e}", p.display()),
        )
    };
    let root = &new.local_path;
    let fresh_dir = !root.exists();
    let recipes = root.recipes_dir();
    std::fs::create_dir_all(&recipes).map_err(|e| io("create", &recipes, e))?;
    let manifest = root.join("registry.toml");
    if manifest.exists() {
        return Ok(if fresh_dir { Scaffolded::Dir } else { Scaffolded::Nothing });
    }
    let mut table = toml::Table::new();
    table.insert("name".into(), new.name.clone().into());
    table.insert("description".into(), new.description.trim().to_string().into());
    let mut doc = toml::Table::new();
    doc.insert("registry".into(), table.into());
    let body = toml::to_string(&doc).map_err(|e| {
        ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, format!("serialize registry.toml: {e}"))
    })?;
    let tmp = root.join("registry.toml.tmp");
    let _ = std::fs::remove_file(&tmp);
    std::fs::write(&tmp, body).map_err(|e| io("write", &tmp, e))?;
    std::fs::rename(&tmp, &manifest).map_err(|e| io("rename onto", &manifest, e))?;
    Ok(if fresh_dir { Scaffolded::Dir } else { Scaffolded::Manifest })
}

fn unscaffold_registry(root: &std::path::Path, what: Scaffolded) {
    match what {
        Scaffolded::Nothing => {}
        Scaffolded::Manifest => {
            let _ = std::fs::remove_file(root.join("registry.toml"));
        }
        Scaffolded::Dir => {
            let _ = std::fs::remove_dir_all(root);
        }
    }
}

/// POST /api/v1/layout/registries -- create a registry. Standalone create
/// is allowed: the registry is born a draft with no realizer and does
/// nothing until a repo realizes it (then set-primary / add-repo make it
/// live). A duplicate name is rejected. role = Admin, scoped to the registry.
async fn create_registry(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(new): Json<RegistryCreate>,
) -> Result<Json<LayoutSnapshot>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Admin)?;
    require_scope(&app, &claims, Some(new.name.as_str()), None)?;

    let _guard = app.layout.lock.lock().await;
    let mut candidate = app.topology().clone();
    if candidate.registries.iter().any(|r| r.name == new.name) {
        return Err(ApiErr::new(
            StatusCode::CONFLICT,
            ERR_CONFLICT,
            format!("registry {} already exists", new.name),
        ));
    }
    if !new.local_path.is_absolute() {
        return Err(ApiErr::bad_request(format!(
            "local_path must be absolute, got {}",
            new.local_path.display()
        )));
    }
    let scaffolded = scaffold_registry(&new)?;
    candidate.registries.push(RegistryConfig {
        name: new.name.clone(),
        git_url: new.git_url,
        local_path: new.local_path.clone(),
        default_mode: new.default_mode,
        closure: new.closure,
    });
    // A fresh registry has no realizers yet, so it can affect no
    // in-flight build -- the gate would find nothing, so skip it outright.
    let applied = apply_topology(
        &app,
        candidate,
        &claims,
        "layout-create-registry",
        &format!("registry/{}", new.name),
        true,
    )
    .await;
    if applied.is_err() {
        unscaffold_registry(&new.local_path, scaffolded);
    }
    applied
}

/// DELETE /api/v1/layout/repos/{name} -- remove a stage repo. Refused if
/// anything still floors on it (validate does not check floor existence,
/// so this guard is load-bearing) or -- via post-removal validation -- if
/// it was the sole primary of its registry (promote another first).
/// role = Admin, scoped to the repo.
async fn delete_repo(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(gate): Query<GateQuery>,
) -> Result<Json<LayoutSnapshot>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Admin)?;
    require_scope(&app, &claims, None, Some(name.as_str()))?;

    let _guard = app.layout.lock.lock().await;
    let mut candidate = app.topology().clone();
    if !candidate.stage_repos.iter().any(|s| s.name == name) {
        return Err(ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, format!("stage repo {name}")));
    }

    let floored_by: Vec<String> = candidate
        .stage_repos
        .iter()
        .filter(|s| s.buildroot_repo.as_deref() == Some(name.as_str()))
        .map(|s| format!("repo {}", s.name))
        .collect();
    if !floored_by.is_empty() {
        return Err(ApiErr::new(
            StatusCode::CONFLICT,
            ERR_CONFLICT,
            format!("stage repo {name} is a live floor for: {}", floored_by.join(", ")),
        ));
    }

    candidate.stage_repos.retain(|s| s.name != name);
    apply_topology(&app, candidate, &claims, "layout-delete-repo", &format!("repo/{name}"), gate.force).await
}

/// DELETE /api/v1/layout/registries/{name} -- remove a registry. Refused
/// while any stage repo still realizes it. role = Admin, scoped to the registry.
async fn delete_registry(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<LayoutSnapshot>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Admin)?;
    require_scope(&app, &claims, Some(name.as_str()), None)?;

    let _guard = app.layout.lock.lock().await;
    let mut candidate = app.topology().clone();
    if !candidate.registries.iter().any(|r| r.name == name) {
        return Err(ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, format!("registry {name}")));
    }

    let realizers: Vec<&str> = candidate
        .stage_repos
        .iter()
        .filter(|s| s.realizes.as_deref() == Some(name.as_str()))
        .map(|s| s.name.as_str())
        .collect();
    if !realizers.is_empty() {
        return Err(ApiErr::new(
            StatusCode::CONFLICT,
            ERR_CONFLICT,
            format!("registry {name} is still realized by: {}", realizers.join(", ")),
        ));
    }
    candidate.registries.retain(|r| r.name != name);
    // Deleting a registry already requires zero realizers
    // (guard above), so nothing builds through it -- the gate is a no-op here.
    apply_topology(&app, candidate, &claims, "layout-delete-registry", &format!("registry/{name}"), true).await
}

/// GET /api/v1/layout/audit -- the layout-mutation history from the
/// dedicated `layout_audit` table: each row carries who/what/when plus a
/// before/after topology snapshot (sanitized -- no signing seed), newest
/// first. role = Viewer.
async fn layout_audit(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Vec<crate::state::LayoutAuditEntry>>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let limit = q.limit.unwrap_or(50).min(1000);
    let entries = app.store.layout_audit_tail(limit).map_err(ApiErr::from)?;
    Ok(Json(entries))
}

// -- Compositions (docs/design/images.md, image-store.md) -----------
//
// The composition-side peer of the registries surface, and a daemon
// endpoint rather than a local file read for one reason: whether an image
// is stale is live state -- it depends on what the repos currently hold --
// and only the daemon can answer it. The published images themselves are
// files, and dispatch-web reads those directly.

/// The compositions root, or a 404 explaining that this host has none.
fn compositions_root(app: &AppState) -> Result<&std::path::Path, ApiErr> {
    app.compositions_root.as_deref().ok_or_else(|| {
        ApiErr::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            format!(
                "no composition directory on this host (expected {}); \
                 create it and restart, or this is a build-only builder",
                std::path::Path::new("<state_dir>/../compositions").display()
            ),
        )
    })
}

/// Project one descriptor plus what the daemon knows about it.
fn summarize_composition(
    app: &AppState,
    c: &crate::compositions::CompositionRef,
    assess: bool,
) -> CompositionSummary {
    let last = app
        .store
        .latest_composition_build(&c.dir_name)
        .ok()
        .flatten()
        .map(|b| ImageBuildSummary {
            build_id: b.build_id,
            run_id: b.run_id,
            published_at: b.published_at,
            composition_sha256: b.descriptor_sha256,
            closure_fingerprint: b.closure_fingerprint,
        });

    // Assessing costs a `pkg compose --dry-run` per composition, so the
    // list view reads the sweep's last verdict instead, and falls back to
    // the free half (descriptor moved, never built) before the first pass.
    let now = crate::clock::now_epoch();
    let verdict = if assess {
        crate::compose_converge::assess(
            &app.compose,
            c,
            app.store.as_ref(),
            &crate::compose_converge::PkgResolver,
            now,
        )
        .ok()
    } else {
        app.compose_assessments.current(
            &c.dir_name,
            &c.descriptor_sha256,
            last.as_ref()
                .and_then(|b| crate::compose_converge::parse_rfc3339_epoch(&b.published_at)),
            now,
        )
    };
    use crate::compose_converge::Verdict;
    let (drift, hold_off_remaining_secs) = match verdict {
        Some(Verdict::HeldOff { seconds_remaining }) => {
            (Some("held-off".to_string()), Some(seconds_remaining))
        }
        Some(Verdict::Backoff { seconds_remaining, .. }) => {
            (Some("backoff".to_string()), Some(seconds_remaining))
        }
        Some(v) => (Some(v.as_str().to_string()), None),
        None => match &last {
            None => (Some("never-built".to_string()), None),
            Some(b) if b.composition_sha256 != c.descriptor_sha256 => {
                (Some("descriptor-changed".to_string()), None)
            }
            Some(_) => (None, None),
        },
    };

    CompositionSummary {
        name: c.dir_name.clone(),
        description: c.description.clone(),
        kind: c.kind.as_str().to_string(),
        arch: c.arch.clone(),
        version: c.version.clone(),
        composition_sha256: c.descriptor_sha256.clone(),
        name_matches_dir: c.name_matches_dir(),
        last_build: last,
        drift,
        hold_off_remaining_secs,
        error: None,
    }
}

/// GET /api/v1/compositions -- every descriptor, with its last build.
///
/// Descriptors that will not parse are rows carrying their error, not
/// omissions: a directory that vanishes from a listing is a worse
/// diagnostic than one that shows up broken.
async fn list_compositions(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<CompositionSummary>>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let root = compositions_root(&app)?.to_path_buf();

    let scan = tokio::task::spawn_blocking(move || crate::compositions::scan(&root))
        .await
        .map_err(|e| {
            ApiErr::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                ERR_INTERNAL,
                format!("scan compositions: {e}"),
            )
        })?;

    let mut out: Vec<CompositionSummary> = scan
        .compositions
        .iter()
        .map(|c| summarize_composition(&app, c, false))
        .collect();
    out.extend(scan.problems.iter().map(|p| CompositionSummary {
        name: p.dir_name.clone(),
        description: String::new(),
        kind: String::new(),
        arch: None,
        version: None,
        composition_sha256: String::new(),
        name_matches_dir: true,
        last_build: None,
        drift: None,
        hold_off_remaining_secs: None,
        error: Some(p.error.clone()),
    }));
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Json(out))
}

/// GET /api/v1/compositions/{name} -- the descriptor verbatim, its build
/// history, and a real drift assessment.
async fn get_composition(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<CompositionDetail>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let root = compositions_root(&app)?.to_path_buf();
    let scan_name = name.clone();

    let scan = tokio::task::spawn_blocking(move || crate::compositions::scan(&root))
        .await
        .map_err(|e| {
            ApiErr::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                ERR_INTERNAL,
                format!("scan compositions: {e}"),
            )
        })?;

    if let Some(p) = scan.problems.iter().find(|p| p.dir_name == scan_name) {
        // Present but unreadable. 422 rather than 404: reporting it absent
        // would send someone hunting for a directory that is right there.
        return Err(ApiErr::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ERR_BAD_REQUEST,
            format!("{}: {}", p.path.display(), p.error),
        ));
    }
    let c = scan.get(&scan_name).ok_or_else(|| {
        ApiErr::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            format!("no composition '{scan_name}'"),
        )
    })?;

    // Verbatim, not re-serialized: the file is hand-maintained and its
    // comments carry most of the reasoning.
    let composition_toml = std::fs::read_to_string(&c.path).unwrap_or_default();

    let builds = app
        .store
        .composition_builds(&c.dir_name)
        .unwrap_or_default()
        .into_iter()
        .map(|b| ImageBuildSummary {
            build_id: b.build_id,
            run_id: b.run_id,
            published_at: b.published_at,
            composition_sha256: b.descriptor_sha256,
            closure_fingerprint: b.closure_fingerprint,
        })
        .collect();

    let (blocking_app, blocking_c) = (app.clone(), c.clone());
    let summary = tokio::task::spawn_blocking(move || summarize_composition(&blocking_app, &blocking_c, true))
        .await
        .map_err(|e| {
            ApiErr::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                ERR_INTERNAL,
                format!("assess composition: {e}"),
            )
        })?;

    Ok(Json(CompositionDetail {
        summary,
        composition_toml,
        builds,
    }))
}

/// POST /api/v1/compositions/{name}/compose -- queue a compose run now.
///
/// Deliberately ignores `hold_off_secs`. That knob exists to stop the
/// automatic sweep from recomposing on every publish; a human asking for a
/// build is not the sweep guessing, and being told to wait 40 minutes for
/// a rate limit meant for a robot would be absurd.
async fn compose_now(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiErr> {
    // Role only, no scope check. A token's scopes name a registry or a
    // stage repo, and a composition is neither -- it belongs to no registry
    // and publishes to no stage repo. Narrowing an Operator by composition
    // needs a scope kind the token model does not have yet; until it does,
    // pretending to check one by passing (None, None) would read as a
    // constraint while enforcing nothing.
    let claims = require_role(&app, &headers, Role::Operator)?;
    compositions_root(&app)?;
    let overlay = closure_overlay(&body)?;
    let audit_target = match &overlay {
        Some(o) => format!("composition/{name} closure/{}", o.closure),
        None => format!("composition/{name}"),
    };

    let run_id = app
        .scheduler
        .dispatch_run(crate::scheduler::DispatchRequest {
            kind: crate::scheduler::DispatchKind::Composition {
                composition: name.clone(),
                overlay,
            },
            mode: autobuilder_api::BuildMode::Release,
            trigger: Trigger::Manual {
                operator: claims.sub.clone(),
            },
            attestations: Vec::new(),
        })
        .map_err(ApiErr::from)?;

    audit_action(&app, &claims, "composition-compose", &audit_target);

    // Dispatch only persists the rows; without this the compose sits Pending forever.
    app.executor.spawn_run(run_id.clone(), "composition-compose");

    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "run_id": run_id.as_str() })),
    ))
}

/// POST /api/v1/closure-images/gc -- retention over one closure's image
/// store. The dispatcher wrote the store, so it is the one that removes from
/// it: `latest` and `index.json` stay consistent with what is left.
async fn closure_images_gc(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<autobuilder_api::ClosureImagesGcRequest>,
) -> Result<Json<autobuilder_api::ClosureImagesGcResponse>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Operator)?;
    let asked = std::path::PathBuf::from(&req.closure_store);
    let main_images = app.images_root.clone().unwrap_or_else(|| app.state_dir.with_file_name("images"));
    let store = crate::scheduler::ClosureOverlay::confined_store(&asked, &main_images)
        .map_err(ApiErr::bad_request)?;
    // Only a store a closure compose wrote into: the caller names a path,
    // and this deletes under it.
    let recorded = app.store.closure_compose_stores().map_err(ApiErr::from)?;
    if !recorded.iter().any(|r| std::fs::canonicalize(r).is_ok_and(|r| r == store)) {
        return Err(ApiErr::bad_request(format!(
            "no closure compose ever wrote into {}",
            req.closure_store
        )));
    }
    for part in [&req.composition, &req.build_id].into_iter().flatten() {
        if !repo_layout::is_safe_path_component(part) {
            return Err(ApiErr::bad_request(format!("{part:?} is not a single path segment")));
        }
    }
    if req.build_id.is_some() && req.composition.is_none() {
        return Err(ApiErr::bad_request("build_id needs its composition".to_string()));
    }
    let keep = req.keep.map_or(app.compose.keep_builds, |k| k as usize);
    let target = format!(
        "closure-images {} {}",
        req.closure_store,
        req.composition.as_deref().unwrap_or("*")
    );
    let removed = tokio::task::spawn_blocking(move || closure_images_remove(&req, &store, keep))
        .await
        .map_err(|e| ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, e.to_string()))?
        .map_err(ApiErr::from)?;
    // Test results live exactly as long as the build they describe.
    let builds: Vec<(String, String)> = removed
        .iter()
        .map(|r| (r.composition.clone(), r.build_id.clone()))
        .collect();
    crate::image_tests::forget_builds(
        app.store.as_ref(),
        image_tests::blob_store(&app).as_ref(),
        &builds,
    )?;
    audit_action(&app, &claims, "closure-images-gc", &target);
    Ok(Json(autobuilder_api::ClosureImagesGcResponse { removed }))
}

fn closure_images_remove(
    req: &autobuilder_api::ClosureImagesGcRequest,
    store: &std::path::Path,
    keep: usize,
) -> Result<Vec<autobuilder_api::RemovedImage>, crate::Error> {
    let publisher = crate::publisher_images::ImagePublisher::new(
        crate::scheduler::ClosureOverlay::images_root(store),
    );
    let removed = |composition: &str, ids: Vec<String>| {
        ids.into_iter()
            .map(|build_id| autobuilder_api::RemovedImage {
                composition: composition.to_string(),
                build_id,
            })
            .collect::<Vec<_>>()
    };
    if let (Some(c), Some(id)) = (&req.composition, &req.build_id) {
        let gone = publisher.remove_build(c, id)?;
        return Ok(removed(c, gone.then(|| id.clone()).into_iter().collect()));
    }
    let comps = match &req.composition {
        Some(c) => vec![c.clone()],
        None => publisher.compositions(),
    };
    let mut out = Vec::new();
    for c in comps {
        let ids = if keep == 0 {
            publisher.remove_composition(&c)?
        } else {
            publisher.reap(&c, keep)?
        };
        out.extend(removed(&c, ids));
    }
    Ok(out)
}

/// The optional [`autobuilder_api::ComposeRequest`] body: empty (or `{}`)
/// is a stock compose, all three fields a closure compose, anything between
/// a 400 rather than a guess at which was meant.
fn closure_overlay(body: &[u8]) -> Result<Option<crate::scheduler::ClosureOverlay>, ApiErr> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let req: autobuilder_api::ComposeRequest = serde_json::from_slice(body)
        .map_err(|e| ApiErr::bad_request(format!("compose body: {e}")))?;
    match (req.closure, req.closure_store, req.stage_repo) {
        (None, None, None) if req.patch.is_some() => Err(ApiErr::bad_request(
            "a package patch applies to a closure compose only".to_string(),
        )),
        (None, None, None) => Ok(None),
        (Some(closure), Some(store), Some(stage_repo)) => Ok(Some(crate::scheduler::ClosureOverlay {
            closure,
            store: std::path::PathBuf::from(store),
            stage_repo,
            patch: req.patch,
        })),
        _ => Err(ApiErr::bad_request(
            "a closure compose needs closure, closure_store and stage_repo together".to_string(),
        )),
    }
}

async fn list_registries(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<RegistrySummary>>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let (registries, stage_repos) = {
        let topo = app.topology();
        (topo.registries.clone(), topo.stage_repos.clone())
    };
    let out = tokio::task::spawn_blocking(move || {
        registries
            .iter()
            .map(|cfg| {
                let primary = crate::config::primary_repo_for(&stage_repos, &cfg.name)
                    .map(|s| s.name.as_str())
                    .unwrap_or_default();
                RegistrySummary {
                    name: RegistryName::from(cfg.name.as_str()),
                    stage_repo: autobuilder_api::StageRepoName::from(primary),
                    recipes_total: count_registry_recipes(&cfg.local_path),
                    git_sha: None,
                }
            })
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|e| {
        ApiErr::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_INTERNAL,
            format!("count recipes: {e}"),
        )
    })?;
    Ok(Json(out))
}

/// A recipe directory whose `recipe.toml` would not read or parse,
/// listed beside the good ones instead of failing the whole listing.
#[derive(Debug, Serialize)]
struct RecipeProblem {
    recipe: String,
    error: String,
}

#[derive(Debug, Serialize)]
struct RecipeListing {
    recipes: Vec<RecipeSummary>,
    problems: Vec<RecipeProblem>,
}

async fn list_registry_recipes(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<RecipeListing>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Viewer)?;
    require_scope(&app, &claims, Some(name.as_str()), None)?;
    let cfg = registry_by_name(&app, &name)?;
    let local_path = cfg.local_path.clone();
    let mut out = tokio::task::spawn_blocking(move || scan_registry_recipes(&local_path))
        .await
        .map_err(|e| {
            ApiErr::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                ERR_INTERNAL,
                format!("list recipes: {e}"),
            )
        })?;
    out.recipes.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
    Ok(Json(out))
}

async fn get_registry_recipe(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path((name, recipe)): Path<(String, String)>,
) -> Result<Json<RecipeDetail>, ApiErr> {
    let claims = require_role(&app, &headers, Role::Viewer)?;
    require_scope(&app, &claims, Some(name.as_str()), None)?;
    let cfg = registry_by_name(&app, &name)?;
    validate_recipe_name(&recipe)?;
    let recipe_dir = cfg.local_path.recipe_dir(&recipe);
    // is_dir stat + recipe.toml read + recursive file walk are all
    // blocking; run them on spawn_blocking so a large recipe tree or
    // slow disk does not stall the async executor.
    let detail = tokio::task::spawn_blocking(move || -> Result<RecipeDetail, ApiErr> {
        if !recipe_dir.is_dir() {
            return Err(ApiErr::new(
                StatusCode::NOT_FOUND,
                ERR_NOT_FOUND,
                format!("recipe {recipe} in registry {name}"),
            ));
        }
        let (recipe_toml, parsed) = if is_spk_recipe(&recipe_dir) {
            load_recipe(&recipe_dir).map_err(|reason| {
                ApiErr::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ERR_INTERNAL,
                    format!("spk/ in {}: {reason}", recipe_dir.display()),
                )
            })?
        } else {
            let recipe_toml = read_required(&recipe_dir.join("recipe.toml"))?;
            let parsed = parse_recipe_canonical(&recipe_toml, &recipe_dir).map_err(|reason| {
                ApiErr::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ERR_INTERNAL,
                    format!("recipe.toml in {}: {reason}", recipe_dir.display()),
                )
            })?;
            (recipe_toml, parsed)
        };
        let patches = read_patch_filenames(&recipe_toml);
        let files = read_recipe_files(&recipe_dir);
        Ok(RecipeDetail {
            name: RecipeName::from(parsed.recipe.name.as_str()),
            version: parsed.recipe.version,
            release: parsed.recipe.release,
            recipe_toml,
            patches,
            files,
        })
    })
    .await
    .map_err(|e| {
        ApiErr::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_INTERNAL,
            format!("get recipe: {e}"),
        )
    })??;
    Ok(Json(detail))
}

/// Returns an owned clone (not a borrow): the topology lives behind an
/// RwLock, so a reference would outlive the read guard.
fn registry_by_name(app: &AppState, name: &str) -> Result<RegistryConfig, ApiErr> {
    app.topology()
        .registries
        .iter()
        .find(|r| r.name == name)
        .cloned()
        .ok_or_else(|| {
            ApiErr::new(
                StatusCode::NOT_FOUND,
                ERR_NOT_FOUND,
                format!("registry {name}"),
            )
        })
}

fn validate_recipe_name(name: &str) -> Result<(), ApiErr> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(ApiErr::new(
            StatusCode::BAD_REQUEST,
            ERR_BAD_REQUEST,
            format!("invalid recipe name '{name}'"),
        ));
    }
    Ok(())
}

fn read_required(path: &std::path::Path) -> Result<String, ApiErr> {
    std::fs::read_to_string(path).map_err(|e| {
        ApiErr::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_INTERNAL,
            format!("read {}: {e}", path.display()),
        )
    })
}

/// Extract patch filenames from the recipe.toml `[[patch]]` array,
/// in apply order. A best-effort parse: malformed or empty recipes
/// yield an empty list (the calling endpoint is read-only and must
/// not propagate a parse error from a foreign recipe to the
/// reviewer). A `RecipeDetail` consumer can always re-parse
/// `recipe_toml` if it needs the full structured form.
fn read_patch_filenames(recipe_toml: &str) -> Vec<String> {
    #[derive(serde::Deserialize)]
    struct Outer {
        #[serde(default, rename = "patch")]
        patch: Vec<PatchFile>,
    }
    #[derive(serde::Deserialize)]
    struct PatchFile {
        #[serde(default)]
        file: String,
    }
    let Ok(parsed) = toml::from_str::<Outer>(recipe_toml) else {
        return Vec::new();
    };
    parsed
        .patch
        .into_iter()
        .map(|p| p.file)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Per-file display cap. A recipe's largest text artifact in
/// practice is a patch; an upstream-key.asc or a stray binary
/// should not be slurped into a JSON response, so anything past
/// this is reported by size with no `text`.
const MAX_RECIPE_FILE_BYTES: u64 = 256 * 1024;

/// Every regular file under `recipe_dir` except `recipe.toml`,
/// which `RecipeDetail` already carries verbatim. Recurses into
/// subdirectories (patches/, source/); symlinks and specials are
/// skipped (a directory traversal can't escape via a link). Read
/// errors drop the offending file rather than failing the whole
/// view -- the recipe is still browsable. Sorted by relative path.
fn read_recipe_files(recipe_dir: &std::path::Path) -> Vec<RecipeFile> {
    let mut out = Vec::new();
    collect_recipe_files(recipe_dir, recipe_dir, &mut out);
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn collect_recipe_files(root: &std::path::Path, dir: &std::path::Path, out: &mut Vec<RecipeFile>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if kind.is_dir() {
            collect_recipe_files(root, &path, out);
        } else if kind.is_file() {
            if let Some(f) = read_recipe_file(root, &path) {
                out.push(f);
            }
        }
        // Symlinks / specials are intentionally skipped.
    }
}

fn read_recipe_file(root: &std::path::Path, path: &std::path::Path) -> Option<RecipeFile> {
    let name = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    if name == "recipe.toml" {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let len = bytes.len() as u64;
    if len > MAX_RECIPE_FILE_BYTES {
        return Some(RecipeFile {
            name,
            bytes: len,
            text: None,
            note: Some(format!("{len} bytes; too large to display inline")),
        });
    }
    match String::from_utf8(bytes) {
        Ok(text) => Some(RecipeFile {
            name,
            bytes: len,
            text: Some(text),
            note: None,
        }),
        Err(_) => Some(RecipeFile {
            name,
            bytes: len,
            text: None,
            note: Some(format!("binary file ({len} bytes)")),
        }),
    }
}

/// Parse recipe.toml through autobuilder-core's canonical parser --
/// the exact code the build pipeline runs, so the read endpoints
/// accept (and reject) precisely what a build would. `recipe_dir`
/// anchors in-tree source digests and patch path resolution.
fn parse_recipe_canonical(
    toml_str: &str,
    recipe_dir: &std::path::Path,
) -> Result<autobuilder_core::RecipeToml, String> {
    autobuilder_core::parse_recipe_text(toml_str, recipe_dir).map_err(|e| e.to_string())
}

/// Recipe directories under `<local_path>/recipes/`: every subdir
/// holding a `recipe.toml` file, sorted by name.
fn recipe_dirs(local_path: &std::path::Path) -> Vec<(String, std::path::PathBuf)> {
    let Ok(entries) = std::fs::read_dir(local_path.recipes_dir()) else {
        return Vec::new();
    };
    let mut out: Vec<(String, std::path::PathBuf)> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .filter(|(_, dir)| dir.join("recipe.toml").is_file() || is_spk_recipe(dir))
        .collect();
    out.sort();
    out
}

/// A Debian-shaped recipe (SPK-DIR.md): an `spk/` directory and no `recipe.toml`.
fn is_spk_recipe(dir: &std::path::Path) -> bool {
    dir.join("spk").join("control").is_file() && !dir.join("recipe.toml").exists()
}

/// A recipe's document as `recipe.toml` text plus its parsed form, from
/// `recipe.toml` or from `spk/` (read into the same document and printed as
/// TOML, so the API keeps showing one shape).
fn load_recipe(dir: &std::path::Path) -> Result<(String, autobuilder_core::RecipeToml), String> {
    if !is_spk_recipe(dir) {
        let text = std::fs::read_to_string(dir.join("recipe.toml"))
            .map_err(|e| format!("read recipe.toml: {e}"))?;
        let parsed = parse_recipe_canonical(&text, dir)?;
        return Ok((text, parsed));
    }
    let spk = dir.join("spk");
    let doc = spk_dir::read(&spk).map_err(|e| format!("read {}: {e}", spk.display()))?;
    let text = toml::to_string(&doc).map_err(|e| format!("render {}: {e}", spk.display()))?;
    let parsed = autobuilder_core::parse_recipe(dir).map_err(|e| e.to_string())?;
    Ok((text, parsed))
}

/// Cheap recipe count for the registries list, without the full parse:
/// always `recipes + problems` of the listing.
fn count_registry_recipes(local_path: &std::path::Path) -> u32 {
    u32::try_from(recipe_dirs(local_path).len()).unwrap_or(u32::MAX)
}

fn scan_registry_recipes(local_path: &std::path::Path) -> RecipeListing {
    let mut out = RecipeListing { recipes: Vec::new(), problems: Vec::new() };
    for (dir_name, dir) in recipe_dirs(local_path) {
        let (parsed, content) = match load_recipe(&dir).map(|(text, p)| (p, text)) {
            Ok(v) => v,
            Err(error) => {
                out.problems.push(RecipeProblem { recipe: dir_name, error });
                continue;
            }
        };
        let has_patches = !read_patch_filenames(&content).is_empty();
        // The canonical header carries description as a (possibly
        // empty) String; the wire summary keeps Option semantics.
        let description = Some(parsed.recipe.description).filter(|d| !d.is_empty());
        out.recipes.push(RecipeSummary {
            name: RecipeName::from(parsed.recipe.name.as_str()),
            version: parsed.recipe.version,
            release: parsed.recipe.release,
            description,
            license_hint: Some(parsed.recipe.license_hint),
            build_deps_count: parsed.build_deps.needed.len() as u32,
            has_patches,
        });
    }
    out
}

#[derive(Debug, Default, Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
}

async fn audit_tail(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Vec<crate::state::AuditEntry>>, ApiErr> {
    // Audit is a read surface and the dashboard's main job is "show
    // what happened"; gating it harder than `GET /jobs` doesn't earn
    // anything in the v0 loopback model. See commit landing this
    // change for the design note.
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let limit = q.limit.unwrap_or(50).min(1000);
    let entries = app.store.audit_tail(limit).map_err(ApiErr::from)?;
    Ok(Json(entries))
}

fn parse_job_state(s: &str) -> Result<JobState, &'static str> {
    match s {
        "pending" => Ok(JobState::Pending),
        "running" => Ok(JobState::Running),
        "succeeded" => Ok(JobState::Succeeded),
        "failed" => Ok(JobState::Failed),
        "skipped" => Ok(JobState::Skipped),
        "cancelled" => Ok(JobState::Cancelled),
        "interrupted" => Ok(JobState::Interrupted),
        _ => Err("invalid job state filter"),
    }
}
