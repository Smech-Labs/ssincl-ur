//! HTTP+JSON API server.
//!
//! Wires the existing trait implementations into `axum` routes. Auth
//! is PASETO bearer tokens via [`TokenVerifier`]; the role hierarchy
//! (admin > operator > viewer; signer orthogonal) is checked per
//! endpoint via [`require_role`]. JSON encoding/decoding is via
//! `autobuilder-api` wire types; nothing is invented in-crate.
//!
//! Status:
//!
//! - Implemented this session: GET /api/v1/jobs (+ JobFilter via query
//!   params), GET /api/v1/jobs/{id}, POST /api/v1/jobs, GET
//!   /api/v1/registries, GET /api/v1/audit. All wired against the
//!   live SqliteStateStore + LocalScheduler + PasetoTokenVerifier.
//! - Deferred: DELETE /api/v1/jobs/{id} (depends on Scheduler
//!   cancellation, which is stubbed), GET /api/v1/jobs/{id}/log and
//!   /events (SSE -- needs StateStore::list_events first), POST
//!   /api/v1/registries/{name}/refresh, /stage-repo/* passthroughs.
//!
//! Tests bypass the network layer entirely via `tower::ServiceExt::
//! oneshot`. The handlers run; only the listener is mocked.

use std::sync::Arc;

use autobuilder_api::{
    ApiError, ERR_BAD_REQUEST, ERR_CONFLICT, ERR_FORBIDDEN, ERR_INTERNAL, ERR_NOT_FOUND,
    ERR_NOT_IMPLEMENTED, ERR_UNAUTHORIZED, Job, JobState, JobSubmitRequest, RegistryName,
    RegistrySummary, Role, Run, RunId, TokenClaims, Trigger,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event, Sse},
    },
    routing::get,
};
use std::convert::Infallible;
use tokio_stream::{Stream, StreamExt as _};
use tokio_stream::wrappers::BroadcastStream;
use serde::Deserialize;

use crate::Error;
use crate::auth::{AuthorizationDecision, TokenVerifier};
use crate::config::RegistryConfig;
use crate::executor::LayerExecutor;
use crate::scheduler::{DispatchRequest, Scheduler};
use crate::state::{JobFilter, StateStore};

/// Application state shared with every handler. All fields are
/// reference-counted; `AppState` clones are cheap.
#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn StateStore>,
    pub scheduler: Arc<dyn Scheduler>,
    pub verifier: Arc<dyn TokenVerifier>,
    pub executor: Arc<LayerExecutor>,
    pub registries: Arc<Vec<RegistryConfig>>,
    pub events: Arc<crate::event_bus::EventBus>,
    /// State directory root. The `/jobs/{id}/log` handler reads
    /// `<state_dir>/logs/<job-id>.log` from here -- the same path
    /// the SubprocessWorkerHarness writes to.
    pub state_dir: std::path::PathBuf,
}

/// Build the API router with all v1 endpoints attached.
pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/jobs", get(list_jobs).post(submit_job))
        .route("/api/v1/jobs/{id}", get(get_job).delete(cancel_job))
        .route("/api/v1/jobs/{id}/events", get(job_events_stream))
        .route("/api/v1/jobs/{id}/log", get(job_log_stream))
        .route("/api/v1/registries", get(list_registries))
        .route(
            "/api/v1/registries/{name}/refresh",
            axum::routing::post(refresh_registry),
        )
        .route("/api/v1/audit", get(audit_tail))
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
            Error::RegistryUnknown(_) | Error::StageRepoUnknown(_) => {
                ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, e.to_string())
            }
            Error::Unauthorized { message } => ApiErr::unauthorized(message),
            Error::Forbidden { message } => ApiErr::forbidden(message),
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
}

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
    };
    let jobs = app.store.list_jobs(&filter).map_err(ApiErr::from)?;
    Ok(Json(jobs))
}

async fn get_job(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Job>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let job_id = autobuilder_api::JobId::from(id.as_str());
    let job = app
        .store
        .get_job(&job_id)
        .map_err(ApiErr::from)?
        .ok_or_else(|| ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, format!("job {id}")))?;
    Ok(Json(job))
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
    let _ = require_role(&app, &headers, Role::Operator)?;
    let job_id = autobuilder_api::JobId::from(id.as_str());
    let job = app
        .store
        .get_job(&job_id)
        .map_err(ApiErr::from)?
        .ok_or_else(|| ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, format!("job {id}")))?;
    app.scheduler
        .cancel_run(&job.run_id)
        .map_err(ApiErr::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn submit_job(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<JobSubmitRequest>,
) -> Result<(StatusCode, Json<Run>), ApiErr> {
    let claims = require_role(&app, &headers, Role::Operator)?;
    require_scope(&app, &claims, Some(req.registry.as_str()), None)?;

    let dispatch = DispatchRequest {
        registry: req.registry,
        recipe: req.recipe,
        mode: req.mode,
        trigger: Trigger::Manual {
            operator: claims.sub.clone(),
        },
    };
    let run_id = app
        .scheduler
        .dispatch_run(dispatch)
        .map_err(ApiErr::from)?;

    // Fire-and-forget execution on a blocking task. Test setups using
    // NoopWorkerHarness see the run complete almost immediately; real
    // workers run for as long as builds take.
    let exec = app.executor.clone();
    let id_for_task = run_id.clone();
    tokio::task::spawn_blocking(move || {
        if let Err(e) = exec.execute_run(&id_for_task) {
            eprintln!("execute_run({}) failed: {e}", id_for_task.as_str());
        }
    });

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
struct EventsQuery {
    after: Option<i64>,
    limit: Option<usize>,
}

/// SSE stream of a job's events: replay snapshot at connect time,
/// then live-tail any events that arrive after.
///
/// Subscribe-before-replay order is load-bearing: the subscriber
/// captures any in-flight publish while we read the snapshot, so no
/// event is dropped. The replay's max cursor de-duplicates messages
/// that appear in both streams.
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

    // Subscribe FIRST. Any publish that happens before we read the
    // replay arrives at the live receiver; the cursor-greater-than
    // filter below de-duplicates messages that also appear in the
    // replay snapshot.
    let receiver = app.events.subscribe();

    let limit = q.limit.unwrap_or(1000).min(10_000);
    let replay = app
        .store
        .list_events(&job_id, q.after, limit)
        .map_err(ApiErr::from)?;
    let replay_max = replay
        .iter()
        .map(|(c, _)| *c)
        .max()
        .unwrap_or(q.after.unwrap_or(0));

    let replay_stream = tokio_stream::iter(replay.into_iter().map(|(cursor, event)| {
        Ok::<_, Infallible>(make_sse_event(cursor, &event))
    }));

    let job_id_filter = job_id.clone();
    let live_stream = BroadcastStream::new(receiver).filter_map(move |result| match result {
        Ok(msg) if msg.job_id == job_id_filter && msg.cursor > replay_max => {
            Some(Ok::<_, Infallible>(make_sse_event(msg.cursor, &msg.event)))
        }
        // Wrong-job messages and lagged-receiver errors are skipped.
        // A lagged subscriber recovers via reconnect-with-?after; the
        // stream itself stays open.
        _ => None,
    });

    let merged = replay_stream.chain(live_stream);
    Ok(Sse::new(merged))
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
}

/// SSE replay of a job's captured stdout+stderr log file. v0 is
/// replay-only -- read what's currently on disk and stream the
/// lines once; the connection closes when the file is exhausted.
/// Live-tail (file-growth polling) lands as a follow-up.
///
/// Each emitted SSE event:
///
/// - id: byte offset of the start of the line (so reconnecting
///   clients can resume with `?after=<id>`).
/// - data: the line bytes as a UTF-8-lossy String, with any trailing
///   `\n` stripped.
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
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            return Err(ApiErr::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                ERR_INTERNAL,
                format!("read log {}: {e}", path.display()),
            ));
        }
    };

    let limit = q.limit.unwrap_or(10_000).min(100_000);
    let mut events = Vec::new();
    let mut offset: u64 = 0;
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        let line_offset = offset;
        offset += line.len() as u64;
        let visible = q.after.map_or(true, |c| line_offset > c);
        if !visible {
            continue;
        }
        let line_no_nl = line.strip_suffix(b"\n").unwrap_or(line);
        let text = String::from_utf8_lossy(line_no_nl).into_owned();
        events.push(
            Event::default()
                .id(line_offset.to_string())
                .data(text),
        );
        if events.len() >= limit {
            break;
        }
    }

    let stream = tokio_stream::iter(events.into_iter().map(Ok::<_, Infallible>));
    Ok(Sse::new(stream))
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

    let cfg = app
        .registries
        .iter()
        .find(|r| r.name == name)
        .ok_or_else(|| {
            ApiErr::new(
                StatusCode::NOT_FOUND,
                ERR_NOT_FOUND,
                format!("registry {name}"),
            )
        })?;

    // autobuilder_deps::load parses registry.toml + every recipe's
    // sources.toml and cross-checks; an error here means the on-disk
    // registry is malformed.
    autobuilder_deps::load(&cfg.local_path).map_err(|e| Error::Deps(e))?;
    Ok(StatusCode::ACCEPTED)
}

async fn list_registries(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<RegistrySummary>>, ApiErr> {
    let _ = require_role(&app, &headers, Role::Viewer)?;
    let mut out = Vec::with_capacity(app.registries.len());
    for cfg in app.registries.iter() {
        out.push(RegistrySummary {
            name: RegistryName::from(cfg.name.as_str()),
            seed: String::new(),
            stage_repo: autobuilder_api::StageRepoName::from(cfg.default_stage_repo.as_str()),
            recipes_total: 0,
            git_sha: None,
        });
    }
    Ok(Json(out))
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
    let _ = require_role(&app, &headers, Role::Admin)?;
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
        _ => Err("invalid job state filter"),
    }
}

// `_CONFLICT` is unused by current handlers but pinned for the
// promotion endpoint and DELETE /jobs/{id} that land next. Suppress
// the dead-code warning explicitly.
#[allow(dead_code)]
const _: &str = ERR_CONFLICT;
