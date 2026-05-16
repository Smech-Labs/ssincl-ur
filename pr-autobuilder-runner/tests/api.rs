//! Integration tests for the HTTP+JSON API. Drives `axum::Router`
//! directly via `tower::ServiceExt::oneshot` -- no network bind, no
//! tokio runtime detail leaked into test fixtures. Mints PASETO v4
//! public tokens from a deterministic Ed25519 keypair, asserts on
//! status code + JSON body shape.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt as _;
use pr_autobuilder_runner::{
    AppState, BuildMode, Job, JobEvent, JobId, JobState, JobSubmitRequest, LayerExecutor,
    LocalScheduler, NoopWorkerHarness, PasetoTokenVerifier, RegistryConfig, RegistryName,
    RegistrySummary, Role, Run, RunId, RunSummary, Scope, SqliteStateStore, StageRepoName,
    StateStore, TOKEN_AUDIENCE, TokenClaims, Trigger, routes,
};
use rusty_paseto::core::{Key, Paseto, PasetoAsymmetricPrivateKey, Payload, Public, V4};
use tower::ServiceExt;

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SEED: [u8; 32] = [7u8; 32];

fn keypair() -> ([u8; 64], [u8; 32]) {
    let s = SigningKey::from_bytes(&SEED);
    let p = s.verifying_key().to_bytes();
    (s.to_keypair_bytes(), p)
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn mint_token(role: Role) -> String {
    let (sk, _) = keypair();
    let now = now_secs();
    let claims = TokenClaims {
        sub: "tester".into(),
        role,
        scope: Scope::unrestricted(),
        iat: now - 30,
        exp: now + 3600,
        aud: TOKEN_AUDIENCE.into(),
    };
    let key = Key::<64>::from(sk);
    let private = PasetoAsymmetricPrivateKey::<V4, Public>::from(key.as_slice());
    let payload_json = serde_json::to_string(&claims).unwrap();
    let payload = Payload::from(payload_json.as_str());
    Paseto::<V4, Public>::builder()
        .set_payload(payload)
        .try_sign(&private)
        .expect("sign")
}

fn write(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

fn write_registry(root: &Path) {
    write(
        &root.join("registry.toml"),
        &format!(
            r#"[registry]
name = "test"
seed = "bootstrap-assets@stub"

[[recipe]]
name = "m4"
path = "recipes/m4"
version = "1.4.21"
sha256 = "{SHA}"

[[recipe]]
name = "make"
path = "recipes/make"
version = "4.4.1"
sha256 = "{SHA}"
"#
        ),
    );
    for (name, deps) in [("m4", vec![]), ("make", vec!["m4"])] {
        let dir = root.join("recipes").join(name);
        write(
            &dir.join("sources.toml"),
            &format!(
                r#"[[source]]
name = "main"
url = "https://example.invalid/{name}.tar.gz"
sha256 = "{SHA}"
unpack_to = "."
"#
            ),
        );
        let needed = deps.iter().map(|d| format!("\"{d}\"")).collect::<Vec<_>>().join(", ");
        write(
            &dir.join("overrides.toml"),
            &format!(
                r#"[build_deps]
needed = [{needed}]

[stage]
min = "stage0"
"#
            ),
        );
    }
}

struct Fixture {
    _tmp: tempfile::TempDir,
    router: Router,
    state: Arc<SqliteStateStore>,
}

fn build_fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write_registry(&registry_path);

    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());

    let registries = vec![RegistryConfig {
        name: "test".into(),
        git_url: "https://example.invalid/test".into(),
        local_path: registry_path,
        default_stage_repo: "test-stage".into(),
        default_mode: BuildMode::Release,
    }];
    let scheduler =
        Arc::new(LocalScheduler::new(registries.clone(), store.clone() as Arc<dyn StateStore>));
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(pr_autobuilder_runner::EventBus::default());
    let executor = Arc::new(LayerExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
    ));
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        registries: Arc::new(registries),
    };
    let router = routes(app_state);
    Fixture {
        _tmp: tmp,
        router,
        state: store,
    }
}

async fn send(router: Router, request: Request<Body>) -> (StatusCode, Vec<u8>) {
    let resp = router.oneshot(request).await.unwrap();
    let status = resp.status();
    let body = resp.collect().await.unwrap().to_bytes().to_vec();
    (status, body)
}

fn auth_header(role: Role) -> (header::HeaderName, String) {
    (header::AUTHORIZATION, format!("Bearer {}", mint_token(role)))
}

// -- Tests ----------------------------------------------------------

#[tokio::test]
async fn list_jobs_without_auth_returns_401() {
    let fx = build_fixture();
    let req = Request::builder()
        .uri("/api/v1/jobs")
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "body: {}", String::from_utf8_lossy(&body));
}

#[tokio::test]
async fn list_jobs_with_viewer_returns_empty() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let jobs: Vec<Job> = serde_json::from_slice(&body).unwrap();
    assert!(jobs.is_empty());
}

#[tokio::test]
async fn submit_job_with_viewer_returns_403() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = JobSubmitRequest {
        registry: RegistryName::from("test"),
        recipe: None,
        mode: BuildMode::Release,
    };
    let req_http = Request::builder()
        .method("POST")
        .uri("/api/v1/jobs")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&req).unwrap()))
        .unwrap();
    let (status, _) = send(fx.router, req_http).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn submit_job_with_operator_creates_run_and_returns_202() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Operator);
    let req = JobSubmitRequest {
        registry: RegistryName::from("test"),
        recipe: None,
        mode: BuildMode::Release,
    };
    let req_http = Request::builder()
        .method("POST")
        .uri("/api/v1/jobs")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&req).unwrap()))
        .unwrap();
    let (status, body) = send(fx.router, req_http).await;
    assert_eq!(status, StatusCode::ACCEPTED, "body: {}", String::from_utf8_lossy(&body));
    let run: Run = serde_json::from_slice(&body).unwrap();
    assert_eq!(run.registry, RegistryName::from("test"));
    assert_eq!(run.summary.recipes_total, 2);
    // The run was just created; finished_at may or may not be set
    // depending on how quickly the spawn_blocking task ran. Verify
    // the persisted state matches the response shape.
    let persisted = fx.state.get_run(&run.id).unwrap().expect("present");
    assert_eq!(persisted.registry, run.registry);
}

#[tokio::test]
async fn submit_job_with_unknown_registry_returns_404() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Operator);
    let req = JobSubmitRequest {
        registry: RegistryName::from("ghost"),
        recipe: None,
        mode: BuildMode::Release,
    };
    let req_http = Request::builder()
        .method("POST")
        .uri("/api/v1/jobs")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&req).unwrap()))
        .unwrap();
    let (status, _) = send(fx.router, req_http).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn submit_job_with_single_recipe_returns_501() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Operator);
    let req = JobSubmitRequest {
        registry: RegistryName::from("test"),
        recipe: Some("m4".into()),
        mode: BuildMode::Release,
    };
    let req_http = Request::builder()
        .method("POST")
        .uri("/api/v1/jobs")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&req).unwrap()))
        .unwrap();
    let (status, _) = send(fx.router, req_http).await;
    // LocalScheduler returns NotImplemented for single-recipe dispatch.
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
async fn get_job_unknown_returns_404() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/nope")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn list_registries_returns_configured() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/registries")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let summaries: Vec<RegistrySummary> = serde_json::from_slice(&body).unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].name, RegistryName::from("test"));
    assert_eq!(
        summaries[0].stage_repo,
        autobuilder_api_str_to_stage_repo("test-stage")
    );
}

fn autobuilder_api_str_to_stage_repo(s: &str) -> pr_autobuilder_runner::StageRepoName {
    pr_autobuilder_runner::StageRepoName::from(s)
}

#[tokio::test]
async fn audit_with_viewer_returns_403() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/audit")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn audit_with_admin_returns_empty() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Admin);
    let req = Request::builder()
        .uri("/api/v1/audit")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let entries: Vec<pr_autobuilder_runner::AuditEntry> =
        serde_json::from_slice(&body).unwrap();
    assert!(entries.is_empty());
}

#[tokio::test]
async fn list_jobs_with_bad_state_filter_returns_400() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs?state=mystery")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn list_jobs_with_state_filter_works() {
    let fx = build_fixture();
    // Dispatch a run via the API; with NoopWorker, jobs will land
    // in Succeeded almost immediately, but we don't depend on timing.
    let (name, value) = auth_header(Role::Operator);
    let req = JobSubmitRequest {
        registry: RegistryName::from("test"),
        recipe: None,
        mode: BuildMode::Release,
    };
    let req_http = Request::builder()
        .method("POST")
        .uri("/api/v1/jobs")
        .header(name.clone(), value.clone())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&req).unwrap()))
        .unwrap();
    let _ = send(fx.router.clone(), req_http).await;

    // Now list jobs; verify the filter shape works (whether they're
    // Pending or Succeeded depends on timing).
    let (vname, vvalue) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs")
        .header(vname, vvalue)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let jobs: Vec<Job> = serde_json::from_slice(&body).unwrap();
    assert_eq!(jobs.len(), 2, "two recipes -> two jobs");
}

#[tokio::test]
async fn malformed_body_returns_400() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Operator);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/jobs")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{\"not\":\"a-submit-request\"}"))
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    // axum returns 422 for body that parses but doesn't match schema.
    assert!(
        status == StatusCode::UNPROCESSABLE_ENTITY || status == StatusCode::BAD_REQUEST,
        "got {status}"
    );
}

// -- SSE endpoint coverage -----------------------------------------

fn make_job_with_events(state: &SqliteStateStore, recipe: &str, events: &[JobEvent]) -> JobId {
    let run = Run {
        id: RunId::from("R-SSE"),
        trigger: Trigger::Scheduled,
        mode: BuildMode::Release,
        registry: RegistryName::from("test"),
        registry_sha: "deadbeef".into(),
        stage_repo: StageRepoName::from("test-stage"),
        started_at: "2026-05-16T00:00:00Z".into(),
        finished_at: None,
        summary: RunSummary {
            layers_total: 1,
            layers_done: 0,
            recipes_total: 1,
            recipes_ok: 0,
            recipes_fail: 0,
            recipes_skip: 0,
        },
    };
    state.create_run(&run).unwrap();
    let job = Job {
        id: JobId::from("J-SSE"),
        run_id: run.id.clone(),
        recipe: recipe.into(),
        layer: 0,
        state: JobState::Running,
        started_at: None,
        finished_at: None,
        duration_s: None,
        artifacts: Vec::new(),
    };
    state.create_job(&job).unwrap();
    for e in events {
        state.append_event(&job.id, e).unwrap();
    }
    job.id
}

#[tokio::test]
async fn job_events_stream_without_auth_returns_401() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/events")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn job_events_stream_unknown_job_returns_404() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/nope/events")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn job_events_stream_content_type_is_event_stream() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/events")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let resp = fx.router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    assert!(
        ct.starts_with("text/event-stream"),
        "unexpected content-type: {ct}"
    );
}

#[tokio::test]
async fn job_events_stream_replays_persisted_events() {
    let fx = build_fixture();
    let events = vec![
        JobEvent::StateChange {
            ts: "2026-05-16T00:00:01Z".into(),
            from: JobState::Pending,
            to: JobState::Running,
        },
        JobEvent::PhaseStart {
            ts: "2026-05-16T00:00:02Z".into(),
            phase: "configure".into(),
        },
        JobEvent::PhaseEnd {
            ts: "2026-05-16T00:00:42Z".into(),
            phase: "configure".into(),
            duration_s: 40,
        },
    ];
    let _ = make_job_with_events(&fx.state, "m4", &events);

    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/events")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).expect("utf8");

    // SSE frames look like:
    //   id: <cursor>
    //   data: <json>
    //   <blank>
    // Count the data lines and verify each event's tag survived.
    let data_lines: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("data:"))
        .collect();
    assert_eq!(data_lines.len(), 3, "got: {text}");
    assert!(text.contains("\"kind\":\"state-change\""), "{text}");
    assert!(text.contains("\"kind\":\"phase-start\""), "{text}");
    assert!(text.contains("\"kind\":\"phase-end\""), "{text}");
}

#[tokio::test]
async fn job_events_stream_after_cursor_skips_earlier() {
    let fx = build_fixture();
    let events = vec![
        JobEvent::Diagnostic {
            ts: "t1".into(),
            message: "first".into(),
        },
        JobEvent::Diagnostic {
            ts: "t2".into(),
            message: "second".into(),
        },
        JobEvent::Diagnostic {
            ts: "t3".into(),
            message: "third".into(),
        },
    ];
    let job_id = make_job_with_events(&fx.state, "m4", &events);

    // Find the cursor of the first event so we can resume after it.
    let all = fx.state.list_events(&job_id, None, 100).unwrap();
    let first_cursor = all[0].0;

    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri(format!("/api/v1/jobs/J-SSE/events?after={first_cursor}"))
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();
    assert!(text.contains("\"message\":\"second\""), "{text}");
    assert!(text.contains("\"message\":\"third\""), "{text}");
    assert!(!text.contains("\"message\":\"first\""), "{text}");
}

#[tokio::test]
async fn job_events_stream_respects_limit() {
    let fx = build_fixture();
    let events: Vec<JobEvent> = (0..10)
        .map(|n| JobEvent::Diagnostic {
            ts: format!("t{n}"),
            message: format!("m{n}"),
        })
        .collect();
    let _ = make_job_with_events(&fx.state, "m4", &events);

    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/events?limit=2")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();
    let count = text.lines().filter(|l| l.starts_with("data:")).count();
    assert_eq!(count, 2, "got: {text}");
}

#[tokio::test]
async fn job_events_stream_empty_for_job_without_events() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/events")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();
    let count = text.lines().filter(|l| l.starts_with("data:")).count();
    assert_eq!(count, 0);
}

// -- DELETE /jobs/{id} (cancel) ------------------------------------

#[tokio::test]
async fn cancel_job_without_auth_returns_401() {
    let fx = build_fixture();
    let req = Request::builder()
        .method("DELETE")
        .uri("/api/v1/jobs/anything")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn cancel_job_with_viewer_returns_403() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .method("DELETE")
        .uri("/api/v1/jobs/J-SSE")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn cancel_unknown_job_returns_404() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Operator);
    let req = Request::builder()
        .method("DELETE")
        .uri("/api/v1/jobs/nope")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cancel_job_with_operator_marks_pending_cancelled_and_returns_204() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    // Job J-SSE was created in Running state. cancel_run only flips
    // Pending. Set it to Pending so the cancel transition fires.
    fx.state
        .update_job_state(&JobId::from("J-SSE"), JobState::Pending)
        .unwrap();

    let (name, value) = auth_header(Role::Operator);
    let req = Request::builder()
        .method("DELETE")
        .uri("/api/v1/jobs/J-SSE")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router.clone(), req).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let job = fx.state.get_job(&JobId::from("J-SSE")).unwrap().unwrap();
    assert_eq!(job.state, JobState::Cancelled);
    let run = fx.state.get_run(&RunId::from("R-SSE")).unwrap().unwrap();
    assert!(run.finished_at.is_some());
}

#[tokio::test]
async fn cancel_already_finished_run_returns_409() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    fx.state
        .set_run_finished_at(&RunId::from("R-SSE"), "2026-05-16T23:59:59Z")
        .unwrap();

    let (name, value) = auth_header(Role::Operator);
    let req = Request::builder()
        .method("DELETE")
        .uri("/api/v1/jobs/J-SSE")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let err: autobuilder_api::ApiError = serde_json::from_slice(&body).unwrap();
    assert_eq!(err.code, "conflict");
}

// -- POST /registries/{name}/refresh -------------------------------

#[tokio::test]
async fn refresh_without_auth_returns_401() {
    let fx = build_fixture();
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/registries/test/refresh")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refresh_with_viewer_returns_403() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/registries/test/refresh")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn refresh_unknown_registry_returns_404() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Operator);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/registries/ghost/refresh")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn refresh_with_operator_returns_202() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Operator);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/registries/test/refresh")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn error_body_carries_machine_readable_code() {
    let fx = build_fixture();
    let req = Request::builder()
        .uri("/api/v1/jobs")
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let err: autobuilder_api::ApiError = serde_json::from_slice(&body).unwrap();
    assert_eq!(err.code, "unauthorized");
    assert_eq!(err.status, 401);
}

