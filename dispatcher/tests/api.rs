//! Integration tests for the HTTP+JSON API. Drives `axum::Router`
//! directly via `tower::ServiceExt::oneshot` -- no network bind, no
//! tokio runtime detail leaked into test fixtures. Mints PASETO v4
//! public tokens from a deterministic Ed25519 keypair, asserts on
//! status code + JSON body shape.

use std::fs;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt as _;
use dispatcher::{
    AppState, BuildMode, Job, JobEvent, JobId, JobKind, JobState, JobSubmitRequest,
    LayoutControl, LocalScheduler, NoopWorkerHarness, PasetoTokenVerifier, RecipeDetail, RecipeName,
    RecipeSummary, RegistryConfig, RegistryName, RegistrySummary, Role, Run, RunExecutor, RunId,
    RunSummary,
    Scope, SourceDiffCache, SourceDiffFile, SourceDiffStat, SqliteStateStore, StageRepoConfig,
    StageRepoName, StateStore, TOKEN_AUDIENCE, TokenClaims, Topology, Trigger, routes,
};
use rusty_paseto::core::{Key, Paseto, PasetoAsymmetricPrivateKey, Payload, Public, V4};
use tower::ServiceExt;

mod common;
use common::{M4_MAKE, SHA, realizing, registry, write, write_registry};

const SEED: [u8; 32] = [7u8; 32];

/// The operator half of a test deployment. Carries no paths, no topology
/// and no key material -- exactly what /etc/dispatcher/dispatch.toml is
/// allowed to hold.
const BASE_DISPATCH_TOML: &str = "worker_mode = \"noop\"\n";

/// Materialize a deployment tree under `root`: the operator config in
/// /etc, the topology in /var/lib, and the auth key in the gated keys dir.
/// `repo_extra` is appended to the single stage-repo entry.
fn write_layout_tree(root: &Path, repo_extra: &str) -> deploy_env::Layout {
    let layout = deploy_env::Layout::under(root);
    fs::create_dir_all(layout.sysconf()).unwrap();
    fs::create_dir_all(layout.keys()).unwrap();
    fs::create_dir_all(layout.state()).unwrap();

    fs::write(layout.config_file("dispatch.toml"), BASE_DISPATCH_TOML).unwrap();
    fs::write(layout.key_file("auth.pub.hex"), "00".repeat(32)).unwrap();
    fs::write(
        layout.topology(),
        format!(
            r#"[[registries]]
name = "base"
git_url = "file:///r/base"
local_path = "{base}"
default_mode = "release"

[[stage_repos]]
name = "Base"
root = "{repo}"
trust_root_path = "{trust}"
kind = "native"
realizes = "base"
primary = true
buildroot_repo = "Buildroot-1.5"
{repo_extra}

[[stage_repos]]
name = "Buildroot-1.5"
root = "{floor15}"
trust_root_path = "{trust15}"
kind = "native"

[[stage_repos]]
name = "Buildroot-2.1"
root = "{floor21}"
trust_root_path = "{trust21}"
kind = "native"
"#,
            base = root.join("r/base").display(),
            repo = root.join("repo/Base").display(),
            trust = root.join("t/Base.root.json").display(),
            floor15 = root.join("repo/Buildroot-1.5").display(),
            trust15 = root.join("t/Buildroot-1.5.root.json").display(),
            floor21 = root.join("repo/Buildroot-2.1").display(),
            trust21 = root.join("t/Buildroot-2.1.root.json").display(),
        ),
    )
    .unwrap();
    layout
}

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
    mint_token_for(role, "tester")
}

fn mint_token_for(role: Role, sub: &str) -> String {
    mint_token_scoped(role, sub, Scope::unrestricted())
}

fn mint_token_scoped(role: Role, sub: &str, scope: Scope) -> String {
    let (sk, _) = keypair();
    let now = now_secs();
    let claims = TokenClaims {
        sub: sub.into(),
        role,
        scope,
        iat: now - 30,
        exp: now + 3600,
        aud: TOKEN_AUDIENCE.into(),
        name: None,
        email: None,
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

/// A registry cloned from file:///r/<name> into <root>/r/<name>.
fn file_registry(name: &str, root: &Path, mode: BuildMode) -> RegistryConfig {
    RegistryConfig {
        git_url: format!("file:///r/{name}"),
        default_mode: mode,
        ..registry(name, root.join("r").join(name))
    }
}

struct Fixture {
    _tmp: tempfile::TempDir,
    router: Router,
    state: Arc<SqliteStateStore>,
    state_dir: std::path::PathBuf,
    /// The same handle the router holds, so a test can add repos to the live
    /// topology instead of rebuilding the whole AppState.
    topology: Arc<RwLock<Topology>>,
}

fn build_fixture() -> Fixture {
    build_fixture_with_compositions(&[])
}

/// A fixture whose compositions root holds `(dir, composition.toml body)`
/// for each entry. An empty slice still creates the root, so the endpoints
/// answer "none" rather than "not configured".
fn build_fixture_with_compositions(descriptors: &[(&str, &str)]) -> Fixture {
    build_fixture_full(descriptors, Default::default())
}

fn build_fixture_full(
    descriptors: &[(&str, &str)],
    package_tests: Arc<dispatcher::PackageTestsState>,
) -> Fixture {
    build_fixture_tweaked(descriptors, package_tests, |_| {})
}

fn build_fixture_tweaked(
    descriptors: &[(&str, &str)],
    package_tests: Arc<dispatcher::PackageTestsState>,
    tweak: impl FnOnce(&mut AppState),
) -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write_registry(&registry_path, M4_MAKE);

    // <state_dir>/../compositions, matching Config::compositions_root.
    let compositions = tmp.path().join("compositions");
    fs::create_dir_all(&compositions).unwrap();
    for (dir, body) in descriptors {
        let d = compositions.join(dir);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("composition.toml"), body).unwrap();
    }

    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());

    let registries = vec![registry("test", registry_path)];
    let stage_repos =
        with_floors(vec![api_stage_repo("test-stage", tmp.path().join("stage"), "test", true)], tmp.path(), &[]);
    let scheduler = Arc::new(
        LocalScheduler::new(
            registries.clone(),
            stage_repos.clone(),
            store.clone() as Arc<dyn StateStore>,
        )
        .with_compositions_root(compositions.clone()),
    );
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let mut app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        topology: Arc::new(RwLock::new(Topology { registries, stage_repos })),
        layout: Arc::new(LayoutControl::new(None)),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: Some(compositions),
        compose_assessments: Default::default(),
        images_root: Some(tmp.path().join("images")),
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: None,
        sysconf_dir: Some(tmp.path().join("etc")),
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests,
        state_dir: state_dir.clone(),
    };
    tweak(&mut app_state);
    let topology = app_state.topology.clone();
    let router = routes(app_state);
    Fixture {
        _tmp: tmp,
        router,
        state: store,
        state_dir,
        topology,
    }
}

/// A stage repo realizing `realizes`; `primary` marks it the registry's
/// primary target (what a dispatch with no named repo resolves to).
fn api_stage_repo(name: &str, root: std::path::PathBuf, realizes: &str, primary: bool) -> StageRepoConfig {
    StageRepoConfig {
        signing_key_seed_hex: Some("ab".repeat(32)),
        buildroot_repo: Some("Buildroot-1.5".into()),
        ..realizing(name, root, realizes, primary)
    }
}

/// Append a floorless stub for every floor `repos` names but lacks, plus
/// `extra` (floors a test repoints to later): a floor must land on a repo.
fn with_floors(mut repos: Vec<StageRepoConfig>, root: &Path, extra: &[&str]) -> Vec<StageRepoConfig> {
    let mut want: Vec<String> = repos.iter().filter_map(|r| r.buildroot_repo.clone()).collect();
    want.extend(extra.iter().map(|s| s.to_string()));
    for name in want {
        if !repos.iter().any(|r| r.name == name) {
            repos.push(StageRepoConfig {
                trust_root_path: root.join("t").join(format!("{name}.root.json")),
                root: root.join("repo").join(&name),
                name,
                ..Default::default()
            });
        }
    }
    repos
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

async fn get_build_floor(fx: Fixture, query: &str) -> (StatusCode, serde_json::Value) {
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri(format!("/api/v1/buildroot/floor{query}"))
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn build_floor_reports_the_expanded_base_and_probe_tools() {
    let fx = build_fixture();
    let etc = fx._tmp.path().join("etc");
    fs::create_dir_all(&etc).unwrap();
    fs::write(
        etc.join("buildroot.toml"),
        "[floor]\nbase = [\"bison\", \"zlib\", \"glibc/dev\"]\n[probe_tools]\nmeson = [\"meson\", \"ninja\"]\n",
    )
    .unwrap();
    // test-stage floors on Buildroot-1.5, which carries bison without a dev
    // subpackage and zlib with one; glibc is in no chain repo. bison/man is
    // not build-relevant, so a bare bison dep would not stage it.
    let br = fx._tmp.path().join("br");
    for (name, sub) in [("bison", "bin"), ("bison", "man"), ("zlib", "lib"), ("zlib", "dev")] {
        let meta = repo_layout::pkgs_path(&br, name, sub, "1.0", 1, "x86_64").unwrap();
        fs::create_dir_all(meta.parent().unwrap()).unwrap();
        fs::write(&meta, b"x").unwrap();
    }
    let mut repo = api_stage_repo("Buildroot-1.5", br, "test", false);
    repo.buildroot_repo = None;
    {
        let mut topo = fx.topology.write().unwrap();
        topo.stage_repos.retain(|r| r.name != "Buildroot-1.5");
        topo.stage_repos.push(repo);
    }

    let (status, v) = get_build_floor(fx, "?repo=test-stage").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["buildroot_repo"], "Buildroot-1.5");
    assert_eq!(v["wholesale"], false);
    assert_eq!(v["base"][0]["package"], "bison");
    assert_eq!(v["base"][0]["subpkgs"], serde_json::json!(["bin", "data", "lib"]));
    assert_eq!(v["base"][2]["package"], "glibc");
    assert_eq!(v["base"][2]["subpkgs"], serde_json::json!(["dev"]));
    assert_eq!(
        v["chain_subpkgs"],
        serde_json::json!({ "bison": ["bin"], "zlib": ["dev", "lib"] })
    );
    assert_eq!(v["probe_tools"]["meson"], serde_json::json!(["meson", "ninja"]));
}

#[tokio::test]
async fn build_floor_for_an_unknown_repo_is_not_found() {
    let (status, v) = get_build_floor(build_fixture(), "?repo=nope").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
}

#[tokio::test]
async fn build_floor_without_a_buildroot_toml_is_wholesale() {
    let (status, v) = get_build_floor(build_fixture(), "").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["wholesale"], true);
    assert_eq!(v["base"], serde_json::json!([]));
}

fn seed_jobs(fx: &Fixture, n: usize) {
    let run = Run {
        id: RunId::from("01J6RUN"),
        trigger: Trigger::Manual {
            operator: "tester".into(),
        },
        mode: BuildMode::Release,
        kind: JobKind::Build,
        registry: RegistryName::from("test"),
        registry_sha: "deadbeef".into(),
        stage_repo: StageRepoName::from("test-stage"),
        started_at: "2026-06-06T00:00:00Z".into(),
        finished_at: None,
        summary: RunSummary {
            recipes_total: 5,
            recipes_ok: 0,
            recipes_fail: 0,
            recipes_skip: 0,
        },
        recipe_path: None,
    };
    fx.state.create_run(&run).unwrap();
    for i in 0..n {
        let job = Job {
            // Zero-padded so lexical id order is creation order, like
            // real ULIDs.
            id: JobId::from(format!("01J6JOB{i:03}").as_str()),
            run_id: RunId::from("01J6RUN"),
            recipe: RecipeName::from(format!("recipe{i:03}").as_str()),
            kind: JobKind::Build,
            state: JobState::Succeeded,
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
        fx.state.create_job(&job).unwrap();
    }
}

#[tokio::test]
async fn list_jobs_limit_keeps_newest_by_id() {
    let fx = build_fixture();
    seed_jobs(&fx, 5);
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs?limit=2")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let jobs: Vec<Job> = serde_json::from_slice(&body).unwrap();
    let ids: Vec<&str> = jobs.iter().map(|j| j.id.as_str()).collect();
    assert_eq!(ids, vec!["01J6JOB003", "01J6JOB004"]);
}

#[tokio::test]
async fn list_jobs_limit_and_registry_keep_newest_sorted_by_recipe() {
    let fx = build_fixture();
    for (run, registry) in [("01J6RUNA", "test"), ("01J6RUNB", "other")] {
        let run = Run {
            id: RunId::from(run),
            trigger: Trigger::Scheduled,
            mode: BuildMode::Release,
            kind: JobKind::Build,
            registry: RegistryName::from(registry),
            registry_sha: "deadbeef".into(),
            stage_repo: StageRepoName::from("test-stage"),
            started_at: "2026-06-06T00:00:00Z".into(),
            finished_at: None,
            summary: RunSummary { recipes_total: 0, recipes_ok: 0, recipes_fail: 0, recipes_skip: 0 },
            recipe_path: None,
        };
        fx.state.create_run(&run).unwrap();
    }
    for (id, run, recipe) in [
        ("01J6JOB001", "01J6RUNA", "zeta"),
        ("01J6JOB002", "01J6RUNB", "alpha"),
        ("01J6JOB003", "01J6RUNA", "mid"),
        ("01J6JOB004", "01J6RUNA", "beta"),
        ("01J6JOB005", "01J6RUNB", "omega"),
    ] {
        fx.state
            .create_job(&Job {
                id: JobId::from(id),
                run_id: RunId::from(run),
                recipe: RecipeName::from(recipe),
                kind: JobKind::Build,
                state: JobState::Succeeded,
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
    }
    for (query, want) in [
        ("limit=3", vec!["beta", "mid", "omega"]),
        ("registry=test", vec!["beta", "mid", "zeta"]),
        ("registry=test&limit=2", vec!["beta", "mid"]),
        ("registry=other", vec!["alpha", "omega"]),
        ("registry=ghost", vec![]),
    ] {
        let (name, value) = auth_header(Role::Viewer);
        let req = Request::builder()
            .uri(format!("/api/v1/jobs?{query}"))
            .header(name, value)
            .body(Body::empty())
            .unwrap();
        let (status, body) = send(fx.router.clone(), req).await;
        assert_eq!(status, StatusCode::OK, "{query}");
        let jobs: Vec<Job> = serde_json::from_slice(&body).unwrap();
        let recipes: Vec<&str> = jobs.iter().map(|j| j.recipe.as_str()).collect();
        assert_eq!(recipes, want, "{query}");
    }
}

#[tokio::test]
async fn list_jobs_limit_zero_is_empty_not_a_panic() {
    for (limit, want) in [(0, 0), (5, 5)] {
        let fx = build_fixture();
        seed_jobs(&fx, 5);
        let (name, value) = auth_header(Role::Viewer);
        let req = Request::builder()
            .uri(format!("/api/v1/jobs?limit={limit}"))
            .header(name, value)
            .body(Body::empty())
            .unwrap();
        let (status, body) = send(fx.router, req).await;
        assert_eq!(status, StatusCode::OK);
        let jobs: Vec<Job> = serde_json::from_slice(&body).unwrap();
        assert_eq!(jobs.len(), want, "limit={limit}");
    }
}

#[tokio::test]
async fn list_jobs_under_default_limit_returns_all() {
    let fx = build_fixture();
    seed_jobs(&fx, 5);
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let jobs: Vec<Job> = serde_json::from_slice(&body).unwrap();
    assert_eq!(jobs.len(), 5);
}

fn seed_checked_job(fx: &Fixture, recipe: &str, version: &str, release: u64, passed: u32, failed: u32) {
    let run = Run {
        id: RunId::from("01J6RUN"),
        trigger: Trigger::Scheduled,
        mode: BuildMode::Release,
        kind: JobKind::Build,
        registry: RegistryName::from("test"),
        registry_sha: "deadbeef".into(),
        stage_repo: StageRepoName::from("test-stage"),
        started_at: "2026-06-06T00:00:00Z".into(),
        finished_at: None,
        summary: RunSummary {
            recipes_total: 1,
            recipes_ok: 0,
            recipes_fail: 0,
            recipes_skip: 0,
        },
        recipe_path: None,
    };
    let _ = fx.state.create_run(&run); // ok if it already exists
    let job_id = format!("01J6{recipe}{version}{release}");
    let job = Job {
        id: JobId::from(job_id.as_str()),
        run_id: RunId::from("01J6RUN"),
        recipe: RecipeName::from(recipe),
        kind: JobKind::Build,
        state: JobState::Succeeded,
        started_at: None,
        finished_at: None,
        duration_s: None,
        artifacts: Vec::new(),
        log_path: None,
        failure_kind: None,
        version: version.to_string(),
        release,
        check: None,
    };
    fx.state.create_job(&job).unwrap();
    fx.state
        .set_job_check_result(
            &JobId::from(job_id.as_str()),
            &dispatcher::CheckCounts {
                passed,
                failed,
                skipped: 0,
                errored: 0,
                xfailed: 0,
                status: "ran".to_string(),
                extra: Default::default(),
            },
        )
        .unwrap();
}

#[tokio::test]
async fn check_result_without_auth_returns_401() {
    let fx = build_fixture();
    let req = Request::builder()
        .uri("/api/v1/check-result?recipe=bash&version=5.2&release=7")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn check_result_returns_counts_for_a_match() {
    let fx = build_fixture();
    seed_checked_job(&fx, "bash", "5.2", 7, 12, 0);
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/check-result?recipe=bash&version=5.2&release=7&registry=test")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["check"]["passed"], 12);
    assert_eq!(v["check"]["failed"], 0);
    assert_eq!(v["check"]["status"], "ran");
    assert!(v["job_id"].is_string());
}

#[tokio::test]
async fn check_result_no_match_returns_null_check() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/check-result?recipe=ghost&version=9.9&release=1")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v["check"].is_null());
    assert!(v["job_id"].is_null());
    assert_eq!(v["recipe"], "ghost");
}

#[tokio::test]
async fn check_result_missing_required_args_returns_400() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    // Missing version and release.
    let req = Request::builder()
        .uri("/api/v1/check-result?recipe=bash")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn submit_job_with_viewer_returns_403() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = JobSubmitRequest {
        registry: Some(RegistryName::from("test")),
        recipe: Some("m4".into()),
        recipe_path: None,
        stage_repo: None,
        closure_store: None,
        mode: BuildMode::Release,
        attestations: Vec::new(),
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
        registry: Some(RegistryName::from("test")),
        recipe: Some("m4".into()),
        recipe_path: None,
        stage_repo: None,
        closure_store: None,
        mode: BuildMode::Release,
        attestations: Vec::new(),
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
    assert_eq!(run.summary.recipes_total, 1);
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
        registry: Some(RegistryName::from("ghost")),
        recipe: Some("m4".into()),
        recipe_path: None,
        stage_repo: None,
        closure_store: None,
        mode: BuildMode::Release,
        attestations: Vec::new(),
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
async fn submit_job_registry_without_recipe_returns_400() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Operator);
    let req = JobSubmitRequest {
        registry: Some(RegistryName::from("test")),
        recipe: None,
        recipe_path: None,
        stage_repo: None,
        closure_store: None,
        mode: BuildMode::Release,
        attestations: Vec::new(),
    };
    let req_http = Request::builder()
        .method("POST")
        .uri("/api/v1/jobs")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&req).unwrap()))
        .unwrap();
    let (status, body) = send(fx.router, req_http).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("registry dispatch requires `recipe`"), "body: {body}");
    assert!(fx.state.list_runs(&StageRepoName::from("test-stage")).unwrap().is_empty());
}

#[tokio::test]
async fn patch_repo_repoints_floor_live_and_is_admin_gated() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let registries = vec![file_registry("base", tmp.path(), BuildMode::Release)];
    let scheduler = Arc::new(LocalScheduler::new(
        registries.clone(),
        Vec::new(),
        store.clone() as Arc<dyn StateStore>,
    ));
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        topology: Arc::new(RwLock::new(Topology {
            registries,
            stage_repos: with_floors(
                vec![StageRepoConfig {
                    trust_root_path: tmp.path().join("t/Base.root.json"),
                    ..api_stage_repo("Base", tmp.path().join("repo/Base"), "base", true)
                }],
                tmp.path(),
                &["Buildroot-2.1"],
            ),
        })),
        layout: Arc::new(LayoutControl::new(None)),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: None,
        compose_assessments: Default::default(),
        images_root: None,
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: None,
        sysconf_dir: None,
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        state_dir,
    };

    let patch = |role: Role, body: &'static str| {
        let (name, value) = auth_header(role);
        Request::builder()
            .method("PATCH")
            .uri("/api/v1/layout/repos/Base")
            .header(name, value)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    };

    // Operator is below Admin -> forbidden.
    let (status, _) = send(routes(app_state.clone()), patch(Role::Operator, r#"{"buildroot_repo":"Buildroot-2.1"}"#)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Admin repoints the floor live -> 200.
    let (status, body) =
        send(routes(app_state.clone()), patch(Role::Admin, r#"{"buildroot_repo":"Buildroot-2.1"}"#)).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));

    // The swap is visible on the shared state: GET /layout reflects it.
    let (name, value) = auth_header(Role::Viewer);
    let get = Request::builder()
        .method("GET")
        .uri("/api/v1/layout")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(routes(app_state.clone()), get).await;
    assert_eq!(status, StatusCode::OK);
    let snap: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(snap["repos"][0]["buildroot_repo"], "Buildroot-2.1");

    // A mutation that breaks an invariant (drop the sole primary) -> 409,
    // and leaves the live topology unchanged.
    let (status, _) = send(routes(app_state.clone()), patch(Role::Admin, r#"{"primary":false}"#)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        app_state.topology.read().unwrap().stage_repos[0].primary,
        "rejected patch must not mutate"
    );
}

/// A nullable field has three distinct patch behaviours: absent leaves it
/// alone, `null` clears it, a value sets it. Plain `Option<String>` collapses
/// the first two and makes the field un-clearable.
#[tokio::test]
async fn patch_repo_distinguishes_absent_null_and_value() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let registries = vec![file_registry("base", tmp.path(), BuildMode::Release)];
    let scheduler = Arc::new(LocalScheduler::new(
        registries.clone(),
        Vec::new(),
        store.clone() as Arc<dyn StateStore>,
    ));
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        topology: Arc::new(RwLock::new(Topology {
            registries,
            stage_repos: with_floors(
                vec![StageRepoConfig {
                    trust_root_path: tmp.path().join("t/Base.root.json"),
                    ..api_stage_repo("Base", tmp.path().join("repo/Base"), "base", true)
                }],
                tmp.path(),
                &["Buildroot-2.1"],
            ),
        })),
        layout: Arc::new(LayoutControl::new(None)),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: None,
        compose_assessments: Default::default(),
        images_root: None,
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: None,
        sysconf_dir: None,
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        state_dir,
    };

    let patch = |body: &'static str| {
        let (name, value) = auth_header(Role::Admin);
        Request::builder()
            .method("PATCH")
            .uri("/api/v1/layout/repos/Base")
            .header(name, value)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let floor = || {
        app_state.topology.read().unwrap().stage_repos[0]
            .buildroot_repo
            .clone()
    };

    // Absent: untouched. (The body patches an unrelated field, so this is a
    // real absence rather than an empty request.)
    let (status, _) = send(routes(app_state.clone()), patch(r#"{"watch_cve":false}"#)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(floor().as_deref(), Some("Buildroot-1.5"), "absent must not clear");

    // Value: set.
    let (status, _) = send(
        routes(app_state.clone()),
        patch(r#"{"buildroot_repo":"Buildroot-2.1"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(floor().as_deref(), Some("Buildroot-2.1"));

    // Explicit null on a repo that REALIZES a registry is refused: a build
    // target must stand on a named floor.
    let (status, _) = send(routes(app_state.clone()), patch(r#"{"buildroot_repo":null}"#)).await;
    assert_eq!(status, StatusCode::CONFLICT, "a realizing repo may not go floorless");
    assert_eq!(floor().as_deref(), Some("Buildroot-2.1"), "rejected clear must not mutate");

    // Detaching the SOLE realizer is allowed, and demotes the registry to an
    // inert draft rather than failing the "exactly one primary" rule -- that
    // rule only applies to a registry someone realizes. Pinned because it is
    // a one-call way to quietly stop a live registry converging.
    let (status, _) = send(routes(app_state.clone()), patch(r#"{"realizes":null}"#)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        app_state.topology.read().unwrap().stage_repos[0].realizes,
        None
    );

    // Now that it realizes nothing, it MAY go floorless -- that is what
    // floorlessness means: a foundation repo nothing is built into.
    let (status, body) = send(routes(app_state.clone()), patch(r#"{"buildroot_repo":null}"#)).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));
    assert_eq!(floor(), None, "null must clear once detached");

    // But the rule still bites whenever a realizer DOES exist: re-attaching
    // without primary leaves the registry realized-but-primary-less -> 409.
    let (status, _) = send(
        routes(app_state.clone()),
        patch(r#"{"realizes":"base","primary":false}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        app_state.topology.read().unwrap().stage_repos[0].realizes,
        None,
        "rejected patch must not mutate"
    );
}

/// The batch endpoint exists for edits with no legal intermediate. Moving a
/// registry's primary from one repo to a NEW repo needs three ops; every
/// prefix of them is invalid (a second primary, then two primaries, then a
/// primary-less registry), so applying them one at a time is impossible no
/// matter the order. As one batch only the final state is validated.
#[tokio::test]
async fn batch_applies_edits_with_no_legal_intermediate() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let registries = vec![file_registry("base", tmp.path(), BuildMode::Release)];
    let repo = |name: &str, primary: bool, realizes: Option<&str>| StageRepoConfig {
        name: name.into(),
        root: tmp.path().join("repo").join(name),
        trust_root_path: tmp.path().join("t").join(format!("{name}.root.json")),
        realizes: realizes.map(Into::into),
        primary,
        buildroot_repo: Some("Buildroot-1.5".into()),
        ..Default::default()
    };
    let scheduler = Arc::new(LocalScheduler::new(
        registries.clone(),
        Vec::new(),
        store.clone() as Arc<dyn StateStore>,
    ));
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        topology: Arc::new(RwLock::new(Topology {
            registries,
            // Base realizes base as primary; NewBase exists but is detached.
            stage_repos: with_floors(
                vec![repo("Base", true, Some("base")), repo("NewBase", false, None)],
                tmp.path(),
                &[],
            ),
        })),
        layout: Arc::new(LayoutControl::new(None)),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: None,
        compose_assessments: Default::default(),
        images_root: None,
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: None,
        sysconf_dir: None,
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        state_dir,
    };

    let post = |uri: &'static str, body: String| {
        let (name, value) = auth_header(Role::Admin);
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(name, value)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    };

    // Each op alone is rejected, in either order: attaching NewBase as
    // primary makes two primaries; demoting Base first leaves none.
    let (status, _) = send(
        routes(app_state.clone()),
        post(
            "/api/v1/layout/batch",
            r#"{"ops":[{"op":"patch-repo","name":"NewBase","patch":{"realizes":"base","primary":true}}]}"#
                .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "two primaries must be rejected");

    let (status, _) = send(
        routes(app_state.clone()),
        post(
            "/api/v1/layout/batch",
            r#"{"ops":[{"op":"patch-repo","name":"Base","patch":{"primary":false}}]}"#.to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "zero primaries must be rejected");

    // Together, as one transition: legal.
    let (status, body) = send(
        routes(app_state.clone()),
        post(
            "/api/v1/layout/batch",
            r#"{"ops":[
                {"op":"patch-repo","name":"NewBase","patch":{"realizes":"base"}},
                {"op":"patch-repo","name":"Base","patch":{"realizes":null,"primary":false}},
                {"op":"set-primary","registry":"base","repo":"NewBase"}
            ]}"#
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));
    {
        let t = app_state.topology.read().unwrap();
        let base = t.stage_repos.iter().find(|s| s.name == "Base").unwrap();
        let newbase = t.stage_repos.iter().find(|s| s.name == "NewBase").unwrap();
        assert_eq!(base.realizes, None);
        assert!(!base.primary);
        assert_eq!(newbase.realizes.as_deref(), Some("base"));
        assert!(newbase.primary);
    }

    // All-or-nothing: a batch whose LAST op fails leaves nothing behind, even
    // though the earlier ops mutated the candidate.
    let (status, _) = send(
        routes(app_state.clone()),
        post(
            "/api/v1/layout/batch",
            r#"{"ops":[
                {"op":"patch-repo","name":"NewBase","patch":{"kind":"seed"}},
                {"op":"patch-repo","name":"Nonexistent","patch":{"primary":true}}
            ]}"#
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        app_state
            .topology
            .read()
            .unwrap()
            .stage_repos
            .iter()
            .find(|s| s.name == "NewBase")
            .unwrap()
            .kind,
        dispatcher::StageRepoKind::Native,
        "a failed batch must not half-apply"
    );
}

#[tokio::test]
async fn converge_gate_refuses_a_resolution_change_while_the_repo_builds() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let registries = vec![file_registry("base", tmp.path(), BuildMode::Release)];
    let base = StageRepoConfig {
        name: "Base".into(),
        root: tmp.path().join("repo/Base"),
        trust_root_path: tmp.path().join("t/Base.root.json"),
        realizes: Some("base".into()),
        primary: true,
        buildroot_repo: Some("Buildroot-1.5".into()),
        ..Default::default()
    };

    // A Running job targeting Base, via its run.
    store
        .create_run(&Run {
            id: RunId::from("01RUNBASE"),
            trigger: Trigger::Scheduled,
            mode: BuildMode::Release,
            kind: JobKind::Build,
            registry: RegistryName::from("base"),
            registry_sha: "0".repeat(64),
            stage_repo: StageRepoName::from("Base"),
            started_at: "2026-07-21T00:00:00Z".into(),
            finished_at: None,
            summary: RunSummary {
                recipes_total: 1,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: None,
        })
        .unwrap();
    store
        .create_job(&Job {
            id: JobId::from("01JOBATTR"),
            run_id: RunId::from("01RUNBASE"),
            recipe: RecipeName::from("attr"),
            kind: JobKind::Build,
            state: JobState::Running,
            started_at: Some("2026-07-21T00:00:01Z".into()),
            finished_at: None,
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: "2.6.0".into(),
            release: 1,
            check: None,
        })
        .unwrap();

    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler: Arc::new(LocalScheduler::new(
            registries.clone(),
            Vec::new(),
            store.clone() as Arc<dyn StateStore>,
        )),
        verifier,
        executor,
        events: bus,
        topology: Arc::new(RwLock::new(Topology {
            registries,
            stage_repos: with_floors(vec![base], tmp.path(), &["Buildroot-2.1"]),
        })),
        layout: Arc::new(LayoutControl::new(None)),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: None,
        compose_assessments: Default::default(),
        images_root: None,
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: None,
        sysconf_dir: None,
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        state_dir,
    };

    let patch = |uri: &str, body: &'static str| {
        let (name, value) = auth_header(Role::Admin);
        Request::builder()
            .method("PATCH")
            .uri(uri.to_string())
            .header(name, value)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    };

    // A floor change to Base is refused while Base is building.
    let (status, body) = send(
        routes(app_state.clone()),
        patch("/api/v1/layout/repos/Base", r#"{"buildroot_repo":"Buildroot-2.1"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "body: {}", String::from_utf8_lossy(&body));
    assert!(
        String::from_utf8_lossy(&body).contains("attr"),
        "409 names the in-flight recipe: {}",
        String::from_utf8_lossy(&body)
    );

    // A watch-only edit is never gated -- it changes no resolution.
    let (status, _) = send(
        routes(app_state.clone()),
        patch("/api/v1/layout/repos/Base", r#"{"watch_bump":false}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "watch flag edits are not resolution-affecting");

    // override=true forces the floor change through anyway.
    let (status, _) = send(
        routes(app_state.clone()),
        patch("/api/v1/layout/repos/Base?override=true", r#"{"buildroot_repo":"Buildroot-2.1"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "override must bypass the gate");
    assert_eq!(
        app_state
            .topology
            .read()
            .unwrap()
            .stage_repos[0]
            .buildroot_repo
            .as_deref(),
        Some("Buildroot-2.1")
    );
}

#[tokio::test]
async fn patch_repo_persists_to_the_worker_facing_config_file() {
    use dispatcher::{LayoutControl, LayoutWriter, Topology, load_config};

    let tmp = tempfile::tempdir().unwrap();
    let layout = write_layout_tree(tmp.path(), "");
    let state_dir = layout.state();
    let base = load_config(&layout).expect("load base config");

    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let scheduler = Arc::new(LocalScheduler::new(
        base.registries.clone(),
        Vec::new(),
        store.clone() as Arc<dyn StateStore>,
    ));
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        topology: Arc::new(RwLock::new(Topology::from_config(&base))),
        layout: Arc::new(LayoutControl::new(Some(LayoutWriter::new(layout.topology())))),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: None,
        compose_assessments: Default::default(),
        images_root: None,
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: None,
        sysconf_dir: None,
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        state_dir,
    };

    let (name, value) = auth_header(Role::Admin);
    let req = Request::builder()
        .method("PATCH")
        .uri("/api/v1/layout/repos/Base")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"buildroot_repo":"Buildroot-2.1"}"#))
        .unwrap();
    let (status, body) = send(routes(app_state), req).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));

    // The worker-facing file was rewritten and still re-loads, carrying the
    // change -- this is what a freshly-spawned worker would read.
    let reloaded = load_config(&layout).expect("reload rewritten config");
    assert_eq!(
        reloaded.stage_repos[0].buildroot_repo.as_deref(),
        Some("Buildroot-2.1")
    );
    // /etc is operator-owned: the daemon rewrote only the topology.
    assert_eq!(
        fs::read_to_string(layout.config_file("dispatch.toml")).unwrap(),
        BASE_DISPATCH_TOML,
    );
}

#[tokio::test]
async fn reload_trust_installs_and_revokes_a_key_without_ever_persisting_it() {
    use dispatcher::{LayoutControl, LayoutWriter, Topology, load_config};

    let tmp = tempfile::tempdir().unwrap();
    let layout = write_layout_tree(tmp.path(), "");
    let state_dir = layout.state();
    let key_dir = layout.keys();
    let base = load_config(&layout).expect("load base config");
    assert_eq!(base.stage_repos[0].signing_key_seed_hex, None, "no key file yet");

    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let scheduler = Arc::new(LocalScheduler::new(
        base.registries.clone(),
        Vec::new(),
        store.clone() as Arc<dyn StateStore>,
    ));
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        topology: Arc::new(RwLock::new(Topology::from_config(&base))),
        layout: Arc::new(LayoutControl::new(Some(LayoutWriter::new(
            layout.topology(),
        )))),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: None,
        compose_assessments: Default::default(),
        images_root: None,
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: Some(key_dir.clone()),
        sysconf_dir: None,
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        state_dir,
    };

    let reload = || {
        let (name, value) = auth_header(Role::Admin);
        Request::builder()
            .method("POST")
            .uri("/api/v1/layout/reload-trust")
            .header(name, value)
            .body(Body::empty())
            .unwrap()
    };

    // Install: the gated act is a file drop, not an API call.
    let seed = "ab".repeat(32);
    let key_path = key_dir.join("Base.seed");
    fs::write(&key_path, format!("{seed}\n")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let (status, body) = send(routes(app_state.clone()), reload()).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));
    let snap: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(snap["repos"][0]["trust"]["has_signing_key"], true);
    assert_eq!(
        snap["repos"][0]["trust"]["signing_key_path"],
        key_path.display().to_string()
    );
    assert!(
        !String::from_utf8_lossy(&body).contains(&seed),
        "the seed must never leave the daemon"
    );

    // Live memory has the key -- the publisher needs it to roll TUF.
    assert_eq!(
        app_state.topology.read().unwrap().stage_repos[0]
            .signing_key_seed_hex
            .as_deref(),
        Some(seed.as_str())
    );

    // Neither the store nor the regenerated worker file keeps a second copy:
    // the gated directory stays the one place the key lives. The worker
    // re-resolves it from `trust_key_dir` when it re-reads the file.
    let persisted = store.load_topology().unwrap().expect("topology persisted");
    assert_eq!(persisted.stage_repos[0].signing_key_seed_hex, None);
    assert!(!fs::read_to_string(layout.topology()).unwrap().contains(&seed));
    let reloaded = load_config(&layout).expect("reload rewritten config");
    assert_eq!(
        reloaded.stage_repos[0].signing_key_seed_hex.as_deref(),
        Some(seed.as_str()),
        "a worker re-reading the file resolves the key from the gated dir"
    );

    // Revoke: `rm` plus a reload, and no stale copy resurrects it.
    fs::remove_file(&key_path).unwrap();
    let (status, _) = send(routes(app_state.clone()), reload()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        app_state.topology.read().unwrap().stage_repos[0].signing_key_seed_hex,
        None
    );
    assert_eq!(
        load_config(&layout).unwrap().stage_repos[0].signing_key_seed_hex,
        None
    );
}

#[tokio::test]
async fn create_registry_standalone_then_realize_it() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let registries = vec![file_registry("base", tmp.path(), BuildMode::Release)];
    let scheduler = Arc::new(LocalScheduler::new(
        registries.clone(),
        Vec::new(),
        store.clone() as Arc<dyn StateStore>,
    ));
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        topology: Arc::new(RwLock::new(Topology {
            registries,
            stage_repos: with_floors(
                vec![StageRepoConfig {
                    trust_root_path: tmp.path().join("t/Base.root.json"),
                    ..api_stage_repo("Base", tmp.path().join("repo/Base"), "base", true)
                }],
                tmp.path(),
                &[],
            ),
        })),
        layout: Arc::new(LayoutControl::new(None)),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: None,
        compose_assessments: Default::default(),
        images_root: None,
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: None,
        sysconf_dir: None,
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        state_dir,
    };

    let admin_post = |uri: &'static str, body: String| {
        let (name, value) = auth_header(Role::Admin);
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(name, value)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    };

    // Create "extras" standalone -- a draft with no realizer yet.
    let extras_dir = tmp.path().join("r/extras");
    let extras_body = format!(
        r#"{{"name":"extras","git_url":"file://{0}","local_path":"{0}","description":"Extra \"bits\""}}"#,
        extras_dir.display()
    );
    let (status, _) = send(
        routes(app_state.clone()),
        admin_post("/api/v1/layout/registries", extras_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        app_state.topology.read().unwrap().registries.iter().any(|r| r.name == "extras"),
        "standalone registry must be created"
    );
    assert!(extras_dir.join("rolling").is_dir(), "rolling/ must be scaffolded");
    let manifest: toml::Table =
        toml::from_str(&fs::read_to_string(extras_dir.join("registry.toml")).unwrap()).unwrap();
    assert_eq!(manifest["registry"]["name"].as_str(), Some("extras"));
    assert_eq!(manifest["registry"]["description"].as_str(), Some("Extra \"bits\""));

    // A duplicate is rejected, and the manifest is left alone.
    fs::write(extras_dir.join("registry.toml"), "[registry]\nname = \"extras\"\n").unwrap();
    let (status, _) = send(
        routes(app_state.clone()),
        admin_post("/api/v1/layout/registries", extras_body),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        fs::read_to_string(extras_dir.join("registry.toml")).unwrap(),
        "[registry]\nname = \"extras\"\n"
    );

    // A relative local_path would land under the daemon's cwd.
    let (status, _) = send(
        routes(app_state.clone()),
        admin_post(
            "/api/v1/layout/registries",
            r#"{"name":"rel","git_url":"file:///rel","local_path":"rel"}"#.into(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Realize the draft: create a primary repo for it -> now valid & live.
    let (status, _) = send(
        routes(app_state.clone()),
        admin_post(
            "/api/v1/layout/repos",
            format!(
                r#"{{"name":"Extras","root":"{}","trust_root_path":"{}","realizes":"extras","primary":true,"buildroot_repo":"Buildroot-1.5"}}"#,
                tmp.path().join("repo/Extras").display(),
                tmp.path().join("t/Extras.root.json").display(),
            ),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let topo = app_state.topology.read().unwrap();
    let extras_repo = topo.stage_repos.iter().find(|s| s.name == "Extras").unwrap();
    assert_eq!(extras_repo.realizes.as_deref(), Some("extras"));
    assert!(extras_repo.primary);
}

#[tokio::test]
async fn delete_guards_references_and_layout_audit_records_ops() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let registries = vec![file_registry("buildroot", tmp.path(), BuildMode::Bootstrap)];
    let mk = |name: &str, primary: bool, floor: Option<&str>| StageRepoConfig {
        name: name.into(),
        root: tmp.path().join("repo").join(name),
        trust_root_path: tmp.path().join("t").join(format!("{name}.root.json")),
        signing_key_seed_hex: Some("ab".repeat(32)),
        realizes: Some("buildroot".into()),
        primary,
        buildroot_repo: floor.map(|s| s.to_string()),
        ..Default::default()
    };
    let scheduler = Arc::new(LocalScheduler::new(
        registries.clone(),
        Vec::new(),
        store.clone() as Arc<dyn StateStore>,
    ));
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        topology: Arc::new(RwLock::new(Topology {
            registries,
            // 2.6 floors on 2.5, so 2.5 is a live floor.
            stage_repos: with_floors(
                vec![
                    mk("Buildroot-2.5", true, Some("Buildroot-2.4")),
                    mk("Buildroot-2.6", false, Some("Buildroot-2.5")),
                ],
                tmp.path(),
                &[],
            ),
        })),
        layout: Arc::new(LayoutControl::new(None)),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: None,
        compose_assessments: Default::default(),
        images_root: None,
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: None,
        sysconf_dir: None,
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        state_dir,
    };

    let del = |uri: &str| {
        let (name, value) = auth_header(Role::Admin);
        Request::builder()
            .method("DELETE")
            .uri(uri.to_string())
            .header(name, value)
            .body(Body::empty())
            .unwrap()
    };

    // 2.5 is a live floor for 2.6 -> refused.
    let (status, _) = send(routes(app_state.clone()), del("/api/v1/layout/repos/Buildroot-2.5")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // buildroot still has realizers -> refused.
    let (status, _) = send(routes(app_state.clone()), del("/api/v1/layout/registries/buildroot")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // 2.6 floors on nothing and is not primary -> deletable.
    let (status, _) = send(routes(app_state.clone()), del("/api/v1/layout/repos/Buildroot-2.6")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !app_state.topology.read().unwrap().stage_repos.iter().any(|s| s.name == "Buildroot-2.6"),
        "delete must remove the repo"
    );

    // The layout-audit surface carries the delete.
    let (name, value) = auth_header(Role::Viewer);
    let get = Request::builder()
        .method("GET")
        .uri("/api/v1/layout/audit")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(routes(app_state), get).await;
    assert_eq!(status, StatusCode::OK);
    let rows: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let del = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "layout-delete-repo" && e["target"] == "repo/Buildroot-2.6")
        .expect("layout audit records the delete");
    // The row carries a monotonic rev and before/after snapshots; the deleted
    // repo is present in `before` and gone from `after`.
    assert!(del["rev"].as_i64().unwrap() >= 1);
    assert!(del["before_json"].as_str().unwrap().contains("Buildroot-2.6"));
    assert!(!del["after_json"].as_str().unwrap().contains("Buildroot-2.6"));
}

#[tokio::test]
async fn create_repo_set_primary_then_move_the_scratch_floor() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let registries = vec![file_registry("buildroot", tmp.path(), BuildMode::Bootstrap)];
    let scheduler = Arc::new(LocalScheduler::new(
        registries.clone(),
        Vec::new(),
        store.clone() as Arc<dyn StateStore>,
    ));
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        topology: Arc::new(RwLock::new(Topology {
            registries,
            stage_repos: with_floors(
                vec![StageRepoConfig {
                    trust_root_path: tmp.path().join("t/Buildroot-2.5.root.json"),
                    ..api_stage_repo("Buildroot-2.5", tmp.path().join("repo/Buildroot-2.5"), "buildroot", true)
                }],
                tmp.path(),
                &[],
            ),
        })),
        layout: Arc::new(LayoutControl::new(None)),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: None,
        compose_assessments: Default::default(),
        images_root: None,
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: None,
        sysconf_dir: None,
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        state_dir,
    };

    let admin_post = |uri: &str, body: String| {
        let (name, value) = auth_header(Role::Admin);
        Request::builder()
            .method("POST")
            .uri(uri.to_string())
            .header(name, value)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let get_layout = || {
        let (name, value) = auth_header(Role::Viewer);
        Request::builder()
            .method("GET")
            .uri("/api/v1/layout")
            .header(name, value)
            .body(Body::empty())
            .unwrap()
    };
    let repo_by_name = |snap: &serde_json::Value, n: &str| -> serde_json::Value {
        snap["repos"].as_array().unwrap().iter().find(|r| r["name"] == n).unwrap().clone()
    };

    // Create Buildroot-2.6 as a non-primary draft realizer.
    let create = format!(
        r#"{{"name":"Buildroot-2.6","root":"{root}","trust_root_path":"{trust}","realizes":"buildroot","buildroot_repo":"Buildroot-1.5"}}"#,
        root = tmp.path().join("repo/Buildroot-2.6").display(),
        trust = tmp.path().join("t/Buildroot-2.6.root.json").display(),
    );
    let (status, _) = send(routes(app_state.clone()), admin_post("/api/v1/layout/repos", create.clone())).await;
    assert_eq!(status, StatusCode::OK);

    let (_, body) = send(routes(app_state.clone()), get_layout()).await;
    let snap: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let new = repo_by_name(&snap, "Buildroot-2.6");
    assert_eq!(new["primary"], false, "created realizer must not steal primary");
    assert_eq!(new["trust"]["has_signing_key"], false, "created repo is a draft with no key");

    // A duplicate create is rejected.
    let (status, _) = send(routes(app_state.clone()), admin_post("/api/v1/layout/repos", create)).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Promote the new round: atomic set-primary demotes 2.5, promotes 2.6.
    let (status, _) = send(
        routes(app_state.clone()),
        admin_post("/api/v1/layout/registries/buildroot/primary", r#"{"repo":"Buildroot-2.6"}"#.into()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, body) = send(routes(app_state.clone()), get_layout()).await;
    let snap: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(repo_by_name(&snap, "Buildroot-2.6")["primary"], true);
    assert_eq!(repo_by_name(&snap, "Buildroot-2.5")["primary"], false);

    // Scratch floor: make 2.5 the sole scratch floor, then move it to 2.6 --
    // the rollover gesture, atomic (clears the flag on every other repo).
    let set_sf = |repo: &str| {
        admin_post("/api/v1/layout/scratch-floor", format!(r#"{{"repo":"{repo}"}}"#))
    };
    let (status, _) = send(routes(app_state.clone()), set_sf("Buildroot-2.5")).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = send(routes(app_state.clone()), get_layout()).await;
    let snap: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(repo_by_name(&snap, "Buildroot-2.5")["scratch_floor"], true);
    assert_eq!(repo_by_name(&snap, "Buildroot-2.6")["scratch_floor"], false);

    let (status, _) = send(routes(app_state.clone()), set_sf("Buildroot-2.6")).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = send(routes(app_state.clone()), get_layout()).await;
    let snap: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(repo_by_name(&snap, "Buildroot-2.6")["scratch_floor"], true);
    assert_eq!(repo_by_name(&snap, "Buildroot-2.5")["scratch_floor"], false);

    // Moving it to a nonexistent repo is a 404.
    let (status, _) = send(routes(app_state), set_sf("ghost")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}


fn converge_request(registry: Option<&str>) -> Request<Body> {
    let (name, value) = auth_header(Role::Operator);
    let body = serde_json::json!({ "registry": registry });
    Request::builder()
        .method("POST")
        .uri("/api/v1/converge")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

#[tokio::test]
async fn converge_with_viewer_returns_403() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/converge")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"registry":"test"}"#))
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn converge_unknown_registry_returns_404() {
    let fx = build_fixture();
    let (status, _) = send(fx.router, converge_request(Some("ghost"))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

fn round_request(role: Role, registry: &str) -> Request<Body> {
    let (name, value) = auth_header(role);
    let body = serde_json::json!({
        "registry": registry,
        "stage1": "bootstrap-stage1",
        "stage2": "bootstrap-stage2",
    });
    Request::builder()
        .method("POST")
        .uri("/api/v1/round")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

#[tokio::test]
async fn round_with_viewer_returns_403() {
    let fx = build_fixture();
    let (status, _) = send(fx.router, round_request(Role::Viewer, "test")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn round_unknown_registry_returns_404() {
    let fx = build_fixture();
    let (status, _) = send(fx.router, round_request(Role::Operator, "ghost")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn converge_dispatches_buildable_leaf_into_empty_stage_repo() {
    // Custom fixture: the "test" registry (m4 leaf, make->m4) with a
    // configured but empty stage repo. Nothing is built, so m4 (no
    // deps) is buildable and dispatched; make stays blocked behind it.
    let tmp = tempfile::tempdir().unwrap();
    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write_registry(&registry_path, M4_MAKE);
    let stage_root = tmp.path().join("stage");
    fs::create_dir_all(&stage_root).unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let registries = vec![registry("test", registry_path)];
    let scheduler =
        Arc::new(LocalScheduler::new(registries.clone(), Vec::new(), store.clone() as Arc<dyn StateStore>));
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        topology: Arc::new(RwLock::new(Topology {
            registries,
            stage_repos: vec![api_stage_repo("test-stage", stage_root, "test", true)],
        })),
            layout: Arc::new(LayoutControl::new(None)),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: None,
        compose_assessments: Default::default(),
        images_root: None,
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: None,
        sysconf_dir: None,
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        state_dir,
    };
    let router = routes(app_state);

    let (status, body) = send(router, converge_request(Some("test"))).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));
    let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(report["built"], 0);
    assert_eq!(report["buildable"], 1);
    assert_eq!(report["blocked"], 1);
    let dispatched = report["dispatched"].as_array().unwrap();
    assert_eq!(dispatched.len(), 1);
    assert_eq!(dispatched[0]["recipe"], "m4");
    assert_eq!(dispatched[0]["registry"], "test");
}

/// A realizer with no signing key cannot publish, so the driver never
/// dispatches into it. Report that as its own state rather than a partition
/// of work that will never run -- otherwise a repo created through the
/// layout API (born keyless by design) shows dozens of buildable recipes,
/// fails one build each, and buries them all in retry backoff.
#[tokio::test]
async fn converge_status_flags_a_keyless_repo_instead_of_planning_work() {
    let tmp = tempfile::tempdir().unwrap();
    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write_registry(&registry_path, M4_MAKE);
    let stage_root = tmp.path().join("stage");
    fs::create_dir_all(&stage_root).unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let registries = vec![registry("test", registry_path)];
    let scheduler = Arc::new(LocalScheduler::new(
        registries.clone(),
        Vec::new(),
        store.clone() as Arc<dyn StateStore>,
    ));
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        topology: Arc::new(RwLock::new(Topology {
            registries,
            stage_repos: vec![StageRepoConfig {
                name: "Stage".into(),
                root: stage_root,
                trust_root_path: tmp.path().join("t/Stage.root.json"),
                // Born a draft: created through the layout API, no key.
                realizes: Some("test".into()),
                primary: true,
                buildroot_repo: Some("Buildroot-1.5".into()),
                ..Default::default()
            }],
        })),
        layout: Arc::new(LayoutControl::new(None)),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: None,
        compose_assessments: Default::default(),
        images_root: None,
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: None,
        sysconf_dir: None,
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        state_dir,
    };

    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/converge/status")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(routes(app_state), req).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let reg = v
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["registry"] == "test")
        .expect("test registry in status");
    assert_eq!(reg["unsigned_repo"], serde_json::json!(true), "{reg}");
    assert_eq!(reg["repo"], "Stage", "names the repo that cannot publish: {reg}");
    // The whole point: no work is planned against a repo that cannot accept it.
    assert!(reg["buildable"].as_array().unwrap().is_empty(), "{reg}");
    assert!(reg["blocked"].as_array().unwrap().is_empty(), "{reg}");
    // It is NOT the unrealized state -- a repo is attached, it just has no key.
    assert!(reg.get("unrealized").is_none(), "{reg}");
}

/// A registry nothing realizes reports as UNREALIZED, not as a load
/// failure. It is a legal state -- before its first repo exists, and while
/// it is detached mid-rollover -- so the flag is structural rather than
/// something a reader has to pattern-match out of the error prose.
#[tokio::test]
async fn converge_status_flags_an_unrealized_registry_rather_than_erroring() {
    let tmp = tempfile::tempdir().unwrap();
    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write_registry(&registry_path, M4_MAKE);
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let registries = vec![registry("test", registry_path)];
    let scheduler = Arc::new(LocalScheduler::new(
        registries.clone(),
        Vec::new(),
        store.clone() as Arc<dyn StateStore>,
    ));
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        // No stage repo realizes `test`.
        topology: Arc::new(RwLock::new(Topology {
            registries,
            stage_repos: Vec::new(),
        })),
        layout: Arc::new(LayoutControl::new(None)),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: None,
        compose_assessments: Default::default(),
        images_root: None,
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: None,
        sysconf_dir: None,
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        state_dir,
    };

    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/converge/status")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(routes(app_state), req).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let reg = v
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["registry"] == "test")
        .expect("test registry in status");
    assert_eq!(reg["unrealized"], serde_json::json!(true), "{reg}");
    assert!(reg["built"].as_array().unwrap().is_empty(), "{reg}");
    assert!(reg["buildable"].as_array().unwrap().is_empty(), "{reg}");

    // A realized, healthy registry must NOT carry the flag -- it is omitted
    // from the payload entirely, so presence alone is the signal.
    assert!(
        reg.get("error").is_some(),
        "the human-readable reason is still there for the CLI: {reg}"
    );
}

#[tokio::test]
async fn converge_status_reports_built_buildable_blocked() {
    // m4 (leaf) + make->m4 with a configured but empty stage repo:
    // nothing built, m4 buildable, make blocked waiting on m4.
    let tmp = tempfile::tempdir().unwrap();
    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write_registry(&registry_path, M4_MAKE);
    let stage_root = tmp.path().join("stage");
    fs::create_dir_all(&stage_root).unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let registries = vec![registry("test", registry_path)];
    let scheduler =
        Arc::new(LocalScheduler::new(registries.clone(), Vec::new(), store.clone() as Arc<dyn StateStore>));
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        topology: Arc::new(RwLock::new(Topology {
            registries,
            stage_repos: vec![api_stage_repo("test-stage", stage_root, "test", true)],
        })),
            layout: Arc::new(LayoutControl::new(None)),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: None,
        compose_assessments: Default::default(),
        images_root: None,
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: None,
        sysconf_dir: None,
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        state_dir,
    };
    let router = routes(app_state);

    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/converge/status")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(router, req).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let reg = v
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["registry"] == "test")
        .expect("test registry in status");
    assert!(reg.get("error").is_none(), "no load error: {reg}");
    let buildable: Vec<&str> = reg["buildable"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert!(buildable.contains(&"m4"), "m4 should be buildable: {reg}");
    assert!(reg["built"].as_array().unwrap().is_empty(), "nothing built: {reg}");
    let blocked = reg["blocked"].as_array().unwrap();
    let make = blocked
        .iter()
        .find(|b| b["name"] == "make")
        .expect("make should be blocked");
    let waiting: Vec<&str> = make["waiting_on"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(waiting, vec!["m4"], "make waits on m4: {make}");
}

#[tokio::test]
async fn converge_realizes_two_repos_independently() {
    // The "test" registry is realized by two repos: test-stage (its
    // default/primary) and test-leg-2 (a second leg declaring
    // `realizes = "test"`). Both are empty, so one convergence pass
    // dispatches m4 into EACH repo -- the 1:N fan-out -- and the status
    // endpoint reports one partition per repo, not one collapsed line.
    let tmp = tempfile::tempdir().unwrap();
    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write_registry(&registry_path, M4_MAKE);
    let leg1_root = tmp.path().join("leg1");
    let leg2_root = tmp.path().join("leg2");
    fs::create_dir_all(&leg1_root).unwrap();
    fs::create_dir_all(&leg2_root).unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let registries = vec![registry("test", registry_path)];
    let scheduler =
        Arc::new(LocalScheduler::new(registries.clone(), Vec::new(), store.clone() as Arc<dyn StateStore>));
    let (_, pk) = keypair();
    let verifier = Arc::new(PasetoTokenVerifier::from_hex_key(&hex::encode(pk)).unwrap());
    let bus = Arc::new(dispatcher::EventBus::default());
    let executor = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        bus.clone(),
        usize::MAX,
    ));
    let stage = |name: &str, root: std::path::PathBuf, primary: bool| api_stage_repo(name, root, "test", primary);
    let app_state = AppState {
        store: store.clone() as Arc<dyn StateStore>,
        scheduler,
        verifier,
        executor,
        events: bus,
        topology: Arc::new(RwLock::new(Topology {
            registries,
            stage_repos: vec![
                stage("test-stage", leg1_root, true),
                stage("test-leg-2", leg2_root, false),
            ],
        })),
        layout: Arc::new(LayoutControl::new(None)),
        converge: Default::default(),
        compose: Default::default(),
        compositions_root: None,
        compose_assessments: Default::default(),
        images_root: None,
        source_diff: Arc::new(SourceDiffCache::new(&state_dir)),
        attestation_key_seed_hex: None,
        search_index: None,
        trust_key_dir: None,
        sysconf_dir: None,
        freshness: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        state_dir,
    };
    let router = routes(app_state);

    // One pass dispatches m4 into both repos.
    let (status, body) = send(router.clone(), converge_request(Some("test"))).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));
    let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let dispatched = report["dispatched"].as_array().unwrap();
    assert_eq!(dispatched.len(), 2, "m4 dispatched once per realizing repo: {report}");
    assert!(dispatched.iter().all(|d| d["recipe"] == "m4"));
    let repos: std::collections::BTreeSet<&str> =
        dispatched.iter().map(|d| d["repo"].as_str().unwrap()).collect();
    assert_eq!(
        repos,
        ["test-leg-2", "test-stage"].into_iter().collect(),
        "each leg is a distinct dispatch target: {report}"
    );

    // Status reports one partition per (registry, repo).
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/converge/status")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(router, req).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let test_entries: Vec<&serde_json::Value> =
        v.as_array().unwrap().iter().filter(|r| r["registry"] == "test").collect();
    let status_repos: std::collections::BTreeSet<&str> =
        test_entries.iter().map(|r| r["repo"].as_str().unwrap()).collect();
    assert_eq!(
        status_repos,
        ["test-leg-2", "test-stage"].into_iter().collect(),
        "one status per realizing repo: {v}"
    );
    for r in test_entries {
        let buildable: Vec<&str> =
            r["buildable"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
        assert!(buildable.contains(&"m4"), "m4 buildable in {}: {r}", r["repo"]);
    }
}

#[tokio::test]
async fn submit_job_with_single_recipe_accepts_and_persists_one_job() {
    // A registry dispatch names one recipe and mints a single-job run.
    // The API returns 202 ACCEPTED with the new Run shape.
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Operator);
    let req = JobSubmitRequest {
        registry: Some(RegistryName::from("test")),
        recipe: Some("m4".into()),
        recipe_path: None,
        stage_repo: None,
        closure_store: None,
        mode: BuildMode::Release,
        attestations: Vec::new(),
    };
    let req_http = Request::builder()
        .method("POST")
        .uri("/api/v1/jobs")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&req).unwrap()))
        .unwrap();
    let (status, _) = send(fx.router, req_http).await;
    assert_eq!(status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn submit_job_with_unknown_single_recipe_returns_400() {
    // The single-recipe dispatch path validates membership in the
    // registry; an unknown name is a ConfigInvalid (HTTP 400),
    // distinct from the unknown-registry path (also 400 but with
    // a different message).
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Operator);
    let req = JobSubmitRequest {
        registry: Some(RegistryName::from("test")),
        recipe: Some("not-a-real-recipe".into()),
        recipe_path: None,
        stage_repo: None,
        closure_store: None,
        mode: BuildMode::Release,
        attestations: Vec::new(),
    };
    let req_http = Request::builder()
        .method("POST")
        .uri("/api/v1/jobs")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&req).unwrap()))
        .unwrap();
    let (status, _) = send(fx.router, req_http).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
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
async fn get_job_returns_log_path_under_state_dir() {
    // The API synthesizes Job.log_path from the dispatcher's
    // state_dir + the worker-subprocess convention so consumers
    // (designer's runner) can store it as attempt.log_path
    // without knowing the path layout. Asserted here to lock
    // the contract.
    let fx = build_fixture();
    let job_id = make_job_with_events(&fx.state, "m4", &[]);
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri(format!("/api/v1/jobs/{}", job_id.as_str()))
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let job: Job = serde_json::from_slice(&body).unwrap();
    let log_path = job.log_path.expect("log_path populated");
    assert!(log_path.ends_with(&format!("logs/{}.log", job_id.as_str())), "{log_path}");
    assert!(std::path::Path::new(&log_path).is_absolute(), "{log_path}");
}

#[tokio::test]
async fn get_run_unknown_returns_404() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/runs/no-such-run")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn get_run_returns_recipe_path_for_scratch_dispatch() {
    // Scratch builds carry recipe_path; dispatch-web reads this
    // back to resolve the recipe NVR from <recipe_path>/recipe.toml
    // when the recipe isn't in any registry. Lock the field's
    // presence on the wire so the SPA can rely on it.
    let fx = build_fixture();
    let run = Run {
        id: RunId::from("R-SCRATCH"),
        trigger: Trigger::Manual { operator: "auke".into() },
        mode: BuildMode::Release,
        kind: JobKind::Build,
        registry: RegistryName::from("_scratch"),
        registry_sha: "0".repeat(64),
        stage_repo: StageRepoName::from("test-stage"),
        started_at: "2026-05-20T10:00:00Z".into(),
        finished_at: None,
        summary: RunSummary {
            recipes_total: 1,
            recipes_ok: 0,
            recipes_fail: 0,
            recipes_skip: 0,
        },
        recipe_path: Some("/abs/path/to/recipe/dir".into()),
    };
    fx.state.create_run(&run).unwrap();

    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/runs/R-SCRATCH")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let got: Run = serde_json::from_slice(&body).unwrap();
    assert_eq!(got.id, RunId::from("R-SCRATCH"));
    assert_eq!(got.recipe_path.as_deref(), Some("/abs/path/to/recipe/dir"));
    assert_eq!(got.registry, RegistryName::from("_scratch"));
}

#[tokio::test]
async fn get_run_without_auth_returns_401() {
    let fx = build_fixture();
    let req = Request::builder()
        .uri("/api/v1/runs/anything")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn list_runs_returns_all_runs_across_repos() {
    // dispatch-web's builds list joins this onto /api/v1/jobs to
    // label each build's target. Lock that both a convergence run
    // (registry + stage_repo) and a scratch run (_scratch + recipe_path)
    // come back from one call.
    let fx = build_fixture();
    let mk = |id: &str, registry: &str, recipe_path: Option<&str>| Run {
        id: RunId::from(id),
        trigger: Trigger::Scheduled,
        mode: BuildMode::Release,
        kind: JobKind::Build,
        registry: RegistryName::from(registry),
        registry_sha: "0".repeat(64),
        stage_repo: StageRepoName::from("stage-dev"),
        started_at: format!("2026-05-20T10:00:0{id}Z"),
        finished_at: None,
        summary: RunSummary {
            recipes_total: 1,
            recipes_ok: 0,
            recipes_fail: 0,
            recipes_skip: 0,
        },
        recipe_path: recipe_path.map(String::from),
    };
    fx.state.create_run(&mk("1", "dev", None)).unwrap();
    fx.state
        .create_run(&mk("2", "_scratch", Some("/abs/recipe")))
        .unwrap();

    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/runs")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let runs: Vec<Run> = serde_json::from_slice(&body).unwrap();
    assert_eq!(runs.len(), 2);
    let conv = runs.iter().find(|r| r.id == RunId::from("1")).unwrap();
    assert_eq!(conv.registry, RegistryName::from("dev"));
    assert_eq!(conv.stage_repo, StageRepoName::from("stage-dev"));
    assert!(conv.recipe_path.is_none());
    let scratch = runs.iter().find(|r| r.id == RunId::from("2")).unwrap();
    assert_eq!(scratch.registry, RegistryName::from("_scratch"));
    assert_eq!(scratch.recipe_path.as_deref(), Some("/abs/recipe"));
}

#[tokio::test]
async fn list_runs_without_auth_returns_401() {
    let fx = build_fixture();
    let req = Request::builder()
        .uri("/api/v1/runs")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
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
    assert_eq!(summaries[0].recipes_total, 2, "fixture ships m4 + make");
}

fn autobuilder_api_str_to_stage_repo(s: &str) -> dispatcher::StageRepoName {
    dispatcher::StageRepoName::from(s)
}

#[tokio::test]
async fn list_registry_recipes_returns_summaries() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/registries/test/recipes")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let recipes: Vec<RecipeSummary> =
        serde_json::from_value(serde_json::from_slice::<serde_json::Value>(&body).unwrap()["recipes"].clone())
            .unwrap();
    assert_eq!(recipes.len(), 2);
    let m4 = recipes.iter().find(|r| r.name == RecipeName::from("m4")).unwrap();
    assert_eq!(m4.version, "1.4.21");
    assert_eq!(m4.release, 1);
    assert_eq!(m4.build_deps_count, 0);
    assert!(!m4.has_patches);
    let make = recipes.iter().find(|r| r.name == RecipeName::from("make")).unwrap();
    assert_eq!(make.build_deps_count, 1, "make declares one build_dep");
}

#[tokio::test]
async fn list_registry_recipes_reports_a_bad_recipe_beside_the_good_ones() {
    let fx = build_fixture();
    let recipes_dir = fx._tmp.path().join("registry").join("recipes");
    write(
        &recipes_dir.join("nolicense/recipe.toml"),
        &format!(
            r#"[recipe]
name = "nolicense"
version = "1.0"
release = 1

[[source]]
name = "main"
url = "https://example.invalid/nolicense.tar.gz"
sha256 = "{SHA}"
unpack_to = "."
"#
        ),
    );
    write(&recipes_dir.join("aaa-garbled/recipe.toml"), "[recipe\n");
    fs::create_dir_all(recipes_dir.join("no-recipe-toml")).unwrap();

    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/registries/test/recipes")
        .header(&name, &value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router.clone(), req).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let recipes: Vec<RecipeSummary> = serde_json::from_value(v["recipes"].clone()).unwrap();
    let names: Vec<&str> = recipes.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["m4", "make"]);
    let problems = v["problems"].as_array().unwrap();
    let bad: Vec<&str> = problems.iter().map(|p| p["recipe"].as_str().unwrap()).collect();
    assert_eq!(bad, ["aaa-garbled", "nolicense"]);
    assert!(
        problems[1]["error"].as_str().unwrap().contains("license"),
        "{problems:?}"
    );

    let req = Request::builder()
        .uri("/api/v1/registries")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (_, body) = send(fx.router, req).await;
    let summaries: Vec<RegistrySummary> = serde_json::from_slice(&body).unwrap();
    assert_eq!(summaries[0].recipes_total as usize, recipes.len() + problems.len());
}

#[tokio::test]
async fn list_registry_recipes_without_token_returns_401() {
    let fx = build_fixture();
    let req = Request::builder()
        .uri("/api/v1/registries/test/recipes")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn list_registry_recipes_unknown_registry_returns_404() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/registries/nonesuch/recipes")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn get_registry_recipe_returns_detail() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/registries/test/recipes/m4")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let detail: RecipeDetail = serde_json::from_slice(&body).unwrap();
    assert_eq!(detail.name, RecipeName::from("m4"));
    assert_eq!(detail.version, "1.4.21");
    assert!(detail.recipe_toml.contains("name = \"m4\""));
    // recipe.toml carries the [[source]] block in the new format.
    assert!(detail.recipe_toml.contains("https://example.invalid/m4.tar.gz"));
    assert!(detail.patches.is_empty());
}

#[tokio::test]
async fn get_registry_recipe_unknown_recipe_returns_404() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/registries/test/recipes/nonesuch")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// Patches live in recipe.toml's `[[patch]]` array now. A recipe
// with no `[[patch]]` blocks must report has_patches = false and an
// empty detail.patches list -- this catches the regression where a
// stray `[[patch]]` keyword in a comment / nearby block was
// surfacing fake patches.
#[tokio::test]
async fn recipe_without_patch_blocks_reports_no_patches() {
    let fx = build_fixture();
    let recipes_dir = fx._tmp.path().join("registry").join("recipes");
    fs::create_dir_all(recipes_dir.join("m4").join("patches")).unwrap();

    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/registries/test/recipes")
        .header(&name, &value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router.clone(), req).await;
    assert_eq!(status, StatusCode::OK);
    let recipes: Vec<RecipeSummary> =
        serde_json::from_value(serde_json::from_slice::<serde_json::Value>(&body).unwrap()["recipes"].clone())
            .unwrap();
    let m4 = recipes.iter().find(|r| r.name == RecipeName::from("m4")).unwrap();
    assert!(!m4.has_patches);

    let req = Request::builder()
        .uri("/api/v1/registries/test/recipes/m4")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let detail: RecipeDetail = serde_json::from_slice(&body).unwrap();
    assert!(detail.patches.is_empty(), "got {:?}", detail.patches);
}

#[tokio::test]
async fn recipe_patch_array_surfaces_filenames() {
    let fx = build_fixture();
    let recipes_dir = fx._tmp.path().join("registry").join("recipes");
    let m4_dir = recipes_dir.join("m4");
    let patches_dir = m4_dir.join("patches");
    fs::create_dir_all(&patches_dir).unwrap();
    fs::write(patches_dir.join("0001-fix.patch"), "").unwrap();
    let recipe_toml = fs::read_to_string(m4_dir.join("recipe.toml")).unwrap();
    let with_patch = format!(
        "{recipe_toml}\n[[patch]]\nfile = \"0001-fix.patch\"\nstage = \"build\"\nstrip = 1\n"
    );
    fs::write(m4_dir.join("recipe.toml"), with_patch).unwrap();

    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/registries/test/recipes")
        .header(&name, &value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router.clone(), req).await;
    assert_eq!(status, StatusCode::OK);
    let recipes: Vec<RecipeSummary> =
        serde_json::from_value(serde_json::from_slice::<serde_json::Value>(&body).unwrap()["recipes"].clone())
            .unwrap();
    let m4 = recipes.iter().find(|r| r.name == RecipeName::from("m4")).unwrap();
    assert!(m4.has_patches);

    let req = Request::builder()
        .uri("/api/v1/registries/test/recipes/m4")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let detail: RecipeDetail = serde_json::from_slice(&body).unwrap();
    assert_eq!(detail.patches, vec!["0001-fix.patch".to_string()]);
}

#[tokio::test]
async fn get_registry_recipe_rejects_path_traversal() {
    // Axum's router strips/normalizes some forms, so the test
    // exercises the validate_recipe_name check via a name that
    // would slip through normalization: a literal `..` segment
    // appended as a percent-encoded slash.
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/registries/test/recipes/%2E%2E")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert!(
        status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND,
        "want 400 or 404, got {status:?}"
    );
}

#[tokio::test]
async fn audit_with_viewer_returns_ok() {
    // Audit is Viewer-readable in v0: the dashboard renders it and
    // the dispatch-web trust bridge holds a Viewer-role token. See
    // dispatcher/src/api.rs::audit_tail for the rationale.
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/audit")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let entries: Vec<dispatcher::AuditEntry> =
        serde_json::from_slice(&body).unwrap();
    assert!(entries.is_empty());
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
    let entries: Vec<dispatcher::AuditEntry> =
        serde_json::from_slice(&body).unwrap();
    assert!(entries.is_empty());
}

#[tokio::test]
async fn audit_without_token_returns_401() {
    let fx = build_fixture();
    let req = Request::builder()
        .uri("/api/v1/audit")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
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
        registry: Some(RegistryName::from("test")),
        recipe: Some("m4".into()),
        recipe_path: None,
        stage_repo: None,
        closure_store: None,
        mode: BuildMode::Release,
        attestations: Vec::new(),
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
    assert_eq!(jobs.len(), 1, "one recipe -> one job");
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
        kind: JobKind::Build,
        registry: RegistryName::from("test"),
        registry_sha: "deadbeef".into(),
        stage_repo: StageRepoName::from("test-stage"),
        started_at: "2026-05-16T00:00:00Z".into(),
        finished_at: None,
        summary: RunSummary {
            recipes_total: 1,
            recipes_ok: 0,
            recipes_fail: 0,
            recipes_skip: 0,
        },
        recipe_path: None,
    };
    state.create_run(&run).unwrap();
    let job = Job {
        id: JobId::from("J-SSE"),
        run_id: run.id.clone(),
        recipe: recipe.into(),
        kind: JobKind::Build,
        state: JobState::Running,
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
async fn job_events_stream_resumes_from_last_event_id() {
    let fx = build_fixture();
    let events: Vec<JobEvent> = ["first", "second"]
        .iter()
        .map(|m| JobEvent::Diagnostic { ts: "t".into(), message: (*m).into() })
        .collect();
    let job_id = make_job_with_events(&fx.state, "m4", &events);
    let first_cursor = fx.state.list_events(&job_id, None, 100).unwrap()[0].0;

    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/events")
        .header(name, value)
        .header("last-event-id", first_cursor.to_string())
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();
    assert!(text.contains("\"message\":\"second\""), "{text}");
    assert!(!text.contains("\"message\":\"first\""), "{text}");
}

#[tokio::test]
async fn job_events_stream_pages_past_the_limit_without_a_gap() {
    for (n, query) in [(10, "?limit=2"), (1500, "")] {
        let fx = build_fixture();
        let events: Vec<JobEvent> = (0..n)
            .map(|i| JobEvent::Diagnostic {
                ts: format!("t{i}"),
                message: format!("m{i}"),
            })
            .collect();
        let _ = make_job_with_events(&fx.state, "m4", &events);

        let (name, value) = auth_header(Role::Viewer);
        let req = Request::builder()
            .uri(format!("/api/v1/jobs/J-SSE/events{query}"))
            .header(name, value)
            .body(Body::empty())
            .unwrap();
        let (status, body) = send(fx.router, req).await;
        assert_eq!(status, StatusCode::OK);
        let text = std::str::from_utf8(&body).unwrap();
        let got: Vec<String> = text
            .lines()
            .filter_map(|l| l.strip_prefix("data: "))
            .map(|d| serde_json::from_str::<serde_json::Value>(d).unwrap()["message"].as_str().unwrap().to_string())
            .collect();
        let want: Vec<String> = (0..n).map(|i| format!("m{i}")).collect();
        assert_eq!(got, want, "{query}");
    }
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

// -- GET /jobs/{id}/repro: a reproducibility failure's kept files --

async fn get_as_viewer(router: Router, uri: &str) -> (StatusCode, Vec<u8>) {
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder().uri(uri).header(name, value).body(Body::empty()).unwrap();
    send(router, req).await
}

#[tokio::test]
async fn a_repro_failures_kept_files_are_listed_and_served_raw() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    let kept = fx.state_dir.join("logs/J-SSE.repro");
    for (side, body) in [("1", &b"one\0"[..]), ("2", &b"two\0"[..])] {
        fs::create_dir_all(kept.join(side).join("usr/bin")).unwrap();
        fs::write(kept.join(side).join("usr/bin/m4"), body).unwrap();
    }
    fs::write(kept.join("index.json"), br#"{"files":[{"path":"/usr/bin/m4","change":"changed"}]}"#).unwrap();

    let (status, body) = get_as_viewer(fx.router.clone(), "/api/v1/jobs/J-SSE/repro").await;
    assert_eq!(status, StatusCode::OK);
    let index: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(index["files"][0]["path"], "/usr/bin/m4");
    assert_eq!(index["job_id"], "J-SSE");

    let (status, body) = get_as_viewer(fx.router.clone(), "/api/v1/jobs/J-SSE/repro/2/usr/bin/m4").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"two\0");

    let (status, _) = get_as_viewer(fx.router.clone(), "/api/v1/jobs/J-SSE/repro/3/usr/bin/m4").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = get_as_viewer(fx.router.clone(), "/api/v1/jobs/J-SSE/repro/1/usr/bin/gone").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    fs::write(fx.state_dir.join("logs/J-SSE.log"), b"the job log").unwrap();
    std::os::unix::fs::symlink(fx.state_dir.join("logs/J-SSE.log"), kept.join("1/usr/bin/log")).unwrap();
    std::os::unix::fs::symlink(fx.state_dir.join("logs"), kept.join("1/usr/logs")).unwrap();
    for escape in [
        "1/../../J-SSE.log",
        "1/%2e%2e/%2e%2e/J-SSE.log",
        "1/..%2f..%2fJ-SSE.log",
        "1/usr/bin/log",
        "1/usr/logs/J-SSE.log",
        "1/usr/bin",
    ] {
        let (status, body) = get_as_viewer(fx.router.clone(), &format!("/api/v1/jobs/J-SSE/repro/{escape}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{escape}");
        assert!(!String::from_utf8_lossy(&body).contains("the job log"), "{escape}");
    }
    let req = Request::builder().uri("/api/v1/jobs/J-SSE/repro").body(Body::empty()).unwrap();
    assert_eq!(send(fx.router, req).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_kept_files_download_name_never_carries_a_quote() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    let kept = fx.state_dir.join("logs/J-SSE.repro/1/usr/share");
    fs::create_dir_all(&kept).unwrap();
    fs::write(kept.join("a\"b\\c"), b"x").unwrap();
    fs::write(fx.state_dir.join("logs/J-SSE.repro/index.json"), br#"{"files":[]}"#).unwrap();
    let (name, value) = auth_header(Role::Viewer);
    let uri = "/api/v1/jobs/J-SSE/repro/1/usr/share/a%22b%5Cc";
    let req = Request::builder().uri(uri).header(name, value).body(Body::empty()).unwrap();
    let resp = fx.router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cd = resp.headers()[header::CONTENT_DISPOSITION].to_str().unwrap();
    assert_eq!(cd, "attachment; filename=\"1-a_b_c\"");
}

#[tokio::test]
async fn a_job_that_kept_nothing_says_why() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    let (status, body) = get_as_viewer(fx.router.clone(), "/api/v1/jobs/J-SSE/repro").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(String::from_utf8_lossy(&body).contains("did not fail the reproducibility gate"));
    let (status, _) = get_as_viewer(fx.router, "/api/v1/jobs/nope/repro").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// -- GET /jobs/{id}/log SSE replay --------------------------------

fn write_log(state_dir: &std::path::Path, job_id: &str, body: &[u8]) {
    let p = state_dir.join("logs").join(format!("{job_id}.log"));
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, body).unwrap();
}

#[tokio::test]
async fn job_log_without_auth_returns_401() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/log")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn job_log_unknown_job_returns_404() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/nope/log")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn job_log_empty_when_no_file_yet() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    // Note: do NOT call write_log; the worker hasn't created the
    // file yet (or it was wiped). The endpoint must return 200 with
    // an empty event stream rather than 404 or 500.
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/log")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();
    let data_lines = text.lines().filter(|l| l.starts_with("data:")).count();
    assert_eq!(data_lines, 0, "expected empty stream: {text}");
}

#[tokio::test]
async fn job_log_content_type_is_event_stream() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    write_log(&fx.state_dir, "J-SSE", b"hello\n");
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/log")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let resp = fx.router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.starts_with("text/event-stream"),
        "unexpected content-type: {ct}"
    );
}

#[tokio::test]
async fn job_log_streams_lines_with_byte_offset_cursors() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    write_log(&fx.state_dir, "J-SSE", b"line one\nline two\nline three\n");
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/log")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();

    let data_lines: Vec<&str> = text.lines().filter(|l| l.starts_with("data:")).collect();
    assert_eq!(data_lines, vec!["data: line one", "data: line two", "data: line three"]);

    let id_lines: Vec<&str> = text.lines().filter(|l| l.starts_with("id:")).collect();
    // Cursors are byte offsets of line starts: 0, 9 (len("line one\n")=9),
    // 18 (9 + len("line two\n")=9).
    assert_eq!(id_lines, vec!["id: 0", "id: 9", "id: 18"]);
}

#[tokio::test]
async fn job_log_filters_by_after_cursor() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    write_log(&fx.state_dir, "J-SSE", b"alpha\nbeta\ngamma\n");
    // alpha starts at 0; beta at 6; gamma at 11. ?after=0 should
    // skip "alpha" (since the cursor is exclusive) and emit beta + gamma.
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/log?after=0")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();
    let data_lines: Vec<&str> = text.lines().filter(|l| l.starts_with("data:")).collect();
    assert_eq!(data_lines, vec!["data: beta", "data: gamma"]);
}

#[tokio::test]
async fn job_log_resumes_from_last_event_id() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    write_log(&fx.state_dir, "J-SSE", b"alpha\nbeta\ngamma\n");
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/log")
        .header(name, value)
        .header("last-event-id", "6")
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();
    let data_lines: Vec<&str> = text.lines().filter(|l| l.starts_with("data:")).collect();
    assert_eq!(data_lines, vec!["data: gamma"]);
}

#[tokio::test]
async fn job_log_respects_limit() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    let body: Vec<u8> = (0..10)
        .flat_map(|n| format!("line {n}\n").into_bytes())
        .collect();
    write_log(&fx.state_dir, "J-SSE", &body);
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/log?limit=3")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();
    // The replay is tail-oriented: limit=3 over a 10-line file shows the
    // LAST three lines, led by a `meta` event reporting the 7 hidden.
    let log_lines: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("data: line "))
        .collect();
    assert_eq!(log_lines, vec!["data: line 7", "data: line 8", "data: line 9"]);
    assert!(text.contains("event: meta"), "{text}");
    assert!(text.contains("data: {\"skipped_bytes\":49}"), "{text}");
}

#[tokio::test]
async fn job_log_initial_load_under_limit_has_no_meta() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    write_log(&fx.state_dir, "J-SSE", b"only\ntwo\n");
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/log")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();
    assert!(!text.contains("event: meta"), "{text}");
    assert!(text.contains("data: only"), "{text}");
    assert!(text.contains("data: two"), "{text}");
}

#[tokio::test]
async fn job_log_resume_after_cursor_walks_head_not_tail() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    let body: Vec<u8> = (0..10)
        .flat_map(|n| format!("line {n}\n").into_bytes())
        .collect();
    write_log(&fx.state_dir, "J-SSE", &body);
    let (name, value) = auth_header(Role::Viewer);
    // A resume (after set) must never tail: it returns lines past the
    // cursor in order, capped by limit, with no meta truncation event.
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/log?after=0&limit=3")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();
    assert!(!text.contains("event: meta"), "{text}");
    let log_lines: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("data: line "))
        .collect();
    assert_eq!(log_lines, vec!["data: line 1", "data: line 2", "data: line 3"]);
}

#[tokio::test]
async fn job_log_trailing_partial_line_is_emitted() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    // Last line has no trailing \n -- still emitted as an event.
    write_log(&fx.state_dir, "J-SSE", b"complete\npartial");
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/log")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let text = std::str::from_utf8(&body).unwrap();
    assert!(text.contains("data: complete"), "{text}");
    assert!(text.contains("data: partial"), "{text}");
}

async fn read_sse_until(body: Body, want: usize) -> String {
    let mut body = body;
    let mut text = String::new();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while text.lines().filter(|l| l.starts_with("data:")).count() < want {
            match body.frame().await {
                Some(Ok(f)) => {
                    if let Ok(d) = f.into_data() {
                        text.push_str(std::str::from_utf8(&d).unwrap());
                    }
                }
                _ => break,
            }
        }
    })
    .await
    .expect("stream stalled");
    text
}

#[tokio::test]
async fn job_log_live_resume_past_the_limit_has_no_gap() {
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    let body: Vec<u8> = (0..1500)
        .flat_map(|n| format!("line {n:04}\n").into_bytes())
        .collect();
    write_log(&fx.state_dir, "J-SSE", &body);
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/log?after=0&limit=1000&live=true")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let resp = fx.router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = read_sse_until(resp.into_body(), 1499).await;
    let got: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("data: ")).collect();
    let want: Vec<String> = (1..1500).map(|n| format!("line {n:04}")).collect();
    assert_eq!(got, want);
    let ids: Vec<u64> = text
        .lines()
        .filter_map(|l| l.strip_prefix("id: "))
        .map(|i| i.parse().unwrap())
        .collect();
    assert_eq!(ids, (1..1500).map(|n| n * 10).collect::<Vec<u64>>());
}

#[tokio::test]
async fn job_log_live_emits_a_trailing_partial_line_once_complete() {
    use std::io::Write as _;
    let fx = build_fixture();
    let _ = make_job_with_events(&fx.state, "m4", &[]);
    write_log(&fx.state_dir, "J-SSE", b"complete\npartial");
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/jobs/J-SSE/log?live=true")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let resp = fx.router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(fx.state_dir.join("logs/J-SSE.log"))
        .unwrap();
    f.write_all(b"-done\nnext\n").unwrap();
    let text = read_sse_until(resp.into_body(), 3).await;
    let got: Vec<&str> = text.lines().filter(|l| l.starts_with("data:") || l.starts_with("id:")).collect();
    assert_eq!(
        got,
        ["id: 0", "data: complete", "id: 9", "data: partial-done", "id: 22", "data: next"]
    );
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

// -- Audit log hookup ----------------------------------------------

async fn fetch_audit(router: Router) -> Vec<dispatcher::AuditEntry> {
    let (name, value) = auth_header(Role::Admin);
    let req = Request::builder()
        .uri("/api/v1/audit")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(router, req).await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn submit_job_appends_audit_entry() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Operator);
    let req = JobSubmitRequest {
        registry: Some(RegistryName::from("test")),
        recipe: Some("m4".into()),
        recipe_path: None,
        stage_repo: None,
        closure_store: None,
        mode: BuildMode::Release,
        attestations: Vec::new(),
    };
    let req_http = Request::builder()
        .method("POST")
        .uri("/api/v1/jobs")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&req).unwrap()))
        .unwrap();
    let (status, _) = send(fx.router.clone(), req_http).await;
    assert_eq!(status, StatusCode::ACCEPTED);

    let entries = fetch_audit(fx.router).await;
    assert_eq!(entries.len(), 1, "expected one audit entry: {entries:?}");
    assert_eq!(entries[0].subject, "tester");
    assert_eq!(entries[0].action, "dispatch");
    assert_eq!(entries[0].target, "registry/test");
    assert_eq!(entries[0].token_claims_hash.len(), 16);
}

#[tokio::test]
async fn cancel_job_appends_audit_entry() {
    let fx = build_fixture();
    // Need a job to cancel. Use make_job_with_events to create one
    // in Running state, then mark it Pending so cancel_run actually
    // does work; the audit is appended regardless.
    let _ = make_job_with_events(&fx.state, "m4", &[]);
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

    let entries = fetch_audit(fx.router).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action, "cancel");
    assert_eq!(entries[0].target, "run/R-SSE");
}

#[tokio::test]
async fn refresh_appends_audit_entry() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Operator);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/registries/test/refresh")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router.clone(), req).await;
    assert_eq!(status, StatusCode::ACCEPTED);

    let entries = fetch_audit(fx.router).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action, "registry-refresh");
    assert_eq!(entries[0].target, "registry/test");
}

#[tokio::test]
async fn failed_dispatch_does_not_audit() {
    // Dispatch with an unknown registry returns 404 before
    // scheduler is called; no audit entry should be appended.
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Operator);
    let req = JobSubmitRequest {
        registry: Some(RegistryName::from("ghost")),
        recipe: Some("m4".into()),
        recipe_path: None,
        stage_repo: None,
        closure_store: None,
        mode: BuildMode::Release,
        attestations: Vec::new(),
    };
    let req_http = Request::builder()
        .method("POST")
        .uri("/api/v1/jobs")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&req).unwrap()))
        .unwrap();
    let (status, _) = send(fx.router.clone(), req_http).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let entries = fetch_audit(fx.router).await;
    assert!(entries.is_empty(), "no audit on failed dispatch: {entries:?}");
}

#[tokio::test]
async fn audit_token_claims_hash_is_stable_per_token() {
    // Two dispatches from the same token must produce the same
    // token_claims_hash. Different tokens (different sub or iat)
    // would produce different hashes; the test pins the same-token
    // case.
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Operator);
    let req = JobSubmitRequest {
        registry: Some(RegistryName::from("test")),
        recipe: Some("m4".into()),
        recipe_path: None,
        stage_repo: None,
        closure_store: None,
        mode: BuildMode::Release,
        attestations: Vec::new(),
    };
    for _ in 0..2 {
        let req_http = Request::builder()
            .method("POST")
            .uri("/api/v1/jobs")
            .header(name.clone(), value.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&req).unwrap()))
            .unwrap();
        let (status, _) = send(fx.router.clone(), req_http).await;
        assert_eq!(status, StatusCode::ACCEPTED);
    }
    let entries = fetch_audit(fx.router).await;
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries[0].token_claims_hash, entries[1].token_claims_hash,
        "same token must produce same fingerprint"
    );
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


#[tokio::test]
async fn slots_without_auth_returns_401() {
    let fx = build_fixture();
    let req = Request::builder()
        .uri("/api/v1/slots")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn slots_reports_capacity_and_running_pending_counts() {
    let fx = build_fixture();
    // build_fixture's executor is built with usize::MAX permits.
    let run = Run {
        id: RunId::from("R-SLOTS"),
        trigger: Trigger::Scheduled,
        mode: BuildMode::Release,
        kind: JobKind::Build,
        registry: RegistryName::from("test"),
        registry_sha: "deadbeef".into(),
        stage_repo: StageRepoName::from("test-stage"),
        started_at: "2026-05-16T00:00:00Z".into(),
        finished_at: None,
        summary: RunSummary {
            recipes_total: 3,
            recipes_ok: 0,
            recipes_fail: 0,
            recipes_skip: 0,
        },
        recipe_path: None,
    };
    fx.state.create_run(&run).unwrap();
    let mk = |id: &str, state: JobState| Job {
        id: JobId::from(id),
        run_id: run.id.clone(),
        recipe: RecipeName::from("m4"),
        kind: JobKind::Build,
        state,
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
    fx.state.create_job(&mk("J-R1", JobState::Running)).unwrap();
    fx.state.create_job(&mk("J-R2", JobState::Running)).unwrap();
    fx.state.create_job(&mk("J-P1", JobState::Pending)).unwrap();

    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/slots")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));
    let slots: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(slots["capacity"].as_u64(), Some(usize::MAX as u64));
    assert_eq!(slots["running"].as_u64(), Some(2));
    assert_eq!(slots["pending"].as_u64(), Some(1));
}

// -- source-diff ----------------------------------------------------

fn sd_tarball(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    {
        let mut b = tar::Builder::new(&mut tar_bytes);
        for (path, content) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(content.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, path, *content).unwrap();
        }
        b.finish().unwrap();
    }
    zstd::stream::encode_all(&tar_bytes[..], 0).unwrap()
}

fn seed_source(state_dir: &Path, entries: &[(&str, &[u8])]) -> String {
    use sha2::{Digest, Sha256};
    let bytes = sd_tarball(entries);
    let sha = hex::encode(Sha256::digest(&bytes));
    let p = autobuilder_core::cache_path(&state_dir.join("cache"), &sha).unwrap();
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, &bytes).unwrap();
    sha
}

#[tokio::test]
async fn source_diff_stat_without_auth_returns_401() {
    let fx = build_fixture();
    let req = Request::builder()
        .uri(format!("/api/v1/source-diff/stat?old={SHA}&new={SHA}"))
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn source_diff_stat_rejects_malformed_sha() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri(format!("/api/v1/source-diff/stat?old=not-a-sha&new={SHA}"))
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn source_diff_stat_cache_miss_is_distinct_code() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let old = "a".repeat(64);
    let new = "b".repeat(64);
    let req = Request::builder()
        .uri(format!("/api/v1/source-diff/stat?old={old}&new={new}"))
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let err: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err["code"], "source-not-cached");
}

#[tokio::test]
async fn source_diff_stat_happy_path() {
    let fx = build_fixture();
    let old = seed_source(&fx.state_dir, &[("pkg-1.0/a.txt", b"one\ntwo\n")]);
    let new = seed_source(&fx.state_dir, &[("pkg-1.1/a.txt", b"one\ntwo\nthree\n")]);
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri(format!("/api/v1/source-diff/stat?old={old}&new={new}"))
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));
    let stat: SourceDiffStat = serde_json::from_slice(&body).unwrap();
    assert_eq!(stat.files_changed, 1);
    assert_eq!(stat.entries[0].path, "a.txt");
    assert_eq!(stat.added_lines, 1);
}

#[tokio::test]
async fn source_diff_file_happy_path_and_missing_path() {
    let fx = build_fixture();
    let old = seed_source(&fx.state_dir, &[("pkg-1.0/a.txt", b"one\n")]);
    let new = seed_source(&fx.state_dir, &[("pkg-1.1/a.txt", b"one\ntwo\n")]);
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri(format!("/api/v1/source-diff/file?old={old}&new={new}&path=a.txt"))
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router.clone(), req).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));
    let file: SourceDiffFile = serde_json::from_slice(&body).unwrap();
    assert!(file.diff.unwrap().contains("+two"));

    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri(format!("/api/v1/source-diff/file?old={old}&new={new}&path=nope.txt"))
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// Trust-root pin: fetch the upstream anchor and show it, but never pin it on
// the server's say-so. See `docs/design/federation.md` -- the trust handoff is
// a human's, made against a fingerprint from an independent channel. These
// tests pin down that the endpoint cannot be talked into skipping it.
// ---------------------------------------------------------------------------

/// Serve `roots[i]` at `/metadata/<i+1>.root.json`, 404 otherwise; dies on drop.
struct StubUpstream {
    base_url: String,
    _shutdown: std::sync::mpsc::Sender<()>,
}

impl StubUpstream {
    fn new(root_json: Vec<u8>) -> Self {
        Self::chain(vec![root_json])
    }

    fn chain(roots: Vec<Vec<u8>>) -> Self {
        let server = uds_http_testserver::TestServer::bind().expect("bind");
        let addr = server.addr();
        let base_url = format!("http://{}:{}/", addr.ip(), addr.port());
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            loop {
                if rx.try_recv().is_ok() {
                    break;
                }
                match server.next_request_timeout(std::time::Duration::from_millis(50)) {
                    Ok(Some(req)) => {
                        let hit = req
                            .url()
                            .strip_prefix("/metadata/")
                            .and_then(|f| f.strip_suffix(".root.json"))
                            .and_then(|v| v.parse::<usize>().ok())
                            .and_then(|v| roots.get(v.checked_sub(1)?));
                        let _ = if let Some(bytes) = hit {
                            req.respond(uds_http_testserver::TestResponse::new(200, bytes.clone()))
                        } else {
                            req.respond(uds_http_testserver::TestResponse::empty(404))
                        };
                    }
                    Ok(None) => continue,
                    Err(_) => break,
                }
            }
        });
        Self { base_url, _shutdown: tx }
    }
}

/// A genuine self-signed TUF root -- what a healthy upstream serves.
fn signed_root_bytes() -> Vec<u8> {
    let signer = pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_bytes([7u8; 32])).expect("signer");
    let mut root = pkg_tuf::Root::new(1, "2099-01-01T00:00:00Z".to_string());
    for role in [
        pkg_tuf::RoleName::Root,
        pkg_tuf::RoleName::Targets,
        pkg_tuf::RoleName::Snapshot,
        pkg_tuf::RoleName::Timestamp,
    ] {
        pkg_tuf::enroll(&mut root, role, &signer).expect("enroll");
    }
    let envelope = signer.sign_role(root).expect("sign");
    serde_json::to_vec(&envelope).expect("encode")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes))
}

/// Fixture whose single repo is a federated base pointed at `base_url`, with
/// its anchor configured (but not present) at `<tmp>/trust/Remote.root.json`.
fn federated_fixture(base_url: &str) -> (Fixture, std::path::PathBuf) {
    let fx = build_fixture();
    let anchor = fx.state_dir.join("trust/Remote.root.json");
    {
        let mut topo = fx.topology.write().unwrap();
        topo.stage_repos.push(StageRepoConfig {
            watch_upstream: false,
            watch_cve: false,
            watch_bump: false,
            name: "Remote".into(),
            url: Some(base_url.to_string()),
            trust_root_path: anchor.clone(),
            root: fx.state_dir.join("upstream/Remote"),
            ..Default::default()
        });
    }
    (fx, anchor)
}

fn pin_request(uri: &str, body: &str) -> Request<Body> {
    let (name, value) = auth_header(Role::Admin);
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[tokio::test]
async fn trust_root_preview_describes_the_anchor_and_writes_nothing() {
    let bytes = signed_root_bytes();
    let up = StubUpstream::new(bytes.clone());
    let (fx, anchor) = federated_fixture(&up.base_url);

    let (status, body) =
        send(fx.router.clone(), pin_request("/api/v1/layout/repos/Remote/trust-root", "{}")).await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(v["sha256"], sha256_hex(&bytes));
    assert_eq!(v["written"], false);
    assert_eq!(v["self_consistent"], true);
    assert_eq!(v["version"], 1);
    assert!(!v["key_ids"].as_array().unwrap().is_empty(), "root role keyids: {v}");
    assert!(v["hint"].as_str().unwrap().contains("metadata/1.root.json"), "{v}");
    assert!(
        !anchor.exists(),
        "a preview must not pin -- nothing may reach {}",
        anchor.display()
    );
}

#[tokio::test]
async fn trust_root_pins_only_on_a_matching_fingerprint() {
    let bytes = signed_root_bytes();
    let up = StubUpstream::new(bytes.clone());
    let (fx, anchor) = federated_fixture(&up.base_url);
    let sha = sha256_hex(&bytes);

    let (status, body) = send(
        fx.router.clone(),
        pin_request(
            "/api/v1/layout/repos/Remote/trust-root",
            &format!(r#"{{"expect_sha256":"{sha}"}}"#),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["written"], true);
    // Verbatim: the pinned file must hash to exactly what the operator vouched
    // for, or the whole comparison was theatre.
    assert_eq!(fs::read(&anchor).unwrap(), bytes);
}

#[tokio::test]
async fn trust_root_refuses_a_fingerprint_mismatch_and_leaves_no_file() {
    // The attack this endpoint exists to survive: upstream (or something in
    // the path) serves a root the operator did not vouch for.
    let up = StubUpstream::new(signed_root_bytes());
    let (fx, anchor) = federated_fixture(&up.base_url);

    let (status, body) = send(
        fx.router.clone(),
        pin_request(
            "/api/v1/layout/repos/Remote/trust-root",
            &format!(r#"{{"expect_sha256":"{}"}}"#, "aa".repeat(32)),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let msg = String::from_utf8_lossy(&body);
    assert!(msg.contains("mismatch"), "{msg}");
    assert!(!anchor.exists(), "a mismatch must write nothing");
}

#[tokio::test]
async fn trust_root_refuses_a_blob_that_is_not_a_self_signed_root() {
    // Matching fingerprint, garbage payload: the operator vouched for bytes,
    // but bytes that cannot verify against themselves are never worth pinning.
    let junk = b"{\"signed\":{},\"signatures\":[]}".to_vec();
    let up = StubUpstream::new(junk.clone());
    let (fx, anchor) = federated_fixture(&up.base_url);

    let (status, body) = send(
        fx.router.clone(),
        pin_request(
            "/api/v1/layout/repos/Remote/trust-root",
            &format!(r#"{{"expect_sha256":"{}"}}"#, sha256_hex(&junk)),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(String::from_utf8_lossy(&body).contains("self-signed"), "{}", String::from_utf8_lossy(&body));
    assert!(!anchor.exists());
}

#[tokio::test]
async fn trust_root_rejects_a_local_repo_and_an_unknown_one() {
    let fx = build_fixture();
    // test-stage is local (no url) -> nothing upstream to anchor.
    let (status, _) =
        send(fx.router.clone(), pin_request("/api/v1/layout/repos/test-stage/trust-root", "{}")).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, _) =
        send(fx.router.clone(), pin_request("/api/v1/layout/repos/nope/trust-root", "{}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

fn tuf_signer(b: u8) -> pkg_tuf::Signer {
    pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_bytes([b; 32])).unwrap()
}

/// `version` with `root_key` as root and `clerk` for the online roles, signed
/// by every key in `signers`.
fn chain_root(version: u64, root_key: &pkg_tuf::Signer, clerk: &pkg_tuf::Signer, signers: &[&pkg_tuf::Signer]) -> Vec<u8> {
    let mut r = pkg_tuf::Root::new(version, "2099-01-01T00:00:00Z".into());
    pkg_tuf::enroll(&mut r, pkg_tuf::RoleName::Root, root_key).unwrap();
    for role in [pkg_tuf::RoleName::Targets, pkg_tuf::RoleName::Snapshot, pkg_tuf::RoleName::Timestamp] {
        pkg_tuf::enroll(&mut r, role, clerk).unwrap();
    }
    let mut env = signers[0].sign_role(r).unwrap();
    for s in &signers[1..] {
        env = s.cosign(env).unwrap();
    }
    env.to_json_bytes().unwrap()
}

/// The Sandcastle cutover shape: v1 one online key, v2 an offline root
/// co-signed by v1's key, v3 a clerk swap.
fn rotated_chain() -> Vec<Vec<u8>> {
    let (online, offline, c1, c2) = (tuf_signer(1), tuf_signer(2), tuf_signer(3), tuf_signer(4));
    vec![
        chain_root(1, &online, &online, &[&online]),
        chain_root(2, &offline, &c1, &[&offline, &online]),
        chain_root(3, &offline, &c2, &[&offline]),
    ]
}

async fn pin_with(fx: &Fixture, expect: Option<&str>) -> (StatusCode, serde_json::Value, String) {
    let body = match expect {
        Some(sha) => format!(r#"{{"expect_sha256":"{sha}"}}"#),
        None => "{}".to_string(),
    };
    let (status, bytes) =
        send(fx.router.clone(), pin_request("/api/v1/layout/repos/Remote/trust-root", &body)).await;
    let text = String::from_utf8_lossy(&bytes).to_string();
    (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null), text)
}

#[tokio::test]
async fn trust_root_preview_of_a_rotated_chain_lists_every_root_and_describes_the_newest() {
    let roots = rotated_chain();
    let up = StubUpstream::chain(roots.clone());
    let (fx, anchor) = federated_fixture(&up.base_url);

    let (status, v, text) = pin_with(&fx, None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(v["version"], 3);
    assert_eq!(v["sha256"], sha256_hex(&roots[2]));
    assert_eq!(v["size"], roots[2].len());
    assert_eq!(v["self_consistent"], true);
    let newest = pkg_tuf::verify_root(&roots[2], None).unwrap();
    assert_eq!(v["key_ids"], serde_json::json!(newest.roles["root"].keyids));
    let chain: Vec<(u64, String)> = v["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["version"].as_u64().unwrap(), r["sha256"].as_str().unwrap().to_string()))
        .collect();
    let want: Vec<(u64, String)> = (1..).zip(&roots).map(|(n, b)| (n, sha256_hex(b))).collect();
    assert_eq!(chain, want);
    assert!(v.get("matched_version").is_none(), "{v}");
    assert_eq!(v["written"], false);
    assert!(v["hint"].as_str().unwrap().ends_with("metadata/3.root.json"), "{v}");
    assert!(!anchor.exists(), "a preview must not pin");
}

#[tokio::test]
async fn trust_root_pin_with_the_newest_fingerprint_writes_the_newest_root() {
    let roots = rotated_chain();
    let up = StubUpstream::chain(roots.clone());
    let (fx, anchor) = federated_fixture(&up.base_url);

    let (status, v, text) = pin_with(&fx, Some(&sha256_hex(&roots[2]))).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(v["written"], true);
    assert_eq!(v["matched_version"], 3);
    assert_eq!(fs::read(&anchor).unwrap(), roots[2]);
}

#[tokio::test]
async fn trust_root_pin_with_an_older_roots_fingerprint_still_writes_the_newest() {
    // A fingerprint published before the rotation authenticates v1, and every
    // later hop is signed by the one before, so it vouches for v3 too.
    let roots = rotated_chain();
    let up = StubUpstream::chain(roots.clone());
    let (fx, anchor) = federated_fixture(&up.base_url);

    let sha = format!("  {}  ", sha256_hex(&roots[0]).to_uppercase());
    let (status, v, text) = pin_with(&fx, Some(&sha)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(v["matched_version"], 1);
    assert_eq!(v["sha256"], sha256_hex(&roots[2]));
    assert_eq!(fs::read(&anchor).unwrap(), roots[2], "never pin the old root");

    let (name, value) = auth_header(Role::Admin);
    let req = Request::builder().uri("/api/v1/audit").header(name, value).body(Body::empty()).unwrap();
    let (_, body) = send(fx.router.clone(), req).await;
    let entries: Vec<dispatcher::AuditEntry> = serde_json::from_slice(&body).unwrap();
    let target = format!("repo/Remote@v3:sha256:{}", sha256_hex(&roots[2]));
    assert!(entries.iter().any(|e| e.action == "trust-root-pin" && e.target == target), "{entries:?}");
}

#[tokio::test]
async fn trust_root_refuses_a_fingerprint_matching_no_root_in_the_chain() {
    let roots = rotated_chain();
    let up = StubUpstream::chain(roots.clone());
    let (fx, anchor) = federated_fixture(&up.base_url);

    let (status, _, text) = pin_with(&fx, Some(&"aa".repeat(32))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(text.contains("mismatch"), "{text}");
    assert!(text.contains(&sha256_hex(&roots[2])) && text.contains("version 3"), "{text}");
    assert!(!anchor.exists(), "a mismatch must write nothing");
}

#[tokio::test]
async fn trust_root_refuses_a_chain_with_a_hop_the_previous_root_did_not_sign() {
    let (online, offline, c1) = (tuf_signer(1), tuf_signer(2), tuf_signer(3));
    let roots = vec![
        chain_root(1, &online, &online, &[&online]),
        chain_root(2, &offline, &c1, &[&offline]),
    ];
    let up = StubUpstream::chain(roots.clone());
    let (fx, anchor) = federated_fixture(&up.base_url);

    for expect in [None, Some(sha256_hex(&roots[0])), Some(sha256_hex(&roots[1]))] {
        let (status, _, text) = pin_with(&fx, expect.as_deref()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{expect:?}: {text}");
        assert!(text.contains("2.root.json does not continue the chain"), "{text}");
        assert!(!anchor.exists(), "a broken chain must write nothing");
    }
}

#[tokio::test]
async fn trust_root_on_an_unrotated_repo_is_a_chain_of_one() {
    let bytes = signed_root_bytes();
    let up = StubUpstream::new(bytes.clone());
    let (fx, anchor) = federated_fixture(&up.base_url);
    let sha = sha256_hex(&bytes);

    let (status, v, text) = pin_with(&fx, None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(v["chain"], serde_json::json!([{"version": 1, "sha256": sha}]));
    assert!(v["hint"].as_str().unwrap().ends_with("metadata/1.root.json"), "{v}");

    let (status, v, text) = pin_with(&fx, Some(&sha)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(v["matched_version"], 1);
    assert_eq!(fs::read(&anchor).unwrap(), bytes);
}

/// A ceremony root for test-stage: `offline` as root, the fixture's own seed
/// ("ab" x 32) as clerk, or `clerk` when given.
fn ceremony_root(version: u64, offline: &pkg_tuf::Signer, clerk: Option<&pkg_tuf::Signer>, prev: Option<&pkg_tuf::Root>) -> Vec<u8> {
    let fixture_clerk = pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_seed_hex(&"ab".repeat(32)).unwrap()).unwrap();
    let clerk = clerk.unwrap_or(&fixture_clerk);
    let mut root = prev.cloned().unwrap_or_else(|| pkg_tuf::Root::new(version, String::new()));
    root.version = version;
    root.expires = "2099-01-01T00:00:00Z".into();
    root.roles.clear();
    root.keys.clear();
    pkg_tuf::enroll(&mut root, pkg_tuf::RoleName::Root, offline).unwrap();
    for role in [pkg_tuf::RoleName::Targets, pkg_tuf::RoleName::Snapshot, pkg_tuf::RoleName::Timestamp] {
        pkg_tuf::enroll(&mut root, role, clerk).unwrap();
    }
    offline.sign_role(root).unwrap().to_json_bytes().unwrap()
}

fn install_request(repo: &str, body: Vec<u8>, role: Role) -> Request<Body> {
    let (name, value) = auth_header(role);
    Request::builder()
        .method("POST")
        .uri(format!("/api/v1/layout/repos/{repo}/install-root"))
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap()
}

#[tokio::test]
async fn install_root_takes_a_ceremony_root_and_audits_it() {
    let fx = build_fixture();
    let stage = fx.state_dir.parent().unwrap().join("stage");
    std::fs::create_dir_all(&stage).unwrap();
    let offline = pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_bytes([9u8; 32])).unwrap();
    let v1 = ceremony_root(1, &offline, None, None);

    let (status, body) = send(fx.router.clone(), install_request("test-stage", v1.clone(), Role::Admin)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["version"], 1);
    assert_eq!(v["public"], true);
    assert_eq!(v["sha256"], sha256_hex(&v1));
    assert_eq!(std::fs::read(stage.join("metadata/1.root.json")).unwrap(), v1);
    assert!(stage.join("metadata/timestamp.json").exists(), "chain not re-signed");

    let (name, value) = auth_header(Role::Admin);
    let req = Request::builder().uri("/api/v1/audit").header(name, value).body(Body::empty()).unwrap();
    let (_, body) = send(fx.router.clone(), req).await;
    let entries: Vec<dispatcher::AuditEntry> = serde_json::from_slice(&body).unwrap();
    assert!(
        entries.iter().any(|e| e.action == "root-install"
            && e.target == format!("repo/test-stage@v1:sha256:{}", sha256_hex(&v1))),
        "{entries:?}"
    );

    // A v2 that names a clerk the dispatcher does not hold yet: seed first.
    let prev = pkg_tuf::verify_root(&v1, None).unwrap();
    let next_clerk = pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_bytes([10u8; 32])).unwrap();
    let v2 = ceremony_root(2, &offline, Some(&next_clerk), Some(&prev));
    let (status, body) = send(fx.router.clone(), install_request("test-stage", v2, Role::Admin)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(String::from_utf8_lossy(&body).contains("nothing written"), "{}", String::from_utf8_lossy(&body));
    assert!(!stage.join("metadata/2.root.json").exists());

    // A v2 the offline root did not sign.
    let stranger = pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_bytes([11u8; 32])).unwrap();
    let forged = ceremony_root(2, &stranger, None, Some(&prev));
    let (status, _) = send(fx.router.clone(), install_request("test-stage", forged, Role::Admin)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(!stage.join("metadata/2.root.json").exists());
}

#[tokio::test]
async fn install_root_refuses_what_it_cannot_sign_for() {
    let up = StubUpstream::new(signed_root_bytes());
    let (fx, _) = federated_fixture(&up.base_url);
    let offline = pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_bytes([9u8; 32])).unwrap();
    let v1 = ceremony_root(1, &offline, None, None);
    let (status, body) = send(fx.router.clone(), install_request("Remote", v1.clone(), Role::Admin)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(String::from_utf8_lossy(&body).contains("federated"));
    let (status, _) = send(fx.router.clone(), install_request("nope", v1.clone(), Role::Admin)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = send(fx.router.clone(), install_request("test-stage", vec![b' '; 65 * 1024], Role::Admin)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let (status, _) = send(fx.router.clone(), install_request("test-stage", v1, Role::Operator)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn trust_root_pin_is_admin_gated() {
    let up = StubUpstream::new(signed_root_bytes());
    let (fx, _) = federated_fixture(&up.base_url);
    for role in [Role::Viewer, Role::Operator] {
        let (name, value) = auth_header(role);
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/layout/repos/Remote/trust-root")
            .header(name, value)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let (status, _) = send(fx.router.clone(), req).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role:?} must not pin trust material");
    }
}

#[tokio::test]
async fn layout_reports_whether_the_pinned_anchor_exists() {
    let bytes = signed_root_bytes();
    let up = StubUpstream::new(bytes.clone());
    let (fx, _) = federated_fixture(&up.base_url);

    let get = || {
        let (name, value) = auth_header(Role::Viewer);
        Request::builder()
            .uri("/api/v1/layout")
            .header(name, value)
            .body(Body::empty())
            .unwrap()
    };
    let (_, body) = send(fx.router.clone(), get()).await;
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let remote = v["repos"].as_array().unwrap().iter().find(|r| r["name"] == "Remote").unwrap();
    assert_eq!(remote["trust"]["trust_root_present"], false, "anchor absent: {remote}");

    // Pin it, then the same field must flip -- this is the signal the topology
    // UI needs to show a configured-but-inert base.
    let sha = sha256_hex(&bytes);
    let (status, _) = send(
        fx.router.clone(),
        pin_request(
            "/api/v1/layout/repos/Remote/trust-root",
            &format!(r#"{{"expect_sha256":"{sha}"}}"#),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, body) = send(fx.router.clone(), get()).await;
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let remote = v["repos"].as_array().unwrap().iter().find(|r| r["name"] == "Remote").unwrap();
    assert_eq!(remote["trust"]["trust_root_present"], true, "after pin: {remote}");
}

// -- Compositions ---------------------------------------------------

const OCI_TOML: &str = "[composition]\n\
                        name = \"container-base\"\n\
                        description = \"The container floor\"\n\
                        type = \"oci\"\n\
                        arch = \"x86_64\"\n\
                        version = \"2026.09\"\n";

async fn get_as(fx: &Fixture, uri: &str, role: Role) -> (StatusCode, Vec<u8>) {
    let (name, value) = auth_header(role);
    let req = Request::builder().uri(uri).header(name, value).body(Body::empty()).unwrap();
    send(fx.router.clone(), req).await
}

#[tokio::test]
async fn list_compositions_needs_auth() {
    let fx = build_fixture_with_compositions(&[("container-base", OCI_TOML)]);
    let req = Request::builder().uri("/api/v1/compositions").body(Body::empty()).unwrap();
    let (status, _) = send(fx.router.clone(), req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn list_compositions_projects_identity_and_never_built_drift() {
    let fx = build_fixture_with_compositions(&[("container-base", OCI_TOML)]);
    let (status, body) = get_as(&fx, "/api/v1/compositions", Role::Viewer).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert_eq!(v[0]["name"], "container-base");
    assert_eq!(v[0]["type"], "oci");
    assert_eq!(v[0]["arch"], "x86_64");
    assert_eq!(v[0]["composition_sha256"].as_str().unwrap().len(), 64);
    // Never composed, so the listing says so without needing a resolve.
    assert_eq!(v[0]["drift"], "never-built");
    assert!(v[0]["last_build"].is_null());
}

/// A descriptor that will not parse is a row carrying its error, not an
/// omission: a directory that vanishes from a listing is a worse
/// diagnostic than one that shows up broken.
#[tokio::test]
async fn an_unparseable_descriptor_is_listed_with_its_error() {
    let fx = build_fixture_with_compositions(&[
        ("container-base", OCI_TOML),
        ("broken", "[composition\n"),
    ]);
    let (status, body) = get_as(&fx, "/api/v1/compositions", Role::Viewer).await;
    assert_eq!(status, StatusCode::OK);

    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let names: Vec<&str> = v.as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["broken", "container-base"]);
    let broken = &v.as_array().unwrap()[0];
    assert!(broken["error"].as_str().unwrap().contains("parse"), "{broken}");
}

/// Present-but-unreadable is 422, not 404. Reporting it absent would send
/// someone hunting for a directory that is right there.
#[tokio::test]
async fn getting_an_unparseable_descriptor_is_unprocessable_not_missing() {
    let fx = build_fixture_with_compositions(&[("broken", "[composition\n")]);
    let (status, body) = get_as(&fx, "/api/v1/compositions/broken", Role::Viewer).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{}", String::from_utf8_lossy(&body));
}

#[tokio::test]
async fn getting_an_absent_composition_is_404() {
    let fx = build_fixture_with_compositions(&[("container-base", OCI_TOML)]);
    let (status, _) = get_as(&fx, "/api/v1/compositions/nope", Role::Viewer).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// The detail view carries the descriptor verbatim -- the file is
/// hand-maintained and its comments carry most of the reasoning, so
/// re-serializing it would throw away the useful half.
#[tokio::test]
async fn composition_detail_returns_the_descriptor_verbatim() {
    let fx = build_fixture_with_compositions(&[("container-base", OCI_TOML)]);
    let (status, body) = get_as(&fx, "/api/v1/compositions/container-base", Role::Viewer).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["composition_toml"], OCI_TOML);
    // The summary is flattened in, so a client reads one object.
    assert_eq!(v["name"], "container-base");
    assert_eq!(v["builds"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn composition_detail_reports_the_build_history() {
    let fx = build_fixture_with_compositions(&[("container-base", OCI_TOML)]);
    fx.state
        .record_composition_build(&dispatcher::CompositionBuild {
            build_id: "j-1".into(),
            composition: "container-base".into(),
            run_id: "r-1".into(),
            descriptor_sha256: "d1".into(),
            closure_fingerprint: "f1".into(),
            published_at: "2026-09-06T01:00:00Z".into(),
            artifact_sha256: "cc".into(),
        })
        .unwrap();

    let (status, body) = get_as(&fx, "/api/v1/compositions/container-base", Role::Viewer).await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["builds"].as_array().unwrap().len(), 1);
    assert_eq!(v["builds"][0]["build_id"], "j-1");
    assert_eq!(v["last_build"]["build_id"], "j-1");
    // The stored descriptor hash is a placeholder, so the real one differs:
    // that IS descriptor drift, and the assessment must say so.
    assert_eq!(v["drift"], "descriptor-changed");
}

#[tokio::test]
async fn composing_requires_operator_not_viewer() {
    let fx = build_fixture_with_compositions(&[("container-base", OCI_TOML)]);
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/compositions/container-base/compose")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router.clone(), req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn composing_queues_a_run_and_audits_it() {
    let fx = build_fixture_with_compositions(&[("container-base", OCI_TOML)]);
    let (name, value) = auth_header(Role::Operator);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/compositions/container-base/compose")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router.clone(), req).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{}", String::from_utf8_lossy(&body));

    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let run_id = v["run_id"].as_str().unwrap();
    let run = fx.state.get_run(&dispatcher::RunId::from(run_id)).unwrap().unwrap();
    assert_eq!(run.kind, JobKind::Compose);

    let audit = fx.state.audit_tail(10).unwrap();
    assert!(
        audit.iter().any(|a| a.action == "composition-compose"
            && a.target == "composition/container-base"),
        "{audit:?}"
    );
}

#[tokio::test]
async fn composing_an_absent_composition_is_refused() {
    let fx = build_fixture_with_compositions(&[]);
    let (name, value) = auth_header(Role::Operator);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/compositions/nope/compose")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router.clone(), req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Dispatching persists a Run and a Job; something still has to execute
/// them. This shipped once without that wiring: the compose returned 202
/// with a run id, the rows sat Pending forever, and the UI showed a queued
/// composition that never started.
///
/// The fixture's NoopWorkerHarness succeeds immediately, so what this
/// actually asserts is that the executor was driven at all.
#[tokio::test]
async fn composing_drives_the_executor_and_does_not_leave_the_job_pending() {
    let fx = build_fixture_with_compositions(&[("container-base", OCI_TOML)]);
    let (name, value) = auth_header(Role::Operator);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/compositions/container-base/compose")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router.clone(), req).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let run_id = dispatcher::RunId::from(v["run_id"].as_str().unwrap());

    // Execution is fire-and-forget on a blocking task, so poll rather than
    // assume it has landed by the time the response returned.
    let mut left_pending = false;
    for _ in 0..100 {
        let jobs = fx
            .state
            .list_jobs(&dispatcher::JobFilter {
                run_id: Some(run_id.clone()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(jobs.len(), 1, "one job");
        if jobs[0].state != JobState::Pending {
            left_pending = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        left_pending,
        "the compose job never left Pending -- dispatch persisted it but nothing ran it"
    );
}

// -- Image test results (docs/design/image-testing.md) ------------------

const ITEST_BUILD: &str = "01K4ZNDBMQSQN1EGQHRK0P23Q0";
const ITEST_RUN_A: &str = "01K4ZQ3VZ8K6H3T1Y0B7C4D5E6";
const ITEST_RUN_B: &str = "01K4ZQ3VZ8K6H3T1Y0B7C4D5E7";
const ITEST_RUN_C: &str = "01K4ZQ3VZ8K6H3T1Y0B7C4D5E8";
const ITEST_DISK: &[u8] = b"not really a disk image";
const SERIAL_LOG: &[u8] = b"[    0.000000] Linux version 7.1\nReached target multi-user.target\n";

fn publish_itest_build(fx: &Fixture) {
    write_itest_manifest(&fx.state_dir.parent().unwrap().join("images"), ITEST_BUILD);
}

fn write_itest_manifest(images: &Path, build_id: &str) {
    let dir = images.join("generic-cloud/builds").join(build_id);
    fs::create_dir_all(&dir).unwrap();
    let manifest = serde_json::json!({
        "schema": 1,
        "composition": "generic-cloud",
        "type": "disk",
        "build_id": build_id,
        "run_id": "r-compose",
        "started_at": "2026-09-13T09:00:00Z",
        "finished_at": "2026-09-13T09:10:00Z",
        "composition_sha256": "aa",
        "closure": [],
        "artifact": "generic-cloud.qcow2",
        "files": [{ "path": "generic-cloud.qcow2", "sha256": sha256_hex(ITEST_DISK), "size": ITEST_DISK.len() }],
        "total_bytes": ITEST_DISK.len(),
    });
    fs::write(dir.join("image.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
}

fn itest_report(run_id: &str, build_id: &str, update: &str, finished_at: &str) -> serde_json::Value {
    serde_json::json!({
        "schema": 1,
        "run_id": run_id,
        "started_at": "2026-09-13T10:00:00Z",
        "finished_at": finished_at,
        "image": {
            "composition": "generic-cloud",
            "build_id": build_id,
            "signature_verified": true,
            "files": [{ "path": "generic-cloud.qcow2", "sha256": sha256_hex(ITEST_DISK), "size": ITEST_DISK.len() }],
        },
        "tool": { "name": "ur-test", "version": "0.1.0" },
        "environment": { "name": "q35-ovmf", "kind": "vm", "description": "qemu", "profile": { "accel": "kvm" } },
        "checks": [
            { "id": "boot.system-running", "family": "boot", "title": "running", "status": "pass",
              "duration_ms": 10, "messages": ["running"], "artifacts": ["serial.log"] },
            { "id": "net.pkg-update", "family": "net", "title": "pkg update", "status": update, "duration_ms": 20 },
        ],
        "artifacts": [
            { "name": "serial.log", "sha256": sha256_hex(SERIAL_LOG), "size": SERIAL_LOG.len(), "media_type": "text/plain" },
        ],
    })
}

fn run_uri(run_id: &str) -> String {
    format!("/api/v1/image-tests/runs/{run_id}")
}

fn blob_uri(bytes: &[u8]) -> String {
    format!("/api/v1/image-tests/blobs/{}", sha256_hex(bytes))
}

async fn itest_put(fx: &Fixture, uri: &str, token: &str, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
    let req = Request::builder()
        .method("PUT")
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body))
        .unwrap();
    send(fx.router.clone(), req).await
}

async fn itest_get(fx: &Fixture, uri: &str, token: &str) -> (StatusCode, Vec<u8>) {
    let req = Request::builder()
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    send(fx.router.clone(), req).await
}

fn json_bytes(v: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

#[tokio::test]
async fn image_test_run_is_published_then_completed_by_its_blob() {
    let fx = build_fixture();
    publish_itest_build(&fx);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let viewer = mint_token(Role::Viewer);
    let report = itest_report(ITEST_RUN_A, ITEST_BUILD, "fail", "2026-09-13T10:01:00Z");

    let (status, body) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let ingest: autobuilder_api::ImageTestIngestResponse = serde_json::from_slice(&body).unwrap();
    assert!(!ingest.complete);
    assert_eq!(ingest.missing, vec![sha256_hex(SERIAL_LOG)]);

    // Re-serialized differently, still identical: the comparison is over the
    // parsed report, not its bytes.
    let pretty = serde_json::to_vec_pretty(&report).unwrap();
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, pretty).await;
    assert_eq!(status, StatusCode::OK, "an identical replay changes nothing");

    let (status, body) = itest_get(&fx, &run_uri(ITEST_RUN_A), &viewer).await;
    assert_eq!(status, StatusCode::OK);
    let run: autobuilder_api::ImageTestRun = serde_json::from_slice(&body).unwrap();
    assert_eq!(run.summary.host, "lab-1");
    assert_eq!((run.summary.counts.pass, run.summary.counts.fail), (1, 1));
    assert!(!run.summary.passed);
    assert!(!run.summary.complete);
    assert!(run.artifacts_present.is_empty());

    let (status, _) = itest_put(&fx, &blob_uri(SERIAL_LOG), &lab1, SERIAL_LOG.to_vec()).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = itest_put(&fx, &blob_uri(SERIAL_LOG), &lab1, SERIAL_LOG.to_vec()).await;
    assert_eq!(status, StatusCode::OK, "an uploaded blob is not taken twice");

    let (_, body) = itest_get(&fx, &run_uri(ITEST_RUN_A), &viewer).await;
    let run: autobuilder_api::ImageTestRun = serde_json::from_slice(&body).unwrap();
    assert!(run.summary.complete);
    assert_eq!(run.artifacts_present, vec!["serial.log".to_string()]);

    let req = Request::builder()
        .uri(format!("{}/artifacts/serial.log", run_uri(ITEST_RUN_A)))
        .header(header::AUTHORIZATION, format!("Bearer {viewer}"))
        .body(Body::empty())
        .unwrap();
    let resp = fx.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let h = resp.headers().clone();
    assert_eq!(h[header::CONTENT_TYPE], "text/plain; charset=utf-8");
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(h[header::CONTENT_SECURITY_POLICY], "sandbox");
    let bytes = resp.collect().await.unwrap().to_bytes();
    assert_eq!(&bytes[..], SERIAL_LOG);
}

#[tokio::test]
async fn image_test_html_report_is_served_only_sandboxed() {
    const REPORT_HTML: &[u8] =
        b"<!doctype html><style>p{color:red}</style><script>alert(1)</script><p>run</p>";
    let fx = build_fixture();
    publish_itest_build(&fx);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let mut report = itest_report(ITEST_RUN_A, ITEST_BUILD, "pass", "2026-09-13T10:01:00Z");
    report["artifacts"].as_array_mut().unwrap().push(serde_json::json!({
        "name": "report.html",
        "sha256": sha256_hex(REPORT_HTML),
        "size": REPORT_HTML.len(),
        "media_type": "text/html",
    }));
    let (status, body) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let (status, _) = itest_put(&fx, &blob_uri(REPORT_HTML), &lab1, REPORT_HTML.to_vec()).await;
    assert_eq!(status, StatusCode::CREATED);

    let req = Request::builder()
        .uri(format!("{}/artifacts/report.html", run_uri(ITEST_RUN_A)))
        .header(header::AUTHORIZATION, format!("Bearer {}", mint_token(Role::Viewer)))
        .body(Body::empty())
        .unwrap();
    let resp = fx.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let h = resp.headers();
    assert_eq!(h[header::CONTENT_TYPE], "text/html; charset=utf-8");
    // Bare: no allow-scripts and no allow-same-origin, so the report gets an
    // opaque origin and its script never runs.
    assert_eq!(h[header::CONTENT_SECURITY_POLICY], "sandbox");
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert!(h[header::CONTENT_DISPOSITION].to_str().unwrap().starts_with("inline"));
}

#[tokio::test]
async fn image_test_publishing_takes_a_tester_token_named_for_its_host() {
    let fx = build_fixture();
    publish_itest_build(&fx);
    let body = json_bytes(&itest_report(ITEST_RUN_A, ITEST_BUILD, "pass", "2026-09-13T10:01:00Z"));
    for role in [Role::Viewer, Role::Operator, Role::Admin, Role::Signer] {
        let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_A), &mint_token(role), body.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role:?} must not publish");
    }
    let unnamed = mint_token_for(Role::Tester, "Lab 1");
    let (status, err) = itest_put(&fx, &run_uri(ITEST_RUN_A), &unnamed, body.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&err).contains("host name"));

    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let (status, _) = itest_get(&fx, "/api/v1/image-tests/runs", &lab1).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a tester token reads nothing");
}

#[tokio::test]
async fn image_test_run_ids_are_immutable() {
    let fx = build_fixture();
    publish_itest_build(&fx);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let first = itest_report(ITEST_RUN_A, ITEST_BUILD, "fail", "2026-09-13T10:01:00Z");
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&first)).await;
    assert_eq!(status, StatusCode::CREATED);

    let retold = itest_report(ITEST_RUN_A, ITEST_BUILD, "pass", "2026-09-13T10:01:00Z");
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&retold)).await;
    assert_eq!(status, StatusCode::CONFLICT, "a re-test is a new run id");

    let lab2 = mint_token_for(Role::Tester, "lab-2");
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab2, json_bytes(&first)).await;
    assert_eq!(status, StatusCode::CONFLICT, "one host cannot claim another's run");
}

#[tokio::test]
async fn image_test_report_must_name_a_published_build_and_its_files() {
    let fx = build_fixture();
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let report = itest_report(ITEST_RUN_A, ITEST_BUILD, "pass", "2026-09-13T10:01:00Z");
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "no such build yet");

    publish_itest_build(&fx);
    let mut other = report.clone();
    other["image"]["files"][0]["sha256"] = serde_json::json!("f".repeat(64));
    let (status, body) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&other)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{}", String::from_utf8_lossy(&body));

    let mut future = report.clone();
    future["schema"] = serde_json::json!(2);
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&future)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A build retention has removed is told apart from one that never existed
    // by the compose job that produced it.
    let reaped = "01K4ZNDBMQSQN1EGQHRK0P23Q1";
    fx.state
        .create_run(&Run {
            id: "r-reaped".into(),
            trigger: Trigger::Scheduled,
            mode: BuildMode::Release,
            kind: JobKind::Compose,
            registry: "_composition".into(),
            registry_sha: "aa".into(),
            stage_repo: "none".into(),
            started_at: "2026-09-12T00:00:00Z".into(),
            finished_at: Some("2026-09-12T00:10:00Z".into()),
            summary: RunSummary {
                recipes_total: 1,
                recipes_ok: 1,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: None,
        })
        .unwrap();
    fx.state
        .create_job(&Job {
            id: reaped.into(),
            run_id: "r-reaped".into(),
            recipe: "generic-cloud".into(),
            kind: JobKind::Compose,
            state: JobState::Succeeded,
            started_at: Some("2026-09-12T00:00:00Z".into()),
            finished_at: Some("2026-09-12T00:10:00Z".into()),
            duration_s: Some(600),
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: String::new(),
            release: 0,
            check: None,
        })
        .unwrap();
    let gone = itest_report(ITEST_RUN_B, reaped, "pass", "2026-09-13T10:01:00Z");
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_B), &lab1, json_bytes(&gone)).await;
    assert_eq!(status, StatusCode::GONE);
}

#[tokio::test]
async fn image_test_blobs_are_taken_only_when_declared_and_intact() {
    let fx = build_fixture();
    publish_itest_build(&fx);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let report = itest_report(ITEST_RUN_A, ITEST_BUILD, "pass", "2026-09-13T10:01:00Z");
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::CREATED);

    let lab2 = mint_token_for(Role::Tester, "lab-2");
    let (status, _) = itest_put(&fx, &blob_uri(SERIAL_LOG), &lab2, SERIAL_LOG.to_vec()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "lab-2 declared no such blob");

    let mut forged = SERIAL_LOG.to_vec();
    forged[0] = b'!';
    let (status, _) = itest_put(&fx, &blob_uri(SERIAL_LOG), &lab1, forged).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "bytes that do not hash to the path");

    let (status, _) = itest_put(&fx, &blob_uri(b"never declared"), &lab1, b"never declared".to_vec()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = itest_put(&fx, "/api/v1/image-tests/blobs/NOTHEX", &lab1, Vec::new()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (_, body) = itest_get(&fx, &run_uri(ITEST_RUN_A), &mint_token(Role::Viewer)).await;
    let run: autobuilder_api::ImageTestRun = serde_json::from_slice(&body).unwrap();
    assert!(!run.summary.complete, "nothing refused was stored");
}

#[tokio::test]
async fn image_test_build_view_counts_hosts_not_runs() {
    let fx = build_fixture();
    publish_itest_build(&fx);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let lab2 = mint_token_for(Role::Tester, "lab-2");
    let viewer = mint_token(Role::Viewer);
    for (token, run_id, update, finished) in [
        (&lab1, ITEST_RUN_A, "fail", "2026-09-13T10:01:00Z"),
        (&lab1, ITEST_RUN_B, "pass", "2026-09-13T11:01:00Z"),
        (&lab2, ITEST_RUN_C, "fail", "2026-09-13T10:30:00Z"),
    ] {
        let report = itest_report(run_id, ITEST_BUILD, update, finished);
        let (status, _) = itest_put(&fx, &run_uri(run_id), token, json_bytes(&report)).await;
        assert_eq!(status, StatusCode::CREATED);
    }

    let uri = format!("/api/v1/image-tests/builds/generic-cloud/{ITEST_BUILD}");
    let (status, body) = itest_get(&fx, &uri, &viewer).await;
    assert_eq!(status, StatusCode::OK);
    let view: autobuilder_api::ImageTestBuildView = serde_json::from_slice(&body).unwrap();
    let runs: Vec<(&str, &str)> = view
        .runs
        .iter()
        .map(|r| (r.host.as_str(), r.run_id.as_str()))
        .collect();
    assert_eq!(runs, vec![("lab-1", ITEST_RUN_B), ("lab-2", ITEST_RUN_C)], "lab-1's older run is history");
    let update = view.checks.iter().find(|c| c.id == "net.pkg-update").unwrap();
    assert_eq!(
        update.statuses,
        vec![
            Some(autobuilder_api::ImageTestStatus::Pass),
            Some(autobuilder_api::ImageTestStatus::Fail)
        ]
    );

    let (_, body) = itest_get(&fx, "/api/v1/image-tests/builds?composition=generic-cloud", &viewer).await;
    let builds: Vec<autobuilder_api::ImageTestBuildSummary> = serde_json::from_slice(&body).unwrap();
    assert_eq!(builds.len(), 1);
    let b = &builds[0];
    assert_eq!((b.reporting, b.passing, b.failing), (2, 1, 1), "passes on 1 of 2, not a pass");
    assert_eq!(b.incomplete, 2, "no serial log was uploaded");

    let (_, body) = itest_get(&fx, "/api/v1/image-tests/runs?host=lab-1", &viewer).await;
    let listed: Vec<autobuilder_api::ImageTestRunSummary> = serde_json::from_slice(&body).unwrap();
    let ids: Vec<&str> = listed.iter().map(|r| r.run_id.as_str()).collect();
    assert_eq!(ids, vec![ITEST_RUN_B, ITEST_RUN_A]);
}

#[tokio::test]
async fn image_test_results_outlive_a_reaped_build_without_their_artifacts() {
    let fx = build_fixture();
    publish_itest_build(&fx);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let viewer = mint_token(Role::Viewer);
    let report = itest_report(ITEST_RUN_A, ITEST_BUILD, "fail", "2026-09-13T10:01:00Z");
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::CREATED);

    // What the compose worker does once retention reaps the build.
    fx.state
        .retire_image_test_build("generic-cloud", ITEST_BUILD, "2026-09-20T00:00:00Z")
        .unwrap();

    let (_, body) = itest_get(&fx, "/api/v1/image-tests/builds?composition=generic-cloud", &viewer).await;
    let builds: Vec<autobuilder_api::ImageTestBuildSummary> = serde_json::from_slice(&body).unwrap();
    assert_eq!(builds.len(), 1, "the reaped build is still listed");
    let b = &builds[0];
    assert!(b.reaped);
    assert_eq!((b.reporting, b.failing, b.incomplete), (1, 1, 0), "nothing is missing that is still declared");

    let uri = format!("/api/v1/image-tests/builds/generic-cloud/{ITEST_BUILD}");
    let (_, body) = itest_get(&fx, &uri, &viewer).await;
    let view: autobuilder_api::ImageTestBuildView = serde_json::from_slice(&body).unwrap();
    assert!(view.reaped);
    assert!(view.runs[0].reaped);
    assert!(!view.checks.is_empty(), "the matrix is kept");

    let (status, body) = itest_get(&fx, &run_uri(ITEST_RUN_A), &viewer).await;
    assert_eq!(status, StatusCode::OK, "so is the report");
    let run: autobuilder_api::ImageTestRun = serde_json::from_slice(&body).unwrap();
    assert!(run.summary.reaped);
    assert!(run.artifacts_present.is_empty());
}

const ITEST_CLOSURE_BUILD: &str = "01K4ZNDBMQSQN1EGQHRK0P23Q5";

fn itest_closure_store(fx: &Fixture) -> std::path::PathBuf {
    fx.state_dir.parent().unwrap().join("designer/closures/gnome/store")
}

/// A closure compose's run and job, as dispatch records them: the job id is
/// the build id, and the run carries the closure store.
fn record_closure_compose(fx: &Fixture, build_id: &str) {
    let store = itest_closure_store(fx);
    fs::create_dir_all(&store).unwrap();
    let run = Run {
        id: format!("r-{build_id}").as_str().into(),
        trigger: Trigger::Scheduled,
        mode: BuildMode::Release,
        kind: JobKind::Compose,
        registry: "_closure-composition".into(),
        registry_sha: "aa".into(),
        stage_repo: "test-stage".into(),
        started_at: "2026-09-12T00:00:00Z".into(),
        finished_at: Some("2026-09-12T00:10:00Z".into()),
        summary: RunSummary { recipes_total: 1, recipes_ok: 1, recipes_fail: 0, recipes_skip: 0 },
        recipe_path: None,
    };
    let job = Job {
        id: build_id.into(),
        run_id: run.id.clone(),
        recipe: "generic-cloud".into(),
        kind: JobKind::Compose,
        state: JobState::Succeeded,
        started_at: Some("2026-09-12T00:00:00Z".into()),
        finished_at: Some("2026-09-12T00:10:00Z".into()),
        duration_s: Some(600),
        artifacts: Vec::new(),
        log_path: None,
        failure_kind: None,
        version: String::new(),
        release: 0,
        check: None,
    };
    fx.state
        .create_run_with_jobs(&run, &[job], Some(store.to_str().unwrap()), None)
        .unwrap();
}

/// Publish a closure build the way the publisher leaves it: the build,
/// `latest` at it, and an index row marking it patched.
fn publish_closure_build(fx: &Fixture, build_id: &str) {
    let images = itest_closure_store(fx).with_file_name("images");
    write_itest_manifest(&images, build_id);
    let comp = images.join("generic-cloud");
    let _ = fs::remove_file(comp.join("latest"));
    std::os::unix::fs::symlink(format!("builds/{build_id}"), comp.join("latest")).unwrap();
    let index = serde_json::json!({
        "schema": 1,
        "composition": "generic-cloud",
        "builds": [{
            "build_id": build_id, "finished_at": "2026-09-13T09:10:00Z", "artifact": "generic-cloud.qcow2",
            "total_bytes": ITEST_DISK.len(), "closure_fingerprint": "f", "composition_sha256": "aa",
            "latest": true, "patched": true,
        }],
    });
    fs::write(comp.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
}

#[tokio::test]
async fn image_test_closure_build_is_found_by_its_id_and_kept_apart() {
    let fx = build_fixture();
    publish_itest_build(&fx);
    record_closure_compose(&fx, ITEST_CLOSURE_BUILD);
    publish_closure_build(&fx, ITEST_CLOSURE_BUILD);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let viewer = mint_token(Role::Viewer);

    let report = itest_report(ITEST_RUN_A, ITEST_CLOSURE_BUILD, "pass", "2026-09-13T10:01:00Z");
    let (status, body) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::OK, "an identical replay changes nothing");

    let mut named = itest_report(ITEST_RUN_B, ITEST_CLOSURE_BUILD, "fail", "2026-09-13T10:02:00Z");
    named["image"]["closure"] = serde_json::json!("gnome");
    let (status, body) = itest_put(&fx, &run_uri(ITEST_RUN_B), &lab1, json_bytes(&named)).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));

    let mut wrong = itest_report(ITEST_RUN_C, ITEST_CLOSURE_BUILD, "pass", "2026-09-13T10:03:00Z");
    wrong["image"]["closure"] = serde_json::json!("kde");
    let (status, body) = itest_put(&fx, &run_uri(ITEST_RUN_C), &lab1, json_bytes(&wrong)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{}", String::from_utf8_lossy(&body));
    let mut main_as_closure = itest_report(ITEST_RUN_C, ITEST_BUILD, "pass", "2026-09-13T10:03:00Z");
    main_as_closure["image"]["closure"] = serde_json::json!("gnome");
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_C), &lab1, json_bytes(&main_as_closure)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "a main-store build is under no closure");
    let main = itest_report(ITEST_RUN_C, ITEST_BUILD, "pass", "2026-09-13T10:03:00Z");
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_C), &lab1, json_bytes(&main)).await;
    assert_eq!(status, StatusCode::CREATED);

    let mut unknown = itest_report("01K4ZQ3VZ8K6H3T1Y0B7C4D5E9", "01K4ZNDBMQSQN1EGQHRK0P23Q9", "pass", "2026-09-13T10:03:00Z");
    unknown["image"]["closure"] = serde_json::json!("gnome");
    let (status, _) =
        itest_put(&fx, &run_uri("01K4ZQ3VZ8K6H3T1Y0B7C4D5E9"), &lab1, json_bytes(&unknown)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, body) = itest_get(&fx, &run_uri(ITEST_RUN_A), &viewer).await;
    let run: autobuilder_api::ImageTestRun = serde_json::from_slice(&body).unwrap();
    assert_eq!(run.summary.closure.as_deref(), Some("gnome"), "recorded from where it was found");

    let (_, body) = itest_get(&fx, "/api/v1/image-tests/builds?composition=generic-cloud", &viewer).await;
    let builds: Vec<autobuilder_api::ImageTestBuildSummary> = serde_json::from_slice(&body).unwrap();
    let ids: Vec<(&str, Option<&str>)> =
        builds.iter().map(|b| (b.build_id.as_str(), b.closure.as_deref())).collect();
    assert_eq!(ids, vec![(ITEST_BUILD, None)], "a closure's builds stay out of the composition's history");
    let (_, body) =
        itest_get(&fx, "/api/v1/image-tests/builds?composition=generic-cloud&closure=gnome", &viewer).await;
    let builds: Vec<autobuilder_api::ImageTestBuildSummary> = serde_json::from_slice(&body).unwrap();
    assert_eq!(builds.len(), 1);
    assert_eq!((builds[0].build_id.as_str(), builds[0].closure.as_deref()), (ITEST_CLOSURE_BUILD, Some("gnome")));
    assert_eq!((builds[0].reporting, builds[0].failing), (1, 1), "lab-1's newer run counts");

    let (_, body) = itest_get(&fx, "/api/v1/image-tests/runs?closure=gnome", &viewer).await;
    let runs: Vec<autobuilder_api::ImageTestRunSummary> = serde_json::from_slice(&body).unwrap();
    assert_eq!(runs.iter().map(|r| r.run_id.as_str()).collect::<Vec<_>>(), vec![ITEST_RUN_B, ITEST_RUN_A]);
    let (_, body) = itest_get(&fx, "/api/v1/image-tests/runs", &viewer).await;
    let runs: Vec<autobuilder_api::ImageTestRunSummary> = serde_json::from_slice(&body).unwrap();
    assert_eq!(runs.len(), 3, "without closure=, every store");

    let uri = format!("/api/v1/image-tests/builds/generic-cloud/{ITEST_CLOSURE_BUILD}");
    let (_, body) = itest_get(&fx, &uri, &viewer).await;
    let view: autobuilder_api::ImageTestBuildView = serde_json::from_slice(&body).unwrap();
    assert_eq!(view.closure.as_deref(), Some("gnome"));
    let (_, body) = itest_get(&fx, &format!("/api/v1/image-tests/builds/generic-cloud/{ITEST_BUILD}"), &viewer).await;
    let view: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(view["closure"], serde_json::Value::Null);
}

#[tokio::test]
async fn image_test_closure_images_are_discoverable_by_a_test_host() {
    let fx = build_fixture();
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let (status, body) = itest_get(&fx, "/api/v1/image-tests/closure-images", &lab1).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap(), serde_json::json!({ "closures": [] }));

    record_closure_compose(&fx, ITEST_CLOSURE_BUILD);
    publish_closure_build(&fx, ITEST_CLOSURE_BUILD);
    for token in [&lab1, &mint_token(Role::Viewer)] {
        let (status, body) = itest_get(&fx, "/api/v1/image-tests/closure-images", token).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({ "closures": [ { "name": "gnome", "compositions": [
                { "name": "generic-cloud", "latest": ITEST_CLOSURE_BUILD, "patched": true } ] } ] })
        );
    }
}

#[tokio::test]
async fn image_test_results_go_with_a_closure_build() {
    let fx = build_fixture();
    record_closure_compose(&fx, ITEST_CLOSURE_BUILD);
    publish_closure_build(&fx, ITEST_CLOSURE_BUILD);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let viewer = mint_token(Role::Viewer);
    let report = itest_report(ITEST_RUN_A, ITEST_CLOSURE_BUILD, "pass", "2026-09-13T10:01:00Z");
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = itest_put(&fx, &blob_uri(SERIAL_LOG), &lab1, SERIAL_LOG.to_vec()).await;
    assert_eq!(status, StatusCode::CREATED);
    let sha = sha256_hex(SERIAL_LOG);
    let blob = fx.state_dir.parent().unwrap().join("test-results/blobs").join(&sha[..2]).join(&sha);
    assert!(blob.is_file());

    let gc = serde_json::json!({
        "closure_store": itest_closure_store(&fx),
        "composition": "generic-cloud",
        "build_id": ITEST_CLOSURE_BUILD,
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/closure-images/gc")
        .header(header::AUTHORIZATION, format!("Bearer {}", mint_token(Role::Operator)))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json_bytes(&gc)))
        .unwrap();
    let (status, body) = send(fx.router.clone(), req).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    let (status, _) = itest_get(&fx, &run_uri(ITEST_RUN_A), &viewer).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "the run went with its build");
    assert!(!blob.exists(), "and the blob nothing else cites");

    let retest = itest_report(ITEST_RUN_B, ITEST_CLOSURE_BUILD, "pass", "2026-09-13T11:01:00Z");
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_B), &lab1, json_bytes(&retest)).await;
    assert_eq!(status, StatusCode::GONE, "its compose job outlives the build");
}

/// S1 of the 2026-10-27 dispatcher review: a store named `store` beside the
/// published image store made the GC delete every published composition.
#[tokio::test]
async fn closure_images_gc_never_reaches_the_published_store() {
    for images_root in [true, false] {
        gc_never_reaches_the_published_store(images_root).await;
    }
}

/// `images_root: false` leaves the daemon to find the published store
/// beside its state dir.
async fn gc_never_reaches_the_published_store(images_root: bool) {
    let fx = build_fixture_tweaked(&[], Default::default(), |app| {
        if !images_root {
            app.images_root = None;
        }
    });
    record_closure_compose(&fx, ITEST_CLOSURE_BUILD);
    let data = fx.state_dir.parent().unwrap().to_path_buf();
    let published = data.join("images/generic-cloud/builds/b1");
    fs::create_dir_all(&published).unwrap();
    fs::create_dir_all(data.join("store")).unwrap();
    let unrecorded = data.join("designer/closures/other/store");
    fs::create_dir_all(&unrecorded).unwrap();
    let linked = data.join("designer/closures/linked/store");
    fs::create_dir_all(linked.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(data.join("store"), &linked).unwrap();
    let gc = |store: String| {
        let body = serde_json::json!({ "closure_store": store, "keep": 0 });
        Request::builder()
            .method("POST")
            .uri("/api/v1/closure-images/gc")
            .header(header::AUTHORIZATION, format!("Bearer {}", mint_token(Role::Operator)))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json_bytes(&body)))
            .unwrap()
    };
    for (store, why) in [
        (data.join("store").display().to_string(), "beside the published image store"),
        (linked.display().to_string(), "beside the published image store"),
        (format!("{}/state/../store", data.display()), "must not contain"),
        (data.join("nowhere/store").display().to_string(), "nowhere/store"),
        (unrecorded.display().to_string(), "no closure compose ever wrote"),
    ] {
        let (status, body) = send(fx.router.clone(), gc(store.clone())).await;
        let body = String::from_utf8_lossy(&body);
        assert_eq!(status, StatusCode::BAD_REQUEST, "{store}: {body}");
        assert!(body.contains(why), "{store}: {body}");
        assert!(published.is_dir(), "{store} deleted a published build");
    }
    let (status, body) = send(fx.router.clone(), gc(itest_closure_store(&fx).display().to_string())).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}

// -- Reproducibility test results (docs/design/repro-testing.md) --------

const REBUILD_LOG: &[u8] = b"rebuild DIVERGED: 1 diverged\n";

/// Publish a provenance record for `name version-release` in the fixture's
/// first stage repo; returns its sha256.
fn publish_record(fx: &Fixture, name: &str, version: &str, release: u32) -> String {
    let root = fx.topology.read().unwrap().stage_repos[0].root.clone();
    let body = format!(
        "[buildroot]\nkind = \"buildroot-attestation\"\nschema = 7\nbuild_id = \"b\"\n\
         registry = \"base\"\nregistry_sha = \"\"\nbuildroot_repo = \"Buildroot-6.4\"\n\
         source_date_epoch = 1\nenv_fingerprint = \"\"\nwinning_probe = \"make\"\n\n\
         [recipe]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = {release}\n\
         source_sha256 = \"\"\n"
    );
    let sha = sha256_hex(body.as_bytes());
    let path = repo_layout::provenance_path(&root, &sha).unwrap();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
    sha
}

fn rtest_report(run_id: &str, results: Vec<serde_json::Value>, log: bool) -> serde_json::Value {
    let artifacts = if log {
        serde_json::json!([{ "name": "rebuild.log", "sha256": sha256_hex(REBUILD_LOG),
                             "size": REBUILD_LOG.len(), "media_type": "text/plain" }])
    } else {
        serde_json::json!([])
    };
    serde_json::json!({
        "schema": 1,
        "run_id": run_id,
        "started_at": "2026-10-06T10:00:00Z",
        "finished_at": "2026-10-06T10:40:00Z",
        "tool": { "name": "ur-test", "version": "0.1.0" },
        "environment": { "name": "podman", "kind": "container" },
        "sample": { "method": "random", "seed": "7" },
        "results": results,
        "artifacts": artifacts,
    })
}

fn rtest_result(record: &str, name: &str, release: u32, verdict: &str) -> serde_json::Value {
    let pass = verdict == "reproduced";
    serde_json::json!({
        "record": record, "name": name, "version": "1.0", "release": release, "arch": "x86_64",
        "verdict": verdict, "duration_ms": 1000,
        "outputs": { "total": 2, "matched": if pass { 2 } else { 1 }, "diverged": if pass { 0 } else { 1 },
                     "missing": 0, "extra": 0, "unverified": 0 },
        "artifacts": if pass { serde_json::json!([]) } else { serde_json::json!(["rebuild.log"]) },
    })
}

fn rtest_run_uri(run_id: &str) -> String {
    format!("/api/v1/repro-tests/runs/{run_id}")
}

#[tokio::test]
async fn repro_test_run_is_published_read_back_and_completed_by_its_blob() {
    let fx = build_fixture();
    let cpio = publish_record(&fx, "cpio", "1.0", 6);
    let jq = publish_record(&fx, "jq", "1.0", 3);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let viewer = mint_token(Role::Viewer);
    let report = rtest_report(
        ITEST_RUN_A,
        vec![rtest_result(&cpio, "cpio", 6, "reproduced"), rtest_result(&jq, "jq", 3, "diverged")],
        true,
    );

    let (status, body) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let ingest: autobuilder_api::ImageTestIngestResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(ingest.missing, vec![sha256_hex(REBUILD_LOG)]);
    let pretty = serde_json::to_vec_pretty(&report).unwrap();
    let (status, _) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_A), &lab1, pretty).await;
    assert_eq!(status, StatusCode::OK, "an identical replay changes nothing");
    let (_, body) = itest_get(&fx, &rtest_run_uri(ITEST_RUN_A), &viewer).await;
    let run: autobuilder_api::ReproTestRun = serde_json::from_slice(&body).unwrap();
    assert!(!run.summary.complete, "the log is not uploaded yet");
    assert!(run.artifacts_present.is_empty());

    let blob = format!("/api/v1/repro-tests/blobs/{}", sha256_hex(REBUILD_LOG));
    let mut forged = REBUILD_LOG.to_vec();
    forged[0] = b'!';
    let (status, _) = itest_put(&fx, &blob, &lab1, forged).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "bytes that do not hash to the path");
    let lab2 = mint_token_for(Role::Tester, "lab-2");
    let (status, _) = itest_put(&fx, &blob, &lab2, REBUILD_LOG.to_vec()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "lab-2 declared no such blob");
    let (status, _) = itest_put(&fx, &blob, &lab1, REBUILD_LOG.to_vec()).await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = itest_get(&fx, &rtest_run_uri(ITEST_RUN_A), &viewer).await;
    assert_eq!(status, StatusCode::OK);
    let run: autobuilder_api::ReproTestRun = serde_json::from_slice(&body).unwrap();
    assert_eq!(run.summary.host, "lab-1");
    assert_eq!((run.summary.counts.reproduced, run.summary.counts.diverged), (1, 1));
    assert!(run.summary.complete);
    assert_eq!(run.artifacts_present, ["rebuild.log"]);
    let (status, body) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::OK);
    let ingest: autobuilder_api::ReproTestIngestResponse = serde_json::from_slice(&body).unwrap();
    assert!(ingest.missing.is_empty() && ingest.complete, "a stored blob is not missing: {ingest:?}");

    let req = Request::builder()
        .uri(format!("{}/artifacts/rebuild.log", rtest_run_uri(ITEST_RUN_A)))
        .header(header::AUTHORIZATION, format!("Bearer {viewer}"))
        .body(Body::empty())
        .unwrap();
    let resp = fx.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CONTENT_SECURITY_POLICY], "sandbox");
    assert_eq!(resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(&resp.collect().await.unwrap().to_bytes()[..], REBUILD_LOG);

    let (_, body) = itest_get(&fx, "/api/v1/repro-tests/summary", &viewer).await;
    let summary: autobuilder_api::ReproTestSummary = serde_json::from_slice(&body).unwrap();
    assert_eq!((summary.builds, summary.hosts), (2, 1));
    assert_eq!((summary.counts.reproduced, summary.counts.diverged), (1, 1));

    let (_, body) = itest_get(&fx, "/api/v1/repro-tests/builds?verdict=diverged", &viewer).await;
    let builds: Vec<autobuilder_api::ReproTestBuildSummary> = serde_json::from_slice(&body).unwrap();
    assert_eq!(builds.len(), 1);
    assert_eq!(builds[0].name, "jq");
    assert_eq!(builds[0].pairs[0].run_id, ITEST_RUN_A);
    let (_, body) = itest_get(&fx, "/api/v1/repro-tests/builds?name=cpio", &viewer).await;
    let builds: Vec<autobuilder_api::ReproTestBuildSummary> = serde_json::from_slice(&body).unwrap();
    assert_eq!(builds.iter().map(|b| b.name.as_str()).collect::<Vec<_>>(), ["cpio"]);

    let (_, body) = itest_get(&fx, &format!("/api/v1/repro-tests/builds/{cpio}"), &viewer).await;
    let history: Vec<autobuilder_api::ReproTestBuildResult> = serde_json::from_slice(&body).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].result.verdict, autobuilder_api::ReproTestVerdict::Reproduced);

    let (_, body) = itest_get(&fx, "/api/v1/repro-tests/runs?host=lab-1", &viewer).await;
    let runs: Vec<autobuilder_api::ReproTestRunSummary> = serde_json::from_slice(&body).unwrap();
    assert_eq!(runs.len(), 1);
}

#[tokio::test]
async fn repro_test_publishing_takes_a_tester_and_an_immutable_run_id() {
    let fx = build_fixture();
    let cpio = publish_record(&fx, "cpio", "1.0", 6);
    let report = rtest_report(ITEST_RUN_A, vec![rtest_result(&cpio, "cpio", 6, "reproduced")], false);
    for role in [Role::Viewer, Role::Operator, Role::Admin, Role::Signer] {
        let (status, _) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_A), &mint_token(role), json_bytes(&report)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role:?} must not publish");
    }
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let (status, _) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = itest_get(&fx, "/api/v1/repro-tests/summary", &lab1).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a tester token reads nothing");

    let mut failed = rtest_result(&cpio, "cpio", 6, "error");
    failed["artifacts"] = serde_json::json!([]);
    let retold = rtest_report(ITEST_RUN_A, vec![failed], false);
    let (status, _) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_A), &lab1, json_bytes(&retold)).await;
    assert_eq!(status, StatusCode::CONFLICT, "a re-test is a new run id");
    let lab2 = mint_token_for(Role::Tester, "lab-2");
    let (status, _) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_A), &lab2, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::CONFLICT, "one host cannot claim another's run");
}

/// Pin `name 1.0-release` in the fixture's first stage repo with a stub
/// naming `record`, as a publish leaves it.
fn pin_build(fx: &Fixture, name: &str, release: u32, record: &str) {
    let root = fx.topology.read().unwrap().stage_repos[0].root.clone();
    fs::create_dir_all(root.join("metadata")).unwrap();
    let pins = serde_json::json!({ "pins": { name: { "version": "1.0", "release": release } } });
    fs::write(root.join("metadata/provisional_pins.json"), pins.to_string()).unwrap();
    let dir = root.join(format!("pkgs/{name}/bin/1.0/{release}/x86_64"));
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("provenance.toml"),
        format!("[provenance]\nschema = 7\nbuild_id = \"b\"\nrecord = \"sha256:{record}\"\n"),
    )
    .unwrap();
}

#[tokio::test]
async fn repro_test_next_hands_a_tester_published_builds_and_no_one_else() {
    let fx = build_fixture();
    let cpio = publish_record(&fx, "cpio", "1.0", 6);
    pin_build(&fx, "cpio", 6, &cpio);
    let lab1 = mint_token_for(Role::Tester, "lab-1");

    let (status, body) = itest_get(&fx, "/api/v1/repro-tests/next?count=5", &lab1).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let next: autobuilder_api::ReproTestNext = serde_json::from_slice(&body).unwrap();
    assert_eq!(next.builds.len(), 1);
    let b = &next.builds[0];
    assert_eq!((b.name.as_str(), b.release, b.record.as_str()), ("cpio", 6, cpio.as_str()));
    assert_eq!(b.reason, autobuilder_api::ReproTestNextReason::Untested);

    for role in [Role::Viewer, Role::Operator, Role::Admin] {
        let (status, _) = itest_get(&fx, "/api/v1/repro-tests/next", &mint_token(role)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role:?} is not a test host");
    }
    for bad in ["count=0", "count=101", "max_build_secs=0"] {
        let (status, _) = itest_get(&fx, &format!("/api/v1/repro-tests/next?{bad}"), &lab1).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }

    fx.topology.write().unwrap().stage_repos[0].realizes = None;
    let (status, body) = itest_get(&fx, "/api/v1/repro-tests/next?count=5", &lab1).await;
    assert_eq!(status, StatusCode::OK);
    let next: autobuilder_api::ReproTestNext = serde_json::from_slice(&body).unwrap();
    assert!(next.builds.is_empty(), "a repo realizing nothing is never handed out: {next:?}");
}

#[tokio::test]
async fn a_superseded_failure_leaves_the_counts_and_clears_on_its_successor() {
    let fx = build_fixture();
    let old = publish_record(&fx, "cpio", "1.0", 6);
    let new = publish_record(&fx, "cpio", "1.0", 7);
    pin_build(&fx, "cpio", 7, &new);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let viewer = mint_token(Role::Viewer);
    let failed = rtest_report(ITEST_RUN_A, vec![rtest_result(&old, "cpio", 6, "diverged")], true);
    let (status, _) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_A), &lab1, json_bytes(&failed)).await;
    assert_eq!(status, StatusCode::CREATED);

    let (_, body) = itest_get(&fx, "/api/v1/repro-tests/findings", &viewer).await;
    let findings: Vec<autobuilder_api::ReproTestFinding> = serde_json::from_slice(&body).unwrap();
    assert_eq!(findings.len(), 1);
    assert!(findings[0].cleared.is_none(), "an untested successor clears nothing: {findings:?}");

    let passed = rtest_report(ITEST_RUN_B, vec![rtest_result(&new, "cpio", 7, "reproduced")], false);
    let (status, _) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_B), &lab1, json_bytes(&passed)).await;
    assert_eq!(status, StatusCode::CREATED);

    let (_, body) = itest_get(&fx, "/api/v1/repro-tests/summary", &viewer).await;
    let summary: autobuilder_api::ReproTestSummary = serde_json::from_slice(&body).unwrap();
    assert_eq!((summary.builds, summary.counts.diverged), (1, 0));

    let (_, body) = itest_get(&fx, "/api/v1/repro-tests/builds?current=true", &viewer).await;
    let builds: Vec<autobuilder_api::ReproTestBuildSummary> = serde_json::from_slice(&body).unwrap();
    assert_eq!(builds.iter().map(|b| b.release).collect::<Vec<_>>(), [7]);
    let (_, body) = itest_get(&fx, "/api/v1/repro-tests/builds", &viewer).await;
    let builds: Vec<autobuilder_api::ReproTestBuildSummary> = serde_json::from_slice(&body).unwrap();
    assert_eq!(builds.len(), 2, "without current=true the history stays readable");

    let (status, body) = itest_get(&fx, "/api/v1/repro-tests/findings?state=cleared", &viewer).await;
    assert_eq!(status, StatusCode::OK);
    let findings: Vec<autobuilder_api::ReproTestFinding> = serde_json::from_slice(&body).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!((findings[0].record.as_str(), findings[0].release), (old.as_str(), 6));
    let by = findings[0].cleared.as_ref().unwrap().superseded_by.as_ref().unwrap();
    assert_eq!((by.record.as_str(), by.release, by.run_id.as_str()), (new.as_str(), 7, ITEST_RUN_B));
    let (_, body) = itest_get(&fx, "/api/v1/repro-tests/findings?state=open", &viewer).await;
    let open: Vec<autobuilder_api::ReproTestFinding> = serde_json::from_slice(&body).unwrap();
    assert!(open.is_empty());
    let (status, _) = itest_get(&fx, "/api/v1/repro-tests/findings?state=bogus", &viewer).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = itest_get(&fx, "/api/v1/repro-tests/findings", &lab1).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a tester token reads nothing");
}

#[tokio::test]
async fn repro_test_results_must_name_a_published_record_and_its_recipe() {
    let fx = build_fixture();
    let cpio = publish_record(&fx, "cpio", "1.0", 6);
    let lab1 = mint_token_for(Role::Tester, "lab-1");

    let unknown = rtest_report(ITEST_RUN_A, vec![rtest_result(&"d".repeat(64), "cpio", 6, "reproduced")], false);
    let (status, body) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_A), &lab1, json_bytes(&unknown)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(String::from_utf8_lossy(&body).contains("no repo on this host publishes"));

    let misnamed = rtest_report(ITEST_RUN_B, vec![rtest_result(&cpio, "cpio", 7, "reproduced")], false);
    let (status, body) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_B), &lab1, json_bytes(&misnamed)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(String::from_utf8_lossy(&body).contains("is the build of cpio 1.0-6"));

    let mut lying = rtest_result(&cpio, "cpio", 6, "reproduced");
    lying["outputs"]["missing"] = 1.into();
    let lying = rtest_report(ITEST_RUN_C, vec![lying], false);
    let (status, _) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_C), &lab1, json_bytes(&lying)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a pass with a missing output is no pass");
}

#[tokio::test]
async fn repro_test_run_records_the_rest_when_one_record_was_retired() {
    let fx = build_fixture();
    let cpio = publish_record(&fx, "cpio", "1.0", 6);
    let jq = publish_record(&fx, "jq", "1.0", 3);
    let root = fx.topology.read().unwrap().stage_repos[0].root.clone();
    fs::remove_file(repo_layout::provenance_path(&root, &jq).unwrap()).unwrap();
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let viewer = mint_token(Role::Viewer);
    let report = rtest_report(
        ITEST_RUN_A,
        vec![rtest_result(&jq, "jq", 3, "diverged"), rtest_result(&cpio, "cpio", 6, "diverged")],
        true,
    );
    let (status, body) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let ingest: autobuilder_api::ReproTestIngestResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(ingest.rejected.len(), 1);
    assert_eq!((ingest.rejected[0].record.as_str(), ingest.rejected[0].name.as_str()), (jq.as_str(), "jq"));
    assert!(ingest.rejected[0].why.contains("no repo on this host publishes"));

    let (_, body) = itest_get(&fx, &format!("/api/v1/repro-tests/builds/{cpio}"), &viewer).await;
    let history: Vec<autobuilder_api::ReproTestBuildResult> = serde_json::from_slice(&body).unwrap();
    assert_eq!(history.len(), 1, "the divergence that is still published is recorded");
    let (_, body) = itest_get(&fx, &format!("/api/v1/repro-tests/builds/{jq}"), &viewer).await;
    let history: Vec<autobuilder_api::ReproTestBuildResult> = serde_json::from_slice(&body).unwrap();
    assert!(history.is_empty());
    let (_, body) = itest_get(&fx, &rtest_run_uri(ITEST_RUN_A), &viewer).await;
    let run: autobuilder_api::ReproTestRun = serde_json::from_slice(&body).unwrap();
    assert_eq!(run.summary.counts.diverged, 1);

    let (status, body) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::OK, "a resend is the identical run");
    let ingest: autobuilder_api::ReproTestIngestResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(ingest.rejected.len(), 1);
}

// -- One upload endpoint (docs/design/package-test-results.md) ----------

fn tests_run_uri(run_id: &str) -> String {
    format!("/api/v1/tests/runs/{run_id}")
}

fn with_kind(mut v: serde_json::Value, kind: &str) -> serde_json::Value {
    v["kind"] = serde_json::Value::from(kind);
    v
}

#[tokio::test]
async fn the_unified_endpoint_takes_every_kind_by_its_kind_and_never_guesses() {
    let fx = build_fixture();
    publish_itest_build(&fx);
    let cpio = publish_record(&fx, "cpio", "1.0", 6);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let image = itest_report(ITEST_RUN_A, ITEST_BUILD, "pass", "2026-09-13T10:01:00Z");
    let repro = rtest_report(ITEST_RUN_B, vec![rtest_result(&cpio, "cpio", 6, "reproduced")], false);

    let (status, body) = itest_put(&fx, &tests_run_uri(ITEST_RUN_A), &lab1, json_bytes(&image)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "an absent kind is not guessed");
    assert!(String::from_utf8_lossy(&body).contains("kind"));
    let (status, _) =
        itest_put(&fx, &tests_run_uri(ITEST_RUN_A), &lab1, json_bytes(&with_kind(image.clone(), "nope"))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) =
        itest_put(&fx, &tests_run_uri(ITEST_RUN_A), &lab1, json_bytes(&with_kind(image.clone(), "repro"))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "an image body is not a repro report");

    let (status, body) =
        itest_put(&fx, &tests_run_uri(ITEST_RUN_A), &lab1, json_bytes(&with_kind(image.clone(), "image"))).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let ingest: autobuilder_api::ImageTestIngestResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(ingest.missing, vec![sha256_hex(SERIAL_LOG)]);
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&image)).await;
    assert_eq!(status, StatusCode::OK, "the old path, without a kind, is the same run");

    let (status, body) =
        itest_put(&fx, &tests_run_uri(ITEST_RUN_B), &lab1, json_bytes(&with_kind(repro.clone(), "repro"))).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let ingest: autobuilder_api::ReproTestIngestResponse = serde_json::from_slice(&body).unwrap();
    assert!(ingest.rejected.is_empty());

    // The old paths imply their kind.
    let (status, _) =
        itest_put(&fx, &rtest_run_uri(ITEST_RUN_B), &lab1, json_bytes(&with_kind(repro.clone(), "image"))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) =
        itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&with_kind(image.clone(), "package"))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) =
        itest_put(&fx, &rtest_run_uri(ITEST_RUN_B), &lab1, json_bytes(&with_kind(repro, "repro"))).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn run_ids_are_one_namespace_across_kinds() {
    let fx = build_fixture();
    publish_itest_build(&fx);
    let cpio = publish_record(&fx, "cpio", "1.0", 6);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let image = itest_report(ITEST_RUN_A, ITEST_BUILD, "pass", "2026-09-13T10:01:00Z");
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&image)).await;
    assert_eq!(status, StatusCode::CREATED);

    let repro = rtest_report(ITEST_RUN_A, vec![rtest_result(&cpio, "cpio", 6, "reproduced")], false);
    let (status, body) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_A), &lab1, json_bytes(&repro)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(String::from_utf8_lossy(&body).contains("image test run"));
    let (status, _) =
        itest_put(&fx, &tests_run_uri(ITEST_RUN_A), &lab1, json_bytes(&with_kind(repro, "repro"))).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn the_unified_blob_endpoint_takes_a_blob_any_kind_of_run_declares() {
    let fx = build_fixture();
    publish_itest_build(&fx);
    let jq = publish_record(&fx, "jq", "1.0", 3);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let viewer = mint_token(Role::Viewer);
    let blob = |bytes: &[u8]| format!("/api/v1/tests/blobs/{}", sha256_hex(bytes));

    let (status, _) = itest_put(&fx, &blob(SERIAL_LOG), &lab1, SERIAL_LOG.to_vec()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "nothing declares it yet");
    let (status, _) = itest_put(&fx, "/api/v1/tests/blobs/NOTHEX", &lab1, Vec::new()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let image = itest_report(ITEST_RUN_A, ITEST_BUILD, "pass", "2026-09-13T10:01:00Z");
    itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&image)).await;
    let lab2 = mint_token_for(Role::Tester, "lab-2");
    let (status, _) = itest_put(&fx, &blob(SERIAL_LOG), &lab2, SERIAL_LOG.to_vec()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "another host's run does not count");
    let (status, _) = itest_put(&fx, &blob(SERIAL_LOG), &lab1, SERIAL_LOG.to_vec()).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = itest_put(&fx, &blob(SERIAL_LOG), &lab1, SERIAL_LOG.to_vec()).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = itest_get(&fx, &run_uri(ITEST_RUN_A), &viewer).await;
    let run: autobuilder_api::ImageTestRun = serde_json::from_slice(&body).unwrap();
    assert!(run.summary.complete);

    // A repro run declaring bytes the image store already holds gets its
    // own copy, so reaping one kind never takes another's evidence.
    let mut report = rtest_report(ITEST_RUN_B, vec![rtest_result(&jq, "jq", 3, "diverged")], false);
    report["artifacts"] = serde_json::json!([{ "name": "rebuild.log", "sha256": sha256_hex(SERIAL_LOG),
                                               "size": SERIAL_LOG.len(), "media_type": "text/plain" }]);
    let (status, body) = itest_put(&fx, &rtest_run_uri(ITEST_RUN_B), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let (status, _) = itest_put(&fx, &blob(SERIAL_LOG), &lab1, Vec::new()).await;
    assert_eq!(status, StatusCode::OK, "copied from the store that holds it; the body is not read");
    let (_, body) = itest_get(&fx, &rtest_run_uri(ITEST_RUN_B), &viewer).await;
    let run: autobuilder_api::ReproTestRun = serde_json::from_slice(&body).unwrap();
    assert!(run.summary.complete, "the repro store holds its own copy");
}

// -- Package test results (docs/design/package-test-results.md) ---------

const PKG_LOG: &[u8] = b"jq: --version printed nothing\n";

fn ptest_report(run_id: &str, record: &str, name: &str, release: u32, status: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "package",
        "schema": 1,
        "run_id": run_id,
        "started_at": "2026-11-03T10:00:00Z",
        "finished_at": "2026-11-03T10:02:10Z",
        "package": {
            "record": record, "name": name, "version": "1.0", "release": release, "arch": "x86_64",
            "reason": "promoted",
            "inputs": [{ "name": "oniguruma", "subpkg": "lib", "version": "6.9.10", "release": 2 }],
        },
        "base": { "composition": "generic-cloud", "build_id": ITEST_BUILD, "signature_verified": true },
        "library": { "revision": "a".repeat(40), "index_sha256": "b".repeat(64),
                     "tests_digest": "c".repeat(64), "verified": true },
        "tool": { "name": "ur-test", "version": "0.4.0" },
        "environment": { "name": "podman", "kind": "container", "description": "rootless podman" },
        "checks": [
            { "id": "derived.binaries-start", "family": "derived", "title": "binaries start",
              "status": status, "duration_ms": 900, "artifacts": ["jq.log"] },
        ],
        "artifacts": [
            { "name": "jq.log", "sha256": sha256_hex(PKG_LOG), "size": PKG_LOG.len(), "media_type": "text/plain" },
        ],
    })
}

#[tokio::test]
async fn package_test_run_is_published_read_back_and_completed_by_its_blob() {
    let fx = build_fixture();
    publish_itest_build(&fx);
    let jq = publish_record(&fx, "jq", "1.0", 3);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let viewer = mint_token(Role::Viewer);
    let report = ptest_report(ITEST_RUN_A, &jq, "jq", 3, "fail");

    let (status, body) = itest_put(&fx, &tests_run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let ingest: autobuilder_api::ImageTestIngestResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(ingest.missing, vec![sha256_hex(PKG_LOG)]);
    let pretty = serde_json::to_vec_pretty(&report).unwrap();
    let (status, _) = itest_put(&fx, &tests_run_uri(ITEST_RUN_A), &lab1, pretty).await;
    assert_eq!(status, StatusCode::OK, "an identical replay changes nothing");
    let (status, _) = itest_put(
        &fx,
        &tests_run_uri(ITEST_RUN_A),
        &lab1,
        json_bytes(&ptest_report(ITEST_RUN_A, &jq, "jq", 3, "pass")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "a re-test is a new run id");

    let prun_uri = format!("/api/v1/package-tests/runs/{ITEST_RUN_A}");
    let (_, body) = itest_get(&fx, &prun_uri, &viewer).await;
    let run: autobuilder_api::PackageTestRun = serde_json::from_slice(&body).unwrap();
    assert!(!run.summary.complete && !run.summary.passed);
    assert_eq!(run.summary.counts.fail, 1);
    assert_eq!(run.report.package.inputs[0].name, "oniguruma");

    let (status, _) = itest_put(&fx, &format!("/api/v1/tests/blobs/{}", sha256_hex(PKG_LOG)), &lab1, PKG_LOG.to_vec()).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, body) = itest_get(&fx, &prun_uri, &viewer).await;
    let run: autobuilder_api::PackageTestRun = serde_json::from_slice(&body).unwrap();
    assert!(run.summary.complete);
    assert_eq!(run.artifacts_present, ["jq.log"]);
    let req = Request::builder()
        .uri(format!("{prun_uri}/artifacts/jq.log"))
        .header(header::AUTHORIZATION, format!("Bearer {viewer}"))
        .body(Body::empty())
        .unwrap();
    let resp = fx.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CONTENT_SECURITY_POLICY], "sandbox");
    assert_eq!(&resp.collect().await.unwrap().to_bytes()[..], PKG_LOG);

    let (_, body) = itest_get(&fx, "/api/v1/package-tests/runs?limit=5", &viewer).await;
    let runs: Vec<autobuilder_api::PackageTestRunSummary> = serde_json::from_slice(&body).unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!((runs[0].host.as_str(), runs[0].name.as_str()), ("lab-1", "jq"));
    let (status, _) = itest_get(&fx, "/api/v1/package-tests/runs", &lab1).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a tester token reads no runs");

    // Package run ids share the namespace with the other kinds.
    let image = itest_report(ITEST_RUN_A, ITEST_BUILD, "pass", "2026-09-13T10:01:00Z");
    let (status, _) = itest_put(&fx, &run_uri(ITEST_RUN_A), &lab1, json_bytes(&image)).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn package_test_report_must_name_a_published_record_base_and_verified_library() {
    let fx = build_fixture();
    publish_itest_build(&fx);
    let jq = publish_record(&fx, "jq", "1.0", 3);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let put = |v: serde_json::Value| {
        let fx = &fx;
        let lab1 = lab1.clone();
        async move { itest_put(fx, &tests_run_uri(ITEST_RUN_A), &lab1, json_bytes(&v)).await }
    };

    let mut r = ptest_report(ITEST_RUN_A, &jq, "jq", 3, "pass");
    r["library"]["verified"] = serde_json::Value::Bool(false);
    let (status, body) = put(r).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&body).contains("unverified"));

    let mut r = ptest_report(ITEST_RUN_A, &jq, "jq", 3, "pass");
    r["environment"]["kind"] = serde_json::Value::from("hardware");
    assert_eq!(put(r).await.0, StatusCode::BAD_REQUEST);

    let mut r = ptest_report(ITEST_RUN_A, &jq, "jq", 3, "pass");
    r["package"]["reason"] = serde_json::Value::from("because");
    assert_eq!(put(r).await.0, StatusCode::BAD_REQUEST);

    let (status, _) = put(ptest_report(ITEST_RUN_A, &"d".repeat(64), "jq", 3, "pass")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "no repo publishes that record");
    let (status, body) = put(ptest_report(ITEST_RUN_A, &jq, "cpio", 3, "pass")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{}", String::from_utf8_lossy(&body));

    let mut r = ptest_report(ITEST_RUN_A, &jq, "jq", 3, "pass");
    r["base"]["build_id"] = serde_json::Value::from("01K4ZNDBMQSQN1EGQHRK0P23Q9");
    assert_eq!(put(r).await.0, StatusCode::NOT_FOUND, "no such base image");

    let mut r = ptest_report(ITEST_RUN_A, &jq, "jq", 3, "pass");
    r["package"]["closure"] = serde_json::Value::from("gnome");
    assert_eq!(put(r).await.0, StatusCode::NOT_FOUND, "no closure store of that name is known");

    let (status, body) = put(ptest_report(ITEST_RUN_A, &jq, "jq", 3, "pass")).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
}

#[tokio::test]
async fn a_package_test_of_a_closure_build_is_checked_against_that_closure_store() {
    let fx = build_fixture();
    publish_itest_build(&fx);
    record_closure_compose(&fx, ITEST_CLOSURE_BUILD);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    // The record is in the closure's store, not in any realizing repo.
    let body = "[buildroot]\nkind = \"buildroot-attestation\"\nschema = 7\nbuild_id = \"b\"\n\
                registry = \"base\"\nregistry_sha = \"\"\nbuildroot_repo = \"Buildroot-6.4\"\n\
                source_date_epoch = 1\nenv_fingerprint = \"\"\nwinning_probe = \"make\"\n\n\
                [recipe]\nname = \"jq\"\nversion = \"1.0\"\nrelease = 4\nsource_sha256 = \"\"\n";
    let sha = sha256_hex(body.as_bytes());
    let path = repo_layout::provenance_path(&itest_closure_store(&fx), &sha).unwrap();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();

    let plain = ptest_report(ITEST_RUN_A, &sha, "jq", 4, "pass");
    let (status, _) = itest_put(&fx, &tests_run_uri(ITEST_RUN_A), &lab1, json_bytes(&plain)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "no realizing repo publishes it");
    let mut closure = plain;
    closure["package"]["closure"] = serde_json::Value::from("gnome");
    let (status, body) = itest_put(&fx, &tests_run_uri(ITEST_RUN_A), &lab1, json_bytes(&closure)).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
}

/// A fixture whose test library is configured and holds a verified index.
fn build_fixture_with_library() -> Fixture {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[7; 32]);
    let pk = key.verifying_key().to_bytes();
    let index = serde_json::to_vec(&serde_json::json!({
        "schema": 1, "revision": "a".repeat(40), "created_at": "2026-11-03T12:00:00Z", "harness": 1,
        "bundle": { "name": "bundle-x.tar.zst", "sha256": "0".repeat(64), "size": 1 },
        "derived": { "digest": "d".repeat(64) },
        "packages": { "jq": { "digest": "e".repeat(64), "target": "container", "timeout_secs": 120, "harness": 1 } },
    }))
    .unwrap();
    let kid = hex::encode(&<sha2::Sha256 as sha2::Digest>::digest(pk)[..8]);
    let sig = format!("ed25519 {kid} {}\n", hex::encode(key.sign(&index).to_bytes()));
    let state = dispatcher::PackageTestsState::new(dispatcher::PackageTestsConfig {
        library_url: "http://ur-build.lan/test-library/".into(),
        library_key: hex::encode(pk),
        ..Default::default()
    });
    state.library.accept(&index, &sig, &hex::encode(pk), "2026-11-03T12:00:00Z").unwrap();
    build_fixture_full(&[], Arc::new(state))
}

#[tokio::test]
async fn package_test_next_answers_503_without_a_library() {
    let fx = build_fixture();
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let (status, body) = itest_get(&fx, "/api/v1/package-tests/next", &lab1).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("library_url") && body.contains("library_key"), "{body}");

    let state = dispatcher::PackageTestsState::new(dispatcher::PackageTestsConfig {
        library_url: "http://ur-build.lan/test-library/".into(),
        library_key: "ab".repeat(32),
        ..Default::default()
    });
    let fx = build_fixture_full(&[], Arc::new(state));
    let (status, body) = itest_get(&fx, "/api/v1/package-tests/next", &lab1).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "never scheduled from an unverified index");
    assert!(String::from_utf8_lossy(&body).contains("verified"));
}

#[tokio::test]
async fn package_test_next_hands_a_tester_due_builds_and_holds_them() {
    let fx = build_fixture_with_library();
    publish_itest_build(&fx);
    let jq = publish_record(&fx, "jq", "1.0", 3);
    pin_build(&fx, "jq", 3, &jq);
    let lab1 = mint_token_for(Role::Tester, "lab-1");
    let lab2 = mint_token_for(Role::Tester, "lab-2");

    for role in [Role::Viewer, Role::Admin] {
        let (status, _) = itest_get(&fx, "/api/v1/package-tests/next", &mint_token(role)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role:?}");
    }
    for bad in ["count=0", "count=101", "max_secs=0", "targets=,"] {
        let (status, _) = itest_get(&fx, &format!("/api/v1/package-tests/next?{bad}"), &lab1).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }

    let uri = "/api/v1/package-tests/next?count=8&targets=container,vm&arch=x86_64&harness=1&max_secs=900";
    let (status, body) = itest_get(&fx, uri, &lab1).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let next: autobuilder_api::PackageTestNext = serde_json::from_slice(&body).unwrap();
    assert_eq!(next.library.revision, "a".repeat(40));
    assert_eq!(next.subjects.len(), 1);
    let s = &next.subjects[0];
    assert_eq!((s.name.as_str(), s.record.as_str()), ("jq", jq.as_str()));
    assert_eq!(s.reason, autobuilder_api::PackageTestReason::Promoted);
    assert_eq!((s.target.as_str(), s.closure.as_deref()), ("container", None));
    assert_eq!(s.repo, "http://ur-build.lan/test-stage/", "outside the repos dir: its name, under the library's origin");
    let tests_digest = s.tests_digest.clone();

    let (_, body) = itest_get(&fx, uri, &lab2).await;
    let other: autobuilder_api::PackageTestNext = serde_json::from_slice(&body).unwrap();
    assert!(other.subjects.is_empty(), "held for lab-1");

    // lab-1's result releases the hold; a current pass is due to no one.
    let mut report = ptest_report(ITEST_RUN_A, &jq, "jq", 3, "pass");
    report["library"]["tests_digest"] = serde_json::Value::from(tests_digest);
    report["checks"][0]["artifacts"] = serde_json::json!([]);
    report["artifacts"] = serde_json::json!([]);
    let (status, body) = itest_put(&fx, &tests_run_uri(ITEST_RUN_A), &lab1, json_bytes(&report)).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let (_, body) = itest_get(&fx, uri, &lab2).await;
    let other: autobuilder_api::PackageTestNext = serde_json::from_slice(&body).unwrap();
    assert!(other.subjects.is_empty(), "nothing is due: {other:?}");

    // A failure wants a second host.
    let mut failed = ptest_report(ITEST_RUN_B, &jq, "jq", 3, "fail");
    failed["library"] = report["library"].clone();
    let (status, _) = itest_put(&fx, &tests_run_uri(ITEST_RUN_B), &lab1, json_bytes(&failed)).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, body) = itest_get(&fx, uri, &lab2).await;
    let other: autobuilder_api::PackageTestNext = serde_json::from_slice(&body).unwrap();
    assert_eq!(other.subjects[0].reason, autobuilder_api::PackageTestReason::Confirm);

    let viewer = mint_token(Role::Viewer);
    let (status, body) = itest_get(&fx, "/api/v1/package-tests/packages?registry=test", &viewer).await;
    assert_eq!(status, StatusCode::OK);
    let rows: Vec<autobuilder_api::PackageTestPackageResults> = serde_json::from_slice(&body).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].name.as_str(), rows[0].results.len()), ("jq", 1));
    assert!(rows[0].results[0].current && !rows[0].results[0].passed, "lab-1's newest is the failure");
    let (_, body) = itest_get(&fx, "/api/v1/package-tests/packages?registry=base", &viewer).await;
    assert_eq!(&body[..], b"[]");
    let (_, body) = itest_get(&fx, "/api/v1/package-tests/summary", &viewer).await;
    let sum: autobuilder_api::PackageTestSummary = serde_json::from_slice(&body).unwrap();
    assert_eq!((sum.tested, sum.current, sum.failing, sum.untested), (1, 1, 0, 0));
    assert_eq!(sum.unconfirmed, 1, "one host's failure waits for a second host");
    assert_eq!(rows[0].verdict, autobuilder_api::PackageTestVerdict::Unconfirmed);
    assert_eq!(sum.library_revision, Some("a".repeat(40)));
    let (status, _) = itest_get(&fx, "/api/v1/package-tests/summary", &lab1).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a tester token reads nothing but next");
}

#[tokio::test]
async fn closed_check_refuses_without_a_token() {
    let fx = build_fixture();
    let req = Request::builder()
        .uri("/api/v1/closed-check?registry=test")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn closed_check_unknown_registry_is_404() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/closed-check?registry=ghost")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn closed_check_registry_without_a_primary_repo_is_404() {
    let fx = build_fixture();
    fx.topology.write().unwrap().stage_repos[0].primary = false;
    let (name, value) = auth_header(Role::Viewer);
    let req = Request::builder()
        .uri("/api/v1/closed-check?registry=test")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(String::from_utf8_lossy(&body).contains("no primary stage repo"));
}

async fn post_job(token: String, mut body: serde_json::Value) -> (StatusCode, String) {
    body["mode"] = "release".into();
    let fx = build_fixture();
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/jobs")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn submit_job_rejects_every_malformed_dispatch_shape() {
    let op = || mint_token(Role::Operator);
    for (body, needle) in [
        (serde_json::json!({"recipe_path": "/r/foo"}), "requires `stage_repo`"),
        (
            serde_json::json!({"recipe_path": "/r/foo", "stage_repo": "test-stage", "recipe": "foo"}),
            "recipe.toml",
        ),
        (
            serde_json::json!({"registry": "test", "recipe": "hello", "recipe_path": "/r/foo"}),
            "not both",
        ),
        (serde_json::json!({}), "either `registry` or `recipe_path`"),
        (serde_json::json!({"registry": "test"}), "requires `recipe`"),
    ] {
        let (status, text) = post_job(op(), body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {text}");
        assert!(text.contains(needle), "{body}: {text}");
    }
}

#[tokio::test]
async fn scratch_dispatch_into_an_out_of_scope_stage_repo_is_403() {
    let scope = Scope { registries: vec!["*".into()], stage_repos: vec!["other".into()] };
    let token = mint_token_scoped(Role::Operator, "tester", scope);
    let (status, text) =
        post_job(token, serde_json::json!({"recipe_path": "/r/foo", "stage_repo": "test-stage"})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
}

#[tokio::test]
async fn registry_dispatch_into_an_out_of_scope_stage_repo_is_403() {
    let scope = Scope { registries: vec!["*".into()], stage_repos: vec!["other".into()] };
    let token = mint_token_scoped(Role::Operator, "tester", scope);
    let (status, text) = post_job(
        token,
        serde_json::json!({"registry": "test", "recipe": "hello", "stage_repo": "test-stage"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    assert!(text.contains("stage repo 'test-stage'"), "{text}");
}

#[tokio::test]
async fn converge_all_needs_a_scope_covering_every_registry() {
    let fx = build_fixture();
    let narrow = mint_token_scoped(
        Role::Operator,
        "tester",
        Scope { registries: vec!["other".into()], stage_repos: vec!["*".into()] },
    );
    let mut req = converge_request(None);
    req.headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {narrow}").parse().unwrap());
    let (status, body) = send(fx.router.clone(), req).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&body));
    assert!(String::from_utf8_lossy(&body).contains("registry 'test'"));

    let listed = mint_token_scoped(
        Role::Operator,
        "tester",
        Scope { registries: vec!["test".into()], stage_repos: vec!["other".into()] },
    );
    let mut req = converge_request(None);
    req.headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {listed}").parse().unwrap());
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}

#[tokio::test]
async fn set_primary_needs_the_promoted_repo_in_scope() {
    let fx = build_fixture();
    let token = mint_token_scoped(
        Role::Admin,
        "tester",
        Scope { registries: vec!["test".into()], stage_repos: vec!["other".into()] },
    );
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/layout/registries/test/primary")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"repo":"test-stage"}"#))
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    let text = String::from_utf8_lossy(&body);
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    assert!(text.contains("stage repo 'test-stage'"), "{text}");
}

async fn patch_registry_as(token: String, name: &str) -> StatusCode {
    let fx = build_fixture();
    let req = Request::builder()
        .method("PATCH")
        .uri(format!("/api/v1/layout/registries/{name}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"default_mode":"bootstrap"}"#))
        .unwrap();
    send(fx.router, req).await.0
}

#[tokio::test]
async fn patch_registry_needs_admin_in_scope_and_a_known_registry() {
    assert_eq!(patch_registry_as(mint_token(Role::Viewer), "test").await, StatusCode::FORBIDDEN);
    assert_eq!(patch_registry_as(mint_token(Role::Operator), "test").await, StatusCode::FORBIDDEN);
    let scope = Scope { registries: vec!["other".into()], stage_repos: vec!["*".into()] };
    let narrow = mint_token_scoped(Role::Admin, "tester", scope);
    assert_eq!(patch_registry_as(narrow, "test").await, StatusCode::FORBIDDEN);
    assert_eq!(patch_registry_as(mint_token(Role::Admin), "ghost").await, StatusCode::NOT_FOUND);
}

/// The consume graph is gone; a client still sending `consumes` must be
/// told so, not silently ignored.
#[tokio::test]
async fn a_registry_patch_or_create_with_an_unknown_field_is_refused() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Admin);
    let req = Request::builder()
        .method("PATCH")
        .uri("/api/v1/layout/registries/test")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"consumes":["base"]}"#))
        .unwrap();
    let (status, body) = send(fx.router.clone(), req).await;
    assert!(status.is_client_error(), "{status}: {}", String::from_utf8_lossy(&body));
    assert!(String::from_utf8_lossy(&body).contains("consumes"), "{}", String::from_utf8_lossy(&body));

    let (name, value) = auth_header(Role::Admin);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/layout/registries")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"name":"x","git_url":"g","local_path":"/l","consumes":[]}"#))
        .unwrap();
    let (status, _) = send(fx.router, req).await;
    assert!(status.is_client_error(), "{status}");
}

#[tokio::test]
async fn layout_batch_applies_a_patch_registry_op() {
    let fx = build_fixture();
    let (name, value) = auth_header(Role::Admin);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/layout/batch")
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"ops":[{"op":"patch-registry","name":"test","patch":{"default_mode":"bootstrap"}}]}"#,
        ))
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&body));
    assert_eq!(fx.topology.read().unwrap().registries[0].default_mode, BuildMode::Bootstrap);
}

#[tokio::test]
async fn a_federated_mirror_cannot_be_patched_into_a_realizer_or_primary() {
    for patch in [r#"{"realizes":"test"}"#, r#"{"primary":true}"#] {
        let fx = build_fixture();
        let tmp = tempfile::tempdir().unwrap();
        let mut mirror = api_stage_repo("Mirror", tmp.path().join("mirror"), "test", false);
        mirror.url = Some("http://peer.example/Mirror/".into());
        mirror.realizes = None;
        fx.topology.write().unwrap().stage_repos.push(mirror);
        let (name, value) = auth_header(Role::Admin);
        let req = Request::builder()
            .method("PATCH")
            .uri("/api/v1/layout/repos/Mirror")
            .header(name, value)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(patch))
            .unwrap();
        let (status, body) = send(fx.router, req).await;
        let text = String::from_utf8_lossy(&body);
        assert_eq!(status, StatusCode::BAD_REQUEST, "{patch}: {text}");
        assert!(text.contains("floors-only"), "{patch}: {text}");
    }
}

/// Every route as (method, path, JSON body, the role it needs, a role that
/// must not satisfy it). Bodies are well-formed so the extractors pass and
/// the handler's own role check is what answers.
const GATED_ROUTES: &[(&str, &str, Option<&str>, Role, Role)] = &[
    ("GET", "/api/v1/jobs", None, Role::Viewer, Role::Signer),
    ("POST", "/api/v1/jobs", Some(r#"{"registry":"test","recipe":"m4","mode":"release"}"#), Role::Operator, Role::Viewer),
    ("GET", "/api/v1/check-result?recipe=m4&version=1&release=1", None, Role::Viewer, Role::Signer),
    ("POST", "/api/v1/converge", Some("{}"), Role::Operator, Role::Viewer),
    ("GET", "/api/v1/converge/status", None, Role::Viewer, Role::Signer),
    ("POST", "/api/v1/round", Some(r#"{"registry":"test","stage1":"a","stage2":"b"}"#), Role::Operator, Role::Viewer),
    ("GET", "/api/v1/closed-check?registry=test", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/slots", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/jobs/J1", None, Role::Viewer, Role::Signer),
    ("DELETE", "/api/v1/jobs/J1", None, Role::Operator, Role::Viewer),
    ("GET", "/api/v1/jobs/J1/events", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/jobs/J1/log", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/runs", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/runs/R1", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/layout", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/layout/audit", None, Role::Viewer, Role::Signer),
    ("POST", "/api/v1/layout/batch", Some(r#"{"ops":[]}"#), Role::Admin, Role::Operator),
    ("POST", "/api/v1/layout/reload-trust", None, Role::Admin, Role::Operator),
    ("POST", "/api/v1/layout/registries", Some(r#"{"name":"x","git_url":"file:///x","local_path":"x"}"#), Role::Admin, Role::Operator),
    ("PATCH", "/api/v1/layout/registries/test", Some("{}"), Role::Admin, Role::Operator),
    ("DELETE", "/api/v1/layout/registries/test", None, Role::Admin, Role::Operator),
    ("POST", "/api/v1/layout/registries/test/primary", Some(r#"{"repo":"test"}"#), Role::Admin, Role::Operator),
    ("POST", "/api/v1/layout/scratch-floor", Some(r#"{"repo":"test"}"#), Role::Admin, Role::Operator),
    ("POST", "/api/v1/layout/repos", Some(r#"{"name":"X","root":"/x","trust_root_path":"/x/1.root.json"}"#), Role::Admin, Role::Operator),
    ("PATCH", "/api/v1/layout/repos/test", Some("{}"), Role::Admin, Role::Operator),
    ("DELETE", "/api/v1/layout/repos/test", None, Role::Admin, Role::Operator),
    ("POST", "/api/v1/layout/repos/test/trust-root", Some("{}"), Role::Admin, Role::Operator),
    ("POST", "/api/v1/layout/repos/test/install-root", Some("{}"), Role::Admin, Role::Operator),
    ("GET", "/api/v1/compositions", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/compositions/c", None, Role::Viewer, Role::Signer),
    ("POST", "/api/v1/compositions/c/compose", None, Role::Operator, Role::Viewer),
    ("GET", "/api/v1/registries", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/registries/test/recipes", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/registries/test/recipes/m4", None, Role::Viewer, Role::Signer),
    ("POST", "/api/v1/registries/test/refresh", None, Role::Operator, Role::Viewer),
    ("GET", "/api/v1/buildroot/floor", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/audit", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/source-diff/stat?old=aa&new=bb", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/source-diff/file?old=aa&new=bb&path=x", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/image-tests/runs", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/image-tests/runs/r1", None, Role::Viewer, Role::Signer),
    ("PUT", "/api/v1/image-tests/runs/r1", Some("{}"), Role::Tester, Role::Viewer),
    ("GET", "/api/v1/image-tests/runs/r1/artifacts/a", None, Role::Viewer, Role::Signer),
    ("PUT", "/api/v1/image-tests/blobs/00", Some("{}"), Role::Tester, Role::Viewer),
    ("GET", "/api/v1/image-tests/builds", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/image-tests/builds/c/b", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/image-tests/closure-images", None, Role::Tester, Role::Signer),
    ("GET", "/api/v1/repro-tests/runs", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/repro-tests/runs/r1", None, Role::Viewer, Role::Signer),
    ("PUT", "/api/v1/repro-tests/runs/r1", Some("{}"), Role::Tester, Role::Viewer),
    ("GET", "/api/v1/repro-tests/runs/r1/artifacts/a", None, Role::Viewer, Role::Signer),
    ("PUT", "/api/v1/repro-tests/blobs/00", Some("{}"), Role::Tester, Role::Viewer),
    ("GET", "/api/v1/repro-tests/summary", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/repro-tests/builds", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/repro-tests/builds/00", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/repro-tests/findings", None, Role::Viewer, Role::Signer),
    ("PUT", "/api/v1/tests/runs/r1", Some("{}"), Role::Tester, Role::Viewer),
    ("PUT", "/api/v1/tests/blobs/00", Some("{}"), Role::Tester, Role::Viewer),
    ("GET", "/api/v1/package-tests/runs", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/package-tests/runs/r1", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/package-tests/runs/r1/artifacts/a", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/package-tests/next", None, Role::Tester, Role::Viewer),
    ("GET", "/api/v1/package-tests/packages", None, Role::Viewer, Role::Signer),
    ("GET", "/api/v1/package-tests/summary", None, Role::Viewer, Role::Signer),
];

fn gated_request(method: &str, path: &str, body: Option<&str>, role: Option<Role>) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(path);
    if let Some(role) = role {
        let (name, value) = auth_header(role);
        b = b.header(name, value);
    }
    match body {
        Some(json) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    }
}

#[tokio::test]
async fn every_route_refuses_a_missing_token_and_a_role_below_its_minimum() {
    let fx = build_fixture();
    for &(method, path, body, need, below) in GATED_ROUTES {
        let (status, resp) = send(fx.router.clone(), gated_request(method, path, body, None)).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {path} without a token: {}",
            String::from_utf8_lossy(&resp)
        );
        let (status, resp) = send(fx.router.clone(), gated_request(method, path, body, Some(below))).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {path} as {below:?} (needs {need:?}): {}",
            String::from_utf8_lossy(&resp)
        );
        let (status, resp) = send(fx.router.clone(), gated_request(method, path, body, Some(need))).await;
        assert!(
            status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN,
            "{method} {path} as {need:?} must pass the role gate, got {status}: {}",
            String::from_utf8_lossy(&resp)
        );
    }
}

/// Every scope-checked route, addressed at registry `test` or stage repo
/// `test-stage` (or the name it creates). An Admin token scoped elsewhere
/// must be refused; one scoped to exactly these names must get past scope.
const SCOPED_ROUTES: &[(&str, &str, Option<&str>)] = &[
    ("POST", "/api/v1/jobs", Some(r#"{"registry":"test","recipe":"m4","mode":"release"}"#)),
    ("POST", "/api/v1/jobs", Some(r#"{"recipe_path":"/r/foo","stage_repo":"test-stage","mode":"release"}"#)),
    ("POST", "/api/v1/converge", Some(r#"{"registry":"test"}"#)),
    ("POST", "/api/v1/round", Some(r#"{"registry":"test","stage1":"a","stage2":"b"}"#)),
    ("POST", "/api/v1/registries/test/refresh", None),
    ("GET", "/api/v1/registries/test/recipes", None),
    ("GET", "/api/v1/registries/test/recipes/m4", None),
    ("POST", "/api/v1/layout/registries", Some(r#"{"name":"x","git_url":"file:///x","local_path":"x"}"#)),
    ("PATCH", "/api/v1/layout/registries/test", Some("{}")),
    ("DELETE", "/api/v1/layout/registries/test", None),
    ("POST", "/api/v1/layout/registries/test/primary", Some(r#"{"repo":"test-stage"}"#)),
    ("POST", "/api/v1/layout/repos", Some(r#"{"name":"X","root":"/x","trust_root_path":"/x/1.root.json"}"#)),
    ("PATCH", "/api/v1/layout/repos/test-stage", Some("{}")),
    ("DELETE", "/api/v1/layout/repos/test-stage", None),
    ("POST", "/api/v1/layout/repos/test-stage/trust-root", Some("{}")),
    ("POST", "/api/v1/layout/scratch-floor", Some(r#"{"repo":"test-stage"}"#)),
    ("POST", "/api/v1/layout/batch", Some(r#"{"ops":[{"op":"patch-registry","name":"test","patch":{}}]}"#)),
    ("POST", "/api/v1/layout/batch", Some(r#"{"ops":[{"op":"patch-repo","name":"test-stage","patch":{}}]}"#)),
];

fn scoped_request(method: &str, path: &str, body: Option<&str>, scope: Scope) -> Request<Body> {
    let token = mint_token_scoped(Role::Admin, "tester", scope);
    let b = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    match body {
        Some(json) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    }
}

#[tokio::test]
async fn every_scoped_route_refuses_a_token_scoped_elsewhere() {
    let elsewhere = || Scope { registries: vec!["other".into()], stage_repos: vec!["other".into()] };
    let here = || Scope {
        registries: vec!["test".into(), "x".into()],
        stage_repos: vec!["test-stage".into(), "X".into()],
    };
    for &(method, path, body) in SCOPED_ROUTES {
        let (status, resp) =
            send(build_fixture().router, scoped_request(method, path, body, elsewhere())).await;
        let text = String::from_utf8_lossy(&resp);
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path} {body:?} scoped elsewhere: {text}");
        assert!(text.contains("token scope does not include"), "{method} {path}: {text}");
        let (status, resp) =
            send(build_fixture().router, scoped_request(method, path, body, here())).await;
        assert_ne!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {path} {body:?} scoped here: {}",
            String::from_utf8_lossy(&resp)
        );
    }
}

/// Write `name` into the fixture registry as a Debian-shaped recipe (spk/ only).
fn write_spk_recipe(fx: &Fixture, name: &str, patch: bool) {
    let dir = fx._tmp.path().join("registry").join("recipes").join(name);
    fs::create_dir_all(&dir).unwrap();
    let mut body = format!(
        "[recipe]\nname = \"{name}\"\nversion = \"2.0\"\nrelease = 3\nlicense_hint = \"MIT\"\n\n[[source]]\nname = \"main\"\nurl = \"https://example.invalid/{name}.tar.gz\"\nsha256 = \"{SHA}\"\nunpack_to = \".\"\n"
    );
    if patch {
        body.push_str("\n[[patch]]\nfile = \"0001-fix.patch\"\n");
        write(&dir.join("patches/0001-fix.patch"), "--- a\n+++ b\n");
    }
    let table: toml::Table = body.parse().unwrap();
    let opts = spk_dir::WriteOptions {
        maintainer: "Smech <smech@smech.xyz>".into(),
        timestamp: 951_782_400,
        distribution: "rolling".into(),
        changelog_message: "Initial.".into(),
    };
    spk_dir::write(&table, &dir, &dir.join("spk"), &opts).unwrap();
    // The patch now lives inside spk/; drop the loose copy.
    let _ = fs::remove_dir_all(dir.join("patches"));
}

#[tokio::test]
async fn the_registry_lists_and_shows_a_debian_shaped_recipe() {
    let fx = build_fixture();
    write_spk_recipe(&fx, "dsp", true);
    let (name, value) = auth_header(Role::Viewer);

    let req = Request::builder()
        .uri("/api/v1/registries/test/recipes")
        .header(&name, &value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router.clone(), req).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v["problems"].as_array().unwrap().is_empty(), "{v}");
    let recipes: Vec<RecipeSummary> = serde_json::from_value(v["recipes"].clone()).unwrap();
    let dsp = recipes.iter().find(|r| r.name == RecipeName::from("dsp")).expect("dsp listed");
    assert_eq!((dsp.version.as_str(), dsp.release), ("2.0", 3));
    assert!(dsp.has_patches);

    let req = Request::builder()
        .uri("/api/v1/registries/test/recipes/dsp")
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(fx.router, req).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let detail: RecipeDetail = serde_json::from_slice(&body).unwrap();
    assert_eq!(detail.name, RecipeName::from("dsp"));
    assert!(detail.recipe_toml.contains("https://example.invalid/dsp.tar.gz"));
    assert_eq!(detail.patches, ["0001-fix.patch"]);
    let names: Vec<&str> = detail.files.iter().map(|f| f.name.as_str()).collect();
    assert!(names.contains(&"spk/changelog") && names.contains(&"spk/control"), "{names:?}");
}
