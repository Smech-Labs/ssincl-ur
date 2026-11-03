//! `/api/v1/repro-tests`: test hosts publish package rebuild results, viewers
//! read them back. docs/design/repro-testing.md.

use std::collections::BTreeSet;
use std::path::PathBuf;

use autobuilder_api::{
    ERR_BAD_REQUEST, ERR_CONFLICT, ReproTestBuildResult, ReproTestIngestResponse, ReproTestRejected,
    ReproTestBuildSummary, ReproTestFinding, ReproTestNext, ReproTestReport, ReproTestRun, ReproTestRunSummary,
    ReproTestSummary, ReproTestVerdict, Role,
};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{get, put},
};
use serde::Deserialize;

use super::image_tests::{artifact_response, internal, not_found, require_tester, store_declared_blob};
use super::{ApiErr, AppState, audit_action, require_role};
use crate::image_tests::{self, BlobStore};
use crate::repro_tests;
use crate::state::{ImageTestInsert, ReproTestLine, ReproTestRunRecord};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/repro-tests/runs", get(list_runs))
        .route(
            "/api/v1/repro-tests/runs/{run_id}",
            get(get_run)
                .put(put_run)
                .layer(DefaultBodyLimit::max(image_tests::MAX_REPORT_BYTES)),
        )
        .route(
            "/api/v1/repro-tests/runs/{run_id}/artifacts/{name}",
            get(get_artifact),
        )
        .route("/api/v1/repro-tests/blobs/{sha256}", put(put_blob))
        .route("/api/v1/repro-tests/summary", get(get_summary))
        .route("/api/v1/repro-tests/builds", get(list_builds))
        .route("/api/v1/repro-tests/builds/{record}", get(get_build))
        .route("/api/v1/repro-tests/findings", get(list_findings))
        .route("/api/v1/repro-tests/next", get(get_next))
}

pub(super) fn blob_store(app: &AppState) -> BlobStore {
    BlobStore::new(&repro_tests::results_root_beside_state(&app.state_dir))
}

fn repo_roots(app: &AppState) -> Vec<PathBuf> {
    app.topology().stage_repos.iter().map(|r| r.root.clone()).collect()
}

/// Only realizing repos: a retired buildroot keeps records no rebuild-by-name can answer.
fn next_roots(app: &AppState) -> Vec<PathBuf> {
    app.topology()
        .stage_repos
        .iter()
        .filter(|r| r.realizes.is_some())
        .map(|r| r.root.clone())
        .collect()
}

/// PUT /api/v1/repro-tests/runs/{run_id}
async fn put_run(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<ReproTestIngestResponse>), ApiErr> {
    let claims = require_tester(&app, &headers)?;
    super::tests_upload::require_kind_on_old_path(&body, "repro")?;
    ingest(&app, &claims, run_id, &body).await
}

/// Record one reproducibility report; both upload paths end here.
pub(super) async fn ingest(
    app: &AppState,
    claims: &autobuilder_api::TokenClaims,
    run_id: String,
    body: &[u8],
) -> Result<(StatusCode, Json<ReproTestIngestResponse>), ApiErr> {
    let app = app.clone();
    let report: ReproTestReport = serde_json::from_slice(body)
        .map_err(|e| ApiErr::bad_request(format!("report: {e}")))?;
    repro_tests::validate_report(&report, &run_id).map_err(ApiErr::bad_request)?;

    let roots = repo_roots(&app);
    let wanted: Vec<(String, String, String, u32)> = report
        .results
        .iter()
        .map(|r| (r.record.clone(), r.name.clone(), r.version.clone(), r.release))
        .collect();
    let rejected = tokio::task::spawn_blocking(move || {
        let mut rejected = Vec::new();
        for (record, name, version, release) in wanted {
            // The chain moves while a run is out; a record retired since
            // costs only its own result, not the run's.
            if repro_tests::find_record(&roots, &record).is_none() {
                let why = format!("no repo on this host publishes provenance record {record}");
                rejected.push(ReproTestRejected { record, name, why });
                continue;
            }
            repro_tests::check_published(&roots, &record, &name, &version, release)?;
        }
        Ok::<_, String>(rejected)
    })
    .await
    .map_err(|e| internal(format!("record check: {e}")))?
    .map_err(|m| ApiErr::new(StatusCode::UNPROCESSABLE_ENTITY, ERR_BAD_REQUEST, m))?;
    if rejected.len() == report.results.len() {
        let r = &rejected[0];
        let m = format!("{} ({}): {}; the run has no result left to record", r.name, &r.record[..12], r.why);
        return Err(ApiErr::new(StatusCode::UNPROCESSABLE_ENTITY, ERR_BAD_REQUEST, m));
    }
    let dropped: Vec<String> = rejected.iter().map(|r| r.record.clone()).collect();

    let (run, results, artifacts) =
        repro_tests::records(&report, &claims.sub, &image_tests::utc_now(), &dropped);
    let report_json = serde_json::to_string(&report)
        .map_err(|e| internal(format!("serialize report: {e}")))?;
    let status = match app
        .store
        .insert_repro_test_run(&run, &report_json, &results, &artifacts)?
    {
        ImageTestInsert::Inserted => {
            audit_action(&app, claims, "repro-test-publish", &format!("repro-test/{run_id}"));
            refresh_findings(&app).await;
            StatusCode::CREATED
        }
        ImageTestInsert::Identical => StatusCode::OK,
        ImageTestInsert::Conflict(message) => {
            return Err(ApiErr::new(StatusCode::CONFLICT, ERR_CONFLICT, message));
        }
    };

    let blobs = blob_store(&app);
    let mut missing: Vec<String> = Vec::new();
    for a in &report.artifacts {
        if !missing.contains(&a.sha256) && !blobs.contains(&a.sha256) {
            missing.push(a.sha256.clone());
        }
    }
    Ok((
        status,
        Json(ReproTestIngestResponse {
            run_id,
            complete: missing.is_empty(),
            missing,
            rejected,
        }),
    ))
}

/// PUT /api/v1/repro-tests/blobs/{sha256}
async fn put_blob(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(sha256): Path<String>,
    body: Body,
) -> Result<StatusCode, ApiErr> {
    let claims = require_tester(&app, &headers)?;
    if !image_tests::is_sha256_hex(&sha256) {
        return Err(ApiErr::bad_request(format!("'{sha256}' is not 64 lowercase hex")));
    }
    let blobs = blob_store(&app);
    if blobs.contains(&sha256) {
        return Ok(StatusCode::OK);
    }
    let declared = app
        .store
        .repro_test_blob_declarations(&sha256)?
        .into_iter()
        .find(|(host, _)| *host == claims.sub)
        .map(|(_, size)| size)
        .ok_or_else(|| {
            not_found(format!(
                "no run published by '{}' declares blob {sha256}",
                claims.sub
            ))
        })?;
    store_declared_blob(&blobs, &sha256, declared, &headers, body).await
}

fn present(app: &AppState, run_id: &str) -> Result<(Vec<String>, bool), ApiErr> {
    let blobs = blob_store(app);
    let artifacts = app.store.repro_test_artifacts(run_id)?;
    let names: Vec<String> = artifacts
        .iter()
        .filter(|a| blobs.contains(&a.sha256))
        .map(|a| a.name.clone())
        .collect();
    let complete = names.len() == artifacts.len();
    Ok((names, complete))
}

fn summaries(app: &AppState, runs: &[ReproTestRunRecord]) -> Result<Vec<ReproTestRunSummary>, ApiErr> {
    runs.iter()
        .map(|r| {
            let (_, complete) = present(app, &r.run_id)?;
            Ok(repro_tests::summary(r, complete))
        })
        .collect()
}

#[derive(Debug, Default, Deserialize)]
struct RunsQuery {
    host: Option<String>,
    limit: Option<usize>,
}

/// GET /api/v1/repro-tests/runs
async fn list_runs(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RunsQuery>,
) -> Result<Json<Vec<ReproTestRunSummary>>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let runs = app
        .store
        .repro_test_runs(q.host.as_deref(), q.limit.unwrap_or(100).clamp(1, 1000))?;
    summaries(&app, &runs).map(Json)
}

/// GET /api/v1/repro-tests/runs/{run_id}
async fn get_run(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
) -> Result<Json<ReproTestRun>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let gone = || not_found(format!("no reproducibility test run {run_id}"));
    let run = app.store.repro_test_run(&run_id)?.ok_or_else(gone)?;
    let report_json = app.store.repro_test_report(&run_id)?.ok_or_else(gone)?;
    let report: ReproTestReport = serde_json::from_str(&report_json)
        .map_err(|e| internal(format!("stored report for {run_id}: {e}")))?;
    let (artifacts_present, complete) = present(&app, &run_id)?;
    Ok(Json(ReproTestRun {
        summary: repro_tests::summary(&run, complete),
        report,
        artifacts_present,
    }))
}

/// GET /api/v1/repro-tests/runs/{run_id}/artifacts/{name}
async fn get_artifact(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path((run_id, name)): Path<(String, String)>,
) -> Result<Response, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let artifact = app
        .store
        .repro_test_artifacts(&run_id)?
        .into_iter()
        .find(|a| a.name == name)
        .ok_or_else(|| not_found(format!("run {run_id} declares no artifact '{name}'")))?;
    let file = tokio::fs::File::open(blob_store(&app).path(&artifact.sha256))
        .await
        .map_err(|_| not_found(format!("artifact '{name}' of run {run_id} has not been uploaded")))?;
    Ok(artifact_response(&artifact, file))
}

/// Every result's columns, read off the executor: the table grows with
/// every run and is never capped.
async fn result_lines(app: &AppState) -> Result<Vec<ReproTestLine>, ApiErr> {
    let store = app.store.clone();
    tokio::task::spawn_blocking(move || store.repro_test_lines())
        .await
        .map_err(|e| internal(format!("read repro-test results: {e}")))?
        .map_err(ApiErr::from)
}

async fn all_builds(app: &AppState) -> Result<Vec<ReproTestBuildSummary>, ApiErr> {
    Ok(repro_tests::build_summaries(&result_lines(app).await?))
}

/// See [`repro_tests::current_records`].
async fn current_records(app: &AppState) -> Result<Option<BTreeSet<String>>, ApiErr> {
    let roots = next_roots(app);
    let store = app.store.clone();
    tokio::task::spawn_blocking(move || repro_tests::current_records(store.as_ref(), &roots))
        .await
        .map_err(|e| internal(format!("enumerate published builds: {e}")))
}

/// The run is recorded either way; a refresh that fails here is caught up
/// by the reap sweep's.
async fn refresh_findings(app: &AppState) {
    let roots = next_roots(app);
    let store = app.store.clone();
    match tokio::task::spawn_blocking(move || repro_tests::refresh(store.as_ref(), &roots)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => eprintln!("repro-tests: refreshing findings failed: {e}"),
        Err(e) => eprintln!("repro-tests: findings refresh join error: {e}"),
    }
}

/// GET /api/v1/repro-tests/summary
async fn get_summary(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ReproTestSummary>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let current = current_records(&app).await?;
    let builds = repro_tests::current_only(all_builds(&app).await?, current.as_ref());
    let latest = app
        .store
        .repro_test_runs(None, 1)?
        .into_iter()
        .next()
        .map(|r| r.received_at)
        .unwrap_or_default();
    Ok(Json(repro_tests::overall(&builds, latest)))
}

#[derive(Debug, Default, Deserialize)]
struct BuildsQuery {
    verdict: Option<ReproTestVerdict>,
    name: Option<String>,
    current: Option<bool>,
    limit: Option<usize>,
}

/// GET /api/v1/repro-tests/builds
async fn list_builds(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<BuildsQuery>,
) -> Result<Json<Vec<ReproTestBuildSummary>>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let mut builds = all_builds(&app).await?;
    if q.current == Some(true) {
        let current = current_records(&app).await?;
        builds = repro_tests::current_only(builds, current.as_ref());
    }
    let mut out: Vec<ReproTestBuildSummary> = builds
        .into_iter()
        .filter(|b| q.name.as_ref().is_none_or(|n| &b.name == n))
        .filter(|b| q.verdict.is_none_or(|v| b.pairs.iter().any(|p| p.verdict == v)))
        .collect();
    out.truncate(q.limit.unwrap_or(100).clamp(1, 1000));
    Ok(Json(out))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum FindingState {
    #[default]
    All,
    Open,
    Cleared,
}

#[derive(Debug, Default, Deserialize)]
struct FindingsQuery {
    #[serde(default)]
    state: FindingState,
    name: Option<String>,
    limit: Option<usize>,
}

/// GET /api/v1/repro-tests/findings
async fn list_findings(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FindingsQuery>,
) -> Result<Json<Vec<ReproTestFinding>>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let mut out: Vec<ReproTestFinding> = app
        .store
        .repro_test_findings()?
        .into_iter()
        .filter(|f| match q.state {
            FindingState::All => true,
            FindingState::Open => f.cleared.is_none(),
            FindingState::Cleared => f.cleared.is_some(),
        })
        .filter(|f| q.name.as_ref().is_none_or(|n| &f.name == n))
        .collect();
    repro_tests::order_findings(&mut out);
    out.truncate(q.limit.unwrap_or(1000).clamp(1, 100_000));
    Ok(Json(out))
}

/// GET /api/v1/repro-tests/builds/{record}
async fn get_build(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(record): Path<String>,
) -> Result<Json<Vec<ReproTestBuildResult>>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    if !image_tests::is_sha256_hex(&record) {
        return Err(ApiErr::bad_request(format!("'{record}' is not 64 lowercase hex")));
    }
    Ok(Json(app.store.repro_test_results(Some(&record), 1000)?))
}

#[derive(Debug, Default, Deserialize)]
struct NextQuery {
    count: Option<usize>,
    max_build_secs: Option<u64>,
}

/// GET /api/v1/repro-tests/next -- the one read a tester may make.
async fn get_next(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<NextQuery>,
) -> Result<Json<ReproTestNext>, ApiErr> {
    let claims = require_tester(&app, &headers)?;
    let count = q.count.unwrap_or(10);
    if !(1..=100).contains(&count) {
        return Err(ApiErr::bad_request(format!("count {count} is not between 1 and 100")));
    }
    if q.max_build_secs == Some(0) {
        return Err(ApiErr::bad_request("max_build_secs must be at least 1"));
    }
    let roots = next_roots(&app);
    let results = result_lines(&app).await?;
    let policy = repro_tests::NextPolicy::from_config(&app.repro_tests);
    let store = app.store.clone();
    let universe = tokio::task::spawn_blocking(move || repro_tests::cached_universe(store.as_ref(), &roots))
        .await
        .map_err(|e| internal(format!("enumerate published builds: {e}")))?;
    let ask = repro_tests::NextAsk {
        host: &claims.sub,
        now: time::OffsetDateTime::now_utc().unix_timestamp(),
        count,
        max_build_secs: q.max_build_secs.unwrap_or(u64::MAX),
        seed: ulid::Ulid::new().random() as u64,
    };
    let builds = repro_tests::pick_next(&universe, &results, &ask, &policy);
    Ok(Json(ReproTestNext { builds }))
}
