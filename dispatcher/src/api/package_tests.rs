//! `/api/v1/package-tests`: package test results in, what is due out, and
//! the reads over them. Reports arrive through `/api/v1/tests/runs`.
//! docs/design/package-test-results.md.

use std::path::PathBuf;

use autobuilder_api::{
    ERR_BAD_REQUEST, ERR_CONFLICT, ImageTestIngestResponse, PackageTestReport, PackageTestRun,
    PackageTestRunSummary, Role, TokenClaims,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::get,
};
use serde::Deserialize;

use super::image_tests::{artifact_response, internal, not_found};
use super::{ApiErr, AppState, audit_action, require_role};
use crate::image_tests::{self, BlobStore, BuildLocation};
use crate::package_tests;
use crate::state::ImageTestInsert;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/package-tests/runs", get(list_runs))
        .route("/api/v1/package-tests/runs/{run_id}", get(get_run))
        .route("/api/v1/package-tests/runs/{run_id}/artifacts/{name}", get(get_artifact))
}

pub(super) fn blob_store(app: &AppState) -> BlobStore {
    BlobStore::new(&package_tests::results_root_beside_state(&app.state_dir))
}

/// Records are checked against the realizing repos: a build no `next`
/// could hand out is not a package test subject.
pub(super) fn realizing_roots(app: &AppState) -> Vec<PathBuf> {
    app.topology()
        .stage_repos
        .iter()
        .filter(|r| r.realizes.is_some())
        .map(|r| r.root.clone())
        .collect()
}

/// Record one package report.
pub(super) async fn ingest(
    app: &AppState,
    claims: &TokenClaims,
    run_id: String,
    body: &[u8],
) -> Result<(StatusCode, Json<ImageTestIngestResponse>), ApiErr> {
    let report: PackageTestReport =
        serde_json::from_slice(body).map_err(|e| ApiErr::bad_request(format!("report: {e}")))?;
    package_tests::validate_report(&report, &run_id).map_err(ApiErr::bad_request)?;
    check_record(app, &report).await?;
    check_base(app, &report).await?;

    let (run, artifacts) = package_tests::records(&report, &claims.sub, &image_tests::utc_now());
    let report_json =
        serde_json::to_string(&report).map_err(|e| internal(format!("serialize report: {e}")))?;
    let status = match app.store.insert_package_test_run(&run, &report_json, &report.package.inputs, &artifacts)? {
        ImageTestInsert::Inserted => {
            audit_action(app, claims, "package-test-publish", &format!("package-test/{run_id}"));
            StatusCode::CREATED
        }
        ImageTestInsert::Identical => StatusCode::OK,
        ImageTestInsert::Conflict(message) => {
            return Err(ApiErr::new(StatusCode::CONFLICT, ERR_CONFLICT, message));
        }
    };

    let blobs = blob_store(app);
    let mut missing: Vec<String> = Vec::new();
    for a in &report.artifacts {
        if !missing.contains(&a.sha256) && !blobs.contains(&a.sha256) {
            missing.push(a.sha256.clone());
        }
    }
    Ok((status, Json(ImageTestIngestResponse { run_id, complete: missing.is_empty(), missing })))
}

/// The record must be one a realizing repo publishes, or the named
/// closure's store when `closure` is set, and be the build of the recipe
/// the report names.
async fn check_record(app: &AppState, report: &PackageTestReport) -> Result<(), ApiErr> {
    let p = report.package.clone();
    let roots = match &p.closure {
        None => realizing_roots(app),
        Some(c) => match package_tests::closure_store(app.store.as_ref(), c)? {
            Some(store) => vec![store],
            None => return Err(not_found(format!("no closure store named '{c}' is known here"))),
        },
    };
    let where_ = p
        .closure
        .as_deref()
        .map_or_else(|| "no realizing repo".to_string(), |c| format!("closure '{c}''s store"));
    tokio::task::spawn_blocking(move || {
        if crate::repro_tests::find_record(&roots, &p.record).is_none() {
            return Err(not_found(format!(
                "{} {}-{}: {where_} publishes provenance record {}",
                p.name, p.version, p.release, p.record
            )));
        }
        crate::repro_tests::check_published(&roots, &p.record, &p.name, &p.version, p.release)
            .map_err(|m| ApiErr::new(StatusCode::UNPROCESSABLE_ENTITY, ERR_BAD_REQUEST, m))
    })
    .await
    .map_err(|e| internal(format!("record check: {e}")))?
}

/// The base must be a published image build, as an image run's must.
async fn check_base(app: &AppState, report: &PackageTestReport) -> Result<(), ApiErr> {
    let Some(images_root) = app.images_root.clone() else {
        return Err(not_found("this host has no image store, so no base image is published here"));
    };
    let (composition, build_id) = (report.base.composition.clone(), report.base.build_id.clone());
    let store = app.store.clone();
    let (c, b) = (composition.clone(), build_id.clone());
    let location = tokio::task::spawn_blocking(move || {
        image_tests::locate_build(store.as_ref(), Some(&images_root), &c, &b)
    })
    .await
    .map_err(|e| internal(format!("locate base: {e}")))??;
    match location {
        BuildLocation::Found { .. } => Ok(()),
        BuildLocation::Gone => Err(ApiErr::new(
            StatusCode::GONE,
            autobuilder_api::ERR_NOT_FOUND,
            format!("base {composition}/{build_id} has been reaped"),
        )),
        BuildLocation::Unknown => Err(not_found(format!(
            "no build {composition}/{build_id} in the image store or any closure's"
        ))),
    }
}

fn present(app: &AppState, run_id: &str) -> Result<(Vec<String>, bool), ApiErr> {
    let blobs = blob_store(app);
    let artifacts = app.store.package_test_artifacts(run_id)?;
    let names: Vec<String> =
        artifacts.iter().filter(|a| blobs.contains(&a.sha256)).map(|a| a.name.clone()).collect();
    let complete = names.len() == artifacts.len();
    Ok((names, complete))
}

#[derive(Debug, Default, Deserialize)]
struct RunsQuery {
    limit: Option<usize>,
}

/// GET /api/v1/package-tests/runs
async fn list_runs(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RunsQuery>,
) -> Result<Json<Vec<PackageTestRunSummary>>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let runs = app.store.package_test_runs(Some(q.limit.unwrap_or(100).clamp(1, 1000)))?;
    runs.iter()
        .map(|r| Ok(package_tests::summary(r, present(&app, &r.run_id)?.1)))
        .collect::<Result<Vec<_>, ApiErr>>()
        .map(Json)
}

/// GET /api/v1/package-tests/runs/{run_id}
async fn get_run(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
) -> Result<Json<PackageTestRun>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let gone = || not_found(format!("no package test run {run_id}"));
    let run = app.store.package_test_run(&run_id)?.ok_or_else(gone)?;
    let report_json = app.store.package_test_report(&run_id)?.ok_or_else(gone)?;
    let report: PackageTestReport = serde_json::from_str(&report_json)
        .map_err(|e| internal(format!("stored report for {run_id}: {e}")))?;
    let (artifacts_present, complete) = present(&app, &run_id)?;
    Ok(Json(PackageTestRun { summary: package_tests::summary(&run, complete), report, artifacts_present }))
}

/// GET /api/v1/package-tests/runs/{run_id}/artifacts/{name}
async fn get_artifact(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path((run_id, name)): Path<(String, String)>,
) -> Result<Response, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let artifact = app
        .store
        .package_test_artifacts(&run_id)?
        .into_iter()
        .find(|a| a.name == name)
        .ok_or_else(|| not_found(format!("run {run_id} declares no artifact '{name}'")))?;
    let file = tokio::fs::File::open(blob_store(&app).path(&artifact.sha256))
        .await
        .map_err(|_| not_found(format!("artifact '{name}' of run {run_id} has not been uploaded")))?;
    Ok(artifact_response(&artifact, file))
}
