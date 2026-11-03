//! `/api/v1/package-tests`: package test results in, what is due out, and
//! the reads over them. Reports arrive through `/api/v1/tests/runs`.
//! docs/design/package-test-results.md.

use std::path::PathBuf;

use autobuilder_api::{
    ERR_BAD_REQUEST, ERR_CONFLICT, ERR_INTERNAL, ImageTestIngestResponse, PackageTestNext,
    PackageTestNextLibrary, PackageTestNextSubject, PackageTestReport, PackageTestRun,
    PackageTestPackageResults, PackageTestRunSummary, PackageTestSummary, Role, TokenClaims,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::get,
};
use serde::Deserialize;

use super::image_tests::{artifact_response, internal, not_found, require_tester};
use super::{ApiErr, AppState, audit_action, require_role};
use crate::image_tests::{self, BlobStore, BuildLocation};
use crate::package_tests;
use crate::state::ImageTestInsert;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/package-tests/runs", get(list_runs))
        .route("/api/v1/package-tests/runs/{run_id}", get(get_run))
        .route("/api/v1/package-tests/runs/{run_id}/artifacts/{name}", get(get_artifact))
        .route("/api/v1/package-tests/next", get(get_next))
        .route("/api/v1/package-tests/packages", get(list_packages))
        .route("/api/v1/package-tests/summary", get(get_summary))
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
            app.package_tests.release(&report.package.record, report.package.closure.as_deref());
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

/// The realizing repos, with the registry each realizes and its URL.
pub(super) fn repo_roots(app: &AppState) -> Vec<package_tests::RepoRoot> {
    let repos_dir = app.state_dir.parent().map_or_else(|| app.state_dir.join("repos"), |p| p.join("repos"));
    let cfg = &app.package_tests.config;
    app.topology()
        .stage_repos
        .iter()
        .filter_map(|r| {
            let registry = r.realizes.clone()?;
            Some(package_tests::RepoRoot {
                url: package_tests::repo_url(cfg, &repos_dir, &r.root, &r.name),
                root: r.root.clone(),
                registry,
            })
        })
        .collect()
}

pub(super) async fn subjects(app: &AppState) -> Result<Vec<package_tests::Subject>, ApiErr> {
    let roots = repo_roots(app);
    let state = app.package_tests.clone();
    tokio::task::spawn_blocking(move || state.cached_subjects(&roots))
        .await
        .map_err(|e| internal(format!("enumerate pinned builds: {e}")))
}

fn unavailable(message: String) -> ApiErr {
    ApiErr::new(StatusCode::SERVICE_UNAVAILABLE, ERR_INTERNAL, message)
}

/// The verified index `next` schedules from, or why there is none.
pub(super) fn library(app: &AppState) -> Result<std::sync::Arc<package_tests::LoadedIndex>, ApiErr> {
    let missing = app.package_tests.config.missing_library_keys();
    if !missing.is_empty() {
        return Err(unavailable(format!(
            "package tests have no test library: [package_tests] {} not set in dispatch.toml",
            missing.join(" and ")
        )));
    }
    app.package_tests.library.current().ok_or_else(|| {
        unavailable(format!(
            "no test library index has verified yet{}",
            app.package_tests.library.last_error().map_or_else(String::new, |e| format!(": {e}"))
        ))
    })
}

#[derive(Debug, Default, Deserialize)]
struct NextQuery {
    count: Option<usize>,
    targets: Option<String>,
    arch: Option<String>,
    harness: Option<u32>,
    max_secs: Option<u64>,
}

/// GET /api/v1/package-tests/next
async fn get_next(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<NextQuery>,
) -> Result<Json<PackageTestNext>, ApiErr> {
    let claims = require_tester(&app, &headers)?;
    let count = q.count.unwrap_or(8);
    if !(1..=100).contains(&count) {
        return Err(ApiErr::bad_request(format!("count {count} is not between 1 and 100")));
    }
    if q.max_secs == Some(0) {
        return Err(ApiErr::bad_request("max_secs must be at least 1"));
    }
    let targets: Vec<String> = q
        .targets
        .as_deref()
        .unwrap_or(package_tests::DEFAULT_TARGET)
        .split(',')
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    if targets.is_empty() {
        return Err(ApiErr::bad_request("targets names no target class"));
    }
    let loaded = library(&app)?;
    let universe = subjects(&app).await?;
    let store = app.store.clone();
    let state = app.package_tests.clone();
    let host = claims.sub.clone();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let seed = ulid::Ulid::new().random() as u64;
    let index = loaded.clone();
    let picked = tokio::task::spawn_blocking(move || {
        let runs = store.package_test_runs(None)?;
        let inputs = |run_id: &str| store.package_test_inputs(run_id).unwrap_or_default();
        let ask = package_tests::NextAsk {
            host: &host,
            now,
            count,
            targets: &targets,
            arch: q.arch.as_deref(),
            harness: q.harness.unwrap_or(1),
            max_secs: q.max_secs.unwrap_or(u64::MAX),
            seed,
        };
        let policy = package_tests::NextPolicy::from_config(&state.config);
        let mut holds = state.holds.lock().unwrap_or_else(|e| e.into_inner());
        let mut budgets = state.budgets.lock().unwrap_or_else(|e| e.into_inner());
        Ok::<_, crate::Error>(package_tests::pick_next(
            &universe, &runs, &inputs, &index.index, &mut holds, &mut budgets, &ask, &policy,
        ))
    })
    .await
    .map_err(|e| internal(format!("next: {e}")))??;
    let subjects = picked
        .into_iter()
        .map(|p| PackageTestNextSubject {
            record: p.subject.record,
            name: p.subject.name,
            version: p.subject.version,
            release: p.subject.release,
            arch: p.subject.arch,
            closure: None,
            repo: p.subject.repo,
            reason: p.reason,
            target: p.target,
            tests_digest: p.tests_digest,
            estimated_secs: p.estimated_secs,
            hold_until: package_tests::utc_at(p.hold_until),
        })
        .collect();
    Ok(Json(PackageTestNext {
        library: PackageTestNextLibrary {
            revision: loaded.index.revision.clone(),
            index_sha256: loaded.index_sha256.clone(),
        },
        subjects,
    }))
}

async fn rows(app: &AppState) -> Result<(Vec<PackageTestPackageResults>, Vec<crate::state::PackageTestRunRecord>), ApiErr> {
    let universe = subjects(app).await?;
    let store = app.store.clone();
    let loaded = app.package_tests.library.current();
    tokio::task::spawn_blocking(move || {
        let runs = store.package_test_runs(None)?;
        let rows = package_tests::package_rows(&universe, &runs, loaded.as_ref().map(|l| &l.index));
        Ok::<_, crate::Error>((rows, runs))
    })
    .await
    .map_err(|e| internal(format!("package rows: {e}")))?
    .map_err(ApiErr::from)
}

#[derive(Debug, Default, Deserialize)]
struct PackagesQuery {
    registry: Option<String>,
    limit: Option<usize>,
}

/// GET /api/v1/package-tests/packages
async fn list_packages(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PackagesQuery>,
) -> Result<Json<Vec<PackageTestPackageResults>>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let (mut out, _) = rows(&app).await?;
    if let Some(reg) = &q.registry {
        out.retain(|r| &r.registry == reg);
    }
    out.truncate(q.limit.unwrap_or(10_000).clamp(1, 100_000));
    Ok(Json(out))
}

/// GET /api/v1/package-tests/summary
async fn get_summary(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<PackageTestSummary>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let (rows, runs) = rows(&app).await?;
    let loaded = app.package_tests.library.current();
    Ok(Json(package_tests::overall(&rows, &runs, loaded.as_deref())))
}
