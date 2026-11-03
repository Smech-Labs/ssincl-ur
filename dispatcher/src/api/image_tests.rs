//! `/api/v1/image-tests`: test hosts publish runs and their artifacts, viewers
//! read them back. docs/design/image-testing.md.

use std::collections::HashMap;
use std::path::PathBuf;

use autobuilder_api::{
    ERR_BAD_REQUEST, ERR_CONFLICT, ERR_INTERNAL, ERR_NOT_FOUND, ImageTestBuildSummary,
    ImageTestBuildView, ImageTestClosureImages, ImageTestIngestResponse, ImageTestReport,
    ImageTestRun, ImageTestRunSummary, Role, TokenClaims,
};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
    routing::{get, put},
};
use serde::Deserialize;

use super::{ApiErr, AppState, audit_action, require_role};
use crate::image_tests::{self, BlobError, BlobStore, BuildLocation};
use crate::state::{ClosureScope, ImageTestInsert, ImageTestRunFilter, ImageTestRunRecord};

/// Enough runs for any build list a retention window leaves behind.
const AGGREGATE_RUN_CAP: usize = 10_000;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/image-tests/runs", get(list_runs))
        .route(
            "/api/v1/image-tests/runs/{run_id}",
            get(get_run)
                .put(put_run)
                .layer(DefaultBodyLimit::max(image_tests::MAX_REPORT_BYTES)),
        )
        .route(
            "/api/v1/image-tests/runs/{run_id}/artifacts/{name}",
            get(get_artifact),
        )
        .route("/api/v1/image-tests/blobs/{sha256}", put(put_blob))
        .route("/api/v1/image-tests/builds", get(list_builds))
        .route(
            "/api/v1/image-tests/builds/{composition}/{build_id}",
            get(get_build),
        )
        .route("/api/v1/image-tests/closure-images", get(get_closure_images))
}

pub(super) fn not_found(message: impl Into<String>) -> ApiErr {
    ApiErr::new(StatusCode::NOT_FOUND, ERR_NOT_FOUND, message)
}

pub(super) fn internal(message: impl Into<String>) -> ApiErr {
    ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, ERR_INTERNAL, message)
}

/// Results sit beside the image store; a host without one holds none.
pub(super) fn blob_store(app: &AppState) -> Option<BlobStore> {
    let images = app.images_root.as_deref()?;
    Some(BlobStore::new(&image_tests::results_root_beside(images)))
}

pub(super) fn require_tester(app: &AppState, headers: &HeaderMap) -> Result<TokenClaims, ApiErr> {
    let claims = require_role(app, headers, Role::Tester)?;
    if !image_tests::is_host_name(&claims.sub) {
        return Err(ApiErr::forbidden(format!(
            "a tester token's sub is its host name, and '{}' is not one \
             (^[a-z0-9][a-z0-9.-]{{0,62}}$)",
            claims.sub
        )));
    }
    Ok(claims)
}

/// PUT /api/v1/image-tests/runs/{run_id}
async fn put_run(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<ImageTestIngestResponse>), ApiErr> {
    let claims = require_tester(&app, &headers)?;
    super::tests_upload::require_kind_on_old_path(&body, "image")?;
    ingest(&app, &claims, run_id, &body).await
}

/// Record one image report; both upload paths end here.
pub(super) async fn ingest(
    app: &AppState,
    claims: &TokenClaims,
    run_id: String,
    body: &[u8],
) -> Result<(StatusCode, Json<ImageTestIngestResponse>), ApiErr> {
    let app = app.clone();
    let report: ImageTestReport = serde_json::from_slice(body)
        .map_err(|e| ApiErr::bad_request(format!("report: {e}")))?;
    image_tests::validate_report(&report, &run_id).map_err(ApiErr::bad_request)?;

    let (Some(images_root), Some(blobs)) = (app.images_root.clone(), blob_store(&app)) else {
        return Err(not_found("this host has no image store"));
    };
    let closure = check_build(&app, images_root, &report).await?;

    let (run, checks, artifacts) =
        image_tests::records(&report, &claims.sub, closure.as_deref(), &image_tests::utc_now());
    let report_json = serde_json::to_string(&report)
        .map_err(|e| internal(format!("serialize report: {e}")))?;
    let status = match app
        .store
        .insert_image_test_run(&run, &report_json, &checks, &artifacts)?
    {
        ImageTestInsert::Inserted => {
            audit_action(&app, claims, "image-test-publish", &format!("image-test/{run_id}"));
            StatusCode::CREATED
        }
        ImageTestInsert::Identical => StatusCode::OK,
        ImageTestInsert::Conflict(message) => {
            return Err(ApiErr::new(StatusCode::CONFLICT, ERR_CONFLICT, message));
        }
    };

    let mut missing: Vec<String> = Vec::new();
    for a in &report.artifacts {
        if !missing.contains(&a.sha256) && !blobs.contains(&a.sha256) {
            missing.push(a.sha256.clone());
        }
    }
    Ok((
        status,
        Json(ImageTestIngestResponse {
            run_id,
            complete: missing.is_empty(),
            missing,
        }),
    ))
}

/// The build must be published, in the main store or under a closure, and
/// the files the host names must be that build's. Answers the closure it was
/// found under. A reaped build is told apart from one that never existed by
/// its compose job, whose row outlives the build directory.
async fn check_build(
    app: &AppState,
    images_root: PathBuf,
    report: &ImageTestReport,
) -> Result<Option<String>, ApiErr> {
    let composition = report.image.composition.clone();
    let build_id = report.image.build_id.clone();
    let store = app.store.clone();
    let (c, b) = (composition.clone(), build_id.clone());
    let location = tokio::task::spawn_blocking(move || {
        image_tests::locate_build(store.as_ref(), Some(&images_root), &c, &b)
    })
    .await
    .map_err(|e| internal(format!("locate build: {e}")))??;
    let (images_root, closure) = match location {
        BuildLocation::Found { images_root, closure } => (images_root, closure),
        BuildLocation::Gone => {
            return Err(ApiErr::new(
                StatusCode::GONE,
                ERR_NOT_FOUND,
                format!(
                    "build {composition}/{build_id} has been reaped; its results would be \
                     deleted with it"
                ),
            ));
        }
        BuildLocation::Unknown => {
            return Err(not_found(format!(
                "no build {composition}/{build_id} in the image store or any closure's"
            )));
        }
    };
    if let Some(claimed) = &report.image.closure
        && Some(claimed) != closure.as_ref()
    {
        return Err(ApiErr::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ERR_BAD_REQUEST,
            format!(
                "image.closure is '{claimed}', but build {composition}/{build_id} is {}",
                closure.as_deref().map_or_else(
                    || "in the main image store".to_string(),
                    |c| format!("under closure '{c}'")
                )
            ),
        ));
    }

    let publisher = crate::publisher_images::ImagePublisher::new(images_root);
    let manifest = tokio::task::spawn_blocking(move || {
        publisher.read_manifest(&composition, &build_id)
    })
    .await
    .map_err(|e| internal(format!("read manifest: {e}")))??;
    image_tests::files_match_manifest(&report.image.files, &manifest.files)
        .map_err(|m| ApiErr::new(StatusCode::UNPROCESSABLE_ENTITY, ERR_BAD_REQUEST, m))?;
    Ok(closure)
}

/// PUT /api/v1/image-tests/blobs/{sha256}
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
    let Some(blobs) = blob_store(&app) else {
        return Err(not_found("this host has no image store"));
    };
    if blobs.contains(&sha256) {
        return Ok(StatusCode::OK);
    }

    // Absent from the store, so every run declaring it is incomplete: the only
    // question left is whether one of them is this host's.
    let declared = app
        .store
        .image_test_blob_declarations(&sha256)?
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

/// Stream a blob a run of this host declared into `blobs`, refusing more
/// bytes than were declared.
pub(super) async fn store_declared_blob(
    blobs: &BlobStore,
    sha256: &str,
    declared: u64,
    headers: &HeaderMap,
    body: Body,
) -> Result<StatusCode, ApiErr> {
    let announced = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if announced.is_some_and(|len| len > declared) {
        return Err(ApiErr::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            ERR_BAD_REQUEST,
            format!("blob {sha256} was declared as {declared} bytes"),
        ));
    }

    blobs
        .put(sha256, declared, body.into_data_stream())
        .await
        .map_err(|e| match e {
            BlobError::TooLarge { .. } => {
                ApiErr::new(StatusCode::PAYLOAD_TOO_LARGE, ERR_BAD_REQUEST, e.to_string())
            }
            BlobError::SizeMismatch { .. }
            | BlobError::DigestMismatch { .. }
            | BlobError::Body(_) => ApiErr::bad_request(e.to_string()),
            BlobError::Io(_) => internal(e.to_string()),
        })?;
    Ok(StatusCode::CREATED)
}

/// A run's artifact names whose bytes are present, and whether that is all of
/// them.
fn present(
    app: &AppState,
    blobs: Option<&BlobStore>,
    run_id: &str,
) -> Result<(Vec<String>, bool), ApiErr> {
    let artifacts = app.store.image_test_artifacts(run_id)?;
    let names: Vec<String> = artifacts
        .iter()
        .filter(|a| blobs.is_some_and(|b| b.contains(&a.sha256)))
        .map(|a| a.name.clone())
        .collect();
    let complete = names.len() == artifacts.len();
    Ok((names, complete))
}

fn summaries(
    app: &AppState,
    runs: &[ImageTestRunRecord],
) -> Result<Vec<ImageTestRunSummary>, ApiErr> {
    let blobs = blob_store(app);
    runs.iter()
        .map(|r| {
            let (_, complete) = present(app, blobs.as_ref(), &r.run_id)?;
            Ok(image_tests::summary(r, complete))
        })
        .collect()
}

#[derive(Debug, Default, Deserialize)]
struct RunsQuery {
    composition: Option<String>,
    build_id: Option<String>,
    host: Option<String>,
    closure: Option<String>,
    limit: Option<usize>,
}

/// GET /api/v1/image-tests/runs
async fn list_runs(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RunsQuery>,
) -> Result<Json<Vec<ImageTestRunSummary>>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let runs = app.store.image_test_runs(&ImageTestRunFilter {
        composition: q.composition,
        build_id: q.build_id,
        host: q.host,
        closure: q.closure.map_or(ClosureScope::Any, ClosureScope::Closure),
        limit: q.limit.unwrap_or(100).clamp(1, 1000),
    })?;
    summaries(&app, &runs).map(Json)
}

/// GET /api/v1/image-tests/runs/{run_id}
async fn get_run(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
) -> Result<Json<ImageTestRun>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let run = app
        .store
        .image_test_run(&run_id)?
        .ok_or_else(|| not_found(format!("no image test run {run_id}")))?;
    let report_json = app
        .store
        .image_test_report(&run_id)?
        .ok_or_else(|| not_found(format!("no image test run {run_id}")))?;
    let report: ImageTestReport = serde_json::from_str(&report_json)
        .map_err(|e| internal(format!("stored report for {run_id}: {e}")))?;
    let (artifacts_present, complete) = present(&app, blob_store(&app).as_ref(), &run_id)?;
    Ok(Json(ImageTestRun {
        summary: image_tests::summary(&run, complete),
        report,
        artifacts_present,
    }))
}

/// GET /api/v1/image-tests/runs/{run_id}/artifacts/{name}
///
/// Served on the SPA's origin, so never as anything a browser would run with
/// that origin: nosniff, a bare sandbox CSP (an HTML report renders in an
/// opaque origin with scripts off), and octet-stream as an attachment.
async fn get_artifact(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path((run_id, name)): Path<(String, String)>,
) -> Result<Response, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let artifact = app
        .store
        .image_test_artifacts(&run_id)?
        .into_iter()
        .find(|a| a.name == name)
        .ok_or_else(|| not_found(format!("run {run_id} declares no artifact '{name}'")))?;
    let file = match blob_store(&app) {
        Some(b) => tokio::fs::File::open(b.path(&artifact.sha256)).await.ok(),
        None => None,
    }
    .ok_or_else(|| {
        not_found(format!("artifact '{name}' of run {run_id} has not been uploaded"))
    })?;
    Ok(artifact_response(&artifact, file))
}

/// An artifact's bytes under its declared type, served so a browser never
/// runs it with the SPA's origin.
pub(super) fn artifact_response(
    artifact: &crate::state::ImageTestArtifactRow,
    file: tokio::fs::File,
) -> Response {
    let media_type = match artifact.media_type.as_str() {
        "text/plain" => "text/plain; charset=utf-8",
        "text/html" => "text/html; charset=utf-8",
        "application/json" => "application/json",
        "image/png" => "image/png",
        "image/jpeg" => "image/jpeg",
        _ => "application/octet-stream",
    };
    let disposition = if media_type == "application/octet-stream" {
        "attachment"
    } else {
        "inline"
    };

    let mut resp = Response::new(file_body(file));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(media_type));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(artifact.size));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("sandbox"));
    if let Ok(v) = HeaderValue::from_str(&format!("{disposition}; filename=\"{}\"", artifact.name)) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}

/// Stream a file without reading it into memory: an artifact may be hundreds
/// of megabytes.
pub(super) fn file_body(mut file: tokio::fs::File) -> Body {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match file.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(Ok(Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    break;
                }
            }
        }
    });
    Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
}

#[derive(Debug, Default, Deserialize)]
struct BuildsQuery {
    composition: Option<String>,
    closure: Option<String>,
    limit: Option<usize>,
}

/// GET /api/v1/image-tests/builds
async fn list_builds(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<BuildsQuery>,
) -> Result<Json<Vec<ImageTestBuildSummary>>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    // A closure's experiments are not the composition's history.
    let runs = app.store.image_test_runs(&ImageTestRunFilter {
        composition: q.composition,
        closure: q.closure.map_or(ClosureScope::MainStore, ClosureScope::Closure),
        limit: AGGREGATE_RUN_CAP,
        ..Default::default()
    })?;
    let mut out = image_tests::build_summaries(summaries(&app, &runs)?);
    out.truncate(q.limit.unwrap_or(50).clamp(1, 500));
    Ok(Json(out))
}

/// GET /api/v1/image-tests/builds/{composition}/{build_id}
async fn get_build(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path((composition, build_id)): Path<(String, String)>,
) -> Result<Json<ImageTestBuildView>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let runs = app.store.image_test_runs(&ImageTestRunFilter {
        composition: Some(composition.clone()),
        build_id: Some(build_id.clone()),
        limit: AGGREGATE_RUN_CAP,
        ..Default::default()
    })?;
    let newest = image_tests::newest_per_pair(summaries(&app, &runs)?);
    let mut checks = HashMap::new();
    for run in &newest {
        checks.insert(run.run_id.clone(), app.store.image_test_checks(&run.run_id)?);
    }
    let closure = match newest.iter().find_map(|r| r.closure.clone()) {
        Some(c) => Some(c),
        None if newest.is_empty() => {
            match image_tests::locate_build(app.store.as_ref(), None, &composition, &build_id)? {
                BuildLocation::Found { closure, .. } => closure,
                _ => None,
            }
        }
        None => None,
    };
    Ok(Json(image_tests::build_view(&composition, &build_id, closure, newest, &checks)))
}

/// A test host's own token, or a viewer's.
fn require_tester_or_viewer(app: &AppState, headers: &HeaderMap) -> Result<TokenClaims, ApiErr> {
    require_role(app, headers, Role::Viewer).or_else(|e| require_tester(app, headers).map_err(|_| e))
}

/// GET /api/v1/image-tests/closure-images
async fn get_closure_images(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ImageTestClosureImages>, ApiErr> {
    require_tester_or_viewer(&app, &headers)?;
    let store = app.store.clone();
    let out = tokio::task::spawn_blocking(move || image_tests::closure_images(store.as_ref()))
        .await
        .map_err(|e| internal(format!("list closure images: {e}")))??;
    Ok(Json(out))
}
