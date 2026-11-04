//! `/api/v1/jobs/{id}/repro`: the files a job's reproducibility gate saw
//! diverge, both runs' bytes, kept beside its log (crate::repro_keep).

use autobuilder_api::{ERR_BAD_REQUEST, Role};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
    routing::get,
};
use serde_json::Value;

use super::image_tests::{file_body, internal, not_found};
use super::{ApiErr, AppState, require_role};
use crate::repro_keep;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/jobs/{id}/repro", get(get_index))
        .route("/api/v1/jobs/{id}/repro/{side}/{*path}", get(get_file))
}

fn kept_dir(app: &AppState, id: &str) -> Result<std::path::PathBuf, ApiErr> {
    let job = autobuilder_api::JobId::from(id);
    if app.store.get_job(&job).map_err(ApiErr::from)?.is_none() {
        return Err(not_found(format!("job {id}")));
    }
    let dir = repro_keep::dir_for_job(&app.state_dir, id);
    if !dir.join(repro_keep::INDEX).is_file() {
        return Err(not_found(format!(
            "job {id} kept no diverging files: it did not fail the reproducibility gate, it failed \
             before this dispatcher kept them, or they went with its log after log_retention_days"
        )));
    }
    Ok(dir)
}

/// Every diverging path with both runs' manifest entries and whether each
/// side's bytes were kept.
async fn get_index(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    let dir = kept_dir(&app, &id)?;
    let raw = std::fs::read(dir.join(repro_keep::INDEX)).map_err(|e| internal(format!("read index: {e}")))?;
    let mut index: Value = serde_json::from_slice(&raw).map_err(|e| internal(format!("parse index: {e}")))?;
    index["job_id"] = Value::from(id.as_str());
    index["fetch"] = Value::from(format!("/api/v1/jobs/{id}/repro/{{1|2}}<path>"));
    Ok(Json(index))
}

/// One side's kept bytes of one path: side `1` is the first build, `2` the
/// reproducibility re-build.
async fn get_file(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path((id, side, path)): Path<(String, String, String)>,
) -> Result<Response, ApiErr> {
    require_role(&app, &headers, Role::Viewer)?;
    if side != "1" && side != "2" {
        return Err(ApiErr::new(
            StatusCode::BAD_REQUEST,
            ERR_BAD_REQUEST,
            format!("side {side:?}: 1 is the first build, 2 the re-build"),
        ));
    }
    let root = kept_dir(&app, &id)?.join(&side);
    let (file, len) = repro_keep::open_regular(&root, &path).map_err(|e| {
        not_found(format!("build {side} of job {id} kept no /{path}: {e}; the index says which sides were kept"))
    })?;
    let mut resp = Response::new(file_body(tokio::fs::File::from_std(file)));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    let name = path.rsplit('/').next().unwrap_or("file").replace(['"', '\\'], "_");
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{side}-{name}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}
