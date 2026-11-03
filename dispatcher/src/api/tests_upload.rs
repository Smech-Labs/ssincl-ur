//! `/api/v1/tests`: one upload endpoint for every test kind, chosen by the
//! report's top-level `kind`. docs/design/package-test-results.md,
//! "Uploads: one endpoint".

use autobuilder_api::ERR_BAD_REQUEST;
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::put,
};
use serde::Deserialize;

use super::image_tests::{internal, not_found, require_tester, store_declared_blob};
use super::{ApiErr, AppState};
use crate::image_tests::{self, BlobStore};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/tests/runs/{run_id}",
            put(put_run).layer(DefaultBodyLimit::max(image_tests::MAX_REPORT_BYTES)),
        )
        .route("/api/v1/tests/blobs/{sha256}", put(put_blob))
}

#[derive(Deserialize)]
struct KindPeek {
    #[serde(default)]
    kind: Option<serde_json::Value>,
}

/// The report's `kind`, read without committing to any report shape.
fn report_kind(body: &[u8]) -> Result<Option<String>, ApiErr> {
    let peek: KindPeek =
        serde_json::from_slice(body).map_err(|e| ApiErr::bad_request(format!("report: {e}")))?;
    match peek.kind {
        None => Ok(None),
        Some(serde_json::Value::String(k)) => Ok(Some(k)),
        Some(other) => Err(ApiErr::bad_request(format!("report: kind {other} is not a string"))),
    }
}

/// An old per-kind path implies its kind; today's harnesses send none, and
/// a body naming another kind is refused.
pub(super) fn require_kind_on_old_path(body: &[u8], implied: &str) -> Result<(), ApiErr> {
    match report_kind(body)? {
        Some(k) if k != implied => Err(ApiErr::bad_request(format!(
            "this path takes {implied} reports, and the report says kind '{k}'; \
             publish it to /api/v1/tests/runs/{{run_id}}"
        ))),
        _ => Ok(()),
    }
}

/// PUT /api/v1/tests/runs/{run_id}
async fn put_run(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiErr> {
    let claims = require_tester(&app, &headers)?;
    match report_kind(&body)?.as_deref() {
        Some("image") => Ok(super::image_tests::ingest(&app, &claims, run_id, &body).await?.into_response()),
        Some("repro") => Ok(super::repro_tests::ingest(&app, &claims, run_id, &body).await?.into_response()),
        Some("package") => Ok(super::package_tests::ingest(&app, &claims, run_id, &body).await?.into_response()),
        Some(k) => Err(ApiErr::bad_request(format!(
            "report kind '{k}' is not one of image, repro, package"
        ))),
        None => Err(ApiErr::new(
            StatusCode::BAD_REQUEST,
            ERR_BAD_REQUEST,
            "report has no kind: say \"kind\": \"image\", \"repro\" or \"package\"",
        )),
    }
}

/// One kind's blob store, and the size this host's runs of that kind
/// declared the blob at, when one does.
struct KindBlobs {
    blobs: BlobStore,
    declared: Option<u64>,
}

fn kind_blobs(app: &AppState, host: &str, sha256: &str) -> Result<Vec<KindBlobs>, ApiErr> {
    let mine = |decls: Vec<(String, u64)>| decls.into_iter().find(|(h, _)| h == host).map(|(_, s)| s);
    let mut out = Vec::new();
    if let Some(blobs) = super::image_tests::blob_store(app) {
        out.push(KindBlobs { blobs, declared: mine(app.store.image_test_blob_declarations(sha256)?) });
    }
    out.push(KindBlobs {
        blobs: super::repro_tests::blob_store(app),
        declared: mine(app.store.repro_test_blob_declarations(sha256)?),
    });
    out.push(KindBlobs {
        blobs: super::package_tests::blob_store(app),
        declared: mine(app.store.package_test_blob_declarations(sha256)?),
    });
    Ok(out)
}

/// PUT /api/v1/tests/blobs/{sha256}
///
/// Each kind reaps its own store, so a blob two kinds' runs declare is kept
/// in both: streamed into the first, copied into the rest.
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
    let kinds = kind_blobs(&app, &claims.sub, &sha256)?;
    let held = kinds.iter().find(|k| k.blobs.contains(&sha256)).map(|k| k.blobs.path(&sha256));
    let wanting: Vec<&KindBlobs> =
        kinds.iter().filter(|k| k.declared.is_some() && !k.blobs.contains(&sha256)).collect();
    if wanting.is_empty() {
        return if held.is_some() || kinds.iter().any(|k| k.declared.is_some()) {
            Ok(StatusCode::OK)
        } else {
            Err(not_found(format!("no run published by '{}' declares blob {sha256}", claims.sub)))
        };
    }
    let (status, source) = match held {
        Some(path) => (StatusCode::OK, path),
        None => {
            let first = wanting[0];
            let declared = first.declared.unwrap_or_default();
            let status = store_declared_blob(&first.blobs, &sha256, declared, &headers, body).await?;
            (status, first.blobs.path(&sha256))
        }
    };
    for k in wanting {
        if !k.blobs.contains(&sha256) {
            k.blobs
                .copy_in(&sha256, &source)
                .map_err(|e| internal(format!("copy blob {sha256}: {e}")))?;
        }
    }
    Ok(status)
}
