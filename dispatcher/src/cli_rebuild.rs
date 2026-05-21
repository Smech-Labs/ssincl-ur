//! Implementation of the `dispatch rebuild` and `dispatch
//! rebuild-world` subcommands -- thin CLI wrappers over the
//! dispatcher's existing `POST /api/v1/jobs` endpoint.
//!
//! Distinction from the daemon-side scheduler:
//!
//! - `rebuild <pkg>`  -> POST `{registry, recipe: Some(<pkg>), mode}`
//!   The scheduler ultimately decides what "rebuild one recipe"
//!   means for that registry (see
//!   [`scheduler_local::LocalScheduler::dispatch_registry`]).
//! - `rebuild-world`  -> POST `{registry, recipe: None, mode}`
//!   Existing closure-dispatch path; topologically ordered, one job
//!   per recipe in the registry.
//!
//! Reverse-dependency cascades fall out of the existing
//! `autobuilder-rebuild` -> dispatcher pipeline. No `--deps` flag,
//! by design (see `docs/design/rebuilds.md`).
//!
//! Authentication: an Operator-role PASETO token is required and is
//! read from `--token <T>`, then `--token-file <path>`, then the
//! `DISPATCH_TOKEN` env var, in that order. The dispatcher binds to
//! a Unix domain socket; `--socket <path>` overrides the
//! `DISPATCH_SOCKET` env var. No TCP path -- the CLI runs co-located
//! with the daemon (typical operator setup) or jumps through
//! dispatch-web for remote operator workflows.

use std::path::{Path, PathBuf};

use autobuilder_api::{BuildMode, RecipeName, RegistryName};
use serde_json::{Value, json};

use crate::Error;
use crate::cli_client::{UdsResponse, request};

/// Args for `dispatch rebuild <pkg>`.
#[derive(Debug, Clone)]
pub struct RebuildArgs {
    pub socket_path: PathBuf,
    pub token: String,
    pub registry: RegistryName,
    pub recipe: RecipeName,
    pub mode: BuildMode,
}

/// Args for `dispatch rebuild-world`.
#[derive(Debug, Clone)]
pub struct RebuildWorldArgs {
    pub socket_path: PathBuf,
    pub token: String,
    pub registry: RegistryName,
    pub mode: BuildMode,
}

/// Rebuild a single recipe by submitting a `recipe: Some(<name>)`
/// job to the running dispatcher.
pub fn rebuild(args: RebuildArgs) -> Result<(), Error> {
    let body = json!({
        "registry": args.registry.as_str(),
        "recipe":   args.recipe.as_str(),
        "mode":     mode_str(args.mode),
    });
    let resp = post_jobs(&args.socket_path, &args.token, &body)?;
    handle_submit_response(&resp, &args.recipe.as_str().to_string())
}

/// Rebuild the entire registry closure by submitting a `recipe:
/// None` job. The dispatcher emits one Job per recipe in topological
/// order; failure-containment and reverse-dep cascading are the
/// scheduler's existing behaviour, not new logic.
pub fn rebuild_world(args: RebuildWorldArgs) -> Result<(), Error> {
    let body = json!({
        "registry": args.registry.as_str(),
        "mode":     mode_str(args.mode),
    });
    let resp = post_jobs(&args.socket_path, &args.token, &body)?;
    handle_submit_response(&resp, &format!("world({})", args.registry.as_str()))
}

fn post_jobs(socket_path: &Path, token: &str, body: &Value) -> Result<UdsResponse, Error> {
    let serialised = serde_json::to_vec(body).map_err(|e| Error::State {
        message: format!("encode request body: {e}"),
    })?;
    request(
        socket_path,
        "POST",
        "/api/v1/jobs",
        Some(token),
        &serialised,
    )
}

fn handle_submit_response(resp: &UdsResponse, target: &str) -> Result<(), Error> {
    if !resp.is_success() {
        return Err(Error::State {
            message: format!(
                "dispatch rebuild '{target}' failed: HTTP {} -- {}",
                resp.status,
                resp.body_str()
            ),
        });
    }

    // Best-effort run-id extraction: the dispatcher returns the full
    // Run struct, but we only echo back the id for operator
    // convenience. If the shape ever changes we fall through to a
    // raw body print rather than failing.
    let parsed: Value = serde_json::from_slice(&resp.body).map_err(|e| Error::State {
        message: format!("parse response body: {e}; body was {:?}", resp.body_str()),
    })?;

    let run_id = parsed
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("<unknown>");

    println!("dispatched: target={target} run_id={run_id}");
    Ok(())
}

fn mode_str(mode: BuildMode) -> &'static str {
    match mode {
        BuildMode::Bootstrap => "bootstrap",
        BuildMode::Release => "release",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_str_round_trips_with_serde_lowercase() {
        // BuildMode is `#[serde(rename_all = "lowercase")]`; the CLI
        // emits the same form so the server's deserialiser accepts
        // it without surprises.
        assert_eq!(mode_str(BuildMode::Bootstrap), "bootstrap");
        assert_eq!(mode_str(BuildMode::Release), "release");
    }

    #[test]
    fn handle_submit_response_extracts_run_id() {
        let resp = UdsResponse {
            status: 202,
            body: br#"{"id":"R1","trigger":{},"mode":"release"}"#.to_vec(),
        };
        // Success path returns Ok; we don't capture stdout in the
        // test, just confirm no Err is raised on the canonical
        // shape.
        handle_submit_response(&resp, "libxcrypt").expect("ok");
    }

    #[test]
    fn handle_submit_response_surfaces_non_2xx_body_to_caller() {
        let resp = UdsResponse {
            status: 400,
            body: br#"{"code":"bad_request","message":"missing field 'registry'"}"#.to_vec(),
        };
        let err = handle_submit_response(&resp, "world(dev)").unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("HTTP 400") && msg.contains("missing field 'registry'"),
            "expected envelope passthrough, got: {msg}"
        );
    }

    #[test]
    fn handle_submit_response_tolerates_missing_id_field() {
        // If the wire shape ever shifts we should still report
        // success rather than spuriously failing; the operator can
        // inspect /api/v1/runs out-of-band.
        let resp = UdsResponse {
            status: 202,
            body: br#"{"some_other_shape":true}"#.to_vec(),
        };
        handle_submit_response(&resp, "anything").expect("ok");
    }
}
