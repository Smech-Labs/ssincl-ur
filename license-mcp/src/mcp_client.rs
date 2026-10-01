//! license-mcp's tool -> endpoint table.
//!
//! The socket, the token, the fail-closed startup and the JSON-RPC glue
//! live in [`mcp_api_client`]; all that is component-specific is which
//! endpoint answers which tool.

use mcp_api_client::{ApiClient, Call, RouteError, Surface, enc, get, post, query, req};
use serde_json::{Value, json};

/// Every tool reaches an endpoint, so nothing is hidden from
/// `tools/list`.
pub const UNROUTABLE: &[&str] = &[];

pub fn surface() -> Surface {
    Surface {
        server_name: crate::mcp::SERVER_NAME,
        server_version: crate::mcp::SERVER_VERSION,
        protocol_version: crate::mcp::PROTOCOL_VERSION,
        tools_list: crate::mcp::tools_list_result,
        unroutable: UNROUTABLE,
        route,
        custom: Some(custom),
        probe: "/license/v1/corpus_stats",
    }
}

/// `scan` is the one tool that is not one request. The endpoint is a
/// session -- begin, then a chunk per batch of submissions, then finish
/// -- because a whole source tree does not belong in a single body.
fn custom(client: &ApiClient, name: &str, a: &Value) -> Option<Result<Value, String>> {
    (name == "scan").then(|| scan_session(client, a))
}

/// Submissions per chunk. The endpoint caps each file at 1 MiB, so the
/// bound that matters is how many of those ride in one request.
const CHUNK: usize = 16;

fn scan_session(client: &ApiClient, a: &Value) -> Result<Value, String> {
    const V1: &str = "/license/v1";
    let subs = a
        .get("submissions")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing required argument \"submissions\"".to_string())?;

    let begun = client.call(&Call {
        method: "POST",
        path: format!("{V1}/scan/begin"),
        body: None,
    })?;
    let session = begun
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("scan/begin returned no session_id: {begun}"))?
        .to_string();

    // A half-sent session would sit in the server's table until it aged
    // out, so give it back on any failure.
    let abort = |e: String| -> String {
        let _ = client.call(&Call {
            method: "POST",
            path: format!("{V1}/scan/abort"),
            body: Some(json!({ "session_id": session })),
        });
        e
    };

    for batch in subs.chunks(CHUNK) {
        client
            .call(&Call {
                method: "POST",
                path: format!("{V1}/scan/chunk"),
                body: Some(json!({ "session_id": session, "submissions": batch })),
            })
            .map_err(&abort)?;
    }

    let mut finish = json!({ "session_id": session });
    if let Some(policy) = a.get("policy") {
        finish["policy"] = policy.clone();
    }
    client
        .call(&Call {
            method: "POST",
            path: format!("{V1}/scan/finish"),
            body: Some(finish),
        })
        .map_err(&abort)
}

/// Map one tool call onto the endpoint that answers it.
pub(crate) fn route(name: &str, a: &Value) -> Result<Call, RouteError> {
    const V1: &str = "/license/v1";
    match name {
        // -- reads ------------------------------------------------
        "corpus_stats" => get(format!("{V1}/corpus_stats")),
        "pattern_list" => get(format!("{V1}/patterns{}", query(a, &["status"]))),
        "pattern_inspect" => get(format!("{V1}/patterns/{}", enc(&req(a, "id")?))),
        "unknown_group_list" => {
            get(format!("{V1}/unknowns/groups{}", query(a, &["limit"])))
        }
        "blacklist_list" => {
            get(format!("{V1}/blacklist{}", query(a, &["include_retired"])))
        }
        "translation_list" => {
            get(format!("{V1}/translations{}", query(a, &["include_retired"])))
        }

        // -- decisions --------------------------------------------
        "pattern_promote" => post(
            format!("{V1}/patterns/{}/promote", enc(&req(a, "id")?)),
            a,
        ),
        "pattern_retire" => post(
            format!("{V1}/patterns/{}/retire", enc(&req(a, "id")?)),
            a,
        ),
        "resolve_unknown" => post(
            format!("{V1}/unknowns/{}/resolve", enc(&req(a, "unknown_id")?)),
            a,
        ),
        "exclude_unknown" => post(
            format!("{V1}/unknowns/{}/exclude", enc(&req(a, "unknown_id")?)),
            a,
        ),

        // Arbitrary strings, and the router does not percent-decode
        // path segments, so the key rides in the body.
        "blacklist_add" => post(format!("{V1}/blacklist"), a),
        "blacklist_retire" => post(format!("{V1}/blacklist/retire"), a),
        "translation_add" => post(format!("{V1}/translations"), a),
        "translation_retire" => post(format!("{V1}/translations/retire"), a),

        other if UNROUTABLE.contains(&other) => Err(RouteError::NoEndpoint),
        _ => Err(RouteError::Unknown),
    }
}
