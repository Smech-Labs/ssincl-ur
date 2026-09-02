//! Client-side MCP: the same tool surface as [`crate::mcp`], answered
//! by designer-api over its unix socket instead of by opening the
//! journal.
//!
//! This is what lets an MCP session run as a UID with no access to
//! `/var/lib/dispatcher` at all. Authorization is the token's role,
//! checked server-side, rather than the mode bits on a sqlite file --
//! and the actor recorded against every decision is the verified token
//! sub, not a field the caller supplies.

use std::path::Path;
use std::time::Duration;

use mcp_stdio::{INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, Request};
use serde_json::{Value, json};

/// Tools with no designer-api endpoint, so unreachable in client mode.
/// `attempt_replay` needs a dispatcher handle designer-api does not
/// have; `rust_plan` stages a recipe tree on the *caller's* filesystem,
/// which does not survive being run server-side.
pub const UNROUTABLE: &[&str] = &["attempt_replay", "rust_plan"];

pub struct ApiClient {
    http: uds_http::Client,
    token: String,
}

#[derive(Debug)]
struct Call {
    method: &'static str,
    path: String,
    body: Option<Value>,
}

impl ApiClient {
    /// Connect and prove the token works before serving anything. A
    /// bad socket or a rejected token is fatal here rather than a
    /// per-tool error later: a session that cannot authenticate has
    /// nothing useful to offer, and failing at startup makes the
    /// misconfiguration obvious instead of intermittent.
    pub fn connect(socket: &Path, token: String) -> Result<ApiClient, String> {
        let client = ApiClient {
            http: uds_http::Client::new(socket).timeout(Duration::from_secs(30)),
            token,
        };
        let probe = client
            .send("GET", "/designer/v1/closures", None)
            .map_err(|e| format!("designer-api at {}: {e}", socket.display()))?;
        match probe.status {
            200 => Ok(client),
            401 => Err("designer-api rejected the token (401): expired, or minted \
                        from a different auth key"
                .to_string()),
            403 => Err(format!(
                "designer-api rejected the token (403): {}",
                error_text(&probe.body)
            )),
            s => Err(format!("designer-api returned {s} on the startup probe")),
        }
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<uds_http::Response, uds_http::Error> {
        let auth = format!("Bearer {}", self.token);
        let encoded = body.map(|b| b.to_string());
        let mut headers: Vec<(&str, &str)> = vec![("authorization", auth.as_str())];
        if encoded.is_some() {
            headers.push(("content-type", "application/json"));
        }
        self.http
            .request(method, path, &headers, encoded.as_deref().map(|s| s.as_bytes()))
    }

    fn call(&self, c: &Call) -> Result<Value, String> {
        let resp = self
            .send(c.method, &c.path, c.body.as_ref())
            .map_err(|e| format!("designer-api: {e}"))?;
        let parsed: Value = serde_json::from_slice(&resp.body)
            .unwrap_or_else(|_| json!({ "error": String::from_utf8_lossy(&resp.body) }));
        if (200..300).contains(&resp.status) {
            Ok(parsed)
        } else {
            Err(format!("designer-api {}: {}", resp.status, error_text_v(&parsed)))
        }
    }
}

fn error_text(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body)
        .map(|v| error_text_v(&v))
        .unwrap_or_else(|_| String::from_utf8_lossy(body).to_string())
}

fn error_text_v(v: &Value) -> String {
    v.get("error")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| v.to_string())
}

pub fn serve_stdio(client: &ApiClient) -> std::io::Result<()> {
    mcp_stdio::serve_stdio(|req| handle_request(client, req))
}

pub fn handle_request(client: &ApiClient, req: Request) -> Option<String> {
    let id = req.id?;
    let outcome = match req.method.as_str() {
        "initialize" => Ok(crate::mcp::initialize_result()),
        "tools/list" => Ok(tools_list_result()),
        "tools/call" => tools_call(client, &req.params),
        "ping" => Ok(json!({})),
        "" => Err((INVALID_REQUEST, "missing method".to_string())),
        other => Err((METHOD_NOT_FOUND, format!("method not found: {other:?}"))),
    };
    Some(match outcome {
        Ok(result) => mcp_stdio::success_response(&id, result),
        Err((code, message)) => mcp_stdio::error_response(Some(&id), code, &message),
    })
}

/// The journal-backed surface minus what has no endpoint, so a client
/// never advertises a tool it cannot route.
pub fn tools_list_result() -> Value {
    let mut v = crate::mcp::tools_list_result();
    if let Some(tools) = v.get_mut("tools").and_then(Value::as_array_mut) {
        tools.retain(|t| {
            t.get("name")
                .and_then(Value::as_str)
                .is_none_or(|n| !UNROUTABLE.contains(&n))
        });
    }
    v
}

fn tools_call(client: &ApiClient, params: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((INVALID_PARAMS, "missing 'name'".to_string()))?;
    let args = params.get("arguments").cloned().unwrap_or(Value::Null);

    let payload = match route(name, &args) {
        Ok(call) => client.call(&call),
        Err(RouteError::Unknown) => {
            return Err((METHOD_NOT_FOUND, format!("unknown tool: {name:?}")));
        }
        Err(RouteError::NoEndpoint) => Err(format!(
            "{name} is not available over designer-api; it needs local state \
             this session does not have"
        )),
        Err(RouteError::Arg(m)) => Err(m),
    };

    Ok(match payload {
        Ok(v) => json!({
            "content": [
                {
                    "type": "text",
                    "text": serde_json::to_string_pretty(&v).unwrap_or_default()
                }
            ],
            "isError": false
        }),
        Err(msg) => json!({
            "content": [ { "type": "text", "text": msg } ],
            "isError": true
        }),
    })
}

#[derive(Debug)]
enum RouteError {
    Unknown,
    NoEndpoint,
    Arg(String),
}

fn req(args: &Value, key: &str) -> Result<String, RouteError> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| RouteError::Arg(format!("missing required argument {key:?}")))
}

/// Percent-encode one path or query segment. Everything outside the
/// unreserved set is escaped, so an id carrying a slash cannot invent
/// a route segment.
fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn query(args: &Value, keys: &[&str]) -> String {
    let parts: Vec<String> = keys
        .iter()
        .filter_map(|k| {
            args.get(*k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|v| format!("{k}={}", enc(v)))
        })
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

fn get(path: String) -> Result<Call, RouteError> {
    Ok(Call { method: "GET", path, body: None })
}

fn post(path: String, args: &Value) -> Result<Call, RouteError> {
    Ok(Call { method: "POST", path, body: Some(args.clone()) })
}

/// Map one tool call onto the endpoint that answers it. This table is
/// the whole of what a client-mode session can reach.
fn route(name: &str, a: &Value) -> Result<Call, RouteError> {
    const V1: &str = "/designer/v1";
    match name {
        // -- reads ------------------------------------------------
        "closure_list" => get(format!("{V1}/closures")),
        "closure_status" => get(format!("{V1}/closures/{}", enc(&req(a, "name")?))),
        "proposal_list" => get(format!("{V1}/proposals{}", query(a, &["state"]))),
        "proposal_inspect" => get(format!("{V1}/proposals/{}", enc(&req(a, "id")?))),
        "block_list" => get(format!("{V1}/blocks{}", query(a, &["state"]))),
        "block_inspect" => get(format!("{V1}/blocks/{}", enc(&req(a, "id")?))),
        "target_inspect" => get(format!("{V1}/targets/{}", enc(&req(a, "id")?))),
        "attempt_inspect" => get(format!("{V1}/attempts/{}", enc(&req(a, "id")?))),
        "attempt_log_tail" => get(format!(
            "{V1}/attempts/{}/log{}",
            enc(&req(a, "id")?),
            query(a, &["bytes"])
        )),
        "suggestion_list" => get(format!("{V1}/suggestions{}", query(a, &["state"]))),
        "rule_list" => get(format!("{V1}/rules{}", query(a, &["state"]))),
        "rule_inspect" => get(format!("{V1}/rules/{}", enc(&req(a, "id")?))),
        "curation_rule_list" => get(format!("{V1}/curation-rules{}", query(a, &["state"]))),
        "curation_rule_inspect" => {
            get(format!("{V1}/curation-rules/{}", enc(&req(a, "id")?)))
        }
        "closure_test_diff" => get(format!(
            "{V1}/closure-test-diff{}",
            query(a, &["baseline", "current"])
        )),
        "source_diff" => get(format!(
            "{V1}/source-diff{}",
            query(a, &["proposal_id", "target_id", "path"])
        )),
        "journal_query" => post(format!("{V1}/journal/query"), a),

        // -- decisions --------------------------------------------
        "proposal_decide" => post(format!("{V1}/proposals/{}/decide", enc(&req(a, "id")?)), a),
        "block_resolve" => post(format!("{V1}/blocks/{}/resolve", enc(&req(a, "id")?)), a),
        "suggestion_accept" => {
            post(format!("{V1}/suggestions/{}/accept", enc(&req(a, "id")?)), a)
        }
        "suggestion_reject" => {
            post(format!("{V1}/suggestions/{}/reject", enc(&req(a, "id")?)), a)
        }
        "curation_rule_add" => post(format!("{V1}/curation-rules"), a),
        "curation_rule_retire" => {
            post(format!("{V1}/curation-rules/{}/retire", enc(&req(a, "id")?)), a)
        }
        "rule_propose" => post(format!("{V1}/rules"), a),
        "rule_promote" => post(format!("{V1}/rules/{}/promote", enc(&req(a, "id")?)), a),
        "rule_graduate" => post(format!("{V1}/rules/{}/graduate", enc(&req(a, "id")?)), a),
        "rule_retire" => post(format!("{V1}/rules/{}/retire", enc(&req(a, "id")?)), a),

        // -- closure and target control ---------------------------
        "closure_create" => post(format!("{V1}/closures/{}/create", enc(&req(a, "name")?)), a),
        "closure_pause" => post(format!("{V1}/closures/{}/pause", enc(&req(a, "name")?)), a),
        "closure_resume" => post(format!("{V1}/closures/{}/resume", enc(&req(a, "name")?)), a),
        "closure_abandon" => {
            post(format!("{V1}/closures/{}/abandon", enc(&req(a, "name")?)), a)
        }
        "closure_reap" => post(format!("{V1}/closures/{}/reap", enc(&req(a, "name")?)), a),
        "target_retry" => post(format!("{V1}/targets/{}/retry", enc(&req(a, "id")?)), a),
        "target_abandon" => post(format!("{V1}/targets/{}/abandon", enc(&req(a, "id")?)), a),
        "target_revert_accept" => {
            post(format!("{V1}/targets/{}/revert-accept", enc(&req(a, "id")?)), a)
        }
        "seed_attach_upstream" => post(
            format!("{V1}/targets/{}/attach-upstream", enc(&req(a, "target_id")?)),
            a,
        ),

        // -- recipe surface ---------------------------------------
        "redo" => post(format!("{V1}/recipes/redo"), a),
        "recipe_lint" => post(format!("{V1}/recipes/lint"), a),
        "candidate_submit" => post(
            format!(
                "{V1}/candidates/{}/{}/save",
                enc(&req(a, "closure")?),
                enc(&req(a, "name")?)
            ),
            a,
        ),

        other if UNROUTABLE.contains(&other) => Err(RouteError::NoEndpoint),
        _ => Err(RouteError::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fill every string property the tool declares, so `route` sees a
    /// plausible call regardless of which args it reaches for.
    fn dummy_args(tool: &Value) -> Value {
        let mut args = serde_json::Map::new();
        if let Some(props) = tool
            .get("inputSchema")
            .and_then(|s| s.get("properties"))
            .and_then(Value::as_object)
        {
            for (k, spec) in props {
                let ty = spec.get("type").and_then(Value::as_str).unwrap_or("string");
                if ty == "string" {
                    args.insert(k.clone(), json!("x"));
                }
            }
        }
        Value::Object(args)
    }

    #[test]
    fn every_advertised_tool_routes_to_an_endpoint() {
        let listed = tools_list_result();
        let tools = listed["tools"].as_array().unwrap();
        assert!(!tools.is_empty());
        for t in tools {
            let name = t["name"].as_str().unwrap();
            let args = dummy_args(t);
            match route(name, &args) {
                Ok(c) => assert!(
                    c.path.starts_with("/designer/v1/"),
                    "{name} routed to {:?}",
                    c.path
                ),
                Err(RouteError::Arg(m)) => panic!("{name}: {m}"),
                Err(RouteError::NoEndpoint) => panic!("{name} advertised but unroutable"),
                Err(RouteError::Unknown) => panic!("{name} advertised but not in route()"),
            }
        }
    }

    #[test]
    fn unroutable_tools_are_not_advertised() {
        let listed = tools_list_result();
        let names: Vec<&str> = listed["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        for u in UNROUTABLE {
            assert!(!names.contains(u), "{u} should not be advertised");
            assert!(matches!(
                route(u, &json!({})),
                Err(RouteError::NoEndpoint)
            ));
        }
        // The journal-backed surface really does carry them, so the
        // filter is doing work rather than passing a list through.
        let full = crate::mcp::tools_list_result();
        let all: Vec<&str> = full["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        for u in UNROUTABLE {
            assert!(all.contains(u), "{u} missing from the journal surface");
        }
    }

    #[test]
    fn an_id_cannot_invent_a_route_segment() {
        let c = route("target_inspect", &json!({ "id": "../../rules/r1/promote" })).unwrap();
        assert_eq!(
            c.path,
            "/designer/v1/targets/..%2F..%2Frules%2Fr1%2Fpromote"
        );
        assert!(!c.path.contains("/promote"));
    }

    #[test]
    fn query_params_are_escaped_and_omitted_when_absent() {
        let c = route("proposal_list", &json!({ "state": "needs review" })).unwrap();
        assert_eq!(c.path, "/designer/v1/proposals?state=needs%20review");
        let c = route("proposal_list", &json!({})).unwrap();
        assert_eq!(c.path, "/designer/v1/proposals");
    }

    #[test]
    fn a_missing_required_arg_is_a_tool_error_not_a_bad_request() {
        assert!(matches!(
            route("target_inspect", &json!({})),
            Err(RouteError::Arg(_))
        ));
        assert!(matches!(route("nope", &json!({})), Err(RouteError::Unknown)));
    }

    #[test]
    fn decisions_post_their_arguments_as_the_body() {
        let c = route("proposal_decide", &json!({ "id": "p1", "decision": "approve" })).unwrap();
        assert_eq!(c.method, "POST");
        assert_eq!(c.path, "/designer/v1/proposals/p1/decide");
        assert_eq!(c.body.unwrap()["decision"], "approve");
    }

    #[test]
    fn reads_are_gets_with_no_body() {
        for name in ["closure_list", "block_list", "rule_list", "suggestion_list"] {
            let c = route(name, &json!({})).unwrap();
            assert_eq!(c.method, "GET", "{name}");
            assert!(c.body.is_none(), "{name}");
        }
    }
}
