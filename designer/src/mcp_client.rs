//! designer's tool -> endpoint table.
//!
//! The socket, the token, the fail-closed startup and the JSON-RPC glue
//! live in [`mcp_api_client`]; all that is component-specific is which
//! endpoint answers which tool.

use mcp_api_client::{Call, RouteError, Surface, enc, get, post, query, req};
use serde_json::Value;

/// Tools with no designer-api endpoint, so unreachable in client mode.
/// `attempt_replay` needs a dispatcher handle designer-api does not
/// have; `rust_plan` stages a recipe tree on the *caller's* filesystem,
/// which does not survive being run server-side.
pub const UNROUTABLE: &[&str] = &["attempt_replay", "rust_plan"];

pub fn surface() -> Surface {
    Surface {
        server_name: crate::mcp::SERVER_NAME,
        server_version: crate::mcp::SERVER_VERSION,
        protocol_version: crate::mcp::PROTOCOL_VERSION,
        tools_list: crate::mcp::tools_list_result,
        unroutable: UNROUTABLE,
        route,
        probe: "/designer/v1/closures",
    }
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
    use serde_json::json;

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
        let listed = mcp_api_client::tools_list(&surface());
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
        let listed = mcp_api_client::tools_list(&surface());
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
