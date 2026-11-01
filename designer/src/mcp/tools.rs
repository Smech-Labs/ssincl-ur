//! The one tool table: each tool's in-process handler and its designer-api route.

use mcp_api_client::{Call, RouteError, enc, get, post, query, req};
use serde_json::Value;

use super::*;

type Handler = fn(&Context<'_>, &Value) -> Result<Value, String>;
type Route = fn(&Value) -> Result<Call, RouteError>;

pub(crate) struct Tool {
    pub(crate) name: &'static str,
    pub(crate) call: Handler,
    /// `None`: no designer-api endpoint, so unreachable in client mode.
    pub(crate) route: Option<Route>,
}

const V1: &str = "/designer/v1";

/// An agent's list call: at most 50 rows unless it asks for more, and for
/// proposals no rationale text. The web UI calls the endpoints directly
/// and keeps the full answer.
fn listing(a: &Value, brief: bool) -> Value {
    let mut a = if a.is_object() { a.clone() } else { serde_json::json!({}) };
    if a.get("limit").is_none() {
        a["limit"] = serde_json::json!(50);
    }
    if brief && a.get("brief").is_none() {
        a["brief"] = serde_json::json!(true);
    }
    a
}

/// `proposal_decide`, refused here for anything but reject and withdraw.
/// Approving promotes a recipe, and that is a human's call from dispatch-web
/// whatever token designer-mcp was started with; designer-api's role check
/// alone would let a curator token through.
fn proposal_decide_route(a: &Value) -> Result<Call, RouteError> {
    let decision = req(a, "decision")?;
    if decision != "reject" && decision != "withdraw" {
        return Err(RouteError::Arg(format!(
            "proposal_decide: decision {decision:?} refused: designer-mcp only rejects or \
             withdraws. Approving a proposal is a human action in dispatch-web."
        )));
    }
    post(format!("{V1}/proposals/{}/decide", enc(&req(a, "id")?)), a)
}

/// A tool designer-api answers from its own state (the gate cache, the
/// promotion context); designer-mcp only ever reaches it over the API.
fn api_only(_ctx: &Context<'_>, _a: &Value) -> Result<Value, String> {
    Err("answered by designer-api only".into())
}

pub(crate) fn tool(name: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.name == name)
}

pub(crate) const TOOLS: &[Tool] = &[
    Tool {
        name: "closure_list",
        call: |ctx, a| tool_closure_list_filtered(ctx, &listing(a, false)),
        route: Some(|a| {
            let a = listing(a, false);
            get(format!("{V1}/closures{}", query(&a, &["state", "name", "created_by", "limit"])))
        }),
    },
    Tool {
        name: "target_inspect",
        call: |ctx, a| tool_target_inspect(ctx.journal, a),
        route: Some(|a| get(format!("{V1}/targets/{}", enc(&req(a, "id")?)))),
    },
    Tool {
        name: "block_inspect",
        call: |ctx, a| tool_block_inspect(ctx.journal, a),
        route: Some(|a| get(format!("{V1}/blocks/{}", enc(&req(a, "id")?)))),
    },
    Tool {
        name: "closure_status",
        call: tool_closure_status,
        route: Some(|a| get(format!("{V1}/closures/{}", enc(&req(a, "name")?)))),
    },
    Tool {
        name: "attempt_inspect",
        call: tool_attempt_inspect,
        route: Some(|a| get(format!("{V1}/attempts/{}", enc(&req(a, "id")?)))),
    },
    Tool {
        name: "attempt_payload",
        call: tool_attempt_payload,
        route: Some(|a| {
            get(format!("{V1}/attempts/{}/payload{}", enc(&req(a, "id")?), query(a, &["subpkg", "path"])))
        }),
    },
    Tool {
        name: "attempt_repro",
        call: super::tool_attempt_repro,
        route: Some(|a| get(format!("{V1}/attempts/{}/repro{}", enc(&req(a, "id")?), query(a, &["path"])))),
    },
    Tool {
        name: "attempt_log_tail",
        call: tool_attempt_log_tail,
        route: Some(|a| {
            get(format!(
                "{V1}/attempts/{}/log{}",
                enc(&req(a, "id")?),
                query(a, &["bytes", "from", "grep", "context"])
            ))
        }),
    },
    Tool {
        name: "proposal_list",
        call: |ctx, a| tool_proposal_list(ctx.journal, &listing(a, true)),
        route: Some(|a| {
            let a = listing(a, true);
            get(format!("{V1}/proposals{}", query(&a, &["state", "closure", "limit", "brief"])))
        }),
    },
    Tool {
        name: "proposal_inspect",
        call: tool_proposal_inspect,
        route: Some(|a| get(format!("{V1}/proposals/{}", enc(&req(a, "id")?)))),
    },
    Tool {
        name: "source_diff",
        call: tool_source_diff,
        route: Some(|a| {
            get(format!(
                "{V1}/source-diff{}",
                query(a, &["proposal_id", "target_id", "path"])
            ))
        }),
    },
    Tool {
        name: "closure_test_diff",
        call: |ctx, a| tool_closure_test_diff(ctx.journal, a),
        route: Some(|a| {
            get(format!(
                "{V1}/closure-test-diff{}",
                query(a, &["baseline", "current"])
            ))
        }),
    },
    Tool {
        name: "block_list",
        call: |ctx, a| tool_block_list(ctx.journal, &listing(a, false)),
        route: Some(|a| {
            let a = listing(a, false);
            get(format!("{V1}/blocks{}", query(&a, &["state", "closure", "limit"])))
        }),
    },
    Tool {
        name: "proposal_decide",
        call: tool_proposal_decide,
        route: Some(proposal_decide_route),
    },
    Tool {
        name: "block_resolve",
        call: tool_block_resolve,
        route: Some(|a| post(format!("{V1}/blocks/{}/resolve", enc(&req(a, "id")?)), a)),
    },
    Tool {
        name: "closure_create",
        call: tool_closure_create,
        route: Some(|a| post(format!("{V1}/closures/{}/create", enc(&req(a, "name")?)), a)),
    },
    Tool {
        name: "closure_pause",
        call: tool_closure_pause,
        route: Some(|a| post(format!("{V1}/closures/{}/pause", enc(&req(a, "name")?)), a)),
    },
    Tool {
        name: "closure_resume",
        call: tool_closure_resume,
        route: Some(|a| post(format!("{V1}/closures/{}/resume", enc(&req(a, "name")?)), a)),
    },
    Tool {
        name: "closure_abandon",
        call: tool_closure_abandon,
        route: Some(|a| post(format!("{V1}/closures/{}/abandon", enc(&req(a, "name")?)), a)),
    },
    Tool {
        name: "closure_reap",
        call: tool_closure_reap,
        route: Some(|a| post(format!("{V1}/closures/{}/reap", enc(&req(a, "name")?)), a)),
    },
    Tool {
        name: "target_abandon",
        call: tool_target_abandon,
        route: Some(|a| match a.get("ids") {
            Some(_) => post(format!("{V1}/targets/abandon"), a),
            None => post(format!("{V1}/targets/{}/abandon", enc(&req(a, "id")?)), a),
        }),
    },
    Tool {
        name: "target_retry",
        call: tool_target_retry,
        route: Some(|a| match a.get("ids") {
            Some(_) => post(format!("{V1}/targets/retry"), a),
            None => post(format!("{V1}/targets/{}/retry", enc(&req(a, "id")?)), a),
        }),
    },
    Tool {
        name: "target_revert_accept",
        call: tool_target_revert_accept,
        route: Some(|a| {
            post(format!("{V1}/targets/{}/revert-accept", enc(&req(a, "id")?)), a)
        }),
    },
    Tool {
        name: "redo",
        call: tool_redo,
        // `brief`: the web editor wants every file back to edit; an agent
        // has the canonical recipe already and wants only what was filed.
        route: Some(|a| {
            let mut a = a.clone();
            a["brief"] = serde_json::json!(true);
            post(format!("{V1}/recipes/redo"), &a)
        }),
    },
    Tool {
        name: "candidate_submit",
        call: tool_candidate_submit,
        route: Some(|a| {
            post(
                format!("{V1}/candidates/submit"),
                &crate::mcp_client::candidate_submit_body(a)?,
            )
        }),
    },
    Tool {
        name: "rust_plan",
        call: tool_rust_plan,
        // cargo runs here, on the caller's side; designer-api only parses its output.
        route: Some(|a| post(format!("{V1}/rust-plan"), &crate::rust_plan_client::rust_plan_body(a)?)),
    },
    Tool {
        name: "seed_attach_upstream",
        call: tool_seed_attach_upstream,
        route: Some(|a| {
            post(
                format!("{V1}/targets/{}/attach-upstream", enc(&req(a, "target_id")?)),
                a,
            )
        }),
    },
    Tool {
        name: "attempt_replay",
        call: tool_attempt_replay,
        // Needs a dispatcher handle designer-api does not hold.
        route: None,
    },
    Tool {
        name: "journal_query",
        call: |ctx, a| tool_journal_query(ctx.journal, a),
        route: Some(|a| post(format!("{V1}/journal/query"), a)),
    },
    Tool {
        name: "build_floor",
        call: tool_build_floor,
        route: Some(|a| get(format!("{V1}/build-floor{}", query(a, &["repo"])))),
    },
    Tool {
        name: "recipe_lint",
        call: |_ctx, a| tool_recipe_lint(a),
        route: Some(|a| {
            post(
                format!("{V1}/recipes/lint"),
                &crate::mcp_client::recipe_lint_body(a)?,
            )
        }),
    },
    Tool {
        name: "proposal_gates",
        call: api_only,
        route: Some(|a| get(format!("{V1}/proposal-gates{}", query(a, &["closure"])))),
    },
    Tool {
        name: "rustlib_drift",
        call: api_only,
        route: Some(|a| get(format!("{V1}/closures/{}/rustlib-drift", enc(&req(a, "name")?)))),
    },
    Tool {
        name: "composition_list",
        call: tool_composition_list,
        route: Some(|_a| get(format!("{V1}/compositions"))),
    },
    Tool {
        name: "composition_inspect",
        call: tool_composition_inspect,
        route: Some(|a| get(format!("{V1}/compositions/{}", enc(&req(a, "name")?)))),
    },
    Tool {
        name: "closure_compose",
        call: tool_closure_compose,
        route: Some(|a| post(format!("{V1}/closures/{}/compose", enc(&req(a, "name")?)), a)),
    },
    Tool {
        name: "compose_log_tail",
        call: tool_compose_log_tail,
        route: Some(|a| {
            get(format!(
                "{V1}/runs/{}/compose-log{}",
                enc(&req(a, "run_id")?),
                query(a, &["bytes"])
            ))
        }),
    },
    Tool {
        name: "closure_images",
        call: tool_closure_images,
        route: Some(|a| get(format!("{V1}/closures/{}/images", enc(&req(a, "name")?)))),
    },
    Tool {
        name: "closure_image_inspect",
        call: tool_closure_image_inspect,
        route: Some(|a| {
            get(format!(
                "{V1}/closures/{}/images/{}/{}{}",
                enc(&req(a, "name")?),
                enc(&req(a, "composition")?),
                enc(&req(a, "build_id")?),
                query(a, &["full", "packages"])
            ))
        }),
    },
    Tool {
        name: "closure_images_gc",
        call: tool_closure_images_gc,
        route: Some(|a| post(format!("{V1}/closures/{}/images/gc", enc(&req(a, "name")?)), a)),
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_lists_exactly_the_advertised_tools_in_order() {
        let listed = tools_list_result();
        let advertised: Vec<&str> = listed["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        let table: Vec<&str> = TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(table, advertised);
    }

    #[test]
    fn unroutable_is_exactly_the_tools_without_a_route() {
        let none: Vec<&str> = TOOLS.iter().filter(|t| t.route.is_none()).map(|t| t.name).collect();
        assert_eq!(none, crate::mcp_client::UNROUTABLE);
    }
}
