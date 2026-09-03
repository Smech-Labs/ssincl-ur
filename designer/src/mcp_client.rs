//! designer's tool -> endpoint table.
//!
//! The socket, the token, the fail-closed startup and the JSON-RPC glue
//! live in [`mcp_api_client`]; all that is component-specific is which
//! endpoint answers which tool.

use mcp_api_client::{Call, RouteError, Surface, enc, get, post, query, req};
use serde_json::{Value, json};

/// Tools with no designer-api endpoint, so unreachable in client mode.
/// `attempt_replay` needs a dispatcher handle designer-api does not have.
pub const UNROUTABLE: &[&str] = &["attempt_replay"];

pub fn surface() -> Surface {
    Surface {
        server_name: crate::mcp::SERVER_NAME,
        server_version: crate::mcp::SERVER_VERSION,
        protocol_version: crate::mcp::PROTOCOL_VERSION,
        tools_list: crate::mcp::tools_list_result,
        unroutable: UNROUTABLE,
        route,
        custom: None,
        probe: "/designer/v1/closures",
    }
}

/// `recipe_lint` is the one tool whose arguments are not the endpoint's
/// body. The tool takes `text` or `path`; the endpoint takes `toml`
/// plus the recipe directory's sidecars as `files`. With `path` those
/// sidecars are on the caller's disk, which the server cannot reach, so
/// they are read here and sent along.
fn recipe_lint_body(a: &Value) -> Result<Value, RouteError> {
    if let Some(text) = a.get("text").and_then(Value::as_str) {
        return Ok(json!({ "toml": text, "source": "text" }));
    }
    let path = req(a, "path")?;
    let pb = std::path::Path::new(&path);
    let (recipe, dir) = if pb.is_dir() {
        (pb.join("recipe.toml"), pb.to_path_buf())
    } else {
        let dir = pb
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        (pb.to_path_buf(), dir)
    };
    let toml = std::fs::read_to_string(&recipe)
        .map_err(|e| RouteError::Arg(format!("read {}: {e}", recipe.display())))?;
    Ok(json!({
        "toml": toml,
        "files": sidecars(&dir),
        "source": recipe.display().to_string(),
    }))
}

/// Every readable UTF-8 file beside the recipe, one level into
/// subdirectories, named relative to the recipe directory. Anything
/// unreadable or not UTF-8 is skipped rather than failing the lint --
/// the endpoint only looks at the ones it knows.
fn sidecars(dir: &std::path::Path) -> Vec<Value> {
    const MAX: u64 = 1 << 20;
    let mut out = Vec::new();
    let mut push = |name: String, p: &std::path::Path| {
        if p.metadata().map(|m| m.len() > MAX).unwrap_or(true) {
            return;
        }
        if let Ok(text) = std::fs::read_to_string(p) {
            out.push(json!({ "name": name, "text": text }));
        }
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let path = e.path();
        if path.is_dir() {
            if let Ok(sub) = std::fs::read_dir(&path) {
                for s in sub.flatten() {
                    let p = s.path();
                    if p.is_file() {
                        push(
                            format!("{name}/{}", s.file_name().to_string_lossy()),
                            &p,
                        );
                    }
                }
            }
        } else if name != "recipe.toml" {
            push(name, &path);
        }
    }
    out
}

/// Map one tool call onto the endpoint that answers it. This table is
/// the whole of what a client-mode session can reach.
pub(crate) fn route(name: &str, a: &Value) -> Result<Call, RouteError> {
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
        "recipe_lint" => post(format!("{V1}/recipes/lint"), &recipe_lint_body(a)?),
        "candidate_submit" => post(format!("{V1}/candidates/submit"), a),
        // Routable only because designer-api is reached over a unix socket:
        // the server reads `app_dir` off the same filesystem the caller
        // staged it on. The endpoint fences it to the data root.
        "rust_plan" => post(format!("{V1}/rust-plan"), a),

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

    /// Regression: `rust_plan` sat in UNROUTABLE, so every Rust-root row
    /// in upstream-watcher died on "not available over the API" each sweep.
    /// It is routable because designer-api is only ever reached over a unix
    /// socket, so the caller staged `app_dir` on the server's own
    /// filesystem; the endpoint fences it to the data root.
    #[test]
    fn rust_plan_routes_to_the_planner_endpoint() {
        let app = "/var/lib/dispatcher/state/upstream-watcher/work/librsvg/src/x";
        let args = json!({ "app_dir": app, "closure": "common-bumps", "registry": "common" });
        let c = route("rust_plan", &args).unwrap();
        assert_eq!(c.method, "POST");
        assert_eq!(c.path, "/designer/v1/rust-plan");
        let body = c.body.unwrap();
        assert_eq!(body["app_dir"], app);
        assert_eq!(body["closure"], "common-bumps");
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

    /// Regression: `candidate_submit` used to route to the web editor's
    /// `candidates/{closure}/{name}/save`, which reads `files:[{name,text}]`
    /// off an already-existing candidate dir. A bump carries neither, so
    /// every upstream-watcher handoff died on `400 no files to save`.
    #[test]
    fn candidate_submit_routes_to_the_producer_endpoint_not_the_editor_save() {
        let staged = "/var/lib/dispatcher/state/upstream-watcher/nginx";
        let args = json!({
            "closure": "dev-bumps",
            "name": "nginx",
            "recipe_path": staged,
            "origin": "upstream-watcher",
        });
        let c = route("candidate_submit", &args).unwrap();
        assert_eq!(c.method, "POST");
        assert_eq!(c.path, "/designer/v1/candidates/submit");
        assert!(!c.path.ends_with("/save"), "{}", c.path);
        let body = c.body.unwrap();
        assert_eq!(body["recipe_path"], staged);
        assert_eq!(body["origin"], "upstream-watcher");
    }

    #[test]
    fn reads_are_gets_with_no_body() {
        for name in ["closure_list", "block_list", "rule_list", "suggestion_list"] {
            let c = route(name, &json!({})).unwrap();
            assert_eq!(c.method, "GET", "{name}");
            assert!(c.body.is_none(), "{name}");
        }
    }

    #[test]
    fn recipe_lint_by_path_sends_the_toml_and_its_sidecars() {
        let dir = std::env::temp_dir().join(format!("rl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("patches")).unwrap();
        std::fs::write(dir.join("recipe.toml"), "name = \"zlib\"\n").unwrap();
        std::fs::write(dir.join("patches/fix.patch"), "--- a\n").unwrap();
        std::fs::write(dir.join("upstream-key.asc"), "KEY\n").unwrap();

        let c = route("recipe_lint", &json!({ "path": dir.display().to_string() })).unwrap();
        let body = c.body.unwrap();
        assert_eq!(body["toml"], "name = \"zlib\"\n");
        let names: Vec<&str> = body["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"patches/fix.patch"), "{names:?}");
        assert!(names.contains(&"upstream-key.asc"), "{names:?}");
        // The recipe itself travels as `toml`, not a second time as a file.
        assert!(!names.contains(&"recipe.toml"), "{names:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recipe_lint_by_text_needs_no_filesystem() {
        let c = route("recipe_lint", &json!({ "text": "name = \"x\"" })).unwrap();
        let body = c.body.unwrap();
        assert_eq!(body["toml"], "name = \"x\"");
        assert!(body.get("files").is_none());
    }

    #[test]
    fn recipe_lint_with_neither_input_names_the_missing_one() {
        match route("recipe_lint", &json!({})) {
            Err(RouteError::Arg(m)) => assert!(m.contains("\"path\""), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn recipe_lint_by_path_reports_an_unreadable_recipe() {
        match route("recipe_lint", &json!({ "path": "/nonexistent/recipe.toml" })) {
            Err(RouteError::Arg(m)) => assert!(m.contains("read "), "{m}"),
            other => panic!("{other:?}"),
        }
    }
}
