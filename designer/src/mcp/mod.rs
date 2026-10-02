//! designer's journal-backed MCP tools: the [`Context`] they run in,
//! the JSON-RPC dispatch, and the tool table. The wire layer lives in
//! the shared `mcp-stdio` crate; each tool group is a submodule.

use std::path::PathBuf;
use std::sync::Arc;

use mcp_stdio::{INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, Request};
use serde_json::{Value, json};

use crate::error::Error;
use crate::journal::Journal;
use crate::wake;

mod attach;
mod journal_query;
mod lint;
mod read_tools;
mod rust_plan;
mod schema;
mod source_diff;
mod submit;
mod write_tools;
#[cfg(test)]
mod test_support;

pub(crate) use attach::{seed_attach_upstream_as, tool_seed_attach_upstream};
pub(crate) use journal_query::tool_journal_query;
pub(crate) use lint::resolve_recipe_path;
pub(crate) use read_tools::{
    tool_attempt_inspect, tool_attempt_log_tail, tool_block_inspect, tool_block_list,
    tool_build_floor, tool_closure_list, tool_closure_status, tool_closure_test_diff,
    tool_proposal_inspect, tool_proposal_list, tool_target_inspect,
};
pub(crate) use rust_plan::tool_rust_plan;
pub(crate) use schema::tools_list_result;
pub(crate) use source_diff::tool_source_diff;
pub(crate) use submit::tool_candidate_submit;
pub(crate) use write_tools::{target_abandon_as, tool_target_abandon};
use lint::tool_recipe_lint;
use submit::tool_redo;
use write_tools::{
    tool_attempt_replay, tool_block_resolve, tool_closure_abandon, tool_closure_create,
    tool_closure_pause, tool_closure_resume, tool_closure_reap, tool_proposal_decide,
    tool_target_retry, tool_target_revert_accept,
};

pub const PROTOCOL_VERSION: &str = "2025-03-26";
pub const SERVER_NAME: &str = "designer-mcp";
pub const SERVER_VERSION: &str = version_stamp::VERSION;

/// The dispatcher's live layout, `None` when unreachable; designer-api holds no dispatcher handle.
pub type TopologyFetch = Arc<dyn Fn() -> Option<crate::decision::TopologyView> + Send + Sync>;

/// The build floor for a stage repo (`None` = designer's scratch repo), as [`TopologyFetch`].
pub type FloorFetch =
    Arc<dyn Fn(Option<&str>) -> Result<crate::dispatcher::BuildFloor, String> + Send + Sync>;

/// Dispatcher handle for re-dispatching tools (`attempt_replay`).
pub struct DispatcherCtx {
    pub client: crate::dispatcher::DispatcherClient,
    pub stage_repo: String,
}

/// What the tool handlers see; every optional field disables only the tools that need it.
pub struct Context<'a> {
    pub journal: &'a Journal,
    pub pid_path: Option<PathBuf>,
    pub data_dirs: Option<crate::layout::DataDirs>,
    pub dispatcher: Option<DispatcherCtx>,
    /// designer-api's route to the topology: a `DispatcherCtx` startup token would 401 after a rotation.
    pub topology_fetch: Option<TopologyFetch>,
    pub floor_fetch: Option<FloorFetch>,
    /// The default registry's root; read-only here, since promotion is human-only over designer-api.
    pub canonical_recipes_root: Option<PathBuf>,
    /// Forwarded to the decision core even though MCP never promotes, for a uniform contract.
    pub registry_set: crate::config::RegistrySet,
    /// Default stage repo root; `None` omits the binary half of the inspect diffs.
    pub scratch_stage_repo_root: Option<PathBuf>,
    /// Per-job scratch publish root, where an unpromoted build's pkg-meta lives.
    pub scratch_root: Option<PathBuf>,
    /// Registry name -> stage repo root, so a diff's baseline comes from the registry it lands in.
    pub stage_repo_roots: Vec<(String, PathBuf)>,
}

impl<'a> Context<'a> {
    /// Read-only context for tests / read-only tools.
    pub fn read_only(journal: &'a Journal) -> Self {
        Self {
            journal,
            pid_path: None,
            data_dirs: None,
            dispatcher: None,
            topology_fetch: None,
            floor_fetch: None,
            canonical_recipes_root: None,
            registry_set: crate::config::RegistrySet::default(),
            scratch_stage_repo_root: None,
            scratch_root: None,
            stage_repo_roots: Vec::new(),
        }
    }

    /// Decide-class handlers signal this pidfile to wake designer.
    pub fn with_pidfile(journal: &'a Journal, pid_path: impl Into<PathBuf>) -> Self {
        Self { pid_path: Some(pid_path.into()), ..Self::read_only(journal) }
    }

    pub fn with_canonical_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.canonical_recipes_root = Some(root.into());
        self
    }

    pub fn with_registry_set(mut self, set: crate::config::RegistrySet) -> Self {
        self.registry_set = set;
        self
    }

    pub fn with_stage_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.scratch_stage_repo_root = Some(root.into());
        self
    }

    pub fn with_scratch_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.scratch_root = Some(root.into());
        self
    }

    pub fn with_stage_repo_roots(mut self, roots: Vec<(String, PathBuf)>) -> Self {
        self.stage_repo_roots = roots;
        self
    }

    pub fn with_data_dirs(mut self, dirs: crate::layout::DataDirs) -> Self {
        self.data_dirs = Some(dirs);
        self
    }

    pub fn with_topology_fetch(mut self, f: TopologyFetch) -> Self {
        self.topology_fetch = Some(f);
        self
    }

    pub fn with_floor_fetch(mut self, f: FloorFetch) -> Self {
        self.floor_fetch = Some(f);
        self
    }

    pub fn with_dispatcher(mut self, d: DispatcherCtx) -> Self {
        self.dispatcher = Some(d);
        self
    }

    /// `None` degrades a registry stack to the target registry alone.
    pub fn topology(&self) -> Option<crate::decision::TopologyView> {
        match &self.dispatcher {
            Some(d) => d.client.layout().ok(),
            None => self.topology_fetch.as_ref().and_then(|f| f()),
        }
    }

    pub fn decision_ctx(&self) -> crate::decision::DecisionCtx<'_> {
        crate::decision::DecisionCtx {
            journal: self.journal,
            pid_path: self.pid_path.clone(),
            data_dirs: self.data_dirs.as_ref(),
            registry_set: self.registry_set.clone(),
            // MCP rejects Approve (promotion is human-only over HTTP), so the
            // soname-abi and malware gates never run here.
            topology: None,
            malware_journal_dir: None,
            cve_journal: None,
            // Same reason again: no approve here, so nothing commits,
            // and an MCP session has no token identity to author with.
            commit_as: None,
        }
    }
}

/// Serve until stdin closes; malformed input gets a parse-error envelope, not an exit.
pub fn serve_stdio(ctx: &Context<'_>) -> Result<(), Error> {
    Ok(mcp_stdio::serve_stdio(|req| handle_request(ctx, req))?)
}

/// One decoded request to its response line; notifications get `None`.
pub fn handle_request(ctx: &Context<'_>, req: Request) -> Option<String> {
    let id = req.id?;

    let outcome = match req.method.as_str() {
        "initialize" => Ok(initialize_result()),
        "tools/list" => Ok(tools_list_result()),
        "tools/call" => tools_call(ctx, &req.params),
        "ping" => Ok(json!({})),
        "" => Err((INVALID_REQUEST, "missing method".to_string())),
        other => Err((METHOD_NOT_FOUND, format!("method not found: {other:?}"))),
    };

    Some(match outcome {
        Ok(result) => mcp_stdio::success_response(&id, result),
        Err((code, message)) => mcp_stdio::error_response(Some(&id), code, &message),
    })
}

pub(crate) fn initialize_result() -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION },
        "capabilities": { "tools": {} },
    })
}

fn tools_call(ctx: &Context<'_>, params: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((INVALID_PARAMS, "missing 'name'".to_string()))?;
    let args = params.get("arguments").cloned().unwrap_or(Value::Null);
    let journal = ctx.journal;
    let payload = match name {
        "closure_list" => tool_closure_list(ctx),
        "target_inspect" => tool_target_inspect(journal, &args),
        "block_inspect" => tool_block_inspect(journal, &args),
        "closure_status" => tool_closure_status(journal, &args),
        "attempt_inspect" => tool_attempt_inspect(ctx, &args),
        "attempt_log_tail" => tool_attempt_log_tail(journal, &args),
        "proposal_list" => tool_proposal_list(journal, &args),
        "proposal_inspect" => tool_proposal_inspect(ctx, &args),
        "source_diff" => tool_source_diff(ctx, &args),
        "closure_test_diff" => tool_closure_test_diff(journal, &args),
        "block_list" => tool_block_list(journal, &args),
        "proposal_decide" => tool_proposal_decide(ctx, &args),
        "block_resolve" => tool_block_resolve(ctx, &args),
        "closure_create" => tool_closure_create(ctx, &args),
        "closure_pause" => tool_closure_pause(ctx, &args),
        "closure_resume" => tool_closure_resume(ctx, &args),
        "closure_abandon" => tool_closure_abandon(ctx, &args),
        "closure_reap" => tool_closure_reap(ctx, &args),
        "target_abandon" => tool_target_abandon(ctx, &args),
        "target_retry" => tool_target_retry(ctx, &args),
        "target_revert_accept" => tool_target_revert_accept(ctx, &args),
        "redo" => tool_redo(ctx, &args),
        "candidate_submit" => tool_candidate_submit(ctx, &args),
        "rust_plan" => tool_rust_plan(ctx, &args),
        "seed_attach_upstream" => tool_seed_attach_upstream(ctx, &args),
        "attempt_replay" => tool_attempt_replay(ctx, &args),
        "journal_query" => tool_journal_query(journal, &args),
        "recipe_lint" => tool_recipe_lint(&args),
        "build_floor" => tool_build_floor(ctx, &args),
        other => {
            return Err((METHOD_NOT_FOUND, format!("unknown tool: {other:?}")));
        }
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

fn arg_string(args: &Value, key: &str) -> Result<String, String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("missing {key:?} argument"))
}

fn opt_arg_string(args: &Value, key: &str) -> Option<String> {
    args.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
}

/// `origin`/`cause` off a filing tool's args; an unknown origin errors rather than mislabel the candidate.
fn arg_attribution(tool: &str, args: &Value) -> Result<crate::model::Attribution, String> {
    let origin = match args.get("origin").and_then(Value::as_str) {
        Some(raw) => raw.parse::<crate::model::Origin>().map_err(|_| {
            format!(
                "{tool}: unknown origin {raw:?} -- expected one of \
                 operator, upstream-watcher, cve-watcher, abi, converger"
            )
        })?,
        None => crate::model::Origin::Operator,
    };
    Ok(match args.get("cause").and_then(Value::as_str) {
        Some(cause) => crate::model::Attribution::new(origin, cause),
        None => crate::model::Attribution::of(origin),
    })
}

/// `state` arg: absent -> `Some(default)`, `"all"` -> `None` (no filter).
fn resolve_state_filter<T>(args: &Value, default: T) -> Result<Option<T>, String>
where
    T: std::str::FromStr<Err = String>,
{
    match opt_arg_string(args, "state") {
        None => Ok(Some(default)),
        Some(s) if s == "all" => Ok(None),
        Some(s) => s.parse::<T>().map(Some).map_err(|msg| format!("state: {msg}")),
    }
}

fn wake_designer_if_configured(ctx: &Context<'_>) -> bool {
    match &ctx.pid_path {
        Some(p) => wake::wake_designer(p.as_path()),
        None => false,
    }
}

fn closure_json(c: &crate::rows::Closure) -> Value {
    json!({
        "id": c.id,
        "name": c.name,
        "spec_path": c.spec_path,
        "state": c.state.as_str(),
        "created_at": c.created_at,
        "updated_at": c.updated_at,
        "note": c.note,
        "reaped_at": c.reaped_at,
        "registry": c.registry,
    })
}

fn target_json(t: &crate::rows::Target) -> Value {
    json!({
        "id": t.id,
        "closure_id": t.closure_id,
        "name": t.name,
        "state": t.state.as_str(),
        "attempts_used": t.attempts_used,
        "blocked_on": t.blocked_on,
        "updated_at": t.updated_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use mcp_stdio::{METHOD_NOT_FOUND as JSONRPC_METHOD_NOT_FOUND, PARSE_ERROR as JSONRPC_PARSE_ERROR};

    use crate::mcp::test_support::*;

    #[test]
    fn an_empty_method_string_is_an_invalid_request_not_an_unknown_method() {
        let j = fresh();
        for line in [r#"{"jsonrpc":"2.0","id":1,"method":""}"#, r#"{"jsonrpc":"2.0","id":1}"#] {
            let v = parse_response(&handle_line(&Context::read_only(&j), line).unwrap());
            assert_eq!(v["error"]["code"], INVALID_REQUEST, "{line}");
            assert_eq!(v["id"], 1, "{line}");
        }
    }

    #[test]
    fn malformed_json_yields_parse_error_envelope() {
        let j = fresh();
        let resp = handle_line(&Context::read_only(&j), "not json").unwrap();
        let v = parse_response(&resp);
        assert_eq!(v["error"]["code"], JSONRPC_PARSE_ERROR);
    }

    #[test]
    fn notification_yields_no_response() {
        let j = fresh();
        let resp = handle_line(
            &Context::read_only(&j),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        );
        assert!(resp.is_none());
    }

    #[test]
    fn initialize_returns_server_info_and_protocol_version() {
        let j = fresh();
        let resp = handle_line(
            &Context::read_only(&j),
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .unwrap();
        let v = parse_response(&resp);
        assert_eq!(v["id"], 1);
        assert_eq!(v["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(v["result"]["serverInfo"]["name"], SERVER_NAME);
        assert!(v["result"]["capabilities"]["tools"].is_object());
    }

    #[test]
    fn unknown_method_yields_method_not_found() {
        let j = fresh();
        let resp = handle_line(&Context::read_only(&j), r#"{"jsonrpc":"2.0","id":1,"method":"wat"}"#).unwrap();
        let v = parse_response(&resp);
        assert_eq!(v["error"]["code"], JSONRPC_METHOD_NOT_FOUND);
    }

    #[test]
    fn tools_call_missing_arguments_id_is_tool_error() {
        let j = fresh();
        let req = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"target_inspect"}}"#;
        let resp = handle_line(&Context::read_only(&j), req).unwrap();
        let v = parse_response(&resp);
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("missing"));
    }

    #[test]
    fn tools_call_unknown_tool_returns_jsonrpc_error() {
        let j = fresh();
        let req = r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"recipe_edit"}}"#;
        let resp = handle_line(&Context::read_only(&j), req).unwrap();
        let v = parse_response(&resp);
        assert_eq!(v["error"]["code"], JSONRPC_METHOD_NOT_FOUND);
    }

    #[test]
    fn ping_returns_empty_object() {
        let j = fresh();
        let resp = handle_line(&Context::read_only(&j), r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#).unwrap();
        let v = parse_response(&resp);
        assert!(v["result"].is_object());
    }

    fn arb_json_leaf() -> impl proptest::strategy::Strategy<Value = Value> {
        use proptest::prelude::*;
        prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::from),
            any::<i64>().prop_map(Value::from),
            any::<u64>().prop_map(Value::from),
            (-1e12f64..1e12).prop_map(Value::from),
            "\\PC{0,16}".prop_map(Value::from),
            "[0-9A-Z]{26}".prop_map(Value::from),
            proptest::collection::vec("\\PC{0,8}".prop_map(Value::from), 0..3).prop_map(Value::from),
        ]
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(192))]

        #[test]
        fn every_tool_answers_arbitrary_arguments_without_panicking(
            tool in proptest::sample::select(
                tools_list_result()["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| t["name"].as_str().unwrap().to_string())
                    .collect::<Vec<_>>()
            ),
            picks in proptest::collection::vec((proptest::bool::ANY, arb_json_leaf()), 0..12),
        ) {
            let list = tools_list_result();
            let schema = list["tools"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["name"] == tool.as_str())
                .unwrap()["inputSchema"]["properties"]
                .clone();
            let mut args = serde_json::Map::new();
            let keys: Vec<String> = schema.as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default();
            for (key, (present, value)) in keys.iter().zip(picks) {
                if present {
                    args.insert(key.clone(), value);
                }
            }
            let j = fresh();
            let v = call(&j, &tool, Value::Object(args));
            proptest::prop_assert!(v.get("result").is_some() || v.get("error").is_some(), "{v}");
        }

        #[test]
        fn handle_line_answers_arbitrary_input_with_json(line in "\\PC{0,200}") {
            let j = fresh();
            if let Some(out) = handle_line(&Context::read_only(&j), &line.replace('\n', " ")) {
                proptest::prop_assert!(serde_json::from_str::<Value>(&out).is_ok(), "{out}");
            }
        }
    }

}
