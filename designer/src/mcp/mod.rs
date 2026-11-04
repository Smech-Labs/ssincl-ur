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
mod images;
mod journal_query;
mod lint;
mod read_tools;
mod repro;
mod rust_plan;
mod schema;
mod source_diff;
mod submit;
mod tools;
mod write_tools;
#[cfg(test)]
mod test_support;

pub(crate) use attach::{seed_attach_upstream_as, tool_seed_attach_upstream};
use images::{
    tool_closure_compose, tool_closure_image_inspect, tool_closure_images, tool_closure_images_gc,
    tool_composition_inspect, tool_composition_list, tool_compose_log_tail,
};
pub(crate) use journal_query::query_file as journal_query_file;
pub(crate) use journal_query::tool_journal_query;
pub(crate) use lint::resolve_recipe_path;
pub(crate) use read_tools::{
    AttemptIo, attempt_log_read, locate_attempt, tool_attempt_inspect, tool_attempt_log_tail, tool_attempt_payload, tool_block_inspect, tool_block_list,
    tool_build_floor, tool_closure_list_filtered, tool_closure_status, tool_closure_test_diff,
    tool_proposal_inspect, tool_proposal_list, tool_target_inspect,
};
pub(crate) use repro::{attempt_repro_read, tool_attempt_repro};
pub(crate) use rust_plan::tool_rust_plan;
pub(crate) use schema::tools_list_result;
pub(crate) use source_diff::tool_source_diff;
pub(crate) use submit::tool_candidate_submit;
pub(crate) use tools::tool;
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
    /// `Config::closure_images_url`: where closure images are served, for download URLs.
    pub closure_images_url: Option<String>,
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
            closure_images_url: None,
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
    let Some(tool) = tool(name) else {
        return Err((METHOD_NOT_FOUND, format!("unknown tool: {name:?}")));
    };
    let payload = (tool.call)(ctx, &args);
    Ok(match payload {
        Ok(v) => json!({
            "content": [
                {
                    "type": "text",
                    "text": mcp_api_client::render(&v)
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

/// Items one bulk call takes at most.
pub(crate) const BULK_MAX: usize = 500;

/// Run a one-item tool over `args[many]` when it is given, else once over
/// `args` as it is. Each item gets `args` with `one` set to it and `many`
/// removed; one item's failure does not stop the rest. A success keeps its
/// answer, except that a `target` object shrinks to its state.
pub(crate) fn for_each_item(
    args: &Value,
    one: &str,
    many: &str,
    mut f: impl FnMut(&Value) -> Result<Value, String>,
) -> Result<Value, String> {
    let Some(items) = args.get(many) else {
        return f(args);
    };
    let items = items
        .as_array()
        .filter(|a| a.iter().all(Value::is_string))
        .ok_or_else(|| format!("{many} must be an array of strings"))?;
    if args.get(one).is_some() {
        return Err(format!("give {one} or {many}, not both"));
    }
    if items.is_empty() || items.len() > BULK_MAX {
        return Err(format!("{many} takes 1 to {BULK_MAX} items, got {}", items.len()));
    }
    let mut done = Vec::new();
    let mut failed = Vec::new();
    for item in items {
        let mut a = args.clone();
        if let Some(o) = a.as_object_mut() {
            o.remove(many);
            o.insert(one.into(), item.clone());
        }
        match f(&a) {
            Ok(mut v) => {
                if let Some(state) = v.get("target").and_then(|t| t.get("state")).cloned() {
                    v["target"] = state;
                }
                if let Some(o) = v.as_object_mut() {
                    o.insert(one.into(), item.clone());
                }
                done.push(v);
            }
            Err(e) => failed.push(json!({ one: item, "error": e })),
        }
    }
    Ok(json!({ "done": done.len(), "failed": failed.len(), "errors": failed, "results": done }))
}

fn opt_arg_string(args: &Value, key: &str) -> Option<String> {
    args.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
}

/// `origin`/`cause` off a filing tool's args; an unknown origin errors rather than mislabel the candidate.
pub(crate) fn arg_attribution(tool: &str, args: &Value) -> Result<crate::model::Attribution, String> {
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
    fn for_each_item_takes_only_strings_and_any_shape_of_answer() {
        let err = for_each_item(&json!({ "ids": [1] }), "id", "ids", |_| Ok(json!({}))).unwrap_err();
        assert_eq!(err, "ids must be an array of strings");
        let v = for_each_item(&json!({ "ids": ["a"] }), "id", "ids", |_| Ok(json!(true))).unwrap();
        assert_eq!((v["done"].clone(), v["results"].clone()), (json!(1), json!([true])));
        let v = for_each_item(&json!({ "ids": ["a"] }), "id", "ids", |_| Ok(json!({ "ok": 1 }))).unwrap();
        assert_eq!(v["results"], json!([{ "ok": 1, "id": "a" }]));
    }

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
