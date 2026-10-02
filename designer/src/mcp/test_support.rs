//! Shared fixtures for the mcp tool tests.

use serde_json::{Value, json};

use crate::id::{ClosureId, TargetId};
use crate::journal::Journal;
use crate::rows::{NewClosure, NewTarget};

use super::{Context, DispatcherCtx, handle_request};

pub(super) fn fresh() -> Journal {
    Journal::open_in_memory().unwrap()
}

/// Run one raw line through the real shared transport so the
/// tests cover parse-error and notification handling end to end.
pub(super) fn handle_line(ctx: &Context<'_>, line: &str) -> Option<String> {
    let mut out = Vec::new();
    let input = format!("{line}\n");
    mcp_stdio::serve(input.as_bytes(), &mut out, |req| handle_request(ctx, req))
        .expect("in-memory transport io cannot fail");
    if out.is_empty() {
        None
    } else {
        Some(String::from_utf8(out).unwrap().trim_end().to_string())
    }
}

pub(super) fn seed_closure(j: &Journal, name: &str) -> ClosureId {
    j.insert_closure(&NewClosure {
        name: name.into(),
        spec_path: format!("data/designer/closures/{name}/closure.toml"),
    })
    .unwrap()
}

pub(super) fn seed_target(j: &Journal, c: &ClosureId, name: &str) -> TargetId {
    j.insert_target(&NewTarget {
        closure_id: c.clone(),
        name: name.into(),
        upstream: format!("https://example.com/{name}.tar.gz"),
        topo_rank: 0,
        recipe_path: Some(format!("/abs/{name}")),
    })
    .unwrap()
}

pub(super) fn parse_response(line: &str) -> Value {
    serde_json::from_str(line).unwrap()
}

pub(super) fn tool_text(resp: &Value) -> String {
    resp.pointer("/result/content/0/text")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string()
}

pub(super) fn call(j: &Journal, name: &str, args: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0", "id": 100,
        "method": "tools/call",
        "params": { "name": name, "arguments": args },
    });
    let resp = handle_line(&Context::read_only(j), &req.to_string()).unwrap();
    parse_response(&resp)
}

pub(super) fn call_with_ctx(ctx: &Context<'_>, name: &str, args: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0", "id": 101,
        "method": "tools/call",
        "params": { "name": name, "arguments": args },
    });
    let resp = handle_line(ctx, &req.to_string()).unwrap();
    parse_response(&resp)
}

pub(super) fn payload(v: &Value) -> Value {
    serde_json::from_str(&tool_text(v)).unwrap()
}

pub(super) fn submit_ctx<'a>(j: &'a Journal, tmp: &std::path::Path) -> Context<'a> {
    let dirs = crate::layout::DataDirs::at(tmp.join("designer"));
    crate::layout::init_data_dir(&dirs).unwrap();
    Context::read_only(j).with_data_dirs_inline(dirs)
}

pub(super) fn ctx_with_data_dirs<'a>(j: &'a Journal, dirs: crate::layout::DataDirs) -> Context<'a> {
    Context::read_only(j).with_data_dirs_inline(dirs)
}

impl<'a> Context<'a> {
    pub(in crate::mcp) fn with_data_dirs_inline(mut self, dirs: crate::layout::DataDirs) -> Self {
        self.data_dirs = Some(dirs);
        self
    }

    pub(in crate::mcp) fn with_dispatcher_inline(mut self, d: DispatcherCtx) -> Self {
        self.dispatcher = Some(d);
        self
    }
}
