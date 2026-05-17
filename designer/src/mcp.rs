//! Minimal MCP server: JSON-RPC 2.0 over stdio, line-delimited per
//! the MCP stdio transport (`2025-03-26`).
//!
//! Read-tool subset only. Three tools today:
//!
//! - `closure_list` -- every closure with per-state target counts.
//! - `target_inspect` -- one target row + its attempt ladder.
//! - `block_inspect` -- one block row + a snapshot of the parent
//!   target if any.
//!
//! The wire layer is split into two halves so tests don't have to
//! drive stdio:
//!
//! - [`handle_line`] is pure: it takes a journal handle + one
//!   JSON-RPC line and returns the response line (or None for
//!   notifications).
//! - [`serve_stdio`] is the thin loop that reads stdin, dispatches
//!   to `handle_line`, writes stdout, until stdin closes.

use std::io::{BufRead, BufReader, Write};

use serde_json::{Value, json};

use crate::error::Error;
use crate::id::{BlockId, ClosureId, TargetId};
use crate::journal::Journal;
use crate::model::TargetState;

pub const PROTOCOL_VERSION: &str = "2025-03-26";
pub const SERVER_NAME: &str = "designer-mcp";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// JSON-RPC error codes per the spec. We only need a small subset.
const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;

/// Read JSON-RPC messages from stdin, write responses to stdout,
/// until stdin closes. Notifications generate no response. Anything
/// the server cannot parse becomes a JSON-RPC parse-error envelope
/// on stdout (no exit on malformed input).
pub fn serve_stdio(journal: &Journal) -> Result<(), Error> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut reader = BufReader::new(stdin.lock());
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_line(journal, trimmed) {
            out.write_all(resp.as_bytes())?;
            out.write_all(b"\n")?;
            out.flush()?;
        }
    }
}

/// Pure entry point: parse one JSON-RPC line, dispatch, return the
/// response line (or `None` for notifications). Unit tests drive
/// this directly so the stdio loop stays out of the way.
pub fn handle_line(journal: &Journal, line: &str) -> Option<String> {
    let parsed: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(error_response(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                &format!("parse error: {e}"),
            ));
        }
    };

    let id = parsed.get("id").cloned();
    let method = parsed.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = parsed.get("params").cloned().unwrap_or(Value::Null);

    // Notifications have no `id` field. We accept them silently.
    if id.is_none() {
        return None;
    }
    let id = id.unwrap();

    let outcome = match method {
        "initialize" => Ok(initialize_result()),
        "tools/list" => Ok(tools_list_result()),
        "tools/call" => tools_call(journal, &params),
        "ping" => Ok(json!({})),
        "" => Err((JSONRPC_INVALID_REQUEST, "missing method".to_string())),
        other => Err((
            JSONRPC_METHOD_NOT_FOUND,
            format!("method not found: {other:?}"),
        )),
    };

    match outcome {
        Ok(result) => Some(success_response(id, result)),
        Err((code, message)) => Some(error_response(id, code, &message)),
    }
}

fn success_response(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
    .to_string()
}

fn error_response(id: Value, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
    .to_string()
}

fn initialize_result() -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION },
        "capabilities": { "tools": {} },
    })
}

fn tools_list_result() -> Value {
    json!({
        "tools": [
            {
                "name": "closure_list",
                "description":
                    "List every closure in the journal with per-state target counts.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "target_inspect",
                "description":
                    "Inspect a target by ULID; returns the row plus its attempt ladder (oldest-first).",
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "block_inspect",
                "description":
                    "Inspect a block by ULID; returns the row plus a snapshot of the parent target if any.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

fn tools_call(journal: &Journal, params: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((JSONRPC_INVALID_PARAMS, "missing 'name'".to_string()))?;
    let args = params.get("arguments").cloned().unwrap_or(Value::Null);
    let payload = match name {
        "closure_list" => tool_closure_list(journal),
        "target_inspect" => tool_target_inspect(journal, &args),
        "block_inspect" => tool_block_inspect(journal, &args),
        other => {
            return Err((
                JSONRPC_METHOD_NOT_FOUND,
                format!("unknown tool: {other:?}"),
            ));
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

fn tool_closure_list(journal: &Journal) -> Result<Value, String> {
    let conn = journal.conn();
    let mut stmt = conn
        .prepare(
            "SELECT id, name, spec_path, state, created_at, updated_at \
             FROM closures ORDER BY name ASC",
        )
        .map_err(|e| format!("sqlite: {e}"))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, ClosureId>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })
        .map_err(|e| format!("sqlite: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("sqlite: {e}"))?;

    let mut out: Vec<Value> = Vec::with_capacity(rows.len());
    for (id, name, spec_path, state, created_at, updated_at) in rows {
        let counts = target_counts_by_state(journal, &id).map_err(|e| e.to_string())?;
        out.push(json!({
            "id": id,
            "name": name,
            "spec_path": spec_path,
            "state": state,
            "created_at": created_at,
            "updated_at": updated_at,
            "target_counts": counts,
        }));
    }
    Ok(json!({ "closures": out }))
}

fn target_counts_by_state(
    journal: &Journal,
    closure_id: &ClosureId,
) -> Result<Value, Error> {
    let mut counts = serde_json::Map::new();
    for state in [
        TargetState::Pending,
        TargetState::Building,
        TargetState::Proposed,
        TargetState::Promoted,
        TargetState::Blocked,
        TargetState::Abandoned,
    ] {
        let rows = journal.list_targets_by_state(closure_id, state)?;
        counts.insert(state.as_str().to_string(), json!(rows.len()));
    }
    Ok(Value::Object(counts))
}

fn tool_target_inspect(journal: &Journal, args: &Value) -> Result<Value, String> {
    let id_str = args
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing 'id' argument".to_string())?;
    let id = TargetId::from(id_str);
    let target = journal
        .get_target(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("target {id_str:?} not found"))?;
    let attempts = journal
        .list_attempts_for_target(&id)
        .map_err(|e| format!("sqlite: {e}"))?;

    let attempt_ladder: Vec<Value> = attempts
        .into_iter()
        .map(|a| {
            json!({
                "id": a.id,
                "parent_id": a.parent_id,
                "recipe_path": a.recipe_path,
                "mutation": a.mutation,
                "run_id": a.run_id,
                "started_at": a.started_at,
                "finished_at": a.finished_at,
                "verdict": a.verdict.map(|v| v.as_str()),
                "error_excerpt": a.error_excerpt,
                "log_path": a.log_path,
                "budget_class": a.budget_class,
                "created_at": a.created_at,
            })
        })
        .collect();

    Ok(json!({
        "id": target.id,
        "closure_id": target.closure_id,
        "name": target.name,
        "upstream": target.upstream,
        "topo_rank": target.topo_rank,
        "state": target.state.as_str(),
        "attempts_used": target.attempts_used,
        "blocked_on": target.blocked_on,
        "recipe_path": target.recipe_path,
        "created_at": target.created_at,
        "updated_at": target.updated_at,
        "attempts": attempt_ladder,
    }))
}

fn tool_block_inspect(journal: &Journal, args: &Value) -> Result<Value, String> {
    let id_str = args
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing 'id' argument".to_string())?;
    let id = BlockId::from(id_str);
    let block = journal
        .get_block(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("block {id_str:?} not found"))?;

    let target_snapshot = match &block.target_id {
        Some(tid) => journal
            .get_target(tid)
            .map_err(|e| format!("sqlite: {e}"))?
            .map(|t| {
                json!({
                    "id": t.id,
                    "name": t.name,
                    "state": t.state.as_str(),
                    "closure_id": t.closure_id,
                })
            }),
        None => None,
    };

    Ok(json!({
        "id": block.id,
        "target_id": block.target_id,
        "closure_id": block.closure_id,
        "kind": block.kind.as_str(),
        "summary": block.summary,
        "detail": block.detail,
        "attempts_ladder": block.attempts_ladder,
        "state": block.state.as_str(),
        "created_at": block.created_at,
        "resolved_at": block.resolved_at,
        "resolved_by": block.resolved_by,
        "resolution": block.resolution,
        "waiting_for_target_id": block.waiting_for_target_id,
        "target_snapshot": target_snapshot,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{ClosureId, TargetId};
    use crate::model::{BlockKind, TargetState};
    use crate::rows::{NewAttempt, NewBlock, NewClosure, NewTarget};

    fn fresh() -> Journal {
        Journal::open_in_memory().unwrap()
    }

    fn seed_closure(j: &Journal, name: &str) -> ClosureId {
        j.insert_closure(&NewClosure {
            name: name.into(),
            spec_path: format!("data/designer/closures/{name}/closure.toml"),
        })
        .unwrap()
    }

    fn seed_target(j: &Journal, c: &ClosureId, name: &str) -> TargetId {
        j.insert_target(&NewTarget {
            closure_id: c.clone(),
            name: name.into(),
            upstream: format!("https://example.com/{name}.tar.gz"),
            topo_rank: 0,
            recipe_path: Some(format!("/abs/{name}")),
        })
        .unwrap()
    }

    fn parse_response(line: &str) -> Value {
        serde_json::from_str(line).unwrap()
    }

    fn tool_text(resp: &Value) -> String {
        resp.pointer("/result/content/0/text")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    }

    #[test]
    fn malformed_json_yields_parse_error_envelope() {
        let j = fresh();
        let resp = handle_line(&j, "not json").unwrap();
        let v = parse_response(&resp);
        assert_eq!(v["error"]["code"], JSONRPC_PARSE_ERROR);
    }

    #[test]
    fn notification_yields_no_response() {
        let j = fresh();
        let resp = handle_line(
            &j,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        );
        assert!(resp.is_none());
    }

    #[test]
    fn initialize_returns_server_info_and_protocol_version() {
        let j = fresh();
        let resp = handle_line(
            &j,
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
        let resp = handle_line(&j, r#"{"jsonrpc":"2.0","id":1,"method":"wat"}"#).unwrap();
        let v = parse_response(&resp);
        assert_eq!(v["error"]["code"], JSONRPC_METHOD_NOT_FOUND);
    }

    #[test]
    fn tools_list_advertises_three_read_tools() {
        let j = fresh();
        let resp = handle_line(&j, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .unwrap();
        let v = parse_response(&resp);
        let tools = v["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["closure_list", "target_inspect", "block_inspect"]);
        // Every tool advertises a proper inputSchema.
        for t in tools {
            assert_eq!(t["inputSchema"]["type"], "object");
        }
    }

    #[test]
    fn closure_list_returns_per_state_counts() {
        let j = fresh();
        let c = seed_closure(&j, "stage1-core");
        let a = seed_target(&j, &c, "a");
        let b = seed_target(&j, &c, "b");
        let _d = seed_target(&j, &c, "d");
        j.advance_target_state(&a, TargetState::Building).unwrap();
        j.advance_target_state(&b, TargetState::Proposed).unwrap();
        let resp = handle_line(
            &j,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"closure_list"}}"#,
        )
        .unwrap();
        let v = parse_response(&resp);
        let payload: Value = serde_json::from_str(&tool_text(&v)).unwrap();
        let closures = payload["closures"].as_array().unwrap();
        assert_eq!(closures.len(), 1);
        let entry = &closures[0];
        assert_eq!(entry["name"], "stage1-core");
        let counts = &entry["target_counts"];
        assert_eq!(counts["pending"], 1);
        assert_eq!(counts["building"], 1);
        assert_eq!(counts["proposed"], 1);
        assert_eq!(counts["promoted"], 0);
    }

    #[test]
    fn target_inspect_returns_ladder() {
        let j = fresh();
        let c = seed_closure(&j, "stage1-core");
        let t = seed_target(&j, &c, "m4");
        let a1 = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "/abs/m4".into(),
            mutation: r#"{"k":"v"}"#.into(),
            rule_id: None,
            budget_class: Some("default".into()),
        }).unwrap();
        j.attempt_finish(&a1, crate::model::AttemptVerdict::Pass, Some("ok"), None).unwrap();
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"target_inspect","arguments":{{"id":{:?}}}}}}}"#,
            t.as_str()
        );
        let resp = handle_line(&j, &req).unwrap();
        let v = parse_response(&resp);
        let payload: Value = serde_json::from_str(&tool_text(&v)).unwrap();
        assert_eq!(payload["name"], "m4");
        let attempts = payload["attempts"].as_array().unwrap();
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0]["verdict"], "pass");
        assert_eq!(attempts[0]["error_excerpt"], "ok");
    }

    #[test]
    fn target_inspect_unknown_id_returns_tool_error_not_jsonrpc_error() {
        let j = fresh();
        let req = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"target_inspect","arguments":{"id":"01KAB000000000000000000000"}}}"#;
        let resp = handle_line(&j, req).unwrap();
        let v = parse_response(&resp);
        // tools/call always returns a successful envelope; tool
        // errors live inside isError=true.
        assert!(v["error"].is_null());
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("not found"));
    }

    #[test]
    fn block_inspect_includes_target_snapshot() {
        let j = fresh();
        let c = seed_closure(&j, "stage1-core");
        let t = seed_target(&j, &c, "flex");
        let b = j.open_block(&NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "configure fails".into(),
            detail: "stack..".into(),
            attempts_ladder: r#"["01KZZ000000000000000000000"]"#.into(),
            waiting_for_target_id: None,
        }).unwrap();
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"block_inspect","arguments":{{"id":{:?}}}}}}}"#,
            b.as_str()
        );
        let resp = handle_line(&j, &req).unwrap();
        let v = parse_response(&resp);
        let payload: Value = serde_json::from_str(&tool_text(&v)).unwrap();
        assert_eq!(payload["kind"], "novel_failure");
        assert_eq!(payload["state"], "open");
        assert_eq!(payload["target_snapshot"]["name"], "flex");
        assert_eq!(payload["target_snapshot"]["state"], "blocked");
    }

    #[test]
    fn tools_call_missing_arguments_id_is_tool_error() {
        let j = fresh();
        let req = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"target_inspect"}}"#;
        let resp = handle_line(&j, req).unwrap();
        let v = parse_response(&resp);
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("missing"));
    }

    #[test]
    fn tools_call_unknown_tool_returns_jsonrpc_error() {
        let j = fresh();
        let req = r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"recipe_edit"}}"#;
        let resp = handle_line(&j, req).unwrap();
        let v = parse_response(&resp);
        assert_eq!(v["error"]["code"], JSONRPC_METHOD_NOT_FOUND);
    }

    #[test]
    fn ping_returns_empty_object() {
        let j = fresh();
        let resp = handle_line(&j, r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#).unwrap();
        let v = parse_response(&resp);
        assert!(v["result"].is_object());
    }
}
