//! Minimal MCP server: JSON-RPC 2.0 over stdio, line-delimited
//! per the MCP stdio transport (protocol version 2025-03-26).
//!
//! The wire layer is split into two halves so tests don't have
//! to drive stdio:
//!
//! - [`handle_line`] is pure: it takes a [`Context`] + one JSON-
//!   RPC line and returns the response line (or `None` for
//!   notifications).
//! - [`serve_stdio`] is the thin loop that reads stdin,
//!   dispatches to [`handle_line`], writes stdout, until stdin
//!   closes.
//!
//! Tools today are the corpus curation surface:
//!
//! - `corpus_stats` -- pattern counts per status (the cheap
//!   sanity tool for clients verifying the server is alive +
//!   has data).
//! - `pattern_list` -- list patterns, optionally filtered by
//!   status, oldest first.
//! - `pattern_inspect` -- one pattern row plus its full audit
//!   trail from `pattern_events`.
//! - `pattern_promote` -- walk a pattern Candidate -> Proposed
//!   -> Curated, with the hit-count >= 5 gate enforced at the
//!   MCP boundary (the journal accepts arbitrary promotion;
//!   the policy lives here so it's visible + overrideable).
//! - `pattern_retire` -- mark a pattern Retired with a
//!   mandatory reason.
//!
//! Scan + resolve_unknown tools land in slice 5.

use std::io::{BufRead, BufReader, Write};

use base64::Engine;
use serde_json::{Value, json};

use crate::TemplateStore;
use crate::error::Error;
use crate::id::PatternId;
use crate::journal::Journal;
use crate::model::PatternStatus;
use crate::rows::{Pattern, PatternEvent};
use crate::scan::{MAX_FILE_BYTES, ScanReport, Submission, scan_submissions};

pub const PROTOCOL_VERSION: &str = "2025-03-26";
pub const SERVER_NAME: &str = "license-mcp";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// hit_count threshold for Proposed -> Curated promotion. The
/// design says "after the pattern has fired on N >= 5 real
/// scans without retraction." Enforced at the MCP boundary;
/// the journal layer is policy-free.
pub const PROPOSED_TO_CURATED_MIN_HITS: i64 = 5;

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;

/// What license-mcp's handlers see.
///
/// The journal is the authoritative store of patterns + (future)
/// scans + unknowns. The builtin_store carries the bundled SPDX
/// templates for tier 2; callers (or tests) provide it. The
/// custom store for tier 3 is materialized fresh from the
/// journal on every scan call so curation edits are picked up
/// without a server restart (slice 5+ may cache it for cost).
pub struct Context<'a> {
    pub journal: &'a Journal,
    pub builtin_store: TemplateStore,
}

impl<'a> Context<'a> {
    /// New context with an empty builtin store. Useful for tests
    /// that don't care about tier 2 and for the (transitional)
    /// scaffold phase before autobuilder-license's
    /// builtin_store is wired in.
    pub fn new(journal: &'a Journal) -> Self {
        Self {
            journal,
            builtin_store: TemplateStore::new(),
        }
    }

    /// Replace the builtin store. Used by the binary at startup
    /// to load the bundled SPDX templates (currently empty; the
    /// workspace-join with autobuilder-license puts real
    /// templates here).
    pub fn with_builtin_store(mut self, store: TemplateStore) -> Self {
        self.builtin_store = store;
        self
    }
}

/// Read JSON-RPC messages from stdin, write responses to stdout
/// until stdin closes. Notifications (no `id` field) generate no
/// response. Anything that fails to parse becomes a JSON-RPC
/// parse-error envelope on stdout -- the server does not exit
/// on malformed input.
pub fn serve_stdio(ctx: &Context<'_>) -> Result<(), Error> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut reader = BufReader::new(stdin.lock());
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| Error::Io {
            path: "<stdin>".to_string(),
            source: e,
        })?;
        if n == 0 {
            return Ok(());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_line(ctx, trimmed) {
            out.write_all(resp.as_bytes()).map_err(|e| Error::Io {
                path: "<stdout>".to_string(),
                source: e,
            })?;
            out.write_all(b"\n").map_err(|e| Error::Io {
                path: "<stdout>".to_string(),
                source: e,
            })?;
            out.flush().map_err(|e| Error::Io {
                path: "<stdout>".to_string(),
                source: e,
            })?;
        }
    }
}

/// Pure entry point: parse one JSON-RPC line, dispatch, return
/// the response line (or `None` for notifications). Unit tests
/// drive this directly so the stdio loop stays out of the way.
pub fn handle_line(ctx: &Context<'_>, line: &str) -> Option<String> {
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

    // Notifications have no `id` field. We accept them silently
    // (initialized, cancellation, log notifications, etc.).
    if id.is_none() {
        return None;
    }
    let id = id.unwrap();

    let outcome = match method {
        "initialize" => Ok(initialize_result()),
        "tools/list" => Ok(tools_list_result()),
        "tools/call" => tools_call(ctx, &params),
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
                "name": "scan",
                "description":
                    "Run the per-file detection ladder against a batch of submissions. Each submission carries a `label` (the file's relative path inside the unpacked tarball) and `bytes_base64` (the file's contents, standard base64). The ladder is: SPDX-License-Identifier tag short-circuit -> askalono against the builtin SPDX templates -> askalono against license-mcp's curated custom corpus -> residue (emits an Unknown the agent can resolve via resolve_unknown). Returns a per-file report, an unknowns list with stable ids, and a stats summary. Max per-file size is 1 MiB; exceeding it surfaces as a tool error before the ladder runs.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "submissions": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "label":        { "type": "string" },
                                    "bytes_base64": { "type": "string" }
                                },
                                "required": ["label", "bytes_base64"],
                                "additionalProperties": false
                            }
                        }
                    },
                    "required": ["submissions"],
                    "additionalProperties": false
                }
            },
            {
                "name": "corpus_stats",
                "description":
                    "Counts of patterns by status. Cheap sanity tool for clients verifying the server is alive and has corpus data.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "pattern_list",
                "description":
                    "List patterns, oldest first. When `status` is given (one of candidate / proposed / curated / retired), restrict to that status; otherwise returns every pattern.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "status": { "type": "string" }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "pattern_inspect",
                "description":
                    "Read one pattern row plus its full audit trail (pattern_events) ordered oldest first.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "pattern_promote",
                "description":
                    "Walk a pattern through the lifecycle: Candidate -> Proposed (first human confirm) or Proposed -> Curated (second confirm, requires hit_count >= 5). Curated and Retired patterns cannot be promoted. Returns the updated pattern.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":         { "type": "string" },
                        "decided_by": { "type": "string" },
                        "note":       { "type": "string" }
                    },
                    "required": ["id", "decided_by"],
                    "additionalProperties": false
                }
            },
            {
                "name": "pattern_retire",
                "description":
                    "Move a pattern to Retired with a mandatory free-form reason. Retired patterns no longer participate in matching but stay in the journal so frozen-corpus replays of past scans reproduce the same verdicts. Refuses to retire an already-retired pattern.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":         { "type": "string" },
                        "decided_by": { "type": "string" },
                        "reason":     { "type": "string" }
                    },
                    "required": ["id", "decided_by", "reason"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

fn tools_call(ctx: &Context<'_>, params: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((JSONRPC_INVALID_PARAMS, "missing 'name'".to_string()))?;
    let args = params.get("arguments").cloned().unwrap_or(Value::Null);
    let journal = ctx.journal;
    let payload = match name {
        "scan" => tool_scan(ctx, &args),
        "corpus_stats" => tool_corpus_stats(journal),
        "pattern_list" => tool_pattern_list(journal, &args),
        "pattern_inspect" => tool_pattern_inspect(journal, &args),
        "pattern_promote" => tool_pattern_promote(journal, &args),
        "pattern_retire" => tool_pattern_retire(journal, &args),
        other => {
            return Err((
                JSONRPC_METHOD_NOT_FOUND,
                format!("unknown tool {other:?}"),
            ));
        }
    };
    // MCP returns tool errors inside the result envelope with
    // `isError: true`, NOT as a JSON-RPC error -- JSON-RPC
    // errors are reserved for transport-level failures.
    match payload {
        Ok(p) => Ok(json!({
            "content": [{ "type": "text", "text": p.to_string() }],
            "structuredContent": p,
            "isError": false,
        })),
        Err(msg) => Ok(json!({
            "content": [{ "type": "text", "text": msg }],
            "isError": true,
        })),
    }
}

// ---- tool handlers ----

fn tool_scan(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let subs_value = args
        .get("submissions")
        .ok_or_else(|| "missing required arg \"submissions\" (must be an array)".to_string())?;
    let subs_array = subs_value
        .as_array()
        .ok_or_else(|| "\"submissions\" must be an array".to_string())?;

    // Decode every submission up front; carry an owned Vec<u8>
    // per file because the Submission borrow needs a stable
    // slice and scan_submissions runs over the whole batch.
    let mut decoded: Vec<(String, Vec<u8>)> = Vec::with_capacity(subs_array.len());
    for (i, item) in subs_array.iter().enumerate() {
        let label = item
            .get("label")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("submission[{i}] missing string \"label\""))?;
        let b64 = item
            .get("bytes_base64")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                format!("submission[{i}] ({label:?}) missing string \"bytes_base64\"")
            })?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| {
                format!(
                    "submission[{i}] ({label:?}) bytes_base64 not valid standard base64: {e}"
                )
            })?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err(format!(
                "submission[{i}] ({label:?}) is {bytes_len} bytes; max per-file is {max} (license text never approaches this)",
                bytes_len = bytes.len(),
                max = MAX_FILE_BYTES,
            ));
        }
        decoded.push((label.to_string(), bytes));
    }

    // Materialize the custom store fresh: curation edits (a
    // promote, a retire) become visible on the next scan
    // without a server restart. Slice 5+ may cache this and
    // invalidate on writes for cost; for now correctness over
    // cleverness.
    let custom = ctx
        .journal
        .materialize_store()
        .map_err(|e| format!("materialize custom store: {e}"))?;

    let submissions: Vec<Submission<'_>> = decoded
        .iter()
        .map(|(label, bytes)| Submission { label, bytes })
        .collect();

    let report: ScanReport =
        scan_submissions(&submissions, &ctx.builtin_store, &custom);

    serde_json::to_value(&report)
        .map_err(|e| format!("serialize scan report: {e}"))
}

fn tool_corpus_stats(journal: &Journal) -> Result<Value, String> {
    let mut total = 0i64;
    let mut by_status = serde_json::Map::new();
    for status in [
        PatternStatus::Candidate,
        PatternStatus::Proposed,
        PatternStatus::Curated,
        PatternStatus::Retired,
    ] {
        let n: i64 = journal
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM patterns WHERE status = ?1",
                rusqlite::params![status.as_str()],
                |row| row.get(0),
            )
            .map_err(|e| format!("sqlite: {e}"))?;
        by_status.insert(status.as_str().to_string(), json!(n));
        total += n;
    }
    by_status.insert("total".to_string(), json!(total));
    Ok(Value::Object(by_status))
}

fn tool_pattern_list(journal: &Journal, args: &Value) -> Result<Value, String> {
    let status_str = opt_arg_string(args, "status");
    let patterns: Vec<Pattern> = if let Some(s) = status_str.as_deref() {
        let status = PatternStatus::from_str(s).ok_or_else(|| {
            format!(
                "unknown status {s:?}; expected one of: candidate, proposed, curated, retired"
            )
        })?;
        journal
            .list_patterns_by_status(status)
            .map_err(|e| format!("sqlite: {e}"))?
    } else {
        journal
            .list_all_patterns()
            .map_err(|e| format!("sqlite: {e}"))?
    };
    Ok(json!({
        "count": patterns.len(),
        "patterns": patterns.iter().map(pattern_json).collect::<Vec<_>>(),
    }))
}

fn tool_pattern_inspect(journal: &Journal, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let id = PatternId::from(id_str.as_str());
    let pattern = journal
        .get_pattern(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("pattern {id_str:?} not found"))?;
    let events = journal
        .list_pattern_events(&id)
        .map_err(|e| format!("sqlite: {e}"))?;
    Ok(json!({
        "pattern": pattern_json(&pattern),
        "events": events.iter().map(pattern_event_json).collect::<Vec<_>>(),
    }))
}

fn tool_pattern_promote(journal: &Journal, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let decided_by = arg_string(args, "decided_by")?;
    let note = opt_arg_string(args, "note");
    let id = PatternId::from(id_str.as_str());

    // Enforce the hit_count gate for Proposed -> Curated. The
    // journal accepts the promotion regardless; the policy lives
    // here so it's visible at the MCP boundary and easy to
    // override later (e.g. a `force: true` arg for operator-
    // initiated bulk curation).
    let current = journal
        .get_pattern(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("pattern {id_str:?} not found"))?;
    if current.status == PatternStatus::Proposed
        && current.hit_count < PROPOSED_TO_CURATED_MIN_HITS
    {
        return Err(format!(
            "refusing to promote {id_str:?} from Proposed to Curated: hit_count is \
             {hits}, need at least {min}. Wait until the pattern has fired against \
             real scans, or retire and re-propose if the snippet was wrong.",
            hits = current.hit_count,
            min = PROPOSED_TO_CURATED_MIN_HITS,
        ));
    }

    let updated = journal
        .promote_pattern(&id, &decided_by, note.as_deref())
        .map_err(|e| format!("{e}"))?;
    Ok(json!({
        "pattern": pattern_json(&updated),
    }))
}

fn tool_pattern_retire(journal: &Journal, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let decided_by = arg_string(args, "decided_by")?;
    let reason = arg_string(args, "reason")?;
    let id = PatternId::from(id_str.as_str());
    let updated = journal
        .retire_pattern(&id, &decided_by, &reason)
        .map_err(|e| format!("{e}"))?;
    Ok(json!({
        "pattern": pattern_json(&updated),
    }))
}

// ---- helpers ----

fn arg_string(args: &Value, key: &str) -> Result<String, String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("missing required arg {key:?} (must be a string)"))
}

fn opt_arg_string(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn pattern_json(p: &Pattern) -> Value {
    json!({
        "id":            p.id.to_string(),
        "snippet_text":  p.snippet_text,
        "spdx":          p.spdx,
        "status":        p.status.as_str(),
        "created_by":    p.created_by,
        "created_at":    p.created_at,
        "decided_by":    p.decided_by,
        "decided_at":    p.decided_at,
        "hit_count":     p.hit_count,
        "retired_at":    p.retired_at,
        "retire_reason": p.retire_reason,
    })
}

fn pattern_event_json(e: &PatternEvent) -> Value {
    json!({
        "id":          e.id.to_string(),
        "pattern_id":  e.pattern_id.to_string(),
        "event":       e.event,
        "from_status": e.from_status.map(|s| s.as_str()),
        "to_status":   e.to_status.as_str(),
        "decided_by":  e.decided_by,
        "decided_at":  e.decided_at,
        "note":        e.note,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows::NewPattern;

    fn fresh() -> Journal {
        Journal::open_in_memory().unwrap()
    }

    fn ctx(j: &Journal) -> Context<'_> {
        Context::new(j)
    }

    fn insert(j: &Journal, snippet: &str, spdx: &str) -> PatternId {
        j.insert_pattern(&NewPattern {
            snippet_text: snippet.to_string(),
            spdx: spdx.to_string(),
            created_by: "test-agent".to_string(),
        })
        .unwrap()
    }

    /// Parse a response string and assert the JSON-RPC envelope
    /// is success-shaped, returning the inner `result` value.
    fn parse_success(s: &str) -> Value {
        let v: Value = serde_json::from_str(s).expect("response must be valid JSON");
        assert_eq!(v["jsonrpc"], "2.0");
        assert!(v.get("error").is_none(), "expected success, got {s}");
        v["result"].clone()
    }

    /// Parse and assert error-shaped, returning (code, message).
    fn parse_error(s: &str) -> (i64, String) {
        let v: Value = serde_json::from_str(s).expect("response must be valid JSON");
        assert_eq!(v["jsonrpc"], "2.0");
        let err = v["error"].as_object().expect("expected error object");
        let code = err["code"].as_i64().expect("error.code is i64");
        let msg = err["message"].as_str().expect("error.message is string").to_string();
        (code, msg)
    }

    /// Parse a tools/call result and assert it's a tool-success
    /// (isError = false), returning the structuredContent.
    fn parse_tool_success(result: &Value) -> Value {
        assert_eq!(
            result["isError"], false,
            "expected tool success, got: {result}"
        );
        result["structuredContent"].clone()
    }

    /// Parse a tools/call result and assert it's a tool-error
    /// (isError = true), returning the text content.
    fn parse_tool_error(result: &Value) -> String {
        assert_eq!(
            result["isError"], true,
            "expected tool error, got: {result}"
        );
        result["content"][0]["text"]
            .as_str()
            .expect("error content must carry text")
            .to_string()
    }

    fn call_tool(ctx: &Context<'_>, name: &str, args: Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        });
        let resp = handle_line(ctx, &req.to_string()).expect("tools/call must produce a response");
        parse_success(&resp)
    }

    // ---- wire protocol ----

    #[test]
    fn malformed_json_returns_parse_error() {
        let j = fresh();
        let resp = handle_line(&ctx(&j), "this is not json").expect("response expected");
        let (code, _) = parse_error(&resp);
        assert_eq!(code, JSONRPC_PARSE_ERROR);
    }

    #[test]
    fn notification_with_no_id_returns_no_response() {
        let j = fresh();
        let req = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        assert!(handle_line(&ctx(&j), &req.to_string()).is_none());
    }

    #[test]
    fn ping_returns_empty_object() {
        let j = fresh();
        let req = json!({"jsonrpc": "2.0", "id": 7, "method": "ping"});
        let resp = handle_line(&ctx(&j), &req.to_string()).unwrap();
        let result = parse_success(&resp);
        assert_eq!(result, json!({}));
    }

    #[test]
    fn missing_method_returns_invalid_request() {
        let j = fresh();
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": ""});
        let resp = handle_line(&ctx(&j), &req.to_string()).unwrap();
        let (code, _) = parse_error(&resp);
        assert_eq!(code, JSONRPC_INVALID_REQUEST);
    }

    #[test]
    fn unknown_method_returns_method_not_found() {
        let j = fresh();
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "no/such"});
        let resp = handle_line(&ctx(&j), &req.to_string()).unwrap();
        let (code, _) = parse_error(&resp);
        assert_eq!(code, JSONRPC_METHOD_NOT_FOUND);
    }

    #[test]
    fn initialize_returns_protocol_version_and_server_info() {
        let j = fresh();
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"});
        let resp = handle_line(&ctx(&j), &req.to_string()).unwrap();
        let result = parse_success(&resp);
        assert_eq!(result["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(result["serverInfo"]["name"], SERVER_NAME);
        assert_eq!(result["serverInfo"]["version"], SERVER_VERSION);
        assert!(result["capabilities"]["tools"].is_object());
    }

    #[test]
    fn tools_list_includes_all_five_curation_tools() {
        let j = fresh();
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
        let resp = handle_line(&ctx(&j), &req.to_string()).unwrap();
        let result = parse_success(&resp);
        let tools = result["tools"].as_array().expect("tools array");
        let names: Vec<String> = tools
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        for expected in [
            "corpus_stats",
            "pattern_list",
            "pattern_inspect",
            "pattern_promote",
            "pattern_retire",
        ] {
            assert!(
                names.contains(&expected.to_string()),
                "tools/list missing {expected}; got {names:?}"
            );
        }
    }

    #[test]
    fn unknown_tool_returns_method_not_found() {
        let j = fresh();
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "no_such_tool", "arguments": {} }
        });
        let resp = handle_line(&ctx(&j), &req.to_string()).unwrap();
        let (code, _) = parse_error(&resp);
        assert_eq!(code, JSONRPC_METHOD_NOT_FOUND);
    }

    // ---- scan ----

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    const MIT_TAGGED_FILE: &[u8] =
        b"// SPDX-License-Identifier: MIT\nint main(void) { return 0; }\n";

    #[test]
    fn scan_with_no_submissions_returns_empty_report() {
        let j = fresh();
        let result = call_tool(&ctx(&j), "scan", json!({"submissions": []}));
        let report = parse_tool_success(&result);
        assert_eq!(report["per_file"].as_array().unwrap().len(), 0);
        assert_eq!(report["unknowns"].as_array().unwrap().len(), 0);
        assert_eq!(report["stats"]["submitted"], 0);
    }

    #[test]
    fn scan_classifies_spdx_tagged_file_via_tier_one() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/foo.c", "bytes_base64": b64(MIT_TAGGED_FILE)}
            ]}),
        );
        let report = parse_tool_success(&result);
        let pf = &report["per_file"][0];
        assert_eq!(pf["label"], "src/foo.c");
        assert_eq!(pf["source"], "spdx_tag");
        assert_eq!(pf["spdx"][0], "MIT");
        assert_eq!(report["stats"]["spdx_tag"], 1);
        assert_eq!(report["unknowns"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn scan_emits_unknown_for_random_bytes_with_no_match() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/main.c",
                 "bytes_base64": b64(b"int main(void){ return 7; }\n")}
            ]}),
        );
        let report = parse_tool_success(&result);
        let pf = &report["per_file"][0];
        assert_eq!(pf["source"], "no_match");
        let unknowns = report["unknowns"].as_array().unwrap();
        assert_eq!(unknowns.len(), 1);
        assert_eq!(unknowns[0]["label"], "src/main.c");
        let id = unknowns[0]["id"].as_str().unwrap();
        assert_eq!(id.len(), 26, "ULID is 26 chars");
        assert_eq!(report["stats"]["unknowns"], 1);
    }

    #[test]
    fn scan_tier_three_matches_after_pattern_inserted_and_promoted() {
        // Insert a custom header pattern, promote it to
        // Proposed (so materialize_store includes it), then
        // scan the same bytes and confirm the verdict is
        // askalono_custom (not no_match).
        let j = fresh();
        let header = "Permission is hereby granted, free of charge, to anyone obtaining this file \
                      to use, modify and redistribute the software under the terms of the GPL-3.0 license. \
                      The software is provided as-is with no warranty of any kind, express or implied.";
        let id = insert(&j, header, "GPL-3.0");
        j.promote_pattern(&id, "alice", None).unwrap();

        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/foo.c", "bytes_base64": b64(header.as_bytes())}
            ]}),
        );
        let report = parse_tool_success(&result);
        let pf = &report["per_file"][0];
        assert_eq!(pf["source"], "askalono_custom");
        assert_eq!(pf["spdx"][0], "GPL-3.0");
        assert_eq!(report["stats"]["askalono_custom"], 1);
    }

    #[test]
    fn scan_rejects_invalid_base64_per_submission() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/foo.c", "bytes_base64": "this is not base64!"}
            ]}),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("base64"), "msg = {msg}");
    }

    #[test]
    fn scan_rejects_oversized_submission() {
        let j = fresh();
        // 1 MiB + 1 byte; bytes content doesn't matter.
        let big = vec![b'a'; MAX_FILE_BYTES + 1];
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "big.txt", "bytes_base64": b64(&big)}
            ]}),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("max"), "msg = {msg}");
    }

    #[test]
    fn scan_missing_submissions_arg_returns_tool_error() {
        let j = fresh();
        let result = call_tool(&ctx(&j), "scan", json!({}));
        let msg = parse_tool_error(&result);
        assert!(msg.contains("submissions"), "msg = {msg}");
    }

    #[test]
    fn scan_submission_missing_label_returns_tool_error() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"bytes_base64": b64(b"hello")}
            ]}),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("label"), "msg = {msg}");
    }

    // ---- corpus_stats ----

    #[test]
    fn corpus_stats_on_empty_journal_returns_zeros() {
        let j = fresh();
        let result = call_tool(&ctx(&j), "corpus_stats", json!({}));
        let stats = parse_tool_success(&result);
        assert_eq!(stats["candidate"], 0);
        assert_eq!(stats["proposed"], 0);
        assert_eq!(stats["curated"], 0);
        assert_eq!(stats["retired"], 0);
        assert_eq!(stats["total"], 0);
    }

    #[test]
    fn corpus_stats_counts_each_status_independently() {
        let j = fresh();
        let _cand = insert(&j, "candidate snippet", "MIT");
        let prop = insert(&j, "proposed snippet text content here", "MIT");
        j.promote_pattern(&prop, "alice", None).unwrap();
        let ret = insert(&j, "retired snippet", "MIT");
        j.retire_pattern(&ret, "alice", "false positive").unwrap();

        let result = call_tool(&ctx(&j), "corpus_stats", json!({}));
        let stats = parse_tool_success(&result);
        assert_eq!(stats["candidate"], 1);
        assert_eq!(stats["proposed"], 1);
        assert_eq!(stats["curated"], 0);
        assert_eq!(stats["retired"], 1);
        assert_eq!(stats["total"], 3);
    }

    // ---- pattern_list ----

    #[test]
    fn pattern_list_without_filter_returns_every_row() {
        let j = fresh();
        let _a = insert(&j, "a snippet", "MIT");
        let _b = insert(&j, "b snippet", "Apache-2.0");
        let result = call_tool(&ctx(&j), "pattern_list", json!({}));
        let body = parse_tool_success(&result);
        assert_eq!(body["count"], 2);
        assert_eq!(body["patterns"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn pattern_list_with_status_filter_returns_only_matching() {
        let j = fresh();
        let _cand = insert(&j, "cand snippet", "MIT");
        let prop = insert(&j, "prop snippet", "MIT");
        j.promote_pattern(&prop, "alice", None).unwrap();
        let result = call_tool(&ctx(&j), "pattern_list", json!({"status": "candidate"}));
        let body = parse_tool_success(&result);
        assert_eq!(body["count"], 1);
        assert_eq!(body["patterns"][0]["status"], "candidate");
    }

    #[test]
    fn pattern_list_with_unknown_status_returns_tool_error() {
        let j = fresh();
        let result = call_tool(&ctx(&j), "pattern_list", json!({"status": "nope"}));
        let msg = parse_tool_error(&result);
        assert!(msg.contains("unknown status"), "msg = {msg}");
    }

    // ---- pattern_inspect ----

    #[test]
    fn pattern_inspect_returns_pattern_and_events() {
        let j = fresh();
        let id = insert(&j, "inspect target", "MIT");
        j.promote_pattern(&id, "alice", Some("ok")).unwrap();
        let result = call_tool(
            &ctx(&j),
            "pattern_inspect",
            json!({"id": id.to_string()}),
        );
        let body = parse_tool_success(&result);
        assert_eq!(body["pattern"]["id"], id.to_string());
        assert_eq!(body["pattern"]["status"], "proposed");
        let events = body["events"].as_array().expect("events array");
        assert_eq!(events.len(), 2, "created + promoted");
        assert_eq!(events[0]["event"], "created");
        assert_eq!(events[1]["event"], "promoted");
        assert_eq!(events[1]["from_status"], "candidate");
        assert_eq!(events[1]["to_status"], "proposed");
    }

    #[test]
    fn pattern_inspect_unknown_id_returns_tool_error() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "pattern_inspect",
            json!({"id": "01NOPE00000000000000000000"}),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("not found"), "msg = {msg}");
    }

    #[test]
    fn pattern_inspect_missing_id_arg_returns_tool_error() {
        let j = fresh();
        let result = call_tool(&ctx(&j), "pattern_inspect", json!({}));
        let msg = parse_tool_error(&result);
        assert!(msg.contains("missing required arg"), "msg = {msg}");
    }

    // ---- pattern_promote ----

    #[test]
    fn pattern_promote_candidate_to_proposed_succeeds() {
        let j = fresh();
        let id = insert(&j, "to promote", "MIT");
        let result = call_tool(
            &ctx(&j),
            "pattern_promote",
            json!({"id": id.to_string(), "decided_by": "alice", "note": "ok"}),
        );
        let body = parse_tool_success(&result);
        assert_eq!(body["pattern"]["status"], "proposed");
        assert_eq!(body["pattern"]["decided_by"], "alice");
    }

    #[test]
    fn pattern_promote_proposed_to_curated_requires_hit_count_threshold() {
        let j = fresh();
        let id = insert(&j, "to promote", "MIT");
        j.promote_pattern(&id, "alice", None).unwrap();
        // hit_count is 0 -- below threshold; refuse.
        let result = call_tool(
            &ctx(&j),
            "pattern_promote",
            json!({"id": id.to_string(), "decided_by": "bob"}),
        );
        let msg = parse_tool_error(&result);
        assert!(
            msg.contains("hit_count"),
            "expected error to mention hit_count; got {msg}"
        );
        assert!(
            msg.contains(&PROPOSED_TO_CURATED_MIN_HITS.to_string()),
            "expected error to name the threshold; got {msg}"
        );
        // Status unchanged.
        assert_eq!(
            j.get_pattern(&id).unwrap().unwrap().status,
            PatternStatus::Proposed
        );
    }

    #[test]
    fn pattern_promote_proposed_to_curated_succeeds_once_threshold_met() {
        let j = fresh();
        let id = insert(&j, "to promote", "MIT");
        j.promote_pattern(&id, "alice", None).unwrap();
        for _ in 0..PROPOSED_TO_CURATED_MIN_HITS {
            j.increment_pattern_hit_count(&id).unwrap();
        }
        let result = call_tool(
            &ctx(&j),
            "pattern_promote",
            json!({"id": id.to_string(), "decided_by": "bob"}),
        );
        let body = parse_tool_success(&result);
        assert_eq!(body["pattern"]["status"], "curated");
    }

    #[test]
    fn pattern_promote_unknown_id_returns_tool_error() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "pattern_promote",
            json!({"id": "01NOPE00000000000000000000", "decided_by": "alice"}),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("not found"), "msg = {msg}");
    }

    #[test]
    fn pattern_promote_missing_decided_by_returns_tool_error() {
        let j = fresh();
        let id = insert(&j, "to promote", "MIT");
        let result = call_tool(
            &ctx(&j),
            "pattern_promote",
            json!({"id": id.to_string()}),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("decided_by"), "msg = {msg}");
    }

    // ---- pattern_retire ----

    #[test]
    fn pattern_retire_marks_retired_and_records_reason() {
        let j = fresh();
        let id = insert(&j, "to retire", "MIT");
        let result = call_tool(
            &ctx(&j),
            "pattern_retire",
            json!({"id": id.to_string(), "decided_by": "alice", "reason": "false positive"}),
        );
        let body = parse_tool_success(&result);
        assert_eq!(body["pattern"]["status"], "retired");
        assert_eq!(body["pattern"]["retire_reason"], "false positive");
    }

    #[test]
    fn pattern_retire_empty_reason_returns_tool_error() {
        let j = fresh();
        let id = insert(&j, "to retire", "MIT");
        let result = call_tool(
            &ctx(&j),
            "pattern_retire",
            json!({"id": id.to_string(), "decided_by": "alice", "reason": "   "}),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("reason"), "msg = {msg}");
    }

    #[test]
    fn pattern_retire_already_retired_returns_tool_error() {
        let j = fresh();
        let id = insert(&j, "to retire", "MIT");
        call_tool(
            &ctx(&j),
            "pattern_retire",
            json!({"id": id.to_string(), "decided_by": "alice", "reason": "first"}),
        );
        let result = call_tool(
            &ctx(&j),
            "pattern_retire",
            json!({"id": id.to_string(), "decided_by": "alice", "reason": "second"}),
        );
        let msg = parse_tool_error(&result);
        assert!(
            msg.contains("retired") || msg.contains("transition"),
            "msg = {msg}"
        );
    }
}
