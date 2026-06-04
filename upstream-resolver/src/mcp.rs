//! MCP server: JSON-RPC 2.0 over stdio, line-delimited per the MCP
//! stdio transport (`2025-03-26`). The tool surface lives in
//! [`crate::core::Engine`]; this is the wire framing.
//!
//! [`handle_line`] is pure (Engine + one line -> response line) so
//! tests drive it directly; [`serve_stdio`] is the thin stdin/stdout
//! loop.

use std::io::{BufRead, BufReader, Write};

use serde_json::{Value, json};

use crate::core::Engine;
use crate::error::Error;

pub const PROTOCOL_VERSION: &str = "2025-03-26";
pub const SERVER_NAME: &str = "upstream-resolver-mcp";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;

/// Read JSON-RPC messages from stdin, write responses to stdout, until
/// stdin closes. Notifications generate no response.
pub fn serve_stdio(engine: &Engine<'_>) -> Result<(), Error> {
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
        if let Some(resp) = handle_line(engine, trimmed) {
            out.write_all(resp.as_bytes())?;
            out.write_all(b"\n")?;
            out.flush()?;
        }
    }
}

/// Parse one JSON-RPC line, dispatch, return the response line (or
/// `None` for notifications).
pub fn handle_line(engine: &Engine<'_>, line: &str) -> Option<String> {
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

    // Notifications carry no `id`; accept silently.
    id.as_ref()?;
    let id = id.unwrap();

    let outcome = match method {
        "initialize" => Ok(initialize_result()),
        "tools/list" => Ok(tools_list_result()),
        "tools/call" => tools_call(engine, &params),
        "ping" => Ok(json!({})),
        "" => Err((JSONRPC_INVALID_REQUEST, "missing method".to_string())),
        other => Err((
            JSONRPC_METHOD_NOT_FOUND,
            format!("method not found: {other:?}"),
        )),
    };

    Some(match outcome {
        Ok(result) => success_response(id, result),
        Err((code, message)) => error_response(id, code, &message),
    })
}

fn tools_call(engine: &Engine<'_>, params: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((JSONRPC_INVALID_PARAMS, "missing 'name'".to_string()))?;
    let args = params.get("arguments").cloned().unwrap_or(Value::Null);
    Ok(match engine.dispatch(name, &args) {
        Ok(v) => json!({
            "content": [
                { "type": "text", "text": serde_json::to_string_pretty(&v).unwrap_or_default() }
            ],
            "isError": false
        }),
        Err(e) => json!({
            "content": [ { "type": "text", "text": e.message() } ],
            "isError": true
        }),
    })
}

fn success_response(id: Value, result: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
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
                "name": "suggest_urls",
                "description": "Expand mirror-convention templates into candidate upstream tarball URLs for a package. You pick the ecosystem + version (that is the inference); this returns the deterministic URL shapes plus how each mirror ships integrity material (verify=gpg|sha256|auto|none). Omit 'ecosystem' to get a menu across all ecosystems. 'repo' (owner/name) is only used for github-release.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "version": { "type": "string" },
                        "ecosystem": {
                            "type": "string",
                            "enum": ["gnu", "apache", "kernel.org", "freedesktop", "gnome", "kde", "pypi", "github-release"]
                        },
                        "repo": { "type": "string", "description": "owner/name; required for github-release" }
                    },
                    "required": ["name", "version"],
                    "additionalProperties": false
                }
            },
            {
                "name": "probe_url",
                "description": "HEAD a candidate URL to confirm it exists, and discover the integrity material beside it: a '.sha256' sidecar, a parent 'SHA256SUMS' listing (extracting this file's hash), and a detached '.sig'/'.asc'. Never downloads the tarball body. Use before attaching to weed out 404s and to find the sha256/sig to pass to seed_attach_upstream.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "url": { "type": "string" } },
                    "required": ["url"],
                    "additionalProperties": false
                }
            },
            {
                "name": "sig_inspect",
                "description": "Read the issuer key id (and fingerprint, when present) from a detached OpenPGP signature. Provide exactly one of 'sig_url' (fetched) or 'sig_armored' (the ASCII-armored block inline). Deterministic replacement for 'gpg --list-packets'; feed the issuer into key_lookup.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sig_url": { "type": "string" },
                        "sig_armored": { "type": "string" }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "key_lookup",
                "description": "Resolve an OpenPGP fingerprint (or 16-hex key id) to an armored public key: local cache first, then keys.openpgp.org (minimized by policy), then keyserver.ubuntu.com. With persist=true, writes the key into data/upstream-keys-cache/<FPR>.asc and appends data/upstream-keys-bootstrap.list. Pass the armored block to seed_attach_upstream's 'pubkey'. Still sanity-check the fingerprint against an independent source before trusting it.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "fingerprint": { "type": "string" },
                        "package": { "type": "string", "description": "annotates the bootstrap list line" },
                        "maintainer": { "type": "string", "description": "annotates the bootstrap list line" },
                        "persist": { "type": "boolean", "description": "cache the key + append the bootstrap list" }
                    },
                    "required": ["fingerprint"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::testutil::FakeFetcher;

    fn engine_with<'a>(f: &'a FakeFetcher, dir: &std::path::Path) -> Engine<'a> {
        Engine::new(f, dir.join("cache"), dir.join("boot.list"), Config::default())
    }

    fn call(engine: &Engine<'_>, line: &str) -> Value {
        serde_json::from_str(&handle_line(engine, line).unwrap()).unwrap()
    }

    #[test]
    fn initialize_reports_server_name() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        let r = call(&e, r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#);
        assert_eq!(r["result"]["serverInfo"]["name"], json!("upstream-resolver-mcp"));
        assert_eq!(r["result"]["protocolVersion"], json!(PROTOCOL_VERSION));
    }

    #[test]
    fn tools_list_advertises_the_four_tools() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        let r = call(&e, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
        let names: Vec<&str> = r["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, crate::core::TOOL_NAMES);
    }

    #[test]
    fn notification_without_id_yields_no_response() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        assert!(handle_line(&e, r#"{"jsonrpc":"2.0","method":"initialized"}"#).is_none());
    }

    #[test]
    fn malformed_json_is_a_parse_error() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        let r = call(&e, "not json");
        assert_eq!(r["error"]["code"], json!(JSONRPC_PARSE_ERROR));
    }

    #[test]
    fn unknown_method_is_method_not_found() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        let r = call(&e, r#"{"jsonrpc":"2.0","id":7,"method":"frobnicate"}"#);
        assert_eq!(r["error"]["code"], json!(JSONRPC_METHOD_NOT_FOUND));
    }

    #[test]
    fn tools_call_suggest_urls_returns_content() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        let r = call(
            &e,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"suggest_urls","arguments":{"name":"tar","version":"1.35","ecosystem":"gnu"}}}"#,
        );
        assert_eq!(r["result"]["isError"], json!(false));
        let text = r["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("ftp.gnu.org/gnu/tar/tar-1.35.tar.xz"));
    }

    #[test]
    fn tools_call_bad_args_sets_iserror() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        let r = call(
            &e,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"key_lookup","arguments":{"fingerprint":"xyz"}}}"#,
        );
        assert_eq!(r["result"]["isError"], json!(true));
    }

    #[test]
    fn tools_call_missing_name_is_invalid_params() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        let r = call(
            &e,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"arguments":{}}}"#,
        );
        assert_eq!(r["error"]["code"], json!(JSONRPC_INVALID_PARAMS));
    }
}
