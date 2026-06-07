//! JSON-RPC 2.0 line-delimited stdio transport per the MCP stdio
//! transport (`2025-03-26`). Owns the envelope and the read loop;
//! method dispatch and tool semantics stay with the consumer's
//! handler. Extracted from designer/src/mcp.rs (canonical copy;
//! license-mcp and upstream-resolver carried verbatim siblings).
//!
//! The [`client`] module is the other end of the wire: a
//! synchronous request/response client plus a spawned-child wrapper
//! ([`SpawnedClient`]) for daemons that drive a workspace MCP
//! server (first consumer: upstream-watcher -> designer-mcp).

#![forbid(unsafe_code)]

use std::io::{BufRead, Write};

use serde_json::{Value, json};

pub mod client;
pub use client::{Client, ClientError, SpawnedClient};

pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;

/// One parsed request: method name + params + id. `id` is `None`
/// for notifications, which get no response (the handler returns
/// `None` for them).
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub params: Value,
    pub id: Option<Value>,
}

pub fn success_response(id: &Value, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
    .to_string()
}

pub fn error_response(id: Option<&Value>, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(&Value::Null),
        "error": { "code": code, "message": message },
    })
    .to_string()
}

/// Read lines from `input`, parse each as a [`Request`], hand it to
/// `handle`, write the returned response line (if any) to `output`.
/// Malformed JSON becomes a [`PARSE_ERROR`] envelope with null id;
/// the loop does not exit on bad input. Blank lines are skipped.
/// Returns `Ok(())` at EOF.
pub fn serve<R: BufRead, W: Write>(
    mut input: R,
    mut output: W,
    mut handle: impl FnMut(Request) -> Option<String>,
) -> std::io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(trimmed) {
            Ok(v) => handle(Request {
                method: v
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                params: v.get("params").cloned().unwrap_or(Value::Null),
                id: v.get("id").cloned(),
            }),
            Err(e) => Some(error_response(
                None,
                PARSE_ERROR,
                &format!("parse error: {e}"),
            )),
        };
        if let Some(resp) = resp {
            output.write_all(resp.as_bytes())?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}

pub fn serve_stdio(handle: impl FnMut(Request) -> Option<String>) -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    serve(stdin.lock(), stdout.lock(), handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(input: &str, handle: impl FnMut(Request) -> Option<String>) -> String {
        let mut out = Vec::new();
        serve(input.as_bytes(), &mut out, handle).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn echo_id(req: Request) -> Option<String> {
        let id = req.id?;
        Some(success_response(&id, json!({ "echo": req.method })))
    }

    #[test]
    fn error_code_constants() {
        assert_eq!(PARSE_ERROR, -32700);
        assert_eq!(INVALID_REQUEST, -32600);
        assert_eq!(METHOD_NOT_FOUND, -32601);
        assert_eq!(INVALID_PARAMS, -32602);
    }

    #[test]
    fn round_trip() {
        let out = run(
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\",\"params\":{\"k\":1}}\n",
            echo_id,
        );
        let v: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], 7);
        assert_eq!(v["result"]["echo"], "ping");
        assert_eq!(out.matches('\n').count(), 1);
    }

    #[test]
    fn request_fields_parsed() {
        let mut seen = Vec::new();
        run(
            "{\"id\":\"abc\",\"method\":\"tools/call\",\"params\":[1,2]}\n{}\n",
            |req| {
                seen.push(req);
                None
            },
        );
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].method, "tools/call");
        assert_eq!(seen[0].params, json!([1, 2]));
        assert_eq!(seen[0].id, Some(json!("abc")));
        assert_eq!(seen[1].method, "");
        assert_eq!(seen[1].params, Value::Null);
        assert_eq!(seen[1].id, None);
    }

    #[test]
    fn notification_gets_no_response() {
        let mut calls = 0;
        let out = run(
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            |req| {
                calls += 1;
                assert!(req.id.is_none());
                echo_id(req)
            },
        );
        assert_eq!(calls, 1);
        assert!(out.is_empty());
    }

    #[test]
    fn parse_error_yields_32700_with_null_id() {
        let out = run("this is not json\n", |_| panic!("handler must not run"));
        let v: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(v["id"], Value::Null);
        assert_eq!(v["error"]["code"], PARSE_ERROR);
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .starts_with("parse error:")
        );
    }

    #[test]
    fn handler_none_writes_nothing() {
        let out = run("{\"id\":1,\"method\":\"ping\"}\n", |_| None);
        assert!(out.is_empty());
    }

    #[test]
    fn eof_terminates_ok() {
        let out = run("", |_| panic!("handler must not run"));
        assert!(out.is_empty());
    }

    #[test]
    fn blank_lines_skipped() {
        let out = run("\n   \n\t\n", |_| panic!("handler must not run"));
        assert!(out.is_empty());
    }

    #[test]
    fn loop_continues_after_parse_error() {
        let input = "}}garbage\n\x01\x02\x03\n{\"id\":2,\"method\":\"ping\"}\n";
        let out = run(input, echo_id);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3);
        for bad in &lines[..2] {
            let v: Value = serde_json::from_str(bad).unwrap();
            assert_eq!(v["error"]["code"], PARSE_ERROR);
            assert_eq!(v["id"], Value::Null);
        }
        let v: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(v["id"], 2);
        assert_eq!(v["result"]["echo"], "ping");
    }

    #[test]
    fn error_response_with_id() {
        let v: Value =
            serde_json::from_str(&error_response(Some(&json!(9)), INVALID_PARAMS, "bad")).unwrap();
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], 9);
        assert_eq!(v["error"]["code"], INVALID_PARAMS);
        assert_eq!(v["error"]["message"], "bad");
        assert!(v.get("result").is_none());
    }

    #[test]
    fn success_response_shape() {
        let v: Value =
            serde_json::from_str(&success_response(&json!("x"), json!({ "ok": true }))).unwrap();
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], "x");
        assert_eq!(v["result"]["ok"], true);
        assert!(v.get("error").is_none());
    }

    struct FailingReader;
    impl std::io::Read for FailingReader {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("read boom"))
        }
    }
    impl BufRead for FailingReader {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            Err(std::io::Error::other("read boom"))
        }
        fn consume(&mut self, _: usize) {}
    }

    #[test]
    fn read_error_propagates() {
        let mut out = Vec::new();
        let err = serve(FailingReader, &mut out, |_| None).unwrap_err();
        assert_eq!(err.to_string(), "read boom");
    }

    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("write boom"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("write boom"))
        }
    }

    #[test]
    fn write_error_propagates() {
        let input = "{\"id\":1,\"method\":\"ping\"}\n";
        let err = serve(input.as_bytes(), FailingWriter, echo_id).unwrap_err();
        assert_eq!(err.to_string(), "write boom");
    }

    #[test]
    fn non_object_json_is_a_notification_shaped_request() {
        let mut seen = Vec::new();
        let out = run("42\n", |req| {
            seen.push(req);
            None
        });
        assert!(out.is_empty());
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].method, "");
        assert_eq!(seen[0].id, None);
    }
}
