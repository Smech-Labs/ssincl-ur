#![forbid(unsafe_code)]

use std::io::{BufRead, Read, Write};

use serde_json::{Value, json};

pub mod client;
pub use client::{Client, ClientError, SpawnedClient};

/// The MCP revision every server reports and the client requests.
pub const PROTOCOL_VERSION: &str = "2025-03-26";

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

pub(crate) const MAX_LINE: u64 = 16 << 20;

pub(crate) enum Line {
    Eof,
    TooLong,
    Data,
}

/// Read the next non-blank line into `buf`, trimmed. A line longer
/// than [`MAX_LINE`] is discarded up to its newline.
pub(crate) fn read_json_line<R: BufRead>(
    input: &mut R,
    buf: &mut Vec<u8>,
) -> std::io::Result<Line> {
    loop {
        buf.clear();
        let n = (&mut *input).take(MAX_LINE + 1).read_until(b'\n', buf)?;
        if n == 0 {
            return Ok(Line::Eof);
        }
        let terminated = buf.ends_with(b"\n");
        if !terminated && n as u64 > MAX_LINE {
            input.skip_until(b'\n')?;
            return Ok(Line::TooLong);
        }
        let end = buf.len() - buf.iter().rev().take_while(|b| b.is_ascii_whitespace()).count();
        buf.truncate(end);
        let start = buf.iter().take_while(|b| b.is_ascii_whitespace()).count();
        buf.drain(..start);
        // Only a newline-terminated blank line loops, so no flipped test above can spin at EOF.
        match (buf.is_empty(), terminated) {
            (false, _) => return Ok(Line::Data),
            (true, false) => return Ok(Line::Eof),
            (true, true) => {}
        }
    }
}

/// Read lines from `input`, parse each as a [`Request`], hand it to
/// `handle`, write the returned response line (if any) to `output`.
/// Malformed JSON, invalid UTF-8 and lines over 16 MiB become a
/// [`PARSE_ERROR`] envelope with null id; a non-object or a missing
/// or non-string method becomes [`INVALID_REQUEST`] without calling
/// `handle`. The loop does not exit on bad input. Blank lines are
/// skipped. Returns `Ok(())` at EOF.
pub fn serve<R: BufRead, W: Write>(
    mut input: R,
    mut output: W,
    mut handle: impl FnMut(Request) -> Option<String>,
) -> std::io::Result<()> {
    let mut line = Vec::new();
    loop {
        let parsed = match read_json_line(&mut input, &mut line)? {
            Line::Eof => return Ok(()),
            Line::TooLong => Err(format!("line exceeds {MAX_LINE} bytes")),
            Line::Data => serde_json::from_slice::<Value>(&line).map_err(|e| e.to_string()),
        };
        let resp = match parsed {
            Ok(v) if !v.is_object() => Some(error_response(None, INVALID_REQUEST, "invalid request")),
            Ok(mut v) => match v.get("method").and_then(Value::as_str).map(str::to_string) {
                Some(method) => handle(Request {
                    method,
                    params: v.get_mut("params").map(Value::take).unwrap_or(Value::Null),
                    id: v.get_mut("id").map(Value::take),
                }),
                None => Some(error_response(v.get("id"), INVALID_REQUEST, "missing method")),
            },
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

    pub(crate) struct EofGuard<R>(R, u32);

    impl<R> EofGuard<R> {
        pub(crate) fn new(inner: R) -> Self {
            Self(inner, 0)
        }
    }

    impl<R: BufRead> Read for EofGuard<R> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let n = self.fill_buf()?.read(out)?;
            self.consume(n);
            Ok(n)
        }
    }

    impl<R: BufRead> BufRead for EofGuard<R> {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            let avail = self.0.fill_buf()?;
            if avail.is_empty() {
                self.1 += 1;
                assert!(self.1 < 5, "reader polled past EOF");
            }
            Ok(avail)
        }
        fn consume(&mut self, n: usize) {
            self.0.consume(n);
        }
    }

    fn run_bytes(input: &[u8], handle: impl FnMut(Request) -> Option<String>) -> String {
        let mut out = Vec::new();
        serve(EofGuard::new(input), &mut out, handle).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn run(input: &str, handle: impl FnMut(Request) -> Option<String>) -> String {
        run_bytes(input.as_bytes(), handle)
    }

    fn echo_id(req: Request) -> Option<String> {
        let id = req.id?;
        Some(success_response(&id, json!({ "echo": req.method })))
    }

    #[test]
    fn eof_guard_reads_through_and_trips_on_a_reader_that_spins_at_eof() {
        let mut g = EofGuard::new(&b"abc"[..]);
        let mut buf = [0u8; 8];
        assert_eq!(g.read(&mut buf).unwrap(), 3);
        assert_eq!(&buf[..3], b"abc");
        let spun = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            while g.read(&mut buf).unwrap() == 0 {}
        }));
        assert!(spun.is_err(), "polling past EOF went unnoticed");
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
            "{\"id\":\"abc\",\"method\":\"tools/call\",\"params\":[1,2]}\n{\"method\":\"n\"}\n",
            |req| {
                seen.push(req);
                None
            },
        );
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].method, "tools/call");
        assert_eq!(seen[0].params, json!([1, 2]));
        assert_eq!(seen[0].id, Some(json!("abc")));
        assert_eq!(seen[1].method, "n");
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
        let out = run("\n   \n\t\n  ", |_| panic!("handler must not run"));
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
    fn invalid_utf8_line_is_a_parse_error_and_loop_continues() {
        let mut out = Vec::new();
        let input = b"\xff\xfe\n{\"id\":3,\"method\":\"ping\"}\n";
        serve(EofGuard::new(&input[..]), &mut out, echo_id).unwrap();
        let out = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        let v: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(v["id"], Value::Null);
        assert_eq!(v["error"]["code"], PARSE_ERROR);
        let v: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(v["id"], 3);
    }

    #[test]
    fn overlong_line_is_a_parse_error_and_skipped_to_newline() {
        let mut input = vec![b'a'; MAX_LINE as usize + 2];
        input.extend_from_slice(b"bbb\n{\"id\":4,\"method\":\"ping\"}\n");
        let mut out = Vec::new();
        serve(EofGuard::new(&input[..]), &mut out, echo_id).unwrap();
        let out = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        let v: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(v["error"]["code"], PARSE_ERROR);
        assert!(v["error"]["message"].as_str().unwrap().contains("exceeds"));
        let v: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(v["id"], 4);
    }

    #[test]
    fn line_of_exactly_max_len_is_read_whole() {
        let mut input = b"{\"id\":5,\"method\":\"".to_vec();
        let pad = MAX_LINE as usize - input.len() - 2;
        input.extend(std::iter::repeat_n(b'm', pad));
        input.extend_from_slice(b"\"}\n");
        let mut seen = 0;
        let mut out = Vec::new();
        serve(EofGuard::new(&input[..]), &mut out, |req| {
            seen = req.method.len();
            None
        })
        .unwrap();
        assert!(out.is_empty());
        assert_eq!(seen, pad);
    }

    #[test]
    fn final_line_of_exactly_max_len_without_newline_is_read_whole() {
        let mut input = b"{\"id\":6,\"method\":\"".to_vec();
        let pad = MAX_LINE as usize - input.len() - 2;
        input.extend(std::iter::repeat_n(b'm', pad));
        input.extend_from_slice(b"\"}");
        let mut seen = 0;
        let out = run_bytes(&input, |req| {
            seen = req.method.len();
            None
        });
        assert!(out.is_empty(), "{out}");
        assert_eq!(seen, pad);
    }

    #[test]
    fn overlong_final_line_without_newline_ends_at_eof() {
        let input = vec![b'a'; MAX_LINE as usize + 5];
        let mut out = Vec::new();
        serve(EofGuard::new(&input[..]), &mut out, |_| panic!("handler must not run")).unwrap();
        assert_eq!(String::from_utf8(out).unwrap().lines().count(), 1);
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
    fn invalid_envelopes_yield_invalid_request_without_calling_handler() {
        let cases = [
            ("[{\"id\":1,\"method\":\"ping\"}]", Value::Null, "invalid request"),
            ("42", Value::Null, "invalid request"),
            ("{}", Value::Null, "missing method"),
            ("{\"id\":1}", json!(1), "missing method"),
            ("{\"id\":1,\"method\":5}", json!(1), "missing method"),
        ];
        for (line, id, message) in cases {
            let out = run(&format!("{line}\n"), |_| panic!("handler must not run for {line}"));
            let lines: Vec<&str> = out.lines().collect();
            assert_eq!(lines.len(), 1, "{line}");
            let v: Value = serde_json::from_str(lines[0]).unwrap();
            assert_eq!(v["error"]["code"], INVALID_REQUEST, "{line}");
            assert_eq!(v["id"], id, "{line}");
            assert_eq!(v["error"]["message"], message, "{line}");
        }
    }
}
