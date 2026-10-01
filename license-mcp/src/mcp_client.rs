//! license-mcp's tool -> endpoint table.
//!
//! The socket, the token, the fail-closed startup and the JSON-RPC glue
//! live in [`mcp_api_client`]; all that is component-specific is which
//! endpoint answers which tool.

use mcp_api_client::{ApiClient, Call, RouteError, Surface, enc, get, post, query, req};
use serde_json::{Value, json};

/// Every tool reaches an endpoint, so nothing is hidden from
/// `tools/list`.
pub const UNROUTABLE: &[&str] = &[];

pub fn surface() -> Surface {
    Surface {
        server_name: crate::mcp::SERVER_NAME,
        server_version: crate::mcp::SERVER_VERSION,
        protocol_version: crate::mcp::PROTOCOL_VERSION,
        tools_list: crate::mcp::tools_list_result,
        unroutable: UNROUTABLE,
        route,
        custom: Some(custom),
        probe: "/license/v1/corpus_stats",
    }
}

/// `scan` is the one tool that is not one request. The endpoint is a
/// session -- begin, then a chunk per batch of submissions, then finish
/// -- because a whole source tree does not belong in a single body.
fn custom(client: &ApiClient, name: &str, a: &Value) -> Option<Result<Value, String>> {
    (name == "scan").then(|| scan_session(client, a))
}

/// Submissions per chunk. The endpoint caps each file at 1 MiB, so the
/// bound that matters is how many of those ride in one request.
const CHUNK: usize = 16;

fn scan_session(client: &ApiClient, a: &Value) -> Result<Value, String> {
    const V1: &str = "/license/v1";
    let subs = a
        .get("submissions")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing required argument \"submissions\"".to_string())?;

    let begun = client.call(&Call {
        method: "POST",
        path: format!("{V1}/scan/begin"),
        body: None,
    })?;
    let session = begun
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("scan/begin returned no session_id: {begun}"))?
        .to_string();

    // A half-sent session would sit in the server's table until it aged
    // out, so give it back on any failure.
    let abort = |e: String| -> String {
        let _ = client.call(&Call {
            method: "POST",
            path: format!("{V1}/scan/abort"),
            body: Some(json!({ "session_id": session })),
        });
        e
    };

    for batch in subs.chunks(CHUNK) {
        client
            .call(&Call {
                method: "POST",
                path: format!("{V1}/scan/chunk"),
                body: Some(json!({ "session_id": session, "submissions": batch })),
            })
            .map_err(&abort)?;
    }

    let mut finish = json!({ "session_id": session });
    if let Some(policy) = a.get("policy") {
        finish["policy"] = policy.clone();
    }
    client
        .call(&Call {
            method: "POST",
            path: format!("{V1}/scan/finish"),
            body: Some(finish),
        })
        .map_err(&abort)
}

/// Map one tool call onto the endpoint that answers it.
pub(crate) fn route(name: &str, a: &Value) -> Result<Call, RouteError> {
    const V1: &str = "/license/v1";
    match name {
        // -- reads ------------------------------------------------
        "corpus_stats" => get(format!("{V1}/corpus_stats")),
        "pattern_list" => get(format!("{V1}/patterns{}", query(a, &["status"]))),
        "pattern_inspect" => get(format!("{V1}/patterns/{}", enc(&req(a, "id")?))),
        "unknown_group_list" => {
            get(format!("{V1}/unknowns/groups{}", query(a, &["limit"])))
        }
        "blacklist_list" => {
            get(format!("{V1}/blacklist{}", query(a, &["include_retired"])))
        }
        "translation_list" => {
            get(format!("{V1}/translations{}", query(a, &["include_retired"])))
        }

        // -- decisions --------------------------------------------
        "pattern_promote" => post(
            format!("{V1}/patterns/{}/promote", enc(&req(a, "id")?)),
            a,
        ),
        "pattern_retire" => post(
            format!("{V1}/patterns/{}/retire", enc(&req(a, "id")?)),
            a,
        ),
        "resolve_unknown" => post(
            format!("{V1}/unknowns/{}/resolve", enc(&req(a, "unknown_id")?)),
            a,
        ),
        "exclude_unknown" => post(
            format!("{V1}/unknowns/{}/exclude", enc(&req(a, "unknown_id")?)),
            a,
        ),

        // Arbitrary strings, and the router does not percent-decode
        // path segments, so the key rides in the body.
        "blacklist_add" => post(format!("{V1}/blacklist"), a),
        "blacklist_retire" => post(format!("{V1}/blacklist/retire"), a),
        "translation_add" => post(format!("{V1}/translations"), a),
        "translation_retire" => post(format!("{V1}/translations/retire"), a),

        other if UNROUTABLE.contains(&other) => Err(RouteError::NoEndpoint),
        _ => Err(RouteError::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};

    /// One connection per canned reply; records each request's line and body.
    struct Stub {
        _dir: tempfile::TempDir,
        socket: std::path::PathBuf,
        seen: Arc<Mutex<Vec<(String, Value)>>>,
    }

    fn stub(replies: Vec<(u16, String)>) -> Stub {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for (status, body) in replies {
                let Ok((mut stream, _)) = listener.accept() else { return };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).ok();
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                    if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut req = vec![0u8; len];
                reader.read_exact(&mut req).ok();
                let sent = serde_json::from_slice(&req).unwrap_or(Value::Null);
                log.lock().unwrap().push((line.trim().to_string(), sent));
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        Stub { _dir: dir, socket, seen }
    }

    fn client(replies: Vec<(u16, String)>) -> (ApiClient, Stub) {
        let mut all = vec![(200, "{}".to_string())];
        all.extend(replies);
        let s = stub(all);
        let c = ApiClient::connect(&s.socket, "tok".into(), "/license/v1/corpus_stats").unwrap();
        (c, s)
    }

    fn subs(n: usize) -> Value {
        Value::Array(
            (0..n)
                .map(|i| json!({ "label": format!("f{i}.c"), "bytes_base64": "eA==" }))
                .collect(),
        )
    }

    fn ok(body: &str) -> (u16, String) {
        (200, body.to_string())
    }

    #[test]
    fn a_scan_is_begin_then_a_chunk_per_sixteen_then_finish() {
        for n in [0usize, 1, 16, 17, 33] {
            let chunks = n.div_ceil(CHUNK);
            let mut replies = vec![ok(r#"{"session_id":"S1"}"#)];
            replies.extend((0..chunks).map(|_| ok("{}")));
            replies.push(ok(r#"{"scan_id":"X"}"#));
            let (c, s) = client(replies);
            let out = scan_session(&c, &json!({ "submissions": subs(n) })).unwrap();
            assert_eq!(out["scan_id"], "X");
            let seen = s.seen.lock().unwrap();
            let lines: Vec<&str> = seen.iter().map(|(l, _)| l.as_str()).collect();
            assert_eq!(lines[1], "POST /license/v1/scan/begin HTTP/1.1", "{n}");
            assert_eq!(lines.len(), 3 + chunks, "{n}: {lines:?}");
            let mut sent = 0;
            for (line, body) in &seen[2..2 + chunks] {
                assert_eq!(line, "POST /license/v1/scan/chunk HTTP/1.1");
                assert_eq!(body["session_id"], "S1");
                let k = body["submissions"].as_array().unwrap().len();
                assert!(k <= CHUNK);
                sent += k;
            }
            assert_eq!(sent, n);
            let (line, finish) = &seen[2 + chunks];
            assert_eq!(line, "POST /license/v1/scan/finish HTTP/1.1");
            assert_eq!(finish, &json!({ "session_id": "S1" }));
        }
    }

    #[test]
    fn the_policy_rides_on_finish_only() {
        let (c, s) = client(vec![ok(r#"{"session_id":"S1"}"#), ok("{}"), ok("{}")]);
        let policy = json!({ "extra_skip": ["doc/"] });
        scan_session(&c, &json!({ "submissions": subs(1), "policy": policy })).unwrap();
        let seen = s.seen.lock().unwrap();
        assert!(seen[2].1.get("policy").is_none());
        assert_eq!(seen[3].1["policy"], policy);
    }

    #[test]
    fn a_failed_chunk_aborts_the_session_and_keeps_the_original_error() {
        let (c, s) = client(vec![
            ok(r#"{"session_id":"S9"}"#),
            ok("{}"),
            (500, r#"{"error":"disk full"}"#.to_string()),
            ok("{}"),
        ]);
        let e = scan_session(&c, &json!({ "submissions": subs(33) })).unwrap_err();
        assert!(e.contains("disk full"), "{e}");
        let seen = s.seen.lock().unwrap();
        let (line, body) = seen.last().unwrap();
        assert_eq!(line, "POST /license/v1/scan/abort HTTP/1.1");
        assert_eq!(body, &json!({ "session_id": "S9" }));
        assert_eq!(seen.len(), 5);
    }

    #[test]
    fn bad_arguments_and_a_begin_without_a_session_are_errors() {
        let (c, s) = client(vec![ok("{}")]);
        let e = scan_session(&c, &json!({})).unwrap_err();
        assert!(e.contains("submissions"), "{e}");
        assert_eq!(s.seen.lock().unwrap().len(), 1, "nothing sent past the probe");
        let e = scan_session(&c, &json!({ "submissions": subs(1) })).unwrap_err();
        assert!(e.contains("no session_id"), "{e}");
        assert!(custom(&c, "pattern_list", &json!({})).is_none());
    }

    #[test]
    fn every_listed_tool_routes_or_is_the_scan_session() {
        let tools = crate::mcp::tools_list_result();
        let args = json!({ "id": "x", "unknown_id": "u", "status": "curated", "limit": 3 });
        for t in tools["tools"].as_array().unwrap() {
            let name = t["name"].as_str().unwrap();
            match route(name, &args) {
                Ok(_) => {}
                Err(RouteError::Unknown) if name == "scan" => {}
                Err(e) => panic!("{name}: {e:?}"),
            }
        }
        assert!(matches!(route("nonesuch", &args), Err(RouteError::Unknown)));
        assert!(matches!(route("pattern_inspect", &json!({})), Err(RouteError::Arg(_))));
    }
}
