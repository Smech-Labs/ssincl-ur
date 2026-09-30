use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::*;

pub(crate) struct Stub {
    pub(crate) socket: PathBuf,
    dir: PathBuf,
    pub(crate) seen: Arc<Mutex<Vec<String>>>,
}

impl Drop for Stub {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub(crate) fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "mcp-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Answers one connection per canned reply, recording each request's
/// head and body.
pub(crate) fn stub(replies: Vec<(u16, &'static str)>) -> Stub {
    let dir = temp_dir("stub");
    let socket = dir.join("api.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for (status, body) in replies {
            let Ok((mut stream, _)) = listener.accept() else { return };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut head = String::new();
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
                head.push_str(&h);
            }
            let mut req = vec![0u8; len];
            reader.read_exact(&mut req).ok();
            head.push_str(&String::from_utf8_lossy(&req));
            log.lock().unwrap().push(head);
            let resp = format!(
                "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    Stub { socket, dir, seen }
}

fn client(replies: Vec<(u16, &'static str)>) -> (ApiClient, Stub) {
    let mut all = vec![(200, "{}")];
    all.extend(replies);
    let s = stub(all);
    let c = ApiClient::connect(&s.socket, "tok".into(), "/v1/probe").unwrap();
    (c, s)
}

fn is_error(v: &Value) -> bool {
    v["isError"].as_bool().unwrap()
}

#[test]
fn a_2xx_body_that_is_not_json_is_an_error() {
    for body in ["<html>oops</html>", "{\"groups\":[", ""] {
        let (c, _s) = client(vec![(200, body)]);
        let e = c.call(&get("/v1/x".into()).unwrap()).unwrap_err();
        assert_eq!(e, "api 200: response is not JSON");
        assert!(is_error(&wrap(Err(e))));
    }
}

#[test]
fn a_2xx_json_body_is_the_result() {
    let (c, _s) = client(vec![(201, r#"{"ok":1}"#)]);
    assert_eq!(c.call(&get("/v1/x".into()).unwrap()).unwrap(), json!({ "ok": 1 }));
}

#[test]
fn a_non_2xx_reports_the_error_field_or_the_raw_body() {
    let (c, _s) = client(vec![(404, r#"{"error":"no such thing"}"#), (500, "boom")]);
    let g = get("/v1/x".into()).unwrap();
    assert_eq!(c.call(&g).unwrap_err(), "api 404: no such thing");
    assert_eq!(c.call(&g).unwrap_err(), "api 500: boom");
}

fn seen(s: &Stub) -> Vec<String> {
    s.seen.lock().unwrap().clone()
}

#[test]
fn connect_proves_the_token_with_a_bearer_header_and_no_body() {
    let s = stub(vec![(200, "{}")]);
    ApiClient::connect(&s.socket, "tok".into(), "/v1/probe").unwrap();
    let r = &seen(&s)[0];
    assert!(r.starts_with("GET /v1/probe HTTP/1.1\r\n"), "{r}");
    assert!(r.contains("authorization: Bearer tok\r\n"), "{r}");
    assert!(!r.to_ascii_lowercase().contains("content-type"), "{r}");
}

#[test]
fn connect_fails_closed_on_every_non_200() {
    let cases: [(u16, &str, &str); 5] = [
        (401, "{}", "rejected the token (401)"),
        (403, r#"{"error":"role viewer"}"#, "rejected the token (403): role viewer"),
        (403, "plain no", "rejected the token (403): plain no"),
        (500, "{}", "returned 500 on the startup probe"),
        (204, "", "returned 204 on the startup probe"),
    ];
    for (status, body, want) in cases {
        let s = stub(vec![(status, body)]);
        let e = ApiClient::connect(&s.socket, "tok".into(), "/p").err().unwrap();
        assert!(e.contains(want), "{status}: {e}");
    }
}

#[test]
fn connect_to_a_missing_socket_is_an_error() {
    let dir = temp_dir("nosock");
    let e = ApiClient::connect(&dir.join("gone.sock"), "tok".into(), "/p").err().unwrap();
    assert!(e.starts_with("api at "), "{e}");
    assert!(e.contains("gone.sock"), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_post_carries_json_and_its_content_type() {
    let (c, s) = client(vec![(200, "{}")]);
    c.call(&post("/v1/y".into(), &json!({ "k": 1 })).unwrap()).unwrap();
    let r = &seen(&s)[1];
    assert!(r.starts_with("POST /v1/y HTTP/1.1\r\n"), "{r}");
    assert!(r.contains("authorization: Bearer tok\r\n"), "{r}");
    assert!(r.contains("content-type: application/json\r\n"), "{r}");
    assert!(r.ends_with(r#"{"k":1}"#), "{r}");
}

fn surface() -> Surface {
    fn tools() -> Value {
        json!({ "tools": [{ "name": "a_get" }, { "name": "multi" }] })
    }
    fn route(name: &str, a: &Value) -> Result<Call, RouteError> {
        match name {
            "a_get" | "multi" => get(format!("/v1/as/{}", enc(&req(a, "id")?))),
            "local_only" => Err(RouteError::NoEndpoint),
            _ => Err(RouteError::Unknown),
        }
    }
    fn custom(_: &ApiClient, name: &str, _: &Value) -> Option<Result<Value, String>> {
        match name {
            "multi" => Some(Ok(json!({ "chunks": 2 }))),
            "multi_fail" => Some(Err("upload broke".into())),
            _ => None,
        }
    }
    Surface {
        server_name: "t",
        server_version: "0",
        protocol_version: "2025-03-26",
        tools_list: tools,
        unroutable: &[],
        route,
        custom: Some(custom),
        probe: "/v1/as",
    }
}

fn rpc(c: &ApiClient, s: &Surface, method: &str, params: Value) -> Value {
    let req = Request { method: method.into(), params, id: Some(json!(7)) };
    serde_json::from_str(&handle_request(c, s, req).unwrap()).unwrap()
}

fn call_tool(c: &ApiClient, s: &Surface, name: &str, args: Value) -> Value {
    rpc(c, s, "tools/call", json!({ "name": name, "arguments": args }))
}

#[test]
fn a_notification_gets_no_reply() {
    let (c, _s) = client(vec![]);
    let req = Request { method: "ping".into(), params: Value::Null, id: None };
    assert!(handle_request(&c, &surface(), req).is_none());
}

#[test]
fn protocol_methods_answer_or_fail_with_their_codes() {
    let (c, _s) = client(vec![]);
    let s = surface();
    assert_eq!(rpc(&c, &s, "ping", Value::Null)["result"], json!({}));
    assert_eq!(rpc(&c, &s, "ping", Value::Null)["id"], 7);
    assert_eq!(rpc(&c, &s, "initialize", Value::Null)["result"]["serverInfo"]["name"], "t");
    assert_eq!(rpc(&c, &s, "tools/list", Value::Null)["result"]["tools"][1]["name"], "multi");
    assert_eq!(rpc(&c, &s, "", Value::Null)["error"]["code"], INVALID_REQUEST);
    assert_eq!(rpc(&c, &s, "nope", Value::Null)["error"]["code"], METHOD_NOT_FOUND);
    assert_eq!(rpc(&c, &s, "tools/call", json!({}))["error"]["code"], INVALID_PARAMS);
}

#[test]
fn tools_call_routes_to_the_api_and_wraps_the_result() {
    let (c, s) = client(vec![(200, r#"{"id":"x"}"#), (404, r#"{"error":"gone"}"#)]);
    let sf = surface();
    let ok = &call_tool(&c, &sf, "a_get", json!({ "id": "a/b" }))["result"];
    assert!(!is_error(ok));
    assert_eq!(ok["content"][0]["text"], "{\n  \"id\": \"x\"\n}");
    let bad = &call_tool(&c, &sf, "a_get", json!({ "id": "y" }))["result"];
    assert!(is_error(bad));
    assert_eq!(bad["content"][0]["text"], "api 404: gone");
    let paths: Vec<String> = seen(&s).iter().map(|r| r.lines().next().unwrap().to_string()).collect();
    assert_eq!(paths[1..], ["GET /v1/as/a%2Fb HTTP/1.1", "GET /v1/as/y HTTP/1.1"]);
}

#[test]
fn a_custom_hook_wins_over_the_route_table_and_none_falls_through() {
    let (c, s) = client(vec![]);
    let sf = surface();
    let r = &call_tool(&c, &sf, "multi", json!({}))["result"];
    assert!(!is_error(r));
    assert!(r["content"][0]["text"].as_str().unwrap().contains("chunks"));
    let r = &call_tool(&c, &sf, "multi_fail", json!({}))["result"];
    assert!(is_error(r));
    assert_eq!(r["content"][0]["text"], "upload broke");
    assert_eq!(seen(&s).len(), 1, "the hook must not hit the route table");
}

#[test]
fn route_errors_map_to_their_replies() {
    let (c, _s) = client(vec![]);
    let sf = surface();
    let u = call_tool(&c, &sf, "nope", json!({}));
    assert_eq!(u["error"]["code"], METHOD_NOT_FOUND);
    let n = &call_tool(&c, &sf, "local_only", json!({}))["result"];
    assert!(is_error(n));
    assert!(n["content"][0]["text"].as_str().unwrap().contains("not available over the API"));
    let a = &call_tool(&c, &sf, "a_get", json!({}))["result"];
    assert!(is_error(a));
    assert!(a["content"][0]["text"].as_str().unwrap().contains("\"id\""));
}
