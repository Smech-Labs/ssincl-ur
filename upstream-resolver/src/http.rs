//! HTTP adapter over [`crate::core::Engine`]: a small `/upstream/v1/*`
//! surface for non-LLM callers (dispatch-web, CI, scripts).
//!
//! Sync by design -- the shared uds-http harness over a Unix socket,
//! a fixed worker pool, blocking ureq underneath (no async runtime).
//! Mirrors designer-api's shape.
//!
//! The read tools (suggest / probe / sig-inspect) are Viewer-gated;
//! `key-lookup` is Viewer UNLESS `persist=true`, which writes the key
//! cache + bootstrap list and so requires Curator. The verified token
//! is required but its `sub` is not stamped anywhere -- the resolver
//! holds no journal state.

use std::path::PathBuf;
use std::sync::Arc;

use autobuilder_api::{Role, TokenClaims};
use dispatch_token::verify::{AuthorizationDecision, PasetoVerifier};
use serde_json::{Value, json};

use crate::config::Config;
use crate::core::{Engine, ToolError, key_lookup_persists};
use crate::probe::Fetcher;

/// Server state shared across worker threads.
pub struct ApiState {
    pub fetcher: Box<dyn Fetcher>,
    pub cache_dir: PathBuf,
    pub bootstrap_list: PathBuf,
    pub cfg: Config,
    pub verifier: PasetoVerifier,
}

impl ApiState {
    fn engine(&self) -> Engine<'_> {
        Engine::new(
            self.fetcher.as_ref(),
            self.cache_dir.clone(),
            self.bootstrap_list.clone(),
            self.cfg.clone(),
        )
    }
}

/// A fully-formed HTTP response: status + JSON body.
pub struct HttpResponse {
    pub status: u16,
    pub body: Value,
}

impl HttpResponse {
    fn ok(body: Value) -> Self {
        HttpResponse { status: 200, body }
    }
    fn err(status: u16, message: impl Into<String>) -> Self {
        HttpResponse {
            status,
            body: json!({ "error": message.into() }),
        }
    }
}

impl From<ToolError> for HttpResponse {
    fn from(e: ToolError) -> Self {
        HttpResponse::err(e.http_status(), e.message().to_string())
    }
}

/// Route + authorize + dispatch one request. Pure: no sockets.
pub fn handle_request(
    state: &ApiState,
    method: &str,
    path: &str,
    auth_header: Option<&str>,
    body: &str,
) -> HttpResponse {
    let trimmed = path.trim_end_matches('/');
    let segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();

    if method == "GET" && segs == ["upstream", "v1", "healthz"] {
        return HttpResponse::ok(json!({ "status": "ok", "server": crate::mcp::SERVER_NAME }));
    }

    let ["upstream", "v1", rest @ ..] = segs.as_slice() else {
        return HttpResponse::err(404, format!("no such route: {method} {path}"));
    };

    let body_json: Value = if body.trim().is_empty() {
        json!({})
    } else {
        match serde_json::from_str(body) {
            Ok(v) => v,
            Err(e) => return HttpResponse::err(400, format!("invalid JSON body: {e}")),
        }
    };

    match (method, rest) {
        ("POST", ["suggest"]) => guarded(state, auth_header, Role::Viewer, |st| {
            run(st, "suggest_urls", &body_json)
        }),
        ("POST", ["probe"]) => guarded(state, auth_header, Role::Viewer, |st| {
            run(st, "probe_url", &body_json)
        }),
        ("POST", ["sig-inspect"]) => guarded(state, auth_header, Role::Viewer, |st| {
            run(st, "sig_inspect", &body_json)
        }),
        ("POST", ["key-lookup"]) => {
            let required = if key_lookup_persists(&body_json) {
                Role::Curator
            } else {
                Role::Viewer
            };
            guarded(state, auth_header, required, |st| {
                run(st, "key_lookup", &body_json)
            })
        }
        _ => HttpResponse::err(404, format!("no such route: {method} {path}")),
    }
}

fn run(state: &ApiState, tool: &str, args: &Value) -> HttpResponse {
    match state.engine().dispatch(tool, args) {
        Ok(v) => HttpResponse::ok(v),
        Err(e) => e.into(),
    }
}

/// Authenticate + authorize against `required`, then run `f`. The
/// verified claims are available but the resolver doesn't stamp them.
fn guarded(
    state: &ApiState,
    auth_header: Option<&str>,
    required: Role,
    f: impl FnOnce(&ApiState) -> HttpResponse,
) -> HttpResponse {
    let bearer = match auth_header {
        Some(b) if !b.trim().is_empty() => b,
        _ => return HttpResponse::err(401, "missing Authorization header"),
    };
    let claims: TokenClaims = match state.verifier.verify(bearer) {
        Ok(c) => c,
        Err(e) => return HttpResponse::err(401, e.to_string()),
    };
    // The resolver isn't registry-scoped; gate on role only.
    match dispatch_token::verify::authorize(&claims, required, None, None) {
        AuthorizationDecision::Granted => f(state),
        AuthorizationDecision::Denied { reason } => HttpResponse::err(403, reason),
    }
}

const MAX_BODY_BYTES: u64 = 1 << 20;

fn read_body(reader: impl std::io::Read) -> Result<String, HttpResponse> {
    use std::io::Read;
    let mut buf = Vec::new();
    reader
        .take(MAX_BODY_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| HttpResponse::err(400, format!("could not read request body: {e}")))?;
    if buf.len() as u64 > MAX_BODY_BYTES {
        return Err(HttpResponse::err(
            413,
            format!("request body exceeds {MAX_BODY_BYTES} bytes"),
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| HttpResponse::err(400, format!("request body is not valid UTF-8: {e}")))
}

/// Serve the HTTP API on a Unix socket until the process is killed.
/// The accept loop, worker pool, and per-request panic isolation live
/// in the shared uds-http harness.
pub fn serve_unix(socket_path: &std::path::Path, state: Arc<ApiState>) -> std::io::Result<()> {
    let server = uds_http::serve_unix(socket_path, 4, move |request| {
        let method = request.method().as_str().to_string();
        let url = request.url().to_string();
        let auth = request
            .headers()
            .iter()
            .find(|h| h.field.equiv("Authorization"))
            .map(|h| h.value.as_str().to_string());
        let resp = match read_body(request.as_reader()) {
            Ok(body) => handle_request(&state, &method, &url, auth.as_deref(), &body),
            Err(resp) => resp,
        };
        uds_http::HttpResponse::json(resp.status, resp.body.to_string())
    })
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    server.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{FakeFetcher, make_test_key, token, verifier};

    fn state_with(fetcher: FakeFetcher, dir: &std::path::Path) -> ApiState {
        ApiState {
            fetcher: Box::new(fetcher),
            cache_dir: dir.join("cache"),
            bootstrap_list: dir.join("boot.list"),
            cfg: Config::default(),
            verifier: verifier(),
        }
    }

    #[test]
    fn read_body_caps_size_and_rejects_bad_utf8() {
        let ok = read_body(std::io::Cursor::new(b"{}".to_vec())).ok().unwrap();
        assert_eq!(ok, "{}");
        let at_cap = vec![b' '; MAX_BODY_BYTES as usize];
        assert!(read_body(std::io::Cursor::new(at_cap)).is_ok());
        let big = vec![b' '; 2 << 20];
        let e = read_body(std::io::Cursor::new(big)).err().unwrap();
        assert_eq!(e.status, 413);
        let e = read_body(std::io::Cursor::new(vec![0xff, 0xfe])).err().unwrap();
        assert_eq!(e.status, 400);
        assert!(e.body["error"].as_str().unwrap().contains("UTF-8"));
    }

    #[test]
    fn healthz_needs_no_auth() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state_with(FakeFetcher::new(), tmp.path());
        let r = handle_request(&st, "GET", "/upstream/v1/healthz", None, "");
        assert_eq!(r.status, 200);
        assert_eq!(r.body["status"], json!("ok"));
    }

    #[test]
    fn get_to_a_non_healthz_path_is_not_treated_as_healthz() {
        // `method == "GET" && segs == healthz` -- `&& -> ||` would make
        // any GET return the healthz body.
        let tmp = tempfile::tempdir().unwrap();
        let st = state_with(FakeFetcher::new(), tmp.path());
        let r = handle_request(&st, "GET", "/upstream/v1/suggest", None, "");
        assert_eq!(r.status, 404, "{:?}", r.body);
    }

    #[test]
    fn single_segment_path_is_404_not_panic() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state_with(FakeFetcher::new(), tmp.path());
        let r = handle_request(&st, "GET", "/upstream", None, "");
        assert_eq!(r.status, 404);
    }

    #[test]
    fn wrong_namespace_does_not_reach_a_handler() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state_with(FakeFetcher::new(), tmp.path());
        let tok = token(Role::Viewer, "alice");
        let r = handle_request(&st, "POST", "/x/v1/suggest", Some(&tok), "{}");
        assert_eq!(r.status, 404, "{:?}", r.body);
    }

    #[test]
    fn sig_inspect_route_is_reachable() {
        // Deleting the ("POST", ["sig-inspect"]) arm drops the route to a
        // 404; with the arm present an empty body reaches the handler and
        // earns a 400 for the missing sig source.
        let tmp = tempfile::tempdir().unwrap();
        let st = state_with(FakeFetcher::new(), tmp.path());
        let tok = token(Role::Viewer, "alice");
        let r = handle_request(&st, "POST", "/upstream/v1/sig-inspect", Some(&tok), "{}");
        assert_eq!(r.status, 400, "{:?}", r.body);
    }

    #[test]
    fn missing_auth_is_401() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state_with(FakeFetcher::new(), tmp.path());
        let r = handle_request(&st, "POST", "/upstream/v1/probe", None, "{}");
        assert_eq!(r.status, 401);
    }

    #[test]
    fn a_blank_authorization_header_reads_as_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state_with(FakeFetcher::new(), tmp.path());
        for tok in [None, Some(""), Some("  \t")] {
            let r = handle_request(&st, "POST", "/upstream/v1/probe", tok, "{}");
            assert_eq!(r.status, 401, "{tok:?}");
            assert_eq!(r.body["error"], "missing Authorization header", "{tok:?}");
        }
    }

    #[test]
    fn viewer_can_probe() {
        let tmp = tempfile::tempdir().unwrap();
        let f = FakeFetcher::new().with_text("https://h/f.tar.xz", "x");
        let st = state_with(f, tmp.path());
        let tok = token(Role::Viewer, "alice");
        let r = handle_request(
            &st,
            "POST",
            "/upstream/v1/probe",
            Some(&tok),
            r#"{"url":"https://h/f.tar.xz"}"#,
        );
        assert_eq!(r.status, 200);
        assert_eq!(r.body["exists"], json!(true));
    }

    #[test]
    fn viewer_can_suggest() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state_with(FakeFetcher::new(), tmp.path());
        let tok = token(Role::Viewer, "alice");
        let r = handle_request(
            &st,
            "POST",
            "/upstream/v1/suggest",
            Some(&tok),
            r#"{"name":"tar","version":"1.35","ecosystem":"gnu"}"#,
        );
        assert_eq!(r.status, 200);
        assert_eq!(r.body["candidates"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn viewer_key_lookup_without_persist_is_allowed() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state_with(FakeFetcher::new(), tmp.path());
        let tok = token(Role::Viewer, "alice");
        let r = handle_request(
            &st,
            "POST",
            "/upstream/v1/key-lookup",
            Some(&tok),
            &format!(r#"{{"fingerprint":"{}"}}"#, "A".repeat(40)),
        );
        // Found=false, but the call itself is authorized + 200.
        assert_eq!(r.status, 200);
        assert_eq!(r.body["found"], json!(false));
    }

    #[test]
    fn viewer_key_lookup_with_persist_is_forbidden() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state_with(FakeFetcher::new(), tmp.path());
        let tok = token(Role::Viewer, "alice");
        let r = handle_request(
            &st,
            "POST",
            "/upstream/v1/key-lookup",
            Some(&tok),
            &format!(r#"{{"fingerprint":"{}","persist":true}}"#, "A".repeat(40)),
        );
        assert_eq!(r.status, 403);
    }

    #[test]
    fn curator_key_lookup_with_persist_writes_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let (_sk, pubkey, fpr) = make_test_key();
        let url = format!("https://keys.openpgp.org/vks/v1/by-fingerprint/{fpr}");
        let f = FakeFetcher::new().with_text(&url, &pubkey);
        let st = state_with(f, tmp.path());
        let tok = token(Role::Curator, "carol");
        let r = handle_request(
            &st,
            "POST",
            "/upstream/v1/key-lookup",
            Some(&tok),
            &format!(r#"{{"fingerprint":"{fpr}","persist":true,"package":"tar"}}"#),
        );
        assert_eq!(r.status, 200);
        assert_eq!(r.body["found"], json!(true));
        assert_eq!(r.body["persisted"], json!(true));
        assert!(
            tmp.path()
                .join("cache")
                .join(format!("{fpr}.asc"))
                .is_file()
        );
    }

    #[test]
    fn bad_tool_args_is_400() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state_with(FakeFetcher::new(), tmp.path());
        let tok = token(Role::Viewer, "alice");
        let r = handle_request(
            &st,
            "POST",
            "/upstream/v1/key-lookup",
            Some(&tok),
            r#"{"fingerprint":"xyz"}"#,
        );
        assert_eq!(r.status, 400);
    }

    #[test]
    fn unknown_route_is_404() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state_with(FakeFetcher::new(), tmp.path());
        let r = handle_request(&st, "POST", "/upstream/v1/nope", None, "{}");
        assert_eq!(r.status, 404);
        for path in ["/upstream", "/upstream/v1", "/upstream/v1/", "/v1/upstream"] {
            let r = handle_request(&st, "POST", path, None, "{}");
            assert_eq!(r.status, 404, "{path}");
            assert_eq!(r.body["error"], format!("no such route: POST {path}"));
        }
    }

    #[test]
    fn serve_unix_binds_and_serves_a_request() {
        use std::io::{Read, Write};
        let tmp = tempfile::tempdir().unwrap();
        let st = Arc::new(state_with(FakeFetcher::new(), tmp.path()));
        let socket = tmp.path().join("api.sock");
        let s2 = socket.clone();
        // Leak the server thread: the test process flushes coverage at
        // exit (covering the worker loop) without needing a shutdown.
        std::thread::spawn(move || {
            let _ = serve_unix(&s2, st);
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !socket.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "socket never appeared"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let mut stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        stream
            .write_all(b"GET /upstream/v1/healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.contains(" 200 "));
        assert!(resp.contains("\"status\":\"ok\""));
    }

    #[test]
    fn invalid_json_body_is_400() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state_with(FakeFetcher::new(), tmp.path());
        let tok = token(Role::Viewer, "alice");
        let r = handle_request(&st, "POST", "/upstream/v1/probe", Some(&tok), "{not json");
        assert_eq!(r.status, 400);
    }
}
