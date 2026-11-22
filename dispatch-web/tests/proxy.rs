//! End-to-end proxy tests against a hand-rolled stub dispatcher.
//!
//! For each test:
//!
//! 1. Bind a UDS in a tempdir and run a tiny stub server on it that
//!    speaks just enough HTTP/1.1 for our assertions. We hand-roll
//!    the wire instead of leaning on axum so the SSE-streaming test
//!    can drip chunks at controlled intervals.
//! 2. Spawn the `dispatch-web` binary pointed at that UDS and an
//!    ephemeral TCP port.
//! 3. Drive a raw TCP client (HTTP/1.1) against dispatch-web; assert
//!    behaviour.
//!
//! Smoke tests for binary surface (version, check-config) live in
//! `tests/smoke.rs`; the proxy story is heavy enough to keep in its
//! own file.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_smech-dispatch-web"))
}

fn ephemeral_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

/// Spawn the dispatch-web binary; return the child + the listen
/// address. Caller is responsible for killing it.
fn spawn_dispatch_web(socket_path: &std::path::Path) -> (Child, String) {
    spawn_dispatch_web_with_config(socket_path, None)
}

/// Same as [`spawn_dispatch_web`] but lets the caller hand over a
/// path to a TOML config file (e.g. one that sets
/// `viewer_token_path`).
fn spawn_dispatch_web_with_config(
    socket_path: &std::path::Path,
    config_path: Option<&std::path::Path>,
) -> (Child, String) {
    // Bind port 0 inside the binary and learn the real port from its
    // startup line. Pre-allocating a port here and re-binding it in
    // the child races other parallel tests for the freed port; letting
    // the kernel assign at bind time eliminates that window entirely.
    let mut cmd = Command::new(bin());
    cmd.arg("serve")
        .arg("--listen")
        .arg("127.0.0.1:0")
        .arg("--socket")
        .arg(socket_path.to_str().unwrap());
    if let Some(p) = config_path {
        cmd.arg("--config").arg(p);
    }
    let mut child = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dispatch-web");
    let stderr = child.stderr.take().expect("piped stderr");
    let listen = read_bound_addr(stderr);
    (child, listen)
}

/// Read dispatch-web's stderr until the "serving on http://ADDR" line,
/// return ADDR. The listener is OS-bound before that line prints, so
/// once we see it a connect is guaranteed to land. Drains the rest of
/// stderr in the background so the child never blocks on a full pipe.
fn read_bound_addr(stderr: std::process::ChildStderr) -> String {
    let mut reader = BufReader::new(stderr);
    let marker = "serving on http://";
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read dispatch-web stderr");
        if n == 0 {
            panic!("dispatch-web exited before binding a port");
        }
        if let Some(rest) = line.split(marker).nth(1) {
            let addr = rest
                .split_whitespace()
                .next()
                .expect("address after marker")
                .to_string();
            std::thread::spawn(move || {
                let mut sink = Vec::new();
                let _ = reader.read_to_end(&mut sink);
            });
            return addr;
        }
    }
}

#[derive(Clone)]
enum StubMode {
    /// Respond with the request's first line as the body. Useful for
    /// confirming the method + path arrived intact.
    EchoFirstLine,
    /// Respond with chunked transfer-encoding, emitting `n` SSE-style
    /// frames with `gap` between successive frames.
    ChunkedDrip { frames: usize, gap: Duration },
    /// Respond with Content-Length-framed body containing the body
    /// of the incoming request. Confirms request-body forwarding.
    EchoBody,
    /// Respond with the value of the incoming Authorization header
    /// (or "<none>" if absent). Confirms outbound auth injection.
    EchoAuthHeader,
    /// Respond as the dispatcher serves a test artifact: its own
    /// `Content-Security-Policy: sandbox`.
    SandboxedArtifact,
}

/// Spawn a stub dispatcher on its own OS thread + its own tokio
/// runtime so the calling test stays plain `#[test]`. Returns a
/// shutdown flag and the join handle.
fn spawn_stub_dispatcher(
    socket_path: PathBuf,
    mode: StubMode,
) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = shutdown.clone();
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let _ = std::fs::remove_file(&socket_path);
            let listener = UnixListener::bind(&socket_path).expect("bind UDS");
            loop {
                if shutdown_clone.load(Ordering::Relaxed) {
                    return;
                }
                // Accept with a short timeout so we can poll the
                // shutdown flag.
                let accept = tokio::time::timeout(Duration::from_millis(100), listener.accept());
                let (stream, _) = match accept.await {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(_)) => return,
                    Err(_) => continue, // timeout, recheck shutdown
                };
                let mode = mode.clone();
                tokio::spawn(async move {
                    let _ = handle_stub_conn(stream, mode).await;
                });
            }
        });
    });
    (shutdown, handle)
}

async fn handle_stub_conn(mut stream: UnixStream, mode: StubMode) -> std::io::Result<()> {
    // Read the request head until \r\n\r\n.
    let mut head = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&tmp[..n]);
        if find_subslice(&head, b"\r\n\r\n").is_some() {
            break;
        }
        if head.len() > 64 * 1024 {
            return Ok(());
        }
    }
    let split = find_subslice(&head, b"\r\n\r\n").unwrap();
    let body_start = &head[split + 4..];

    let head_str = std::str::from_utf8(&head[..split]).unwrap_or("");
    let first_line = head_str.lines().next().unwrap_or("").to_string();
    let content_length = head_str
        .lines()
        .find_map(|l| {
            let l = l.trim();
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);

    match mode {
        StubMode::EchoFirstLine => {
            let body = format!("{first_line}\n");
            let resp = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/plain\r\n\
                 Content-Length: {}\r\n\
                 X-Stub-Marker: hello\r\n\
                 Connection: close\r\n\
                 \r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).await?;
        }
        StubMode::EchoBody => {
            // Drain the request body up to content_length.
            let mut body = Vec::from(body_start);
            while body.len() < content_length {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(content_length);
            let resp_head = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/octet-stream\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\
                 \r\n",
                body.len()
            );
            stream.write_all(resp_head.as_bytes()).await?;
            stream.write_all(&body).await?;
        }
        StubMode::EchoAuthHeader => {
            let auth = head_str
                .lines()
                .find_map(|l| {
                    let l = l.trim();
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("authorization") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| "<none>".to_string());
            let body = format!("{auth}\n");
            let resp = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/plain\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\
                 \r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await?;
        }
        StubMode::SandboxedArtifact => {
            let body = "<html>report</html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/html\r\n\
                 Content-Security-Policy: sandbox\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\
                 \r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await?;
        }
        StubMode::ChunkedDrip { frames, gap } => {
            let head = "HTTP/1.1 200 OK\r\n\
                        Content-Type: text/event-stream\r\n\
                        Transfer-Encoding: chunked\r\n\
                        Connection: close\r\n\
                        \r\n";
            stream.write_all(head.as_bytes()).await?;
            stream.flush().await?;
            for i in 0..frames {
                let frame = format!("data: chunk-{i}\n\n");
                let chunk = format!("{:X}\r\n{frame}\r\n", frame.len());
                stream.write_all(chunk.as_bytes()).await?;
                stream.flush().await?;
                if i + 1 < frames {
                    tokio::time::sleep(gap).await;
                }
            }
            stream.write_all(b"0\r\n\r\n").await?;
            stream.flush().await?;
        }
    }
    let _ = stream.shutdown().await;
    Ok(())
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Send a raw HTTP request to dispatch-web; return (status, header
/// block, body). Connection: close throughout.
fn http_request(addr: &str, raw: &str) -> Result<(u16, String, Vec<u8>), String> {
    let mut s = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(raw.as_bytes()).map_err(|e| format!("write: {e}"))?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).map_err(|e| format!("read: {e}"))?;
    let split = find_subslice(&buf, b"\r\n\r\n").ok_or("no header/body split")?;
    let head = String::from_utf8_lossy(&buf[..split]).into_owned();
    let body = buf[split + 4..].to_vec();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("bad status line")?;
    Ok((status, head, body))
}

struct StubGuard {
    shutdown: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for StubGuard {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct WebGuard {
    child: Option<Child>,
}

impl Drop for WebGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[test]
fn proxy_forwards_get_request_line_and_path() {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("api.sock");
    let (sd, h) = spawn_stub_dispatcher(sock.clone(), StubMode::EchoFirstLine);
    let _stub = StubGuard {
        shutdown: sd,
        handle: Some(h),
    };
    let (child, listen) = spawn_dispatch_web(&sock);
    let _web = WebGuard { child: Some(child) };

    let (status, head, body) = http_request(
        &listen,
        "GET /api/v1/runs?limit=10 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert_eq!(status, 200);
    // hyper normalises header names to lowercase on the wire; the
    // value must survive verbatim.
    let head_lc = head.to_ascii_lowercase();
    assert!(
        head_lc.contains("x-stub-marker: hello"),
        "headers did not round-trip: {head}"
    );
    let body = String::from_utf8_lossy(&body);
    assert!(
        body.starts_with("GET /api/v1/runs?limit=10"),
        "stub did not see expected request line: {body:?}"
    );
}

#[test]
fn proxy_forwards_post_with_body() {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("api.sock");
    let (sd, h) = spawn_stub_dispatcher(sock.clone(), StubMode::EchoBody);
    let _stub = StubGuard {
        shutdown: sd,
        handle: Some(h),
    };
    let (child, listen) = spawn_dispatch_web(&sock);
    let _web = WebGuard { child: Some(child) };

    let payload = "{\"registry\":\"core\",\"recipe\":\"hello\"}";
    let req = format!(
        "POST /api/v1/jobs HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n{payload}",
        payload.len()
    );
    let (status, _head, body) = http_request(&listen, &req).unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, payload.as_bytes(), "request body did not round-trip");
}

#[test]
fn proxy_returns_502_when_dispatcher_socket_missing() {
    // Do not spawn a stub -- the socket path simply doesn't exist.
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("missing.sock");
    let (child, listen) = spawn_dispatch_web(&sock);
    let _web = WebGuard { child: Some(child) };

    let (status, _head, body) = http_request(
        &listen,
        "GET /api/v1/runs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert_eq!(status, 502);
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("bad gateway"), "body = {body:?}");
    assert!(body.contains("missing.sock"), "body = {body:?}");

    // The proxy stays alive after a bad-gateway response.
    let (status2, _, _) = http_request(
        &listen,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert_eq!(status2, 200);
}

#[test]
fn proxy_streams_chunks_incrementally_without_buffering_full_body() {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("api.sock");
    let frames = 3usize;
    let gap = Duration::from_millis(300);
    let (sd, h) = spawn_stub_dispatcher(sock.clone(), StubMode::ChunkedDrip { frames, gap });
    let _stub = StubGuard {
        shutdown: sd,
        handle: Some(h),
    };
    let (child, listen) = spawn_dispatch_web(&sock);
    let _web = WebGuard { child: Some(child) };

    // Connect and read frame arrival times. If the proxy buffered the
    // whole body, all chunks would arrive in one burst at ~frames*gap.
    // Streaming, they arrive ~gap apart.
    let mut s = TcpStream::connect(&listen).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(
        b"GET /api/v1/jobs/abc/events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .unwrap();

    // Read past the response head.
    let start = Instant::now();
    let mut buf = Vec::new();
    let mut tmp_buf = [0u8; 512];
    loop {
        let n = s.read(&mut tmp_buf).expect("read head");
        assert!(n > 0, "stream closed before head");
        buf.extend_from_slice(&tmp_buf[..n]);
        if find_subslice(&buf, b"\r\n\r\n").is_some() {
            break;
        }
    }
    // Read SSE data frames one at a time and timestamp arrivals.
    let mut arrivals: Vec<Duration> = Vec::new();
    // Anything already in `buf` past the head counts as arrived at "now".
    let head_end = find_subslice(&buf, b"\r\n\r\n").unwrap() + 4;
    let mut seen_data = String::from_utf8_lossy(&buf[head_end..]).into_owned();
    while seen_data.matches("data:").count() > arrivals.len() {
        arrivals.push(start.elapsed());
    }
    while arrivals.len() < frames {
        let n = match s.read(&mut tmp_buf) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        let now = start.elapsed();
        seen_data.push_str(&String::from_utf8_lossy(&tmp_buf[..n]));
        let new_total = seen_data.matches("data:").count();
        while arrivals.len() < new_total {
            arrivals.push(now);
        }
    }
    assert_eq!(arrivals.len(), frames, "got arrivals {arrivals:?}");

    // The second frame must arrive at least one gap after the first.
    // (We don't assert a tight upper bound; CI machines can be slow.)
    let between = arrivals[1].saturating_sub(arrivals[0]);
    assert!(
        between >= Duration::from_millis(150),
        "frame 2 arrived too soon after frame 1 (proxy may be buffering): \
         arrivals={arrivals:?}, gap between=({between:?})"
    );
    let between2 = arrivals[2].saturating_sub(arrivals[1]);
    assert!(
        between2 >= Duration::from_millis(150),
        "frame 3 arrived too soon after frame 2: arrivals={arrivals:?}, gap2={between2:?}"
    );
}

// -- viewer token injection ----------------------------------------

fn write_config(dir: &std::path::Path, toml: &str) -> PathBuf {
    let p = dir.join("dispatch-web.toml");
    std::fs::write(&p, toml).unwrap();
    p
}

fn write_token(dir: &std::path::Path, token: &str) -> PathBuf {
    let p = dir.join("viewer.token");
    std::fs::write(&p, token).unwrap();
    p
}

#[test]
fn proxy_injects_viewer_token_when_inbound_request_has_none() {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("api.sock");
    let token = "v4.public.testtokenbytes";
    let token_path = write_token(tmp.path(), token);
    // Single-quoted TOML string to keep the path literal.
    let cfg = write_config(
        tmp.path(),
        &format!("viewer_token_path = '{}'\n", token_path.display()),
    );

    let (sd, h) = spawn_stub_dispatcher(sock.clone(), StubMode::EchoAuthHeader);
    let _stub = StubGuard {
        shutdown: sd,
        handle: Some(h),
    };
    let (child, listen) = spawn_dispatch_web_with_config(&sock, Some(&cfg));
    let _web = WebGuard { child: Some(child) };

    let (status, _head, body) = http_request(
        &listen,
        "GET /api/v1/jobs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert_eq!(status, 200);
    let body = String::from_utf8_lossy(&body);
    assert!(
        body.trim() == format!("Bearer {token}"),
        "stub did not see injected Authorization: got {body:?}"
    );
}

#[test]
fn proxy_preserves_inbound_authorization_header() {
    // dispatch-web is configured with a viewer token, but the
    // client sends its own Authorization. The configured token
    // must NOT overwrite it.
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("api.sock");
    let token_path = write_token(tmp.path(), "v4.public.serverside");
    let cfg = write_config(
        tmp.path(),
        &format!("viewer_token_path = '{}'\n", token_path.display()),
    );

    let (sd, h) = spawn_stub_dispatcher(sock.clone(), StubMode::EchoAuthHeader);
    let _stub = StubGuard {
        shutdown: sd,
        handle: Some(h),
    };
    let (child, listen) = spawn_dispatch_web_with_config(&sock, Some(&cfg));
    let _web = WebGuard { child: Some(child) };

    let (status, _head, body) = http_request(
        &listen,
        "GET /api/v1/jobs HTTP/1.1\r\n\
         Host: localhost\r\n\
         Authorization: Bearer v4.public.clientside\r\n\
         Connection: close\r\n\r\n",
    )
    .unwrap();
    assert_eq!(status, 200);
    let body = String::from_utf8_lossy(&body);
    assert!(
        body.trim() == "Bearer v4.public.clientside",
        "client header was overwritten or dropped: {body:?}"
    );
}

#[test]
fn proxy_sends_no_authorization_when_no_token_configured() {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("api.sock");

    let (sd, h) = spawn_stub_dispatcher(sock.clone(), StubMode::EchoAuthHeader);
    let _stub = StubGuard {
        shutdown: sd,
        handle: Some(h),
    };
    let (child, listen) = spawn_dispatch_web(&sock);
    let _web = WebGuard { child: Some(child) };

    let (status, _head, body) = http_request(
        &listen,
        "GET /api/v1/jobs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert_eq!(status, 200);
    let body = String::from_utf8_lossy(&body);
    assert!(
        body.trim() == "<none>",
        "auth header was unexpectedly present: {body:?}"
    );
}

#[test]
fn dispatch_web_fails_fast_when_viewer_token_file_missing() {
    // dispatch-web should refuse to start (and not bind its TCP
    // listener) when the configured token file is missing. We can't
    // assert on exit code easily without racing the TCP probe in
    // spawn_dispatch_web, so just check the binary exits non-zero.
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("api.sock");
    let cfg = write_config(
        tmp.path(),
        &format!(
            "viewer_token_path = '{}'\n",
            tmp.path().join("does-not-exist").display()
        ),
    );

    let port = ephemeral_port();
    let listen = format!("127.0.0.1:{port}");
    let out = Command::new(bin())
        .args([
            "serve",
            "--listen",
            &listen,
            "--socket",
            sock.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
        ])
        .output()
        .expect("run dispatch-web serve");
    assert!(!out.status.success(), "expected non-zero exit");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("viewer token"),
        "stderr did not mention viewer token: {stderr}"
    );
}


/// The uds-http-backed apis get the body re-framed with a
/// Content-Length, and an over-cap body never reaches them.
#[test]
fn designer_proxy_bounds_and_reframes_the_request_body() {
    let tmp = tempfile::tempdir().unwrap();
    let dispatcher = tmp.path().join("api.sock");
    let designer = tmp.path().join("designer.sock");
    let (sd, h) = spawn_stub_dispatcher(designer.clone(), StubMode::EchoBody);
    let _stub = StubGuard {
        shutdown: sd,
        handle: Some(h),
    };
    let cfg = write_config(
        tmp.path(),
        &format!("designer_api_socket = '{}'\n", designer.display()),
    );
    let (child, listen) = spawn_dispatch_web_with_config(&dispatcher, Some(&cfg));
    let _web = WebGuard { child: Some(child) };

    let chunked = "POST /designer/v1/recipes/lint HTTP/1.1\r\n\
                   Host: localhost\r\n\
                   Transfer-Encoding: chunked\r\n\
                   Connection: close\r\n\
                   \r\n\
                   5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let (status, _head, body) = http_request(&listen, chunked).unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"hello world", "the api saw no Content-Length framing");

    let over = format!(
        "POST /designer/v1/recipes/lint HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        16 * 1024 * 1024 + 1
    );
    let (status, _head, _body) = http_request(&listen, &over).unwrap();
    assert_eq!(status, 413);
}

/// T4 of the 2026-10-07 dispatch-web review: the SPA's security headers
/// are added only where absent, so an artifact the dispatcher serves under
/// its own `sandbox` policy keeps it.
#[test]
fn a_proxied_artifact_keeps_the_dispatchers_sandbox_policy() {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("api.sock");
    let (sd, h) = spawn_stub_dispatcher(sock.clone(), StubMode::SandboxedArtifact);
    let _stub = StubGuard {
        shutdown: sd,
        handle: Some(h),
    };
    let (child, listen) = spawn_dispatch_web(&sock);
    let _web = WebGuard { child: Some(child) };
    let (status, head, _) = http_request(
        &listen,
        "GET /api/v1/image-tests/runs/R1/artifacts/report.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert_eq!(status, 200);
    let head = head.to_ascii_lowercase();
    assert!(head.contains("content-security-policy: sandbox"), "{head}");
    assert!(!head.contains("script-src"), "the SPA's policy replaced the artifact's: {head}");
    assert!(head.contains("x-frame-options: sameorigin"), "the test-report popup frames it: {head}");
    let (_, head, _) = http_request(
        &listen,
        "GET /api/v1/image-tests/x/artifact/report.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(head.to_ascii_lowercase().contains("x-frame-options: deny"), "only the artifact route: {head}");
}
