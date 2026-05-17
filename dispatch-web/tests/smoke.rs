//! Surface smoke for dispatch-web: the binary builds, `version`
//! prints, `check-config` accepts / rejects what it should, and a
//! freshly-bound server serves the index.html stub at `/`.
//!
//! Full proxy behaviour against a stub dispatcher lands in the
//! implementing phase.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::time::Duration;

fn bin() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_dispatch-web"))
}

#[test]
fn version_prints_name_and_version() {
    let out = Command::new(bin())
        .arg("version")
        .output()
        .expect("run dispatch-web version");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.starts_with("dispatch-web "), "stdout = {s:?}");
}

#[test]
fn no_subcommand_prints_usage_exit_2() {
    let out = Command::new(bin())
        .output()
        .expect("run dispatch-web with no args");
    assert_eq!(out.status.code(), Some(2));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("usage"), "stderr = {s:?}");
}

#[test]
fn unknown_subcommand_prints_usage_exit_2() {
    let out = Command::new(bin())
        .arg("frobnicate")
        .output()
        .expect("run dispatch-web frobnicate");
    assert_eq!(out.status.code(), Some(2));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("unknown subcommand"), "stderr = {s:?}");
}

#[test]
fn check_config_accepts_minimal_toml() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), "").unwrap();
    let out = Command::new(bin())
        .arg("check-config")
        .arg(tmp.path())
        .output()
        .expect("run dispatch-web check-config");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ok");
}

#[test]
fn check_config_rejects_empty_socket_path() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), "socket_path = \"\"\n").unwrap();
    let out = Command::new(bin())
        .arg("check-config")
        .arg(tmp.path())
        .output()
        .expect("run dispatch-web check-config");
    assert!(!out.status.success());
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("socket_path"), "stderr = {s:?}");
}

#[test]
fn check_config_rejects_missing_file() {
    let out = Command::new(bin())
        .arg("check-config")
        .arg("/nonexistent/dispatch-web.toml")
        .output()
        .expect("run dispatch-web check-config");
    assert!(!out.status.success());
}

#[test]
fn serve_returns_index_html_at_root_with_bundle_and_style_links() {
    let port = ephemeral_port();
    let listen = format!("127.0.0.1:{port}");
    let mut child = Command::new(bin())
        .args(["serve", "--listen", &listen, "--socket", "/tmp/unused.sock"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn dispatch-web serve");

    let body = match wait_for_get(&listen, "/", Duration::from_secs(5)) {
        Ok(b) => b,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("GET /: {e}");
        }
    };
    let _ = child.kill();
    let _ = child.wait();

    // Shell links the SPA + stylesheet by path; the actual SPA is
    // served as a separate request.
    assert!(body.contains("dispatch-web"), "body = {body:?}");
    assert!(body.contains("/bundle.js"), "body = {body:?}");
    assert!(body.contains("/style.css"), "body = {body:?}");
}

#[test]
fn serve_returns_bundle_js() {
    let port = ephemeral_port();
    let listen = format!("127.0.0.1:{port}");
    let mut child = Command::new(bin())
        .args(["serve", "--listen", &listen, "--socket", "/tmp/unused.sock"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn dispatch-web serve");

    let result = wait_for_get_full(&listen, "/bundle.js", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();

    let (head, body) = result.expect("GET /bundle.js");
    assert!(
        head.to_ascii_lowercase().contains("content-type: application/javascript"),
        "headers = {head}"
    );
    assert!(body.contains("dispatch-web SPA"), "bundle body marker missing");
}

#[test]
fn serve_returns_style_css() {
    let port = ephemeral_port();
    let listen = format!("127.0.0.1:{port}");
    let mut child = Command::new(bin())
        .args(["serve", "--listen", &listen, "--socket", "/tmp/unused.sock"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn dispatch-web serve");

    let result = wait_for_get_full(&listen, "/style.css", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();

    let (head, _body) = result.expect("GET /style.css");
    assert!(
        head.to_ascii_lowercase().contains("content-type: text/css"),
        "headers = {head}"
    );
}

#[test]
fn serve_api_proxy_path_returns_502_when_uds_missing() {
    // No dispatcher behind /tmp/dispatch-web-smoke-nonexistent.sock --
    // proxy should answer 502 (rather than crash) and stay alive for
    // subsequent requests. End-to-end forwarding against a real stub
    // dispatcher lives in tests/proxy.rs.
    let port = ephemeral_port();
    let listen = format!("127.0.0.1:{port}");
    let mut child = Command::new(bin())
        .args([
            "serve",
            "--listen",
            &listen,
            "--socket",
            "/tmp/dispatch-web-smoke-nonexistent.sock",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn dispatch-web serve");

    let result = wait_for_status(&listen, "/api/v1/runs", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();

    let status = result.expect("GET /api/v1/runs");
    assert_eq!(status, 502);
}

fn ephemeral_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

fn wait_for_get(addr: &str, path: &str, deadline: Duration) -> Result<String, String> {
    wait_for_get_full(addr, path, deadline).map(|(_, body)| body)
}

fn wait_for_get_full(
    addr: &str,
    path: &str,
    deadline: Duration,
) -> Result<(String, String), String> {
    let start = std::time::Instant::now();
    let mut last_err = String::new();
    while start.elapsed() < deadline {
        match try_get_full(addr, path) {
            Ok((_status, head, body)) => return Ok((head, body)),
            Err(e) => last_err = e,
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!("timed out: last error {last_err}"))
}

fn wait_for_status(addr: &str, path: &str, deadline: Duration) -> Result<u16, String> {
    let start = std::time::Instant::now();
    let mut last_err = String::new();
    while start.elapsed() < deadline {
        match try_get(addr, path) {
            Ok((status, _)) => return Ok(status),
            Err(e) => last_err = e,
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!("timed out: last error {last_err}"))
}

fn try_get(addr: &str, path: &str) -> Result<(u16, String), String> {
    let (status, _head, body) = try_get_full(addr, path)?;
    Ok((status, body))
}

fn try_get_full(addr: &str, path: &str) -> Result<(u16, String, String), String> {
    let mut s = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).map_err(|e| format!("read: {e}"))?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").ok_or("no header/body split")?;
    let first_line = head.lines().next().ok_or("empty response")?;
    let status: u16 = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("bad status line: {first_line:?}"))?;
    Ok((status, head.to_string(), body.to_string()))
}
