//! Scaffold smoke tests: prove the crate builds, the library is
//! linkable, the binary's argv-parsing paths exit cleanly, and
//! the MCP serve loop completes a real JSON-RPC roundtrip
//! against a temp-dir journal.

use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn version_constant_is_the_baked_build_version() {
    assert_eq!(license_mcp::VERSION, version_stamp::VERSION);
    assert_ne!(license_mcp::VERSION, env!("CARGO_PKG_VERSION"));
}

#[test]
fn error_type_displays_not_implemented_variant() {
    // The scaffold's NotImplemented variant must format with a
    // recognizable prefix so callers can match on the message
    // shape while real variants are still landing.
    let e = license_mcp::Error::NotImplemented("scan engine");
    let msg = format!("{e}");
    assert!(msg.contains("not implemented"), "msg = {msg}");
    assert!(msg.contains("scan engine"), "msg = {msg}");
}

fn run(args: &[&str]) -> (i32, String, String) {
    let bin = env!("CARGO_BIN_EXE_license-mcp");
    let output = Command::new(bin)
        .args(args)
        .output()
        .expect("spawn license-mcp");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let code = output.status.code().expect("license-mcp exited via signal");
    (code, stdout, stderr)
}

#[test]
fn binary_version_prints_to_stdout_and_exits_zero() {
    let (code, stdout, _stderr) = run(&["version"]);
    assert_eq!(code, 0);
    assert!(
        stdout.contains(version_stamp::VERSION),
        "stdout did not contain build version: {stdout}"
    );
}

#[test]
fn binary_help_prints_usage_and_exits_zero() {
    // help is a SUCCESS exit (not 2) so `license-mcp help` in
    // a script doesn't trip set -e. Usage goes to stderr by
    // convention so stdout stays parseable.
    let (code, _stdout, stderr) = run(&["help"]);
    assert_eq!(code, 0);
    assert!(stderr.contains("license-mcp"), "stderr = {stderr}");
    assert!(stderr.contains("serve"), "stderr = {stderr}");
    assert!(stderr.contains("version"), "stderr = {stderr}");
}

#[test]
fn binary_no_args_prints_usage_and_exits_zero() {
    let (code, _stdout, stderr) = run(&[]);
    assert_eq!(code, 0);
    assert!(stderr.contains("license-mcp"), "stderr = {stderr}");
}

#[test]
fn binary_unknown_subcommand_exits_two() {
    let (code, _stdout, stderr) = run(&["nonesuch"]);
    assert_eq!(code, 2, "stderr = {stderr}");
    assert!(stderr.contains("unknown subcommand"), "stderr = {stderr}");
}

#[test]
fn binary_serve_refuses_a_bare_positional() {
    // A data root used to be positional. Accepting one now would let a
    // caller point the client back at a journal.
    let tmp = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_license-mcp");
    let output = Command::new(bin)
        .args(["serve", tmp.path().to_str().unwrap()])
        .output()
        .expect("spawn license-mcp");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(2), "stderr = {stderr}");
    assert!(
        stderr.contains("unexpected argument"),
        "stderr should refuse the positional: {stderr}"
    );
}

#[test]
fn binary_serve_fails_closed_without_a_token() {
    // No token file, so nothing to authenticate with. Dying here is the
    // contract: a session that cannot authenticate has nothing to offer.
    let tmp = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_license-mcp");
    let output = Command::new(bin)
        .args(["serve"])
        .env("HOME", tmp.path())
        .env_remove("XDG_CONFIG_HOME")
        .stdin(Stdio::null())
        .output()
        .expect("spawn license-mcp");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(1), "stderr = {stderr}");
    assert!(stderr.contains("read token"), "stderr = {stderr}");
}

#[test]
fn binary_serve_fails_closed_on_an_unreachable_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let token = tmp.path().join("tok");
    std::fs::write(&token, "v4.public.notarealtoken\n").unwrap();
    let bin = env!("CARGO_BIN_EXE_license-mcp");
    let output = Command::new(bin)
        .args([
            "serve",
            "--socket",
            tmp.path().join("absent.sock").to_str().unwrap(),
            "--token-file",
            token.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn license-mcp");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(1), "stderr = {stderr}");
    assert!(stderr.contains("connect"), "stderr = {stderr}");
}

#[test]
fn binary_serve_never_opens_a_journal() {
    // The boundary this binary exists to draw: it holds a socket and a
    // token, and touches no state tree. Re-rooting is gone, so the only
    // way to observe it is that a failed start creates nothing.
    let tmp = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_license-mcp");
    let _ = Command::new(bin)
        .args(["serve"])
        .env("HOME", tmp.path())
        .env_remove("XDG_CONFIG_HOME")
        .stdin(Stdio::null())
        .output()
        .expect("spawn license-mcp");
    assert!(
        !tmp.path().join("var").exists(),
        "the client must not create a state tree"
    );
}

/// A minimal HTTP/1.1 server on a unix socket: enough to answer the
/// startup probe and one tool call, so the client half is exercised end
/// to end -- argv, token, connect, probe, serve_stdio, route, response
/// -- without needing a real license-api.
fn stub_api(socket: std::path::PathBuf) -> std::thread::JoinHandle<()> {
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;
    let listener = UnixListener::bind(&socket).expect("bind stub socket");
    std::thread::spawn(move || {
        for stream in listener.incoming().take(2) {
            let Ok(mut stream) = stream else { return };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let mut len = 0usize;
            reader.read_line(&mut line).ok();
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            if len > 0 {
                use std::io::Read;
                let mut body = vec![0u8; len];
                reader.read_exact(&mut body).ok();
            }
            let payload = br#"{"count":0,"tokens":[]}"#;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            );
            stream.write_all(head.as_bytes()).ok();
            stream.write_all(payload).ok();
            stream.flush().ok();
        }
    })
}

#[test]
fn binary_serve_round_trips_a_tool_call_against_the_api() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("stub.sock");
    let token = tmp.path().join("tok");
    std::fs::write(&token, "v4.public.stub\n").unwrap();
    let server = stub_api(socket.clone());

    let bin = env!("CARGO_BIN_EXE_license-mcp");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--socket",
            socket.to_str().unwrap(),
            "--token-file",
            token.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn license-mcp serve");

    let mut stdin = child.stdin.take().expect("captured stdin");
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"blacklist_list","arguments":{{}}}}}}"#
    )
    .unwrap();
    drop(stdin);

    let output = child.wait_with_output().expect("wait on license-mcp serve");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "exit {:?}; stderr = {stderr}", output.status.code());
    let stdout = String::from_utf8(output.stdout).expect("stdout is utf-8");
    assert!(stdout.contains("\"isError\":false"), "stdout = {stdout}");
    assert!(stdout.contains("tokens"), "stdout = {stdout}");
    let _ = server.join();
}
