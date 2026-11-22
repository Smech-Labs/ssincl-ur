//! The license-mcp binary: argv handling, fail-closed startup, and one
//! JSON-RPC tool call relayed to a stub license-api socket.

use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn version_constant_is_the_baked_build_version() {
    assert_eq!(license_mcp::VERSION, version_stamp::VERSION);
    assert_ne!(license_mcp::VERSION, env!("CARGO_PKG_VERSION"));
}

fn run(args: &[&str]) -> (i32, String, String) {
    let bin = env!("CARGO_BIN_EXE_smech-license-mcp");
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
    let bin = env!("CARGO_BIN_EXE_smech-license-mcp");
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
    let bin = env!("CARGO_BIN_EXE_smech-license-mcp");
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
    std::fs::set_permissions(&token, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let bin = env!("CARGO_BIN_EXE_smech-license-mcp");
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
    let bin = env!("CARGO_BIN_EXE_smech-license-mcp");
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
    std::fs::set_permissions(&token, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let server = stub_api(socket.clone());

    let bin = env!("CARGO_BIN_EXE_smech-license-mcp");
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

/// A stub license-api that answers each request by its path and
/// records the request lines, until the test drops the listener.
fn routing_stub(socket: std::path::PathBuf) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    use std::io::{BufRead, BufReader, Read};
    use std::os::unix::net::UnixListener;
    let listener = UnixListener::bind(&socket).expect("bind stub socket");
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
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
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).ok();
            let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
            log.lock().unwrap().push(path.clone());
            let payload = match path.as_str() {
                "/license/v1/scan/begin" => r#"{"session_id":"S1"}"#,
                "/license/v1/scan/finish" => r#"{"scan_id":"X1","aggregate":{"spdx":"MIT"}}"#,
                _ => "{}",
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            );
            stream.write_all(head.as_bytes()).ok();
            stream.write_all(payload.as_bytes()).ok();
        }
    });
    seen
}

#[test]
fn binary_serve_speaks_json_rpc_and_survives_bad_lines() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("stub.sock");
    let token = tmp.path().join("tok");
    std::fs::write(&token, "v4.public.stub\n").unwrap();
    std::fs::set_permissions(&token, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let seen = routing_stub(socket.clone());

    let mut child = Command::new(env!("CARGO_BIN_EXE_smech-license-mcp"))
        .args(["serve", "--socket", socket.to_str().unwrap(), "--token-file", token.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn license-mcp serve");
    let huge = format!(r#"{{"jsonrpc":"2.0","id":9,"method":"ping","params":{{"pad":"{}"}}}}"#, "x".repeat(1 << 20));
    let lines = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#.to_string(),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.to_string(),
        "this is not json".to_string(),
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":5}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":4,"method":"no/such"}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"scan","arguments":{"submissions":[{"label":"a.c","bytes_base64":"eA=="}]}}}"#.to_string(),
        huge,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"nonesuch","arguments":{}}}"#.to_string(),
    ];
    let mut stdin = child.stdin.take().unwrap();
    for l in &lines {
        writeln!(stdin, "{l}").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "exit {:?}; stderr = {stderr}", output.status.code());

    let replies: Vec<serde_json::Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("every reply line is JSON"))
        .collect();
    assert_eq!(replies.len(), 8, "{replies:?}");
    let by_id = |id: i64| replies.iter().find(|r| r["id"] == id).unwrap_or_else(|| panic!("no reply {id}"));
    assert_eq!(by_id(1)["result"]["serverInfo"]["name"], "license-mcp");
    let tools = by_id(2)["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "scan"));
    assert!(replies.iter().any(|r| r["id"].is_null() && r["error"]["code"] == -32700));
    assert_eq!(by_id(3)["error"]["code"], -32602);
    assert_eq!(by_id(4)["error"]["code"], -32601);
    assert_eq!(by_id(5)["result"]["isError"], false, "{}", by_id(5));
    let text = by_id(5)["result"]["content"][0]["text"].as_str().unwrap();
    let scanned: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(scanned["scan_id"], "X1");
    assert!(by_id(9)["result"].is_object());
    assert_eq!(by_id(6)["error"]["code"], -32601);

    let paths = seen.lock().unwrap().clone();
    let scan: Vec<&str> = paths.iter().map(String::as_str).filter(|p| p.contains("/scan/")).collect();
    assert_eq!(scan, ["/license/v1/scan/begin", "/license/v1/scan/chunk", "/license/v1/scan/finish"]);
}
