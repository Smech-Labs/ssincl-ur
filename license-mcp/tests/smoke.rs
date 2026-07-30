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
fn binary_serve_without_data_dir_and_no_resolution_exits_two() {
    // Scrub both fallback sources (env var, $HOME deploy.env) so
    // the run is hermetic regardless of the host's deployment.
    let tmp = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_license-mcp");
    let output = Command::new(bin)
        .arg("serve")
        .env_remove("URLINUX_DATA_ROOT")
        .env("HOME", tmp.path())
        .output()
        .expect("spawn license-mcp");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(2), "stderr = {stderr}");
    assert!(
        stderr.contains("data-root") && stderr.contains("URLINUX_DATA_ROOT"),
        "stderr should name the positional and the fallbacks: {stderr}"
    );
}

#[test]
fn binary_serve_resolves_data_dir_from_env_var_suffixed_license() {
    // EOF on stdin: the server resolves <root>/license, inits the
    // journal there, sees EOF, exits 0.
    let tmp = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_license-mcp");
    let output = Command::new(bin)
        .arg("serve")
        .env("URLINUX_DATA_ROOT", tmp.path())
        .stdin(Stdio::null())
        .output()
        .expect("spawn license-mcp");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(0), "stderr = {stderr}");
    assert!(
        tmp.path().join("license").join("journal.sqlite").is_file(),
        "journal should land under <root>/license: {stderr}"
    );
}

#[test]
fn binary_serve_with_empty_stdin_exits_zero_after_journal_init() {
    // Hand the server a fresh temp dir and EOF on stdin. The
    // serve loop should open / migrate the journal, see EOF, and
    // exit cleanly. Also confirms journal.sqlite landed on disk.
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("license-data");
    let bin = env!("CARGO_BIN_EXE_license-mcp");

    let child = Command::new(bin)
        .args(["serve", data_dir.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn license-mcp serve");
    let output = child.wait_with_output().expect("wait on license-mcp serve");
    assert!(
        output.status.success(),
        "serve exit was {:?}; stderr = {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    // The argument is the data root; the journal lands under <root>/license.
    assert!(
        data_dir.join("license").join("journal.sqlite").is_file(),
        "serve must create journal.sqlite under <root>/license"
    );
}

#[test]
fn binary_serve_handles_initialize_and_tools_list_roundtrip() {
    // End-to-end MCP smoke: send two JSON-RPC requests on stdin,
    // assert both responses come back framed correctly with the
    // expected protocol shape. Validates the full stack: argv
    // parsing -> Journal::open_or_init -> mcp::serve_stdio ->
    // handle_line -> stdout. The cheapest "real server actually
    // works" gate.
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("license-data");
    let bin = env!("CARGO_BIN_EXE_license-mcp");

    let mut child = Command::new(bin)
        .args(["serve", data_dir.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn license-mcp serve");

    let mut stdin = child.stdin.take().expect("captured stdin");
    let req_init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#;
    let req_tools = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    writeln!(stdin, "{req_init}").unwrap();
    writeln!(stdin, "{req_tools}").unwrap();
    drop(stdin);

    let output = child.wait_with_output().expect("wait on license-mcp serve");
    assert!(
        output.status.success(),
        "serve exit was {:?}; stderr = {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("stdout is utf-8");
    let mut lines = stdout.lines();
    let init_line = lines.next().expect("initialize response present");
    let tools_line = lines.next().expect("tools/list response present");

    let init_resp: serde_json::Value =
        serde_json::from_str(init_line).expect("initialize is valid JSON");
    assert_eq!(init_resp["jsonrpc"], "2.0");
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "license-mcp");

    let tools_resp: serde_json::Value =
        serde_json::from_str(tools_line).expect("tools/list is valid JSON");
    assert_eq!(tools_resp["id"], 2);
    let names: Vec<String> = tools_resp["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    for expected in [
        "scan",
        "resolve_unknown",
        "corpus_stats",
        "pattern_list",
        "pattern_inspect",
        "pattern_promote",
        "pattern_retire",
        "blacklist_add",
        "blacklist_list",
        "blacklist_retire",
        "translation_add",
        "translation_list",
        "translation_retire",
    ] {
        assert!(
            names.contains(&expected.to_string()),
            "tools/list missing {expected}; got {names:?}"
        );
    }
}
