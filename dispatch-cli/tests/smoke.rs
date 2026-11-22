//! Binary-level smoke for dispatch-cli: argv handling, exit codes and the error surface.

use std::io::Read;
use std::process::{Command, Stdio};

fn cli_bin() -> std::path::PathBuf {
    // CARGO_BIN_EXE_<name> is set by cargo for the binary defined in
    // this crate's [[bin]] block.
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_smech-dispatch-cli"))
}

#[test]
fn version_prints_version_and_wire_api() {
    let out = Command::new(cli_bin())
        .arg("version")
        .output()
        .expect("run dispatch-cli version");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.starts_with("dispatch-cli "), "stdout = {s:?}");
    assert!(s.contains("wire api v"), "stdout = {s:?}");
}

#[test]
fn no_subcommand_prints_usage_to_stderr_exit_2() {
    let out = Command::new(cli_bin())
        .output()
        .expect("run dispatch-cli with no args");
    assert_eq!(out.status.code(), Some(2));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("usage"), "stderr = {s:?}");
}

#[test]
fn unknown_subcommand_prints_usage_to_stderr_exit_2() {
    let out = Command::new(cli_bin())
        .arg("frobnicate")
        .output()
        .expect("run dispatch-cli frobnicate");
    assert_eq!(out.status.code(), Some(2));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("unknown subcommand"), "stderr = {s:?}");
    assert!(s.contains("frobnicate"), "stderr = {s:?}");
}

#[test]
fn cancel_without_job_id_errors_with_usage() {
    let out = Command::new(cli_bin())
        .arg("cancel")
        .output()
        .expect("run dispatch-cli cancel");
    assert_eq!(out.status.code(), Some(2));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("cancel requires JOB_ID"), "stderr = {s:?}");
}

#[test]
fn submit_without_registry_errors_with_usage() {
    let out = Command::new(cli_bin())
        .arg("submit")
        .output()
        .expect("run dispatch-cli submit");
    assert_eq!(out.status.code(), Some(2));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("--registry"), "stderr = {s:?}");
}

#[test]
fn submit_registry_without_recipe_errors_with_usage() {
    let out = Command::new(cli_bin())
        .args(["submit", "--registry", "dev"])
        .output()
        .expect("run dispatch-cli submit");
    assert_eq!(out.status.code(), Some(2));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("requires --recipe"), "stderr = {s:?}");
}

/// Writing to a closed pipe must NOT panic. Rust's runtime ignores
/// SIGPIPE by default; the CLI restores it to SIG_DFL so the
/// kernel terminates us cleanly (status 141 = 128 + SIGPIPE)
/// rather than letting println!'s EPIPE bubble into a "failed
/// printing to stdout: Broken pipe" panic.
///
/// We spawn `dispatch-cli version`, capture stdout via a pipe we
/// immediately close, and assert that stderr never contains a
/// panic stacktrace. The exit code on success is either 0 (we
/// finished writing before the close) or 141 (SIGPIPE) -- both
/// acceptable; what's *not* acceptable is 101 / 134 (panic/abort).
#[test]
fn closed_stdout_pipe_does_not_panic() {
    let mut child = Command::new(cli_bin())
        .arg("version")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dispatch-cli version");
    // Close the read side of stdout immediately. Any subsequent
    // write from the child triggers SIGPIPE.
    drop(child.stdout.take());
    let mut stderr_buf = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut stderr_buf);
    }
    let status = child.wait().expect("wait");
    assert!(
        !stderr_buf.contains("panicked"),
        "stderr contained a panic stacktrace: {stderr_buf:?}"
    );
    // Either we finished before the drop noticed (status 0) or we
    // got killed by SIGPIPE (signaled; status.code() is None on
    // Unix when a signal terminates the child).
    let code = status.code();
    assert!(
        code == Some(0) || code.is_none(),
        "unexpected exit code: {status:?}"
    );
}

#[test]
fn token_on_argv_warns() {
    // A real socket path lets resolve_socket pass so resolve_token runs;
    // the connect then fails, but the --token warning must have printed.
    let out = Command::new(cli_bin())
        .env_remove("DISPATCH_TOKEN")
        .args(["submit", "--registry", "dev", "--recipe", "hello", "--socket", "/nonexistent/dispatch.sock", "--token", "SECRET"])
        .output()
        .expect("run");
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("warning: --token exposes"), "stderr = {s:?}");
    assert!(!s.contains("no token"), "token was accepted, stderr = {s:?}");
}

#[test]
fn token_file_is_accepted_without_warning() {
    let tok_path = std::env::temp_dir().join(format!("dispatch-cli-tok-{}", std::process::id()));
    std::fs::write(&tok_path, "v4.public.TOKENBYTES\n").unwrap();
    let out = Command::new(cli_bin())
        .env_remove("DISPATCH_TOKEN")
        .args(["submit", "--registry", "dev", "--recipe", "hello", "--socket", "/nonexistent/dispatch.sock", "--token-file"])
        .arg(&tok_path)
        .output()
        .expect("run");
    let _ = std::fs::remove_file(&tok_path);
    let s = String::from_utf8_lossy(&out.stderr);
    // token-file path taken: no warning, no "no token", reaches connect.
    assert!(!s.contains("warning: --token exposes"), "stderr = {s:?}");
    assert!(!s.contains("no token"), "stderr = {s:?}");
    assert!(s.contains("connect"), "should fail at connect, stderr = {s:?}");
}

#[test]
fn help_after_a_command_prints_help_and_runs_nothing() {
    // A socket that cannot exist: reaching connect would fail loudly.
    let out = Command::new(cli_bin())
        .env("DISPATCH_SOCKET", "/nonexistent/dispatch.sock")
        .env_remove("DISPATCH_TOKEN")
        .args(["submit", "--registry", "dev", "--recipe", "hello", "--help"])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(0));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("submit --recipe-path PATH"), "stdout = {s:?}");
    assert!(out.stderr.is_empty(), "stderr = {:?}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn help_lists_every_layout_repo_flag() {
    let out = Command::new(cli_bin()).arg("--help").output().expect("run");
    assert_eq!(out.status.code(), Some(0));
    let s = String::from_utf8_lossy(&out.stdout);
    for flag in ["--primary]", "--watch-upstream", "--watch-cve", "--watch-bump"] {
        assert!(s.contains(flag), "{flag} missing from help: {s}");
    }
}

#[test]
fn set_repo_usage_lists_the_watch_flags() {
    let out = Command::new(cli_bin()).args(["layout", "set-repo"]).output().expect("run");
    assert_eq!(out.status.code(), Some(2));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("--watch-upstream on|off"), "stderr = {s:?}");
}

#[test]
fn a_recipe_named_help_is_submitted_not_treated_as_help() {
    let out = Command::new(cli_bin())
        .env("DISPATCH_TOKEN", "t")
        .args(["submit", "--registry", "r", "--recipe", "help", "--socket", "/nonexistent/dispatch.sock"])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "stdout = {:?}", String::from_utf8_lossy(&out.stdout));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("connect"), "stderr = {s:?}");
}

fn submit_usage(args: &[&str]) -> String {
    let out = Command::new(cli_bin())
        .env("DISPATCH_SOCKET", "/nonexistent/dispatch.sock")
        .env("DISPATCH_TOKEN", "t")
        .arg("submit")
        .args(args)
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2), "stderr = {:?}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn submit_recipe_path_requires_a_stage_repo() {
    assert!(submit_usage(&["--recipe-path", "x"]).contains("requires --stage-repo"));
}

#[test]
fn submit_recipe_path_refuses_a_recipe_name() {
    let s = submit_usage(&["--recipe-path", "x", "--stage-repo", "s", "--recipe", "r"]);
    assert!(s.contains("must not set --recipe"), "stderr = {s:?}");
}

#[test]
fn submit_refuses_both_registry_and_recipe_path() {
    let s = submit_usage(&["--registry", "r", "--recipe-path", "x"]);
    assert!(s.contains("exactly one of --registry or --recipe-path"), "stderr = {s:?}");
}

#[test]
fn connect_failure_exits_1() {
    let out = Command::new(cli_bin())
        .env("DISPATCH_SOCKET", "/nonexistent/dispatch.sock")
        .env("DISPATCH_TOKEN", "t")
        .arg("registries")
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("connect /nonexistent/dispatch.sock"), "stderr = {s:?}");
}

fn against_status(status: u16, body: &'static str) -> std::process::Output {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("d.sock");
    let handle = uds_http::serve_unix(&socket, 1, move |_req| uds_http::HttpResponse::json(status, body))
        .unwrap();
    let out = Command::new(cli_bin())
        .env("DISPATCH_SOCKET", &socket)
        .env("DISPATCH_TOKEN", "t")
        .arg("registries")
        .output()
        .expect("run");
    handle.shutdown();
    out
}

#[test]
fn daemon_refusals_exit_1_with_the_structured_error() {
    let out = against_status(403, r#"{"status":403,"code":"forbidden","message":"nope"}"#);
    assert_eq!(out.status.code(), Some(1));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("daemon: 403 forbidden -- nope"), "stderr = {s:?}");

    let out = against_status(500, "plain boom");
    assert_eq!(out.status.code(), Some(1));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("daemon: 500  -- plain boom"), "stderr = {s:?}");
}
