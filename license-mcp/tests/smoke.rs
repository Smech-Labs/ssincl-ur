//! Scaffold smoke tests: prove the crate builds, the library is
//! linkable, and the binary's argv-parsing paths exit cleanly.

use std::process::Command;

#[test]
fn version_constant_matches_cargo_pkg_version() {
    assert_eq!(license_mcp::VERSION, env!("CARGO_PKG_VERSION"));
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
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "stdout did not contain crate version: {stdout}"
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
fn binary_serve_subcommand_reports_not_implemented_and_exits_two() {
    // The serve path is the MVP target. Until it lands, the
    // scaffold reports not-implemented with exit 2 so a caller
    // sees an actionable failure instead of a silent zero.
    let (code, _stdout, stderr) = run(&["serve", "/tmp/license-mcp-scaffold"]);
    assert_eq!(code, 2, "stderr = {stderr}");
    assert!(
        stderr.contains("not implemented"),
        "stderr did not surface the not-implemented marker: {stderr}"
    );
}
