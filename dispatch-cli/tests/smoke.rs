//! Surface smoke for dispatch-cli: the binary builds and the
//! `version` subcommand prints something usable. Wire-talking tests
//! live alongside the daemon (dispatcher's integration tests) since
//! they need a live UDS; the CLI's own tests cover only argv parsing
//! and the version path.

use std::process::Command;

fn cli_bin() -> std::path::PathBuf {
    // CARGO_BIN_EXE_<name> is set by cargo for the binary defined in
    // this crate's [[bin]] block.
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_dispatch-cli"))
}

#[test]
fn version_prints_version_and_wire_api() {
    let out = Command::new(cli_bin())
        .arg("version")
        .output()
        .expect("run dispatch-cli version");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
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
fn submit_with_no_socket_set_errors() {
    // Clear env so we don't accidentally pick up a real socket.
    let out = Command::new(cli_bin())
        .env_remove("DISPATCH_SOCKET")
        .env_remove("DISPATCH_TOKEN")
        .arg("submit")
        .arg("--registry")
        .arg("dev")
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("no socket"), "stderr = {s:?}");
}
