//! Argument contract for the `designer-mcp` binary.

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_smech-curate-mcp");

#[test]
fn unknown_subcommand_exits_2_with_usage() {
    let out = Command::new(BIN).arg("bogus").output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("unknown subcommand \"bogus\"") && err.contains("usage:"), "{err}");
}

#[test]
fn help_prints_usage_with_the_default_socket() {
    let out = Command::new(BIN).arg("--help").output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("/run/designer-api/designer-api.sock"), "{err}");
}

#[test]
fn version_prints_the_binary_name() {
    let out = Command::new(BIN).arg("version").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("designer-mcp "));
}

#[test]
fn serve_against_a_missing_socket_fails() {
    let t = tempfile::tempdir().unwrap();
    let token = t.path().join("token");
    std::fs::write(&token, "v4.public.x").unwrap();
    std::fs::set_permissions(&token, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let out = Command::new(BIN)
        .args(["serve", "--socket"])
        .arg(t.path().join("absent.sock"))
        .arg("--token-file")
        .arg(&token)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}
