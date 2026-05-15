use std::process::Command;

fn pkg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pkg")
}

#[test]
fn verify_returns_json_error_when_flag_set() {
    let out = Command::new(pkg_bin())
        .args(["--json", "verify", "anything"])
        .output()
        .expect("spawn");
    assert!(!out.status.success(), "expected non-zero exit");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let parsed: serde_json::Value =
        serde_json::from_str(stderr.trim()).expect("stderr must be JSON when --json is set");
    assert_eq!(parsed["ok"], serde_json::Value::Bool(false));
    assert!(parsed["error"].as_str().unwrap().contains("not implemented"));
}

#[test]
fn search_with_empty_repo_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(pkg_bin())
        .args([
            "--repo",
            tmp.path().to_str().unwrap(),
            "search",
            "anything",
        ])
        .output()
        .expect("spawn");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("no matches"));
}

#[test]
fn search_json_shape() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(pkg_bin())
        .args([
            "--json",
            "--repo",
            tmp.path().to_str().unwrap(),
            "search",
            "anything",
        ])
        .output()
        .expect("spawn");
    assert!(out.status.success());
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be JSON");
    assert_eq!(parsed["ok"], serde_json::Value::Bool(true));
    assert!(parsed["hits"].is_array());
}
