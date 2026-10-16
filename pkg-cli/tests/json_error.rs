mod support;

use support::pkg_bin;

use std::process::Command;

#[test]
fn verify_error_is_json_when_flag_set() {
    // Empty state: nothing is installed, so `verify` fails -- and with --json
    // the failure must be a JSON object on stderr, not a bare line.
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args([
            "--json",
            "--state-root",
            tmp.path().to_str().unwrap(),
            "verify",
            "anything",
        ])
        .output()
        .expect("spawn");
    assert!(!out.status.success(), "expected non-zero exit");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let parsed: serde_json::Value =
        serde_json::from_str(stderr.trim()).expect("stderr must be JSON when --json is set");
    assert_eq!(parsed["ok"], serde_json::Value::Bool(false));
    assert!(parsed["error"].as_str().unwrap().contains("is not installed"));
    assert_eq!(parsed["version"], version_stamp::VERSION);
}

#[test]
fn a_human_error_ends_with_the_version() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args(["--state-root", tmp.path().to_str().unwrap(), "verify", "anything"])
        .output()
        .expect("spawn");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.starts_with("error: "), "{stderr}");
    let last = stderr.trim_end().lines().last().unwrap();
    assert_eq!(last, format!("version: pkg-{}", version_stamp::VERSION));
}

#[test]
fn an_argument_error_under_json_is_the_json_envelope() {
    for (args, needle) in [
        (&["--json", "verify", "--bogus-flag"][..], "bogus-flag"),
        (&["--json", "install"][..], "SPECS"),
    ] {
        let out = Command::new(pkg_bin()).args(args).output().expect("spawn");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let parsed: serde_json::Value =
            serde_json::from_str(stderr.trim()).unwrap_or_else(|e| panic!("{args:?}: {e}: {stderr}"));
        assert_eq!(parsed["ok"], false);
        assert!(parsed["error"].as_str().unwrap().contains(needle), "{stderr}");
        assert_eq!(parsed["version"], version_stamp::VERSION, "{stderr}");
    }
    let help = Command::new(pkg_bin()).args(["--json", "--help"]).output().expect("spawn");
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage:"));
    let plain = Command::new(pkg_bin()).args(["verify", "--bogus-flag"]).output().expect("spawn");
    assert_eq!(plain.status.code(), Some(2));
    let plain = String::from_utf8_lossy(&plain.stderr);
    assert!(plain.starts_with("error: unexpected argument"), "{plain}");
    assert!(plain.ends_with(&format!("version: pkg-{}\n", version_stamp::VERSION)), "{plain}");
}

#[test]
fn search_with_empty_repo_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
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
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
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
