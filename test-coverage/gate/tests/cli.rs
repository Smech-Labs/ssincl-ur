//! End-to-end CLI tests: drive the `test-coverage-gate` binary against
//! fixture JSON and config files, assert exit codes and verdict shape.

use std::fs;
use std::process::Command;

fn bin() -> std::path::PathBuf {
    // CARGO_BIN_EXE_<name> is set by cargo for integration tests.
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_smech-test-coverage-gate"))
}

const REPORT_FULL: &str = r#"{"data":[{"files":[],"totals":{
    "regions":{"count":100,"covered":100,"percent":100.0},
    "lines":{"count":100,"covered":100,"percent":100.0},
    "functions":{"count":10,"covered":10,"percent":100.0},
    "branches":{"count":0,"covered":0,"percent":0.0}}}]}"#;

const REPORT_LOW_LINES: &str = r#"{"data":[{"files":[],"totals":{
    "regions":{"count":100,"covered":100,"percent":100.0},
    "lines":{"count":100,"covered":50,"percent":50.0},
    "functions":{"count":10,"covered":10,"percent":100.0},
    "branches":{"count":0,"covered":0,"percent":0.0}}}]}"#;

const CONFIG_ONE_CRATE: &str = r#"
[defaults]
tool = "cargo-llvm-cov"
metrics = ["region", "line", "function"]
fail_under = 90.0
trend_metric = "line"

[crates.demo]
tier = "state"
floor = 90.0
"#;

#[test]
fn verify_pass_exits_zero() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config.toml");
    let report = tmp.path().join("demo.json");
    fs::write(&cfg, CONFIG_ONE_CRATE).unwrap();
    fs::write(&report, REPORT_FULL).unwrap();

    let out = Command::new(bin())
        .args(["verify", "--config"])
        .arg(&cfg)
        .args(["--crate", "demo", "--report"])
        .arg(&report)
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("demo:"));
    assert!(stdout.contains("PASS"));
}

#[test]
fn verify_fail_exits_one() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config.toml");
    let report = tmp.path().join("demo.json");
    fs::write(&cfg, CONFIG_ONE_CRATE).unwrap();
    fs::write(&report, REPORT_LOW_LINES).unwrap();

    let out = Command::new(bin())
        .args(["verify", "--config"])
        .arg(&cfg)
        .args(["--crate", "demo", "--report"])
        .arg(&report)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("FAIL"));
    assert!(stdout.contains("line=50.00"));
}

#[test]
fn verify_all_aggregates_two_crates() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config.toml");
    let reports = tmp.path().join("reports");
    fs::create_dir(&reports).unwrap();
    fs::write(
        &cfg,
        r#"
[defaults]
tool = "cargo-llvm-cov"
metrics = ["line"]
fail_under = 90.0
trend_metric = "line"

[crates.alpha]
floor = 90.0

[crates.beta]
floor = 90.0
"#,
    )
    .unwrap();
    fs::write(reports.join("alpha.json"), REPORT_FULL).unwrap();
    fs::write(reports.join("beta.json"), REPORT_LOW_LINES).unwrap();

    let out = Command::new(bin())
        .args(["verify-all", "--config"])
        .arg(&cfg)
        .args(["--reports"])
        .arg(&reports)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("alpha:"));
    assert!(stdout.contains("beta:"));
    assert!(stdout.contains("1/2 crates pass"));
}

#[test]
fn missing_subcommand_exits_two() {
    let out = Command::new(bin()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn unknown_subcommand_exits_two() {
    let out = Command::new(bin()).arg("nonsense").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn missing_report_file_exits_three() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config.toml");
    fs::write(&cfg, CONFIG_ONE_CRATE).unwrap();
    let out = Command::new(bin())
        .args(["verify", "--config"])
        .arg(&cfg)
        .args(["--crate", "demo", "--report", "/nonexistent/path.json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("/nonexistent/path.json"), "stderr: {stderr}");
}

#[test]
fn verify_all_missing_report_exits_three() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config.toml");
    let reports = tmp.path().join("reports");
    fs::create_dir(&reports).unwrap();
    fs::write(&cfg, CONFIG_ONE_CRATE).unwrap();
    // Don't write demo.json into reports/.
    let out = Command::new(bin())
        .args(["verify-all", "--config"])
        .arg(&cfg)
        .args(["--reports"])
        .arg(&reports)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("missing report for crate 'demo'"));
}

#[test]
fn verify_all_empty_config_exits_three() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config.toml");
    fs::write(&cfg, "[pending.demo]\nfloor = 90.0\n").unwrap();
    let out = Command::new(bin())
        .args(["verify-all", "--config"])
        .arg(&cfg)
        .args(["--reports"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("no [crates.*]"), "stderr: {stderr}");
}

#[test]
fn verify_unknown_crate_exits_two() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config.toml");
    let report = tmp.path().join("demo.json");
    fs::write(&cfg, CONFIG_ONE_CRATE).unwrap();
    fs::write(&report, REPORT_FULL).unwrap();
    let out = Command::new(bin())
        .args(["verify", "--config"])
        .arg(&cfg)
        .args(["--crate", "demo-typo", "--report"])
        .arg(&report)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("crate 'demo-typo'"), "stderr: {stderr}");
    assert!(out.stdout.is_empty());
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(bin()).args(args).output().unwrap()
}

#[test]
fn help_exits_zero_on_stdout() {
    for flag in ["--help", "-h", "help"] {
        let out = run(&[flag]);
        assert_eq!(out.status.code(), Some(0));
        assert!(String::from_utf8(out.stdout).unwrap().contains("Usage:"));
    }
}

#[test]
fn unexpected_arg_exits_two() {
    let out = run(&["verify", "--bogus", "x"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("unexpected arg '--bogus'"), "stderr: {stderr}");
}

#[test]
fn flag_without_value_exits_two() {
    for args in [&["verify", "--config"][..], &["verify-all", "--config", "--reports", "d"]] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains("flag --config needs a value"), "stderr: {stderr}");
    }
}

#[test]
fn missing_flags_are_named() {
    let out = run(&["verify-all"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("missing required --config, --reports"), "stderr: {stderr}");

    let out = run(&["verify", "--crate", "demo", "--config", "c.toml"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("missing required --report"), "stderr: {stderr}");
}

#[test]
fn malformed_config_exits_three() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config.toml");
    fs::write(&cfg, "this is not toml = = =").unwrap();
    let out = Command::new(bin())
        .args(["verify-all", "--config"])
        .arg(&cfg)
        .args(["--reports"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("malformed config"), "stderr: {stderr}");
}

#[test]
fn malformed_report_exits_three() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config.toml");
    let report = tmp.path().join("demo.json");
    fs::write(&cfg, CONFIG_ONE_CRATE).unwrap();
    fs::write(&report, "{not json").unwrap();
    let out = Command::new(bin())
        .args(["verify", "--config"])
        .arg(&cfg)
        .args(["--crate", "demo", "--report"])
        .arg(&report)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("malformed coverage report"), "stderr: {stderr}");
}
