//! `dispatch` argument handling and exit codes, against the built binary.

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_dispatch");

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("spawn dispatch")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn no_subcommand_is_a_usage_error() {
    let o = run(&[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("no subcommand"), "{}", stderr(&o));
}

#[test]
fn an_unknown_subcommand_is_a_usage_error() {
    let o = run(&["frobnicate"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("unknown subcommand 'frobnicate'"), "{}", stderr(&o));
}

#[test]
fn help_exits_zero_and_lists_check_config() {
    let o = run(&["check-config", "--help"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o.stdout).contains("check-config"));
}

#[test]
fn version_exits_zero() {
    assert_eq!(run(&["version"]).status.code(), Some(0));
}

#[test]
fn an_unknown_flag_is_a_usage_error() {
    let o = run(&["check-config", "--bogus"]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
}

#[test]
fn check_config_without_a_config_fails_and_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let o = Command::new(BIN)
        .args(["check-config", "--root"])
        .arg(tmp.path())
        .output()
        .expect("spawn dispatch");
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0, "the root must stay empty");
}

#[test]
fn worker_without_a_job_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let o = Command::new(BIN)
        .args(["worker", "--root"])
        .arg(tmp.path())
        .output()
        .expect("spawn dispatch");
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("--job"), "{}", stderr(&o));
}
