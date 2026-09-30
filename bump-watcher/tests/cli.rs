//! The binary's exit codes: 0 clean, 1 stale drift or a failed watch pass,
//! 2 usage or setup errors.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bump-watcher")).args(args).output().unwrap()
}

#[test]
fn watch_once_with_an_unreadable_topology_exits_1() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().to_str().unwrap();
    let out = run(&["watch", "--once", "--dry-run", "--root", root]);
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("topology.toml"));
}

#[test]
fn a_flag_missing_its_value_is_a_usage_error() {
    let tmp = tempfile::tempdir().unwrap();
    let pins = tmp.path().join("pins.toml");
    std::fs::write(&pins, "[pins]\nzlib = \"1.3.1-5\"\n").unwrap();
    let (repo, pins) = (tmp.path().to_str().unwrap(), pins.to_str().unwrap());
    for args in [
        vec!["scan", "--pins", pins, "--repo"],
        vec!["scan", "--repo", repo, "--pins"],
        vec!["scan", "--repo", repo, "--pins", pins, "--floor"],
        vec!["watch", "--once", "--root"],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("needs a value"), "{args:?}");
    }
}

#[test]
fn scan_reports_an_unparseable_pins_file() {
    let tmp = tempfile::tempdir().unwrap();
    let pins = tmp.path().join("pins.toml");
    std::fs::write(&pins, "[pins\nzlib = \"1.3.1-5\"\n").unwrap();
    let out = run(&["scan", "--repo", tmp.path().to_str().unwrap(), "--pins", pins.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("parse ") && !stderr.contains("no [pins] entries"), "{stderr}");
}
