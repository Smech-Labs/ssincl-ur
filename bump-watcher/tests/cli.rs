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
