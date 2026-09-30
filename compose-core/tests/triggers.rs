//! run_prebake_triggers against a real staged tree.

use std::path::PathBuf;

use compose_core::run_prebake_triggers;
use triggers_runner::ExecStatus;

fn staged(files: &[&str]) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    for f in files {
        let p = d.path().join(f.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"").unwrap();
    }
    d
}

#[test]
fn a_matching_path_fires_its_rule_in_the_staged_tree() {
    let module = "/usr/lib/modules/6.1.0/kernel/foo.ko";
    let d = staged(&[module]);
    let out = run_prebake_triggers(d.path(), &[PathBuf::from(module)]);
    assert!(!out.results.is_empty());
    let depmod = out
        .results
        .iter()
        .find(|r| r.rule_name.starts_with("depmod"))
        .unwrap_or_else(|| panic!("no depmod result: {:?}", out.results));
    match &depmod.status {
        ExecStatus::Skipped(why) => assert!(why.contains("not installed"), "{why}"),
        other => panic!("depmod is absent from the stage, got {other:?}"),
    }
}

#[test]
fn online_only_rules_are_skipped_because_the_mode_is_prebake() {
    let manager = "/usr/lib/systemd/systemd";
    let d = staged(&[manager]);
    let out = run_prebake_triggers(d.path(), &[PathBuf::from(manager)]);
    let reexec = out
        .results
        .iter()
        .find(|r| r.rule_name == "systemctl-daemon-reexec")
        .unwrap_or_else(|| panic!("no reexec result: {:?}", out.results));
    match &reexec.status {
        ExecStatus::Skipped(why) => assert!(why.contains("online-only"), "{why}"),
        other => panic!("got {other:?}"),
    }
}

#[test]
fn a_path_matching_no_rule_yields_no_results() {
    let path = "/usr/share/doc/nothing/README";
    let d = staged(&[path]);
    let out = run_prebake_triggers(d.path(), &[PathBuf::from(path)]);
    assert!(out.results.is_empty(), "{:?}", out.results);
}
