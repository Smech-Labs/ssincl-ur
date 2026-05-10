// Crash-recovery harness. Each test spawns pkg-state-crash-helper as a
// subprocess, waits for it to reach a chosen fail point (signaled by a
// "ready" marker file), SIGKILLs it via Child::kill, then reopens the
// state and asserts the on-disk view is exactly pre-state or post-state
// -- never partial.
//
// MVH: one fail point ("before-commit"). Mid-commit fail points need
// instrumentation hooks inside Transaction::commit and recovery logic
// inside State::open; tracked as followups in pkg-state STATUS.toml.

use std::process::Command;
use std::time::{Duration, Instant};

const HELPER_BIN: &str = env!("CARGO_BIN_EXE_pkg-state-crash-helper");

fn wait_for_marker(path: &std::path::Path, timeout: Duration) {
    let start = Instant::now();
    while !path.exists() {
        assert!(
            start.elapsed() < timeout,
            "helper did not write ready marker at {:?} within {:?}",
            path,
            timeout
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn sigkill_before_commit_leaves_pre_state() {
    let workdir = tempfile::tempdir().expect("tempdir");
    let state_root = workdir.path().join("state");
    let ready = workdir.path().join("ready");
    std::fs::create_dir_all(&state_root).unwrap();

    {
        let s = pkg_state::open(&state_root).expect("seed open");
        assert_eq!(s.list().count(), 0, "state must start empty");
    }

    let mut child = Command::new(HELPER_BIN)
        .arg(&state_root)
        .arg(&ready)
        .arg("before-commit")
        .spawn()
        .expect("spawn helper");

    wait_for_marker(&ready, Duration::from_secs(10));

    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    let s = pkg_state::open(&state_root).expect("reopen after crash");
    assert_eq!(
        s.list().count(),
        0,
        "crash before commit must leave state at pre-state"
    );
}
