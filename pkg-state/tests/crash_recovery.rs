// Crash-recovery harness. Each test spawns pkg-state-crash-helper as a
// subprocess, waits for it to reach a chosen fail point (signaled by a
// "ready" marker file), SIGKILLs it via Child::kill, then reopens the
// state and asserts the on-disk view is exactly pre-state or post-state
// -- never partial.
//
// Two flavors of fail point:
//   - helper-side: helper parks before calling commit (mode=park-after-add)
//   - in-commit:   helper calls commit() and the in-commit env-var hook
//                  parks at the named point (PKG_STATE_CRASH_AT)
//
// State::open recovery rolls back orphaned transactions by restoring
// any backups under txn-X/backup/ to installed/. Adds with no
// corresponding backup are not yet rolled back -- tracked as a
// followup in pkg-state STATUS.toml.

mod common;

use std::process::Command;
use std::time::{Duration, Instant};

use common::{manifest, regular};
use pkg_state::PackageId;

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
        .arg("park-after-add")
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

#[test]
fn sigkill_after_fsync_pure_add_rolls_back() {
    // Pure add (no remove), kill after data is durable but before the
    // applied marker is written. plan.toml exists, marker doesn't,
    // installed/ may have the new package. Recovery rolls back per
    // plan: removes installed/<add>/, leaves state empty.
    let workdir = tempfile::tempdir().expect("tempdir");
    let state_root = workdir.path().join("state");
    let ready = workdir.path().join("ready");
    std::fs::create_dir_all(&state_root).unwrap();

    let mut child = Command::new(HELPER_BIN)
        .arg(&state_root)
        .arg(&ready)
        .arg("add-then-commit")
        .env("PKG_STATE_CRASH_AT", "after-fsync-before-marker")
        .env("PKG_STATE_CRASH_READY", &ready)
        .spawn()
        .expect("spawn helper");

    wait_for_marker(&ready, Duration::from_secs(10));
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    let s = pkg_state::open(&state_root).expect("reopen after crash");
    assert_eq!(
        s.list().count(),
        0,
        "pure-add crash before applied marker must roll back"
    );
    let staging = state_root.join("installed.staging");
    assert!(
        staging.read_dir().unwrap().next().is_none(),
        "recovery must clean up the orphan txn dir"
    );
}

#[test]
fn sigkill_after_marker_keeps_post_state() {
    // Marker is written and durable; commit succeeded fully. Crash
    // here is just before the best-effort txn dir cleanup. Recovery
    // sees the marker and cleans up without rolling back.
    let workdir = tempfile::tempdir().expect("tempdir");
    let state_root = workdir.path().join("state");
    let ready = workdir.path().join("ready");
    std::fs::create_dir_all(&state_root).unwrap();

    let mut child = Command::new(HELPER_BIN)
        .arg(&state_root)
        .arg(&ready)
        .arg("add-then-commit")
        .env("PKG_STATE_CRASH_AT", "after-marker")
        .env("PKG_STATE_CRASH_READY", &ready)
        .spawn()
        .expect("spawn helper");

    wait_for_marker(&ready, Duration::from_secs(10));
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    let s = pkg_state::open(&state_root).expect("reopen after crash");
    assert_eq!(
        s.list().count(),
        1,
        "crash after applied marker must keep post-state"
    );
    assert!(
        s.get(&PackageId::new("crash-test", "main")).is_some(),
        "the committed package must be visible"
    );
    let staging = state_root.join("installed.staging");
    assert!(
        staging.read_dir().unwrap().next().is_none(),
        "recovery must clean up the orphan txn dir even when the marker is present"
    );
}

#[test]
fn sigkill_after_removes_restores_pre_state() {
    let workdir = tempfile::tempdir().expect("tempdir");
    let state_root = workdir.path().join("state");
    let ready = workdir.path().join("ready");
    std::fs::create_dir_all(&state_root).unwrap();

    let id = PackageId::new("preinstalled", "main");
    {
        let mut state = pkg_state::open(&state_root).expect("seed open");
        let mut txn = state.begin_transaction().unwrap();
        txn.add(manifest(
            "preinstalled",
            "main",
            vec![regular("/usr/bin/preinstalled")],
        ))
        .unwrap();
        txn.commit().unwrap();
        assert!(state.get(&id).is_some());
    }

    let mut child = Command::new(HELPER_BIN)
        .arg(&state_root)
        .arg(&ready)
        .arg("remove-then-commit")
        .env("PKG_STATE_CRASH_AT", "after-removes-before-adds")
        .env("PKG_STATE_CRASH_READY", &ready)
        .spawn()
        .expect("spawn helper");

    wait_for_marker(&ready, Duration::from_secs(10));

    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    let s = pkg_state::open(&state_root).expect("reopen after crash");
    assert_eq!(
        s.list().count(),
        1,
        "recovery must restore the backed-up package"
    );
    assert!(
        s.get(&id).is_some(),
        "recovery must restore the original package id"
    );
    let staging = state_root.join("installed.staging");
    assert!(
        staging.read_dir().unwrap().next().is_none(),
        "recovery must clean up the orphan txn dir"
    );
}
