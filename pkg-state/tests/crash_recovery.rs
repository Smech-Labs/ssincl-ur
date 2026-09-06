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

use common::{assert_staging_empty, manifest, regular, scenario};
use pkg_state::PackageId;

#[test]
fn sigkill_before_commit_leaves_pre_state() {
    let sc = scenario();
    let state_root = &sc.state_root;

    {
        let s = pkg_state::open(state_root).expect("seed open");
        assert_eq!(s.list().count(), 0, "state must start empty");
    }

    let mut child = sc.spawn_parked("park-after-add", None);

    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    let s = pkg_state::open(state_root).expect("reopen after crash");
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
    let sc = scenario();
    let state_root = &sc.state_root;

    let mut child = sc.spawn_parked("add-then-commit", Some("after-fsync-before-marker"));

    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    let s = pkg_state::open(state_root).expect("reopen after crash");
    assert_eq!(
        s.list().count(),
        0,
        "pure-add crash before applied marker must roll back"
    );
    assert_staging_empty(state_root, "recovery must clean up the orphan txn dir");
}

#[test]
fn sigkill_after_marker_keeps_post_state() {
    // Marker is written and durable; commit succeeded fully. Crash
    // here is just before the best-effort txn dir cleanup. Recovery
    // sees the marker and cleans up without rolling back.
    let sc = scenario();
    let state_root = &sc.state_root;

    let mut child = sc.spawn_parked("add-then-commit", Some("after-marker"));

    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    let s = pkg_state::open(state_root).expect("reopen after crash");
    assert_eq!(
        s.list().count(),
        1,
        "crash after applied marker must keep post-state"
    );
    assert!(
        s.get(&PackageId::new("crash-test", "bin")).is_some(),
        "the committed package must be visible"
    );
    assert_staging_empty(
        state_root,
        "recovery must clean up the orphan txn dir even when the marker is present",
    );
}

#[test]
fn sigkill_after_removes_restores_pre_state() {
    let sc = scenario();
    let state_root = &sc.state_root;

    let id = PackageId::new("preinstalled", "bin");
    {
        let mut state = pkg_state::open(state_root).expect("seed open");
        let mut txn = state.begin_transaction().unwrap();
        txn.add(manifest(
            "preinstalled",
            "bin",
            vec![regular("/usr/bin/preinstalled")],
        ))
        .unwrap();
        txn.commit().unwrap();
        assert!(state.get(&id).is_some());
    }

    let mut child = sc.spawn_parked("remove-then-commit", Some("after-removes-before-adds"));

    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    let s = pkg_state::open(state_root).expect("reopen after crash");
    assert_eq!(
        s.list().count(),
        1,
        "recovery must restore the backed-up package"
    );
    assert!(
        s.get(&id).is_some(),
        "recovery must restore the original package id"
    );
    assert_staging_empty(state_root, "recovery must clean up the orphan txn dir");
}

#[test]
fn sigkill_after_fsync_deep_subpkg_rolls_back() {
    // A subpkg deeper than the plan validator's segment cap commits
    // fine, so an interrupted commit over it left a plan.toml that
    // Plan::read refused -- and recovery runs on every open, so
    // State::open failed forever and no tool could reopen the store.
    let sc = scenario();
    let state_root = &sc.state_root;

    let mut child = sc.spawn_parked_with(
        "add-then-commit",
        Some("after-fsync-before-marker"),
        &["lang/en/US/x/y"],
    );

    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    let s = pkg_state::open(state_root).expect("deep-subpkg crash must not brick the store");
    assert_eq!(s.list().count(), 0, "the partial add must roll back");
    assert_staging_empty(state_root, "recovery must clean up the orphan txn dir");

    pkg_state::open(state_root).expect("and the store must stay openable");
}
