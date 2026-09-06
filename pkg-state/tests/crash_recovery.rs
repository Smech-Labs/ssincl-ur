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

// ---------------------------------------------------------------------
// What a READER sees while a commit is in flight or after one was killed.
//
// `commit` renames every remove out of installed/ before it renames any
// add in, so between those loops the raw tree holds neither side.
// `open_readonly` takes no lock -- and cannot usefully take one, because a
// SIGKILLed writer holds none either -- so it reconstructs the pre-commit
// state in memory from the transaction's plan and backup/ instead.
// ---------------------------------------------------------------------

const PRE: &str = "preinstalled";
const POST: &str = "crash-test";

fn seed_preinstalled(state_root: &std::path::Path) {
    let mut state = pkg_state::open(state_root).expect("seed open");
    let mut txn = state.begin_transaction().unwrap();
    txn.add(manifest(PRE, "bin", vec![regular("/usr/bin/preinstalled")]))
        .unwrap();
    txn.commit().unwrap();
}

fn assert_pre_state(s: &pkg_state::State, why: &str) {
    let pre = PackageId::new(PRE, "bin");
    assert_eq!(s.list().count(), 1, "{why}: exactly the pre-state package");
    assert!(s.get(&pre).is_some(), "{why}: the removed package is back");
    assert!(
        s.get(&PackageId::new(POST, "bin")).is_none(),
        "{why}: the uncommitted add must not be visible"
    );
    assert_eq!(
        s.owner_of(std::path::Path::new("/usr/bin/preinstalled")),
        Some(&pre),
        "{why}: the path index must be built from the reconstructed view"
    );
}

#[test]
fn readonly_sees_pre_state_while_a_writer_is_mid_commit() {
    // Window 1: the writer is alive and holds the exclusive flock, parked
    // between the remove renames and the add renames. installed/ holds
    // neither side.
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let mut child = sc.spawn_parked("swap-then-commit", Some("after-removes-before-adds"));

    // Read while the helper is still parked and still holds the lock, then
    // reap it before asserting -- a panic with the helper alive strands a
    // process holding the harness's stdout open.
    let s = pkg_state::open_readonly(state_root).expect("a reader must not need the lock");
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    assert_pre_state(&s, "mid-commit, between the rename loops");
}

#[test]
fn readonly_sees_pre_state_while_a_writer_holds_an_unmarked_commit() {
    // Still window 1, one step later: every rename has landed and is
    // durable, but the applied marker is not written, so the transaction
    // has not committed. The raw tree now reads as the POST state -- a
    // reader that trusted it would report a transaction that may yet roll
    // back.
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let mut child = sc.spawn_parked("swap-then-commit", Some("after-fsync-before-marker"));

    let s = pkg_state::open_readonly(state_root).expect("a reader must not need the lock");
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    assert_pre_state(&s, "renames done, applied marker not written");
}

#[test]
fn readonly_sees_pre_state_after_a_sigkilled_commit_with_no_recovery() {
    // Window 2, and the one a lock could never close: the writer is dead,
    // so nothing holds the flock, and no privileged writer has run
    // recovery. The torn tree stays torn on disk; the reader reconstructs
    // over it.
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let mut child = sc.spawn_parked("swap-then-commit", Some("after-removes-before-adds"));
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    let staging = state_root.join("installed.staging");
    let before: Vec<_> = staging.read_dir().unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(before.len(), 1, "the killed commit left its txn dir behind");
    assert!(
        !state_root.join("installed/preinstalled/bin").exists(),
        "and the raw tree really is torn -- nothing recovered it"
    );

    let s = pkg_state::open_readonly(state_root).expect("reader after a crash");
    assert_pre_state(&s, "after SIGKILL, before any writer recovered");

    // The reader repaired nothing: the orphan is still there for the next
    // writer, which is what actually fixes the store.
    let after: Vec<_> = staging.read_dir().unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(after, before, "a reader must not recover, only reconstruct");
    assert!(
        !state_root.join("installed/preinstalled/bin").exists(),
        "and must not touch installed/ either"
    );

    // The writing path still does the real repair, to the same answer.
    let recovered = pkg_state::open(state_root).expect("writer recovery");
    assert_pre_state(&recovered, "writer recovery agrees with the reader");
    assert_staging_empty(state_root, "and the writer clears the orphan");
}

#[test]
fn readonly_sees_the_committed_state_when_nothing_is_interrupted() {
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let s = pkg_state::open_readonly(state_root).expect("reader on a settled store");
    assert_pre_state(&s, "no transaction in flight");

    // And a committed swap is reported as the post-state, not rolled back.
    {
        let mut state = pkg_state::open(state_root).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        txn.remove(&PackageId::new(PRE, "bin")).unwrap();
        txn.add(manifest(POST, "bin", vec![regular("/usr/bin/crash-test")]))
            .unwrap();
        txn.commit().unwrap();
    }
    let s = pkg_state::open_readonly(state_root).expect("reader after a clean commit");
    assert_eq!(s.list().count(), 1);
    assert!(s.get(&PackageId::new(POST, "bin")).is_some());
    assert!(s.get(&PackageId::new(PRE, "bin")).is_none());
}
