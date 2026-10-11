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
// State::open recovery restores removes from txn-X/backup/ and drops planned adds that landed.

mod common;

use common::{assert_staging_empty, manifest, multi_installable_manifest, regular, scenario};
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
fn a_failed_marker_write_leaves_pre_state_on_disk() {
    // The marker landed but its write reported an error. commit returns
    // Err, so the disk must be pre-state before any reopen, not after one.
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let status = sc.run_failing("swap-then-commit", "after-marker-write");
    assert!(!status.success(), "commit must report the failure");

    let installed = state_root.join("installed");
    assert!(installed.join(PRE).join("bin/manifest.toml").is_file());
    assert!(!installed.join(POST).join("bin/manifest.toml").exists());
    assert_staging_empty(state_root, "the inline rollback retires its txn dir");
    let s = pkg_state::open(state_root).expect("reopen");
    assert_pre_state(&s, "after a failed marker write");
}

#[test]
fn a_marker_write_that_never_landed_rolls_back_inline() {
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let status = sc.run_failing("swap-then-commit", "before-marker-write");
    assert!(!status.success(), "commit must report the failure");

    let installed = state_root.join("installed");
    assert!(installed.join(PRE).join("bin/manifest.toml").is_file());
    assert!(!installed.join(POST).join("bin/manifest.toml").exists());
    assert_staging_empty(state_root, "the inline rollback retires its txn dir");
}

// A marker that cannot be taken back may read as applied, so commit must
// not roll back under it; the txn dir is left for recovery to judge.
#[test]
fn a_marker_that_cannot_be_removed_skips_the_inline_rollback() {
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let mut s = pkg_state::open(state_root).unwrap();
    let mut txn = s.begin_transaction().unwrap();
    let staging = state_root.join("installed.staging");
    let txn_dir = staging.read_dir().unwrap().next().unwrap().unwrap().path();
    std::fs::create_dir(txn_dir.join("applied")).unwrap();
    txn.remove(&PackageId::new(PRE, "bin")).unwrap();
    txn.add(manifest(POST, "bin", vec![regular("/usr/bin/crash-test")]))
        .unwrap();
    txn.commit().expect_err("the marker cannot land on a directory");
    assert!(txn_dir.join("applied").is_dir(), "the txn dir is kept");

    let s = pkg_state::open(state_root).expect("recovery");
    assert_pre_state(&s, "after recovering a commit with no marker");
    assert_staging_empty(state_root, "recovery retires the txn dir");
}

#[test]
fn a_failed_inline_rollback_keeps_the_txn_dir_for_recovery() {
    // The apply fails, then so does the inline restore. The backup is the
    // only copy of the removed manifest, so the txn dir has to survive.
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let status = sc.run_failing(
        "swap-then-commit",
        "after-removes-before-adds,rollback-restore",
    );
    assert!(!status.success(), "commit must report the failure");

    let staging = state_root.join("installed.staging");
    let txn = staging
        .read_dir()
        .unwrap()
        .next()
        .expect("txn dir kept")
        .unwrap()
        .path();
    let backup = txn.join("backup").join(PRE).join("bin/manifest.toml");
    assert!(backup.is_file(), "the backup is the only copy");

    let s = pkg_state::open(state_root).expect("recovery restores it");
    assert_pre_state(&s, "after recovery of a failed inline rollback");
    assert_staging_empty(state_root, "recovery retires the txn dir");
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

// ---------------------------------------------------------------------
// Rolling back an add must not take out packages the transaction never
// staged. `installed/<name>/<subpkg>/` is not the exclusive property of
// the id that names it: a deeper subpkg lives under it, and so does a
// multi-installable variant. Neither has a backup/ copy, so deleting the
// subtree loses them for good.
// ---------------------------------------------------------------------

// An orphan txn dir as a crash between plan.toml and the remove loop's
// rename leaves it: plan present, no applied marker, no backup/.
fn plant_orphan(state_root: &std::path::Path, plan_toml: &str) {
    let txn = state_root.join("installed.staging").join("txn-0-0");
    std::fs::create_dir_all(&txn).expect("plant txn dir");
    std::fs::write(txn.join("plan.toml"), plan_toml).expect("plant plan");
}

#[test]
fn rolling_back_an_add_spares_a_deeper_subpkg() {
    let sc = scenario();
    let state_root = &sc.state_root;

    let deep = PackageId::new("foo", "lang/en");
    {
        let mut state = pkg_state::open(state_root).expect("seed open");
        let mut txn = state.begin_transaction().unwrap();
        txn.add(manifest(
            "foo",
            "lang/en",
            vec![regular("/usr/share/locale/en/foo.mo")],
        ))
        .unwrap();
        txn.commit().unwrap();
    }

    // A transaction adding foo/lang -- installed/foo/lang is where the
    // already-installed foo/lang/en lives.
    plant_orphan(state_root, "[[add]]\nname = \"foo\"\nsubpkg = \"lang\"\n");

    let s = pkg_state::open(state_root).expect("recovery must not error");
    assert!(
        s.get(&deep).is_some(),
        "rolling back the foo/lang add must not delete foo/lang/en, which has no backup"
    );
    assert!(
        state_root.join("installed/foo/lang/en/manifest.toml").exists(),
        "and it must still be on disk"
    );
    assert_staging_empty(state_root, "recovery must clean up the orphan txn dir");
}

#[test]
fn rolling_back_a_single_instance_add_spares_an_unbacked_variant() {
    let sc = scenario();
    let state_root = &sc.state_root;

    let variant = PackageId::with_variant("kernel", "bin", "6.1.0-1");
    {
        let mut state = pkg_state::open(state_root).expect("seed open");
        let mut txn = state.begin_transaction().unwrap();
        txn.add(multi_installable_manifest(
            "kernel",
            "bin",
            "6.1.0",
            1,
            vec![regular("/boot/vmlinuz-6.1.0-1")],
        ))
        .unwrap();
        txn.commit().unwrap();
    }

    // The plan a multi-installable -> single-instance mode change writes,
    // interrupted before the remove rename, so backup/ is empty and the
    // variant is still sitting under installed/kernel/bin/.
    plant_orphan(
        state_root,
        "[[add]]\nname = \"kernel\"\nsubpkg = \"bin\"\n\
         [[remove]]\nname = \"kernel\"\nsubpkg = \"bin\"\nvariant = \"6.1.0-1\"\n",
    );

    let s = pkg_state::open(state_root).expect("recovery must not error");
    assert!(
        s.get(&variant).is_some(),
        "the variant was never renamed out, so rollback must leave it installed"
    );
    assert!(
        state_root
            .join("installed/kernel/bin/6.1.0-1/manifest.toml")
            .exists(),
        "and it must still be on disk"
    );
    assert_staging_empty(state_root, "recovery must clean up the orphan txn dir");
}

// ---------------------------------------------------------------------
// A transaction that changes a package's mode -- remove the
// single-instance entry, add a multi-installable variant of the same
// (name, subpkg) -- is the shape where the commit's remove-then-add order
// and the rollback's subtree handling meet. Both windows must still
// resolve to the pre-commit view.
// ---------------------------------------------------------------------

fn assert_pre_mode(s: &pkg_state::State, why: &str) {
    let pre = PackageId::new(PRE, "bin");
    assert_eq!(s.list().count(), 1, "{why}: exactly the pre-state package");
    assert!(s.get(&pre).is_some(), "{why}: the single-instance entry is back");
    assert!(
        s.get(&PackageId::with_variant(PRE, "bin", "2.0.0-1")).is_none(),
        "{why}: the uncommitted variant must not be visible"
    );
    assert_eq!(
        s.owner_of(std::path::Path::new("/usr/bin/preinstalled")),
        Some(&pre),
        "{why}: the path index must be built from the reconstructed view"
    );
}

#[test]
fn interrupted_mode_change_between_the_rename_loops() {
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let mut child = sc.spawn_parked("mode-change-then-commit", Some("after-removes-before-adds"));

    let reader = pkg_state::open_readonly(state_root).expect("a reader must not need the lock");
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    assert_pre_mode(&reader, "mid-commit, between the rename loops");

    let recovered = pkg_state::open(state_root).expect("writer recovery");
    assert_pre_mode(&recovered, "writer recovery agrees with the reader");
    assert!(
        state_root.join("installed/preinstalled/bin/manifest.toml").exists(),
        "the single-instance manifest is back where it was"
    );
    assert_staging_empty(state_root, "recovery must clean up the orphan txn dir");
}

#[test]
fn interrupted_mode_change_with_every_rename_landed() {
    // The renames are all durable and installed/preinstalled/bin/ now
    // holds the new variant, but the applied marker was never written, so
    // the transaction has not committed and both paths must undo it.
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let mut child = sc.spawn_parked("mode-change-then-commit", Some("after-fsync-before-marker"));

    let reader = pkg_state::open_readonly(state_root).expect("a reader must not need the lock");
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    assert_pre_mode(&reader, "renames done, applied marker not written");

    let recovered = pkg_state::open(state_root).expect("writer recovery");
    assert_pre_mode(&recovered, "writer recovery agrees with the reader");
    assert!(
        !state_root.join("installed/preinstalled/bin/2.0.0-1").exists(),
        "the rolled-back variant must be gone from disk"
    );
    assert_staging_empty(state_root, "recovery must clean up the orphan txn dir");
}

// ---------------------------------------------------------------------
// The first fail point, `after-plan-write`: plan.toml is durable and
// nothing has been renamed yet. Every id the plan names is still exactly
// where the transaction found it, so recovery must put nothing back and,
// crucially, must take nothing away.
//
// The shape that bites is an id on both sides of the transaction -- the
// ordinary same-id upgrade. Rolling back its add means "drop the
// manifest at installed/<rel>", but in this window that manifest is the
// pre-commit one: the remove loop, which runs first, never moved it to
// backup/. There is no other copy of it anywhere.
// ---------------------------------------------------------------------

fn assert_pre_upgrade(s: &pkg_state::State, why: &str) {
    let pre = PackageId::new(PRE, "bin");
    assert_eq!(s.list().count(), 1, "{why}: exactly the pre-state package");
    assert_eq!(
        s.get(&pre).map(|m| m.package.version.as_str()),
        Some("1.0.0"),
        "{why}: the pre-commit manifest, not the upgrade's"
    );
}

#[test]
fn interrupted_upgrade_before_any_rename_keeps_the_installed_manifest() {
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let mut child = sc.spawn_parked("upgrade-then-commit", Some("after-plan-write"));

    let reader = pkg_state::open_readonly(state_root).expect("a reader must not need the lock");
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    assert_pre_upgrade(&reader, "plan written, no rename attempted");

    let recovered = pkg_state::open(state_root).expect("writer recovery");
    assert_pre_upgrade(&recovered, "writer recovery agrees with the reader");
    assert!(
        state_root
            .join("installed/preinstalled/bin/manifest.toml")
            .exists(),
        "the only copy of the pre-commit manifest must still be there"
    );
    assert_staging_empty(state_root, "recovery must clean up the orphan txn dir");
}

#[test]
fn interrupted_swap_before_any_rename_keeps_the_installed_manifest() {
    // Same window, distinct ids on the two sides: nothing to drop, the
    // removed package is still in place.
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let mut child = sc.spawn_parked("swap-then-commit", Some("after-plan-write"));

    let reader = pkg_state::open_readonly(state_root).expect("a reader must not need the lock");
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    assert_pre_state(&reader, "plan written, no rename attempted");

    let recovered = pkg_state::open(state_root).expect("writer recovery");
    assert_pre_state(&recovered, "writer recovery agrees with the reader");
    assert_staging_empty(state_root, "recovery must clean up the orphan txn dir");
}

#[test]
fn interrupted_mode_change_before_any_rename_keeps_the_installed_manifest() {
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let mut child = sc.spawn_parked("mode-change-then-commit", Some("after-plan-write"));

    let reader = pkg_state::open_readonly(state_root).expect("a reader must not need the lock");
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    assert_pre_mode(&reader, "plan written, no rename attempted");

    let recovered = pkg_state::open(state_root).expect("writer recovery");
    assert_pre_mode(&recovered, "writer recovery agrees with the reader");
    assert_staging_empty(state_root, "recovery must clean up the orphan txn dir");
}

#[test]
fn interrupted_upgrade_between_the_rename_loops_restores_the_old_manifest() {
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let mut child = sc.spawn_parked("upgrade-then-commit", Some("after-removes-before-adds"));

    let reader = pkg_state::open_readonly(state_root).expect("a reader must not need the lock");
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    assert_pre_upgrade(&reader, "mid-commit, between the rename loops");

    let recovered = pkg_state::open(state_root).expect("writer recovery");
    assert_pre_upgrade(&recovered, "writer recovery agrees with the reader");
    assert_staging_empty(state_root, "recovery must clean up the orphan txn dir");
}

#[test]
fn interrupted_upgrade_with_every_rename_landed_rolls_back_to_the_old_manifest() {
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let mut child = sc.spawn_parked("upgrade-then-commit", Some("after-fsync-before-marker"));

    let reader = pkg_state::open_readonly(state_root).expect("a reader must not need the lock");
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    assert_pre_upgrade(&reader, "renames done, applied marker not written");

    let recovered = pkg_state::open(state_root).expect("writer recovery");
    assert_pre_upgrade(&recovered, "writer recovery agrees with the reader");
    assert_staging_empty(state_root, "recovery must clean up the orphan txn dir");
}

#[test]
fn a_rollback_that_is_itself_interrupted_can_be_replayed() {
    // roll_back_per_plan runs inside State::open and can be killed
    // partway. Replaying it must be a no-op over what it already did:
    // once the backed-up manifest is back at installed/<rel>, a second
    // pass must not treat it as the add's and delete it.
    let sc = scenario();
    let state_root = &sc.state_root;
    seed_preinstalled(state_root);

    let mut child = sc.spawn_parked("upgrade-then-commit", Some("after-fsync-before-marker"));
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    // What an interrupted rollback leaves: the restore for the one id
    // has completed (its backup is gone, the old manifest is back) but
    // the txn dir has not been cleaned up, so the next open replays it.
    let txn_dir = state_root
        .join("installed.staging")
        .read_dir()
        .unwrap()
        .next()
        .expect("the killed commit left its txn dir")
        .unwrap()
        .path();
    let backup = txn_dir.join("backup/preinstalled/bin/manifest.toml");
    let target = state_root.join("installed/preinstalled/bin/manifest.toml");
    std::fs::rename(&backup, &target).expect("finish the restore by hand");

    let recovered = pkg_state::open(state_root).expect("replayed recovery");
    assert_pre_upgrade(&recovered, "a replayed rollback must not undo itself");
    assert_staging_empty(state_root, "and must still clean up the orphan txn dir");
}
