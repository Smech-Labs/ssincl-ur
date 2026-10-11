// History records, snapshots, derivation, pruning and the crash points
// around them. Spec: docs/design/history.md.

mod common;

use common::{assert_staging_empty, manifest, multi_installable_manifest, regular, scenario};
use pkg_state::{Action, PackageId, Retention, RootsEdit, TxnContext};

fn open(root: &std::path::Path) -> pkg_state::State {
    pkg_state::open(root).expect("open")
}

fn with_digest(name: &str, subpkg: &str, version: &str, digest: char) -> pkg_format::Manifest {
    let mut m = manifest(name, subpkg, vec![regular(&format!("/usr/bin/{name}-{subpkg}"))]);
    m.package.version = version.into();
    m.payload.sha256 = digest.to_string().repeat(64);
    m
}

// #1 install a+b with a root, #2 replace a, #3 remove b.
fn three_transactions(root: &std::path::Path) {
    let mut s = open(root);
    let mut t = s.begin_transaction().unwrap();
    t.set_context(TxnContext {
        command: Some("pkg install a b".into()),
        user: Some("root".into()),
        ..TxnContext::new("install")
    });
    t.add(with_digest("a", "bin", "1.0", 'a')).unwrap();
    t.add(with_digest("b", "bin", "1.0", 'b')).unwrap();
    t.roots_mut().add_package("a");
    assert_eq!(t.seq(), 1);
    assert_eq!(t.commit().unwrap(), Some(1));

    let mut t = s.begin_transaction().unwrap();
    t.set_context(TxnContext::new("upgrade"));
    t.remove(&PackageId::new("a", "bin")).unwrap();
    t.add(with_digest("a", "bin", "2.0", 'c')).unwrap();
    assert_eq!(t.commit().unwrap(), Some(2));

    let mut t = s.begin_transaction().unwrap();
    t.set_context(TxnContext::new("remove"));
    t.remove(&PackageId::new("b", "bin")).unwrap();
    assert_eq!(t.commit().unwrap(), Some(3));
}

#[test]
fn each_commit_leaves_one_record_and_one_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    three_transactions(root);

    let h = open(root).history().unwrap();
    let seqs: Vec<u64> = h.records().map(|r| r.seq).collect();
    assert_eq!(seqs, [3, 2, 1], "newest first");
    for n in 1..=3 {
        assert!(h.has_snapshot(n), "snapshot #{n}");
        assert!(root.join(format!("history/0000000{n}.toml")).is_file());
    }

    let r1 = h.record(1).unwrap();
    assert_eq!(r1.kind, "install");
    assert_eq!(r1.command.as_deref(), Some("pkg install a b"));
    assert_eq!(r1.roots.added, ["a"]);
    assert!(r1.changes.iter().all(|c| c.action == Action::Install));

    let r2 = h.record(2).unwrap();
    assert_eq!(r2.changes.len(), 1);
    let c = &r2.changes[0];
    assert_eq!(c.action, Action::Replace);
    assert_eq!(c.from.as_ref().unwrap().version, "1.0");
    assert_eq!(c.to.as_ref().unwrap().sha256, "c".repeat(64));

    let r3 = h.record(3).unwrap();
    assert_eq!(r3.changes[0].action, Action::Remove);
    assert!(r3.changes[0].to.is_none());

    assert_eq!(r2.state_before, r1.state_after);
    assert_eq!(r3.state_before, r2.state_after);
    assert!(h.breaks().is_empty());

    let live = open(root);
    assert_eq!(
        pkg_state::state_digest(live.list().map(|(_, m)| m)),
        h.newest().unwrap().state_after,
        "the newest record describes the live store"
    );
}

#[test]
fn a_commit_that_changes_nothing_takes_no_number() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut s = open(root);
    let t = s.begin_transaction().unwrap();
    assert_eq!(t.commit().unwrap(), None);
    s.update_roots(|_| ()).unwrap();
    assert!(!root.join("roots.toml").exists(), "a no-op must not write roots");
    assert!(open(root).history().unwrap().newest().is_none());
    assert_staging_empty(root, "a no-op leaves no txn dir");

    let mut t = s.begin_transaction().unwrap();
    t.add(with_digest("a", "bin", "1.0", 'a')).unwrap();
    assert_eq!(t.commit().unwrap(), Some(1), "the first real change is #1");

    // The same build again rewrites the manifest and records nothing.
    let mut again = with_digest("a", "bin", "1.0", 'a');
    again.signature.value = "f".repeat(128);
    let mut t = s.begin_transaction().unwrap();
    t.remove(&PackageId::new("a", "bin")).unwrap();
    t.add(again.clone()).unwrap();
    assert_eq!(t.commit().unwrap(), None);
    assert_eq!(s.get(&PackageId::new("a", "bin")), Some(&again));
    assert_eq!(open(root).get(&PackageId::new("a", "bin")), Some(&again));
    assert_eq!(s.history().unwrap().newest().unwrap().seq, 1);
    assert_staging_empty(root, "a recordless commit still settles");
}

#[test]
fn a_roots_only_change_is_recorded_as_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut s = open(root);
    s.update_roots(|r| r.add_set("console")).unwrap();
    assert!(s.roots().contains_set("console"));
    let h = s.history().unwrap();
    let r = h.newest().unwrap();
    assert_eq!(r.kind, "roots");
    assert_eq!(r.roots.added_sets, ["console"]);
    assert!(r.changes.is_empty());
    assert_eq!(r.state_before, r.state_after);
    assert!(open(root).roots().contains_set("console"));
}

#[test]
fn records_since_reads_only_the_newer_ones() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    three_transactions(root);
    std::fs::write(root.join("history/00000001.toml"), "not toml").unwrap();
    let s = open(root);
    let seqs: Vec<u64> = s.records_since(1).unwrap().iter().map(|r| r.seq).collect();
    assert_eq!(seqs, [2, 3], "oldest first, and #1 is never parsed");
    assert!(s.records_since(3).unwrap().is_empty());
    assert!(s.records_since(0).is_err(), "#1 is read once asked for");
}

#[test]
fn snapshots_hold_the_full_state_after() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    three_transactions(root);
    let h = open(root).history().unwrap();

    let s1 = h.snapshot(1).unwrap().unwrap();
    let names: Vec<_> = s1.installed.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["a", "b"]);
    assert!(s1.roots.contains_package("a"));

    let s3 = h.snapshot(3).unwrap().unwrap();
    assert_eq!(s3.installed.len(), 1);
    assert_eq!(s3.installed[0].version, "2.0");
}

#[test]
fn a_snapshot_filed_under_another_number_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    three_transactions(root);
    let dir = root.join("history");
    std::fs::copy(dir.join("00000003.snap.toml"), dir.join("00000002.snap.toml")).unwrap();
    let h = open(root).history().unwrap();
    let err = h.snapshot(2).expect_err("snapshot #3 under #2");
    assert!(format!("{err}").contains("00000002.snap.toml"), "{err}");
}

#[test]
fn derived_states_equal_the_snapshots_they_replace() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    three_transactions(root);
    let full = open(root).history().unwrap();
    let want: Vec<_> = (1..=3).map(|n| full.snapshot(n).unwrap().unwrap()).collect();

    let report = open(root)
        .prune_history(Retention {
            keep_records: 10,
            keep_snapshots: 1,
        })
        .unwrap();
    assert_eq!(report.snapshots_removed, 2);
    let h = open(root).history().unwrap();
    assert!(!h.has_snapshot(1) && h.has_snapshot(3));
    for (i, snap) in want.iter().enumerate() {
        let got = h.state_after(i as u64 + 1).unwrap();
        assert_eq!(got.installed, snap.installed, "after #{}", i + 1);
        assert_eq!(got.roots, snap.roots, "roots after #{}", i + 1);
        assert_eq!(got.state, snap.state);
    }

    let before_first = h.state_before(1).unwrap();
    assert!(before_first.installed.is_empty(), "undoing #1 empties the store");
    assert!(before_first.roots.is_empty());
    assert_eq!(h.state_before(3).unwrap().installed, want[1].installed);
    assert!(h.state_before(4).is_err(), "no record #4 to undo");
    assert!(h.state_before(0).is_err());
}

#[test]
fn reach_ends_where_records_were_pruned() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    three_transactions(root);
    let mut s = open(root);
    let report = s
        .prune_history(Retention {
            keep_records: 1,
            keep_snapshots: 1,
        })
        .unwrap();
    assert_eq!(report.records_removed, 2);
    let h = s.history().unwrap();
    assert_eq!(h.records().count(), 1, "the newest record survives");
    assert!(h.state_after(2).is_ok(), "the state right before the oldest record");
    assert!(matches!(
        h.state_after(1),
        Err(pkg_state::Error::HistoryUnreachable { seq: 1, .. })
    ));
    assert!(h.state_after(4).is_err());

    let mut t = s.begin_transaction().unwrap();
    assert_eq!(t.seq(), 4, "pruning never hands a number out twice");
    t.add(with_digest("c", "bin", "1.0", 'd')).unwrap();
    t.commit().unwrap();
}

#[test]
fn pruning_to_zero_still_keeps_the_newest() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    three_transactions(root);
    open(root)
        .prune_history(Retention {
            keep_records: 0,
            keep_snapshots: 0,
        })
        .unwrap();
    let h = open(root).history().unwrap();
    assert_eq!(h.newest().unwrap().seq, 3);
    assert!(h.has_snapshot(3));
}

#[test]
fn a_hand_edit_shows_as_a_chain_break() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    three_transactions(root);
    // Something outside pkg drops a manifest in, then pkg records again.
    let stray = with_digest("stray", "bin", "1.0", 'e');
    let dir = root.join("installed/stray/bin");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("manifest.toml"), pkg_format::canonical_bytes(&stray)).unwrap();
    let mut s = open(root);
    let mut t = s.begin_transaction().unwrap();
    t.add(with_digest("c", "bin", "1.0", 'd')).unwrap();
    t.commit().unwrap();
    s.prune_history(Retention {
        keep_records: 10,
        keep_snapshots: 1,
    })
    .unwrap();

    let h = s.history().unwrap();
    assert_eq!(h.breaks(), [4]);
    assert!(h.state_after(3).is_err(), "no walk back across the break");
    assert!(h.state_after(4).is_ok(), "its own snapshot is still good");
}

#[test]
fn a_rollback_context_is_recorded_verbatim() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut s = open(root);
    let mut t = s.begin_transaction().unwrap();
    t.set_context(TxnContext {
        time: 1_790_000_000,
        rollback_to: Some(7),
        pins_file: Some("rollback-1.toml".into()),
        pinned: vec!["a".into()],
        sudo_user: Some("sofar".into()),
        ..TxnContext::new("rollback")
    });
    t.add(with_digest("a", "bin", "1.0", 'a')).unwrap();
    t.commit().unwrap();
    let h = s.history().unwrap();
    let r = h.newest().unwrap();
    assert_eq!(r.time, "2026-09-21T14:13:20Z");
    assert_eq!(r.rollback_to, Some(7));
    assert_eq!(r.pins_file.as_deref(), Some("rollback-1.toml"));
    assert_eq!(r.pinned, ["a"]);
    assert_eq!(r.sudo_user.as_deref(), Some("sofar"));
}

#[test]
fn context_and_roots_edited_after_begin_are_committed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut s = open(root);
    let mut t = s.begin_transaction().unwrap();
    let pins = format!("rollback-{}.toml", t.seq());
    t.context_mut().pins_file = Some(pins);
    t.edit_roots(&RootsEdit {
        add_sets: vec!["console".into()],
        ..Default::default()
    });
    assert_eq!(t.commit().unwrap(), Some(1));
    let h = s.history().unwrap();
    let r = h.newest().unwrap();
    assert_eq!(r.pins_file.as_deref(), Some("rollback-1.toml"));
    assert_eq!(r.roots.added_sets, ["console"]);
    assert!(open(root).roots().contains_set("console"));
}

#[test]
fn variants_are_tracked_per_id() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut s = open(root);
    let mut t = s.begin_transaction().unwrap();
    t.add(multi_installable_manifest("kernel", "bin", "6.1.0", 1, vec![]))
        .unwrap();
    t.commit().unwrap();
    let mut t = s.begin_transaction().unwrap();
    t.add(multi_installable_manifest("kernel", "bin", "6.2.0", 1, vec![]))
        .unwrap();
    t.commit().unwrap();

    let h = s.history().unwrap();
    let r = h.newest().unwrap();
    assert_eq!(r.changes[0].action, Action::Install, "a new variant is an install");
    assert_eq!(
        r.changes[0].to.as_ref().unwrap().variant.as_deref(),
        Some("6.2.0-1")
    );
    assert_eq!(h.state_after(1).unwrap().installed.len(), 1);
    assert_eq!(h.snapshot(2).unwrap().unwrap().installed.len(), 2);
}

#[test]
fn a_corrupt_record_fails_loud_with_its_path() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    three_transactions(root);
    std::fs::write(root.join("history/00000002.toml"), "schema = \n").unwrap();
    let err = open(root).history().err().expect("corrupt record");
    assert!(format!("{err}").contains("00000002.toml"), "{err}");
}

// A schema bump is an incompatible change: name it, not a broken chain.
#[test]
fn a_record_or_snapshot_from_a_newer_schema_is_refused_by_name() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    three_transactions(root);
    let bump = |file: &str| {
        let path = root.join("history").join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replacen("schema = 1", "schema = 2", 1)).unwrap();
    };
    let newer = "schema 2 is newer than this pkg (1)";

    bump("00000003.snap.toml");
    let h = open(root).history().expect("snapshots are read on demand");
    let err = h.snapshot(3).expect_err("newer snapshot");
    assert!(format!("{err}").contains(newer), "{err}");

    bump("00000002.toml");
    let err = open(root).history().err().expect("newer record");
    assert!(format!("{err}").contains(newer), "{err}");
    let err = open(root).records_since(1).expect_err("newer record");
    assert!(format!("{err}").contains(newer), "{err}");
    assert_eq!(open(root).records_since(2).unwrap().len(), 1, "only #3 is read");
}

// -- crash points --

fn seed_root(root: &std::path::Path) {
    open(root).update_roots(|r| r.add_package("seeded")).unwrap();
}

fn assert_roots_only_seeded(s: &pkg_state::State, why: &str) {
    assert!(s.roots().contains_package("seeded"), "{why}");
    assert!(!s.roots().contains_package("crash-test"), "{why}");
}

#[test]
fn sigkill_after_the_marker_settles_the_record_on_reopen() {
    let sc = scenario();
    let root = &sc.state_root;
    seed_root(root);
    let mut child = sc.spawn_parked("rooted-add-then-commit", Some("after-marker-before-history"));

    // Committed but not settled: a reader already sees the record.
    let ro = pkg_state::open_readonly(root).unwrap();
    assert_eq!(ro.history().unwrap().newest().unwrap().seq, 2);
    assert!(ro.roots().contains_package("crash-test"));

    child.kill().unwrap();
    let _ = child.wait();
    let s = open(root);
    assert_staging_empty(root, "recovery retires the applied txn");
    assert!(root.join("history/00000002.toml").is_file(), "settled");
    assert!(root.join("history/00000002.snap.toml").is_file());
    assert!(s.roots().contains_package("crash-test"));
    assert_eq!(s.history().unwrap().newest().unwrap().roots.added, ["crash-test"]);
}

#[test]
fn sigkill_before_the_marker_rolls_roots_and_record_back() {
    let sc = scenario();
    let root = &sc.state_root;
    seed_root(root);
    let mut child = sc.spawn_parked("rooted-add-then-commit", Some("after-fsync-before-marker"));

    let ro = pkg_state::open_readonly(root).unwrap();
    assert_roots_only_seeded(&ro, "a reader sees the pre-commit roots mid-commit");
    assert_eq!(ro.history().unwrap().newest().unwrap().seq, 1);

    child.kill().unwrap();
    let _ = child.wait();
    let ro = pkg_state::open_readonly(root).unwrap();
    assert_roots_only_seeded(&ro, "a reader sees the pre-commit roots after a crash");

    let mut s = open(root);
    assert_roots_only_seeded(&s, "recovery restores the backed-up roots");
    assert_eq!(s.list().count(), 0);
    assert!(!root.join("history/00000002.toml").exists(), "no record for it");
    let t = s.begin_transaction().unwrap();
    assert_eq!(t.seq(), 2, "the uncommitted number is handed out again");
}

#[test]
fn sigkill_before_the_marker_with_no_prior_roots_removes_the_new_file() {
    let sc = scenario();
    let root = &sc.state_root;
    let mut child = sc.spawn_parked("rooted-add-then-commit", Some("after-fsync-before-marker"));
    assert!(root.join("roots.toml").is_file(), "the new roots landed");
    assert!(pkg_state::open_readonly(root).unwrap().roots().is_empty());
    child.kill().unwrap();
    let _ = child.wait();
    let s = open(root);
    assert!(s.roots().is_empty());
    assert!(!root.join("roots.toml").exists());
}

#[test]
fn a_failure_between_the_roots_renames_restores_them_inline() {
    let sc = scenario();
    let root = &sc.state_root;
    seed_root(root);
    let status = sc.run_failing("rooted-add-then-commit", "roots-before-rename-in");
    assert!(!status.success());
    assert!(root.join("roots.toml").is_file(), "restored before any reopen");
    assert_staging_empty(root, "the inline rollback retires its txn dir");
    let s = open(root);
    assert_roots_only_seeded(&s, "after an inline rollback");
    assert_eq!(s.history().unwrap().newest().unwrap().seq, 1);
}

// The marker is down, so the transaction is durable whatever settle does:
// commit must say Ok and leave the move to the next writer.
#[test]
fn a_failed_settle_still_commits_and_the_next_begin_finishes_it() {
    let sc = scenario();
    let root = &sc.state_root;
    seed_root(root);
    let status = sc.run_failing("rooted-add-then-commit", "settle");
    assert!(status.success(), "commit returned Err for a durable transaction");
    let staging = root.join("installed.staging");
    let txn = staging.read_dir().unwrap().next().expect("txn dir left").unwrap().path();
    assert!(txn.join("applied").is_file());
    assert!(!root.join("history/00000002.toml").exists(), "not settled yet");

    let ro = pkg_state::open_readonly(root).unwrap();
    let h = ro.history().unwrap();
    assert_eq!(h.newest().unwrap().seq, 2, "the staged record is visible");
    assert!(h.has_snapshot(2));
    assert_eq!(ro.records_since(1).unwrap().len(), 1);
    assert!(ro.roots().contains_package("crash-test"));

    let mut s = ro;
    let t = s.begin_transaction().unwrap();
    assert_eq!(t.seq(), 3, "the settled record's number is taken");
    t.rollback().unwrap();
    assert_staging_empty(root, "begin settled and retired the txn dir");
    assert!(root.join("history/00000002.toml").is_file());
    assert!(root.join("history/00000002.snap.toml").is_file());
}
