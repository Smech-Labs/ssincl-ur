// Targeted tests for edge cases that broader scenario tests don't
// reach: PackageId formatting, State accessors, recovery paths for
// crafted plan.toml files (no helper subprocess needed).

mod common;

use std::fs;

use common::{assert_staging_empty, manifest, multi_installable_manifest, regular};
use pkg_state::{PackageId, State};
use tempfile::TempDir;

// The single txn dir a live transaction has staged under
// installed.staging/, so a test can reach in and sabotage it.
fn sole_txn_dir(state_root: &std::path::Path) -> std::path::PathBuf {
    state_root
        .join("installed.staging")
        .read_dir()
        .unwrap()
        .next()
        .expect("one staged txn dir")
        .unwrap()
        .path()
}

#[test]
fn package_id_with_variant_constructor_sets_variant() {
    let id = PackageId::with_variant("kernel", "bin", "6.1.0-1");
    assert_eq!(id.name, "kernel");
    assert_eq!(id.subpkg, "bin");
    assert_eq!(id.variant.as_deref(), Some("6.1.0-1"));
}

#[test]
fn package_id_display_single_instance() {
    let id = PackageId::new("foo", "bin");
    assert_eq!(format!("{}", id), "foo/bin");
}

#[test]
fn package_id_display_with_variant() {
    let id = PackageId::with_variant("kernel", "bin", "6.1.0-1");
    assert_eq!(format!("{}", id), "kernel/bin/6.1.0-1");
}

#[test]
fn state_root_returns_provided_path() {
    let tmp = TempDir::new().unwrap();
    let state = State::open(tmp.path()).unwrap();
    assert_eq!(state.root(), tmp.path());
}

#[test]
fn recovery_skips_non_directory_entries_in_staging() {
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();
    fs::write(tmp.path().join("installed.staging/stray.txt"), b"not a txn").unwrap();
    let state = State::open(tmp.path()).expect("open must skip non-dir entries");
    assert_eq!(state.list().count(), 0);
    assert!(tmp.path().join("installed.staging/stray.txt").exists());
}

#[test]
fn recovery_skips_directories_not_named_txn() {
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();
    fs::create_dir(tmp.path().join("installed.staging/scratch")).unwrap();
    fs::write(
        tmp.path().join("installed.staging/scratch/note"),
        b"keep me",
    )
    .unwrap();
    let state = State::open(tmp.path()).expect("open must ignore non-txn dirs");
    assert_eq!(state.list().count(), 0);
    assert!(tmp.path().join("installed.staging/scratch/note").exists());
}

#[test]
fn recovery_with_corrupt_plan_returns_error() {
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();
    let txn = tmp.path().join("installed.staging/txn-99999-0");
    fs::create_dir(&txn).unwrap();
    fs::write(txn.join("plan.toml"), b"\xff\xfe\x00 not toml").unwrap();
    let err = match State::open(tmp.path()) {
        Ok(_) => panic!("corrupt plan must fail recovery"),
        Err(e) => e,
    };
    let msg = format!("{}", err);
    assert!(
        msg.contains("plan.toml"),
        "error must mention plan path: {msg}"
    );
}

#[test]
fn recovery_with_invalid_toml_plan_returns_error() {
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();
    let txn = tmp.path().join("installed.staging/txn-99999-1");
    fs::create_dir(&txn).unwrap();
    fs::write(txn.join("plan.toml"), b"not = a [[ valid").unwrap();
    let err = match State::open(tmp.path()) {
        Ok(_) => panic!("invalid toml plan must fail recovery"),
        Err(e) => e,
    };
    let msg = format!("{}", err);
    assert!(
        msg.contains("plan.toml"),
        "error must mention plan path: {msg}"
    );
}

#[test]
fn recovery_rollback_with_missing_target_is_noop() {
    // Plan claims an add for ghost/main, but installed/ghost/main doesn't
    // exist (the rename never landed). Rollback must succeed silently.
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();
    let txn = tmp.path().join("installed.staging/txn-99999-2");
    fs::create_dir(&txn).unwrap();
    fs::write(
        txn.join("plan.toml"),
        b"[[add]]\nname = \"ghost\"\nsubpkg = \"bin\"\n",
    )
    .unwrap();
    let state = State::open(tmp.path()).expect("missing-target rollback must succeed");
    assert_eq!(state.list().count(), 0);
    assert!(!txn.exists(), "recovery must clean up the orphan txn dir");
}

#[test]
fn recovery_accepts_multi_segment_subpkg() {
    // Regression: a legal multi-segment subpkg (e.g. a locale slice
    // "lang/en", which Transaction::add commits fine) must not brick
    // State::open during orphan-txn recovery. Previously the plan
    // validator required exactly one path component and rejected any
    // "/"-bearing subpkg, propagating InvalidData out of open() so the
    // store could not be reopened until the txn dir was hand-deleted.
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();
    let txn = tmp.path().join("installed.staging/txn-99999-9");
    fs::create_dir(&txn).unwrap();
    fs::write(
        txn.join("plan.toml"),
        b"[[add]]\nname = \"python\"\nsubpkg = \"lang/en\"\n",
    )
    .unwrap();
    let state = State::open(tmp.path()).expect("multi-segment subpkg must recover, not error");
    assert_eq!(state.list().count(), 0);
    assert!(!txn.exists(), "recovery must clean up the orphan txn dir");
}

#[test]
fn recovery_rejects_traversal_subpkg() {
    // The multi-segment relaxation must still fail closed on traversal:
    // a "/"-separated ".." segment in subpkg cannot reach open().
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();
    let txn = tmp.path().join("installed.staging/txn-99999-10");
    fs::create_dir(&txn).unwrap();
    fs::write(
        txn.join("plan.toml"),
        b"[[add]]\nname = \"python\"\nsubpkg = \"lang/../../etc\"\n",
    )
    .unwrap();
    assert!(
        State::open(tmp.path()).is_err(),
        "traversal subpkg must still be rejected"
    );
}

#[test]
fn recovery_keeps_a_commit_whose_txn_dir_was_part_deleted() {
    // What a crash inside retire_txn_dir leaves once the plan is gone: the
    // applied marker and some of backup/. The commit is kept, not undone.
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let old = manifest("foo", "bin", vec![regular("/usr/bin/foo")]);
    let mut txn = state.begin_transaction().unwrap();
    txn.add(old.clone()).unwrap();
    txn.commit().unwrap();
    let mut new = old.clone();
    new.package.version = "2.0.0".into();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(new.clone()).unwrap();
    txn.commit().unwrap();
    drop(state);

    let txn = tmp.path().join("installed.staging/txn-99999-80");
    fs::create_dir_all(txn.join("backup/foo/bin")).unwrap();
    fs::write(
        txn.join("backup/foo/bin/manifest.toml"),
        pkg_format::canonical_bytes(&old),
    )
    .unwrap();
    fs::write(txn.join("applied"), b"").unwrap();

    let state = State::open(tmp.path()).unwrap();
    let id = PackageId::from_manifest(&new);
    assert_eq!(state.get(&id).unwrap().package.version, "2.0.0");
    assert_eq!(state.list().count(), 1);
    assert_staging_empty(tmp.path(), "the leftover is discarded");
}

#[test]
fn recovery_rollback_with_missing_backup_skips_restore() {
    // Plan claims a remove for ghost/main but backup/ghost/main is absent
    // (rename-out never ran or backup was already cleared). Recovery must
    // skip the restore and clean up.
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();
    let txn = tmp.path().join("installed.staging/txn-99999-3");
    fs::create_dir(&txn).unwrap();
    fs::write(
        txn.join("plan.toml"),
        b"[[remove]]\nname = \"ghost\"\nsubpkg = \"bin\"\n",
    )
    .unwrap();
    let state = State::open(tmp.path()).expect("missing-backup rollback must succeed");
    assert_eq!(state.list().count(), 0);
    assert!(!txn.exists());
}

#[test]
fn recovery_rollback_remove_replaces_stale_target_and_spares_the_rest() {
    // Plan a remove for foo/main, with both backup/ AND installed/ entries
    // present: the restore has to overwrite an occupied target. It must
    // overwrite exactly the manifest, though -- installed/foo/bin/ also
    // holds foo/bin/nested, a package this plan never names and which has
    // no backup to be restored from, so wiping the directory first would
    // lose it for good.
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();

    let m = manifest("foo", "bin", vec![regular("/usr/bin/foo")]);
    let id = PackageId::from_manifest(&m);
    let canonical = pkg_format::canonical_bytes(&m);

    let installed_pkg = tmp.path().join("installed/foo/bin");
    fs::create_dir_all(&installed_pkg).unwrap();
    fs::write(installed_pkg.join("manifest.toml"), b"stale-bytes").unwrap();

    let nested = manifest("foo", "bin/nested", vec![regular("/usr/bin/nested")]);
    let nested_id = PackageId::from_manifest(&nested);
    fs::create_dir_all(installed_pkg.join("nested")).unwrap();
    fs::write(
        installed_pkg.join("nested/manifest.toml"),
        pkg_format::canonical_bytes(&nested),
    )
    .unwrap();

    let txn = tmp.path().join("installed.staging/txn-99999-5");
    let backup_pkg = txn.join("backup/foo/bin");
    fs::create_dir_all(&backup_pkg).unwrap();
    fs::write(backup_pkg.join("manifest.toml"), &canonical).unwrap();
    fs::write(
        txn.join("plan.toml"),
        b"[[remove]]\nname = \"foo\"\nsubpkg = \"bin\"\n",
    )
    .unwrap();

    let state = State::open(tmp.path()).expect("rollback must clear stale target");
    assert!(state.get(&id).is_some(), "backup must replace stale target");
    assert_eq!(
        fs::read(installed_pkg.join("manifest.toml")).unwrap(),
        canonical,
        "the stale manifest must be replaced by the backed-up one"
    );
    assert!(
        state.get(&nested_id).is_some(),
        "the nested package has no backup, so the restore must leave it alone"
    );
    assert!(!txn.exists());
}

#[test]
fn recovery_rollback_restores_variant_remove() {
    // Plan a remove for a multi-installable variant whose backup IS
    // present, exercising PlanEntry::id with Some(variant) and the
    // backup-restore branch of roll_back_per_plan.
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();

    let m = multi_installable_manifest("kernel", "bin", "6.1.0", 1, vec![]);
    let id = PackageId::from_manifest(&m);
    let canonical = pkg_format::canonical_bytes(&m);

    let backup_pkg = tmp
        .path()
        .join("installed.staging/txn-99999-4/backup/kernel/bin/6.1.0-1");
    fs::create_dir_all(&backup_pkg).unwrap();
    fs::write(backup_pkg.join("manifest.toml"), &canonical).unwrap();

    let txn = tmp.path().join("installed.staging/txn-99999-4");
    fs::write(
        txn.join("plan.toml"),
        b"[[remove]]\nname = \"kernel\"\nsubpkg = \"bin\"\nvariant = \"6.1.0-1\"\n",
    )
    .unwrap();

    let state = State::open(tmp.path()).expect("variant rollback must succeed");
    assert!(state.get(&id).is_some(), "restored variant must be visible");
    assert!(
        tmp.path()
            .join("installed/kernel/bin/6.1.0-1/manifest.toml")
            .exists()
    );
    assert!(!txn.exists(), "recovery must clean up the orphan txn dir");
}

#[test]
fn corrupt_manifest_under_installed_returns_parse_error() {
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();
    let pkg_dir = tmp.path().join("installed/foo/bin");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(pkg_dir.join("manifest.toml"), b"not = a [[ valid manifest").unwrap();

    let err = match State::open(tmp.path()) {
        Ok(_) => panic!("corrupt manifest must surface a parse error"),
        Err(e) => e,
    };
    assert!(matches!(err, pkg_state::Error::Parse { .. }), "got {err}");
}

#[test]
fn stray_file_in_installed_root_is_ignored() {
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();
    fs::write(tmp.path().join("installed/.keep"), b"placeholder").unwrap();
    let state = State::open(tmp.path()).expect("stray file must not block load");
    assert_eq!(state.list().count(), 0);
}

#[test]
fn rollback_propagates_io_error_when_txn_dir_vanishes() {
    // Confirms rollback's body actually performs the remove (and surfaces
    // its error) rather than relying on Drop. Without this the function
    // could be reduced to a no-op that returns Ok and Drop would still
    // clean up.
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let m = manifest("foo", "bin", vec![regular("/usr/bin/foo")]);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();

    let txn_dir = sole_txn_dir(tmp.path());
    fs::remove_dir_all(&txn_dir).expect("rip the dir out from under rollback");

    let err = txn.rollback().expect_err("rollback must surface the io error");
    assert!(matches!(err, pkg_state::Error::Io { .. }), "{err}");
}

#[test]
fn add_without_commit_then_drop_cleans_only_own_txn() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let m = manifest("foo", "bin", vec![regular("/usr/bin/foo")]);

    {
        let mut txn = state.begin_transaction().unwrap();
        txn.add(m).unwrap();
    }

    assert_staging_empty(tmp.path(), "Drop without commit must remove its own txn dir");
}

#[test]
fn commit_error_mid_rename_preserves_backups_for_recovery() {
    // Regression chain: pre-fix, Transaction's Drop impl deleted the
    // txn_dir (and its `backup/<id>/`) on any unfinished commit, losing
    // renamed-out packages forever. That was fixed by setting
    // `finished = true` right after plan.toml is durable. This test now
    // pins the stronger behavior: on a mid-rename error commit() rolls the
    // partial mutation back INLINE via roll_back_per_plan, so pkg-a is
    // restored from `backup/` immediately and the txn_dir is cleaned up --
    // no deferral to the next State::open. (If the inline rollback itself
    // fails, the txn_dir is left intact and recover_orphan_txns is the
    // backstop, but that path is not exercised here.)
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path();
    let id_a = PackageId::new("pkg-a", "bin");

    // Seed: install pkg-a so we have something to remove.
    {
        let mut state = State::open(state_root).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        txn.add(manifest("pkg-a", "bin", vec![regular("/usr/bin/a")]))
            .unwrap();
        txn.commit().unwrap();
    }
    {
        let state = State::open(state_root).unwrap();
        assert!(state.get(&id_a).is_some(), "seed pkg-a must be visible");
    }

    // Start a transaction that removes pkg-a and adds pkg-b. Sabotage
    // the staged add for pkg-b before commit: commit's remove loop
    // renames installed/pkg-a -> backup/pkg-a (success), then the add
    // loop tries to rename a now-missing staged dir into installed/
    // and fails with ENOENT. commit() returns Err and txn is dropped.
    {
        let mut state = State::open(state_root).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        txn.remove(&id_a).unwrap();
        txn.add(manifest("pkg-b", "bin", vec![regular("/usr/bin/b")]))
            .unwrap();

        let txn_dir = sole_txn_dir(state_root);
        // Rip the staged add out from under commit.
        fs::remove_dir_all(txn_dir.join("add").join("pkg-b")).unwrap();

        let err = txn.commit().expect_err("commit must fail mid-rename");
        assert!(matches!(err, pkg_state::Error::Io { .. }), "{err}");
    }

    // The inline rollback restored pkg-a from backup and cleaned up the
    // txn_dir in the same call, so no orphan is left for recovery.
    let staging = state_root.join("installed.staging");
    let orphan_count = staging.read_dir().unwrap().count();
    assert_eq!(
        orphan_count, 0,
        "inline rollback must clean up the txn_dir after restoring backups"
    );

    // Reopen: pkg-a is present because the inline rollback already restored
    // it, not because recover_orphan_txns ran (there is no orphan left).
    let state = State::open(state_root).unwrap();
    assert!(
        state.get(&id_a).is_some(),
        "pkg-a must be restored inline from backup on commit error"
    );
}

#[test]
fn commit_error_keeps_live_state_and_disk_consistent() {
    // The finding: on a mid-loop rename failure commit() returned Err but
    // never reconciled -- the on-disk tree was partially mutated while the
    // live State's in-memory view still showed pre-commit, and the two only
    // converged at the next State::open. The fix rolls the partial mutation
    // back inline, so the SAME live State and the disk both sit at
    // pre-commit immediately, with no re-open required.
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path();
    let id_a = PackageId::new("pkg-a", "bin");
    let id_b = PackageId::new("pkg-b", "bin");

    let mut state = State::open(state_root).unwrap();
    {
        let mut txn = state.begin_transaction().unwrap();
        txn.add(manifest("pkg-a", "bin", vec![regular("/usr/bin/a")]))
            .unwrap();
        txn.commit().unwrap();
    }

    {
        let mut txn = state.begin_transaction().unwrap();
        txn.remove(&id_a).unwrap();
        txn.add(manifest("pkg-b", "bin", vec![regular("/usr/bin/b")]))
            .unwrap();

        let txn_dir = sole_txn_dir(state_root);
        fs::remove_dir_all(txn_dir.join("add").join("pkg-b")).unwrap();

        let err = txn.commit().expect_err("commit must fail mid-rename");
        assert!(matches!(err, pkg_state::Error::Io { .. }), "{err}");
    }

    // Live in-memory view: unchanged from pre-commit (pkg-a in, pkg-b out).
    assert!(state.get(&id_a).is_some(), "live State must still see pkg-a");
    assert!(state.get(&id_b).is_none(), "live State must not see pkg-b");

    // A fresh open of the on-disk tree must agree exactly -- not diverge
    // until the next process restart.
    let disk = State::open(state_root).unwrap();
    let live: Vec<_> = state.list().map(|(id, _)| id.clone()).collect();
    let on_disk: Vec<_> = disk.list().map(|(id, _)| id.clone()).collect();
    assert_eq!(
        live, on_disk,
        "live State and disk must be identical after a failed commit"
    );
    assert_eq!(live, vec![id_a], "both views must sit at pre-commit");
}

#[test]
fn recovery_restores_a_store_bricked_by_a_deep_subpkg_plan() {
    // A store interrupted mid-commit over a subpkg deeper than the old
    // 4-segment plan cap could never be reopened again -- recovery runs
    // on every open and was the only thing that could clear the orphan.
    // Such a plan must now both parse and roll back.
    let tmp = TempDir::new().unwrap();
    let deep = "lang/en/US/x/y";
    let m = manifest("python", deep, vec![regular("/usr/share/python/x")]);
    let id = PackageId::from_manifest(&m);
    {
        let mut state = State::open(tmp.path()).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        txn.add(m).unwrap();
        txn.commit().unwrap();
    }

    // What an interrupted remove leaves behind: the target renamed out
    // to backup/, plan.toml written, no applied marker.
    let txn = tmp.path().join("installed.staging/txn-99999-42");
    let backup = txn.join("backup/python").join(deep);
    fs::create_dir_all(backup.parent().unwrap()).unwrap();
    fs::rename(tmp.path().join("installed/python").join(deep), &backup).unwrap();
    fs::write(
        txn.join("plan.toml"),
        format!("[[remove]]\nname = \"python\"\nsubpkg = \"{deep}\"\n").as_bytes(),
    )
    .unwrap();

    let state = State::open(tmp.path()).expect("a deep-subpkg plan must not brick open()");
    assert!(state.get(&id).is_some(), "recovery must restore the backup");
    assert_staging_empty(tmp.path(), "recovery must clean up the orphan txn dir");
    State::open(tmp.path()).expect("and the store must stay openable");
}

#[test]
fn deep_subpkg_round_trips_through_commit_and_reopen() {
    // pkg_format::check_subpkg caps subpkg bytes, not segments, so the
    // installed set has to carry whatever depth a manifest declares.
    let tmp = TempDir::new().unwrap();
    let deep = "lang/en/US/variant/collation";
    let m = manifest("locales", deep, vec![regular("/usr/share/locale/x")]);
    let id = PackageId::from_manifest(&m);

    let mut state = State::open(tmp.path()).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();

    assert!(state.get(&id).is_some());
    let reopened = State::open(tmp.path()).unwrap();
    assert!(reopened.get(&id).is_some(), "depth must survive a reopen");
}

#[test]
fn add_refuses_an_id_recovery_could_not_read_back() {
    // pkg_format::check_name admits ".." and "."; composing either into
    // installed/ escapes the store, and a plan naming one is refused by
    // recovery -- so the transaction must never write it in the first
    // place.
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let mut txn = state.begin_transaction().unwrap();

    let err = txn
        .add(manifest("..", "bin", vec![regular("/usr/bin/x")]))
        .expect_err("a traversal name must be refused at the boundary");
    assert!(
        matches!(err, pkg_state::Error::UntrackableId { .. }),
        "{err:?}"
    );

    let deep_but_empty = "lang//en";
    let err = txn
        .add(manifest("locales", deep_but_empty, vec![regular("/usr/x")]))
        .expect_err("an empty subpkg segment must be refused");
    assert!(
        matches!(err, pkg_state::Error::UntrackableId { .. }),
        "{err:?}"
    );

    assert!(
        !tmp.path().join("installed").join("..").join("bin").exists(),
        "nothing may be staged outside installed/"
    );
}

// The read-only pre-commit overlay shares recovery's decision table, so
// these pin the two non-interrupted verdicts and the fail-closed one, on
// hand-built txn dirs -- no helper subprocess needed.

#[test]
fn readonly_ignores_a_txn_that_already_applied() {
    // Marker present means every rename is durable: installed/ is the
    // post-state and the backup is dead weight. Restoring it would show a
    // reader a package the transaction removed.
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();

    let m = manifest("gone", "bin", vec![regular("/usr/bin/gone")]);
    let txn = tmp.path().join("installed.staging/txn-99999-70");
    let backup_pkg = txn.join("backup/gone/bin");
    fs::create_dir_all(&backup_pkg).unwrap();
    fs::write(
        backup_pkg.join("manifest.toml"),
        pkg_format::canonical_bytes(&m),
    )
    .unwrap();
    fs::write(
        txn.join("plan.toml"),
        b"[[remove]]\nname = \"gone\"\nsubpkg = \"bin\"\n",
    )
    .unwrap();
    fs::write(txn.join("applied"), b"").unwrap();

    let state = State::open_readonly(tmp.path()).expect("reader on an applied txn");
    assert_eq!(
        state.list().count(),
        0,
        "an applied transaction must not be undone in the reader's view"
    );
}

#[test]
fn readonly_ignores_a_txn_that_never_started() {
    // No plan.toml: the commit never began, so installed/ is already the
    // pre-state and there is nothing to reconstruct.
    let tmp = TempDir::new().unwrap();
    {
        let mut state = State::open(tmp.path()).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        txn.add(manifest("here", "bin", vec![regular("/usr/bin/here")]))
            .unwrap();
        txn.commit().unwrap();
    }
    fs::create_dir(tmp.path().join("installed.staging/txn-99999-71")).unwrap();

    let state = State::open_readonly(tmp.path()).expect("reader on a bare txn dir");
    assert!(state.get(&PackageId::new("here", "bin")).is_some());
}

#[test]
fn readonly_fails_closed_on_a_plan_it_cannot_read() {
    // A reader that cannot tell what a transaction intended cannot promise
    // a coherent view, so it errors rather than silently handing back the
    // raw -- possibly torn -- tree.
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();
    let txn = tmp.path().join("installed.staging/txn-99999-72");
    fs::create_dir(&txn).unwrap();
    fs::write(txn.join("plan.toml"), b"this is not toml {{{").unwrap();

    assert!(
        State::open_readonly(tmp.path()).is_err(),
        "an unreadable plan must not be waved through"
    );
    assert!(txn.exists(), "and the reader must not clean it up");
}

// ---------------------------------------------------------------------
// An add whose id is already installed displaces a manifest that has no
// other copy anywhere. The rollback path has to be able to put it back,
// which means the commit has to have backed it up.
// ---------------------------------------------------------------------

fn seed_v1(state_root: &std::path::Path) -> PackageId {
    let mut state = State::open(state_root).unwrap();
    let m = manifest("foo", "bin", vec![regular("/usr/bin/foo")]);
    let id = PackageId::from_manifest(&m);
    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();
    id
}

fn v2() -> pkg_format::Manifest {
    let mut m = manifest("foo", "bin", vec![regular("/usr/bin/foo-v2")]);
    m.package.version = "2.0.0".into();
    m
}

#[test]
fn an_add_over_an_installed_id_replaces_it_in_place() {
    let tmp = TempDir::new().unwrap();
    let id = seed_v1(tmp.path());

    let mut state = State::open(tmp.path()).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(v2()).unwrap();
    txn.commit().unwrap();

    assert_eq!(state.get(&id).unwrap().package.version, "2.0.0");
    let reopened = State::open(tmp.path()).unwrap();
    assert_eq!(reopened.get(&id).unwrap().package.version, "2.0.0");
    assert_eq!(reopened.list().count(), 1);
}

#[test]
fn rolling_back_an_add_over_an_installed_id_restores_what_it_displaced() {
    // The displaced manifest is the only copy of the pre-commit state for
    // that id: nothing in the repo says what was installed, and the
    // rollback's DropAdd step deletes installed/<rel>/manifest.toml
    // whether or not the add put it there. Unless the commit backed it
    // up, an interrupted in-place add leaves the package unregistered
    // with its files still in the rootfs.
    let tmp = TempDir::new().unwrap();
    let id = seed_v1(tmp.path());

    let mut state = State::open(tmp.path()).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(v2()).unwrap();
    txn.add(manifest("pkg-b", "bin", vec![regular("/usr/bin/b")]))
        .unwrap();

    // "foo" sorts before "pkg-b", so the in-place add lands and then the
    // sabotaged one fails, taking commit() into its inline rollback.
    let txn_dir = sole_txn_dir(tmp.path());
    fs::remove_dir_all(txn_dir.join("add/pkg-b")).unwrap();
    txn.commit().expect_err("commit must fail mid-rename");

    assert_eq!(
        state.get(&id).map(|m| m.package.version.as_str()),
        Some("1.0.0"),
        "the live state must sit back at pre-commit"
    );
    let reopened = State::open(tmp.path()).unwrap();
    assert_eq!(
        reopened.get(&id).map(|m| m.package.version.as_str()),
        Some("1.0.0"),
        "and so must the store"
    );
    assert!(reopened.get(&PackageId::new("pkg-b", "bin")).is_none());
    assert_staging_empty(tmp.path(), "the inline rollback cleans up after itself");
}

#[test]
fn a_stale_state_still_backs_up_what_its_add_overwrites() {
    // A `State` is a snapshot taken before the transaction took the
    // store lock: another process can commit in between, and the crate
    // says as much (open it for a transaction, commit, drop). So "is
    // this add overwriting an installed manifest?" cannot be answered
    // from the in-memory map. Asked of the map, this transaction took no
    // backup and its rollback deleted the manifest the other writer had
    // just committed.
    let tmp = TempDir::new().unwrap();
    let mut stale = State::open(tmp.path()).unwrap();
    assert_eq!(stale.list().count(), 0, "the snapshot is of an empty store");

    let id = seed_v1(tmp.path());
    assert!(stale.get(&id).is_none(), "and it stays empty");

    let mut txn = stale.begin_transaction().unwrap();
    txn.add(v2()).unwrap();
    txn.add(manifest("pkg-b", "bin", vec![regular("/usr/bin/b")]))
        .unwrap();
    let txn_dir = sole_txn_dir(tmp.path());
    fs::remove_dir_all(txn_dir.join("add/pkg-b")).unwrap();
    txn.commit().expect_err("commit must fail mid-rename");

    let reopened = State::open(tmp.path()).unwrap();
    assert_eq!(
        reopened.get(&id).map(|m| m.package.version.as_str()),
        Some("1.0.0"),
        "the manifest the other writer committed must be restored"
    );
}

#[test]
fn recovery_spares_an_installed_alias_the_plan_swaps_across_the_split() {
    // A transaction that moves a package from kernel:bin/6.1.0-1 to the
    // multi-installable kernel:bin at 6.1.0-1 removes one id and adds
    // another, and both name installed/kernel/bin/6.1.0-1/. Interrupted
    // before any rename, the manifest there is the pre-commit one -- so
    // the add's rollback must recognise the plan's remove as covering
    // it, which it can only do by path, since the two ids differ.
    let tmp = TempDir::new().unwrap();
    let m = manifest("kernel", "bin/6.1.0-1", vec![regular("/boot/vmlinuz")]);
    let id = PackageId::from_manifest(&m);
    {
        let mut state = State::open(tmp.path()).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        txn.add(m).unwrap();
        txn.commit().unwrap();
    }

    let txn = tmp.path().join("installed.staging/txn-99999-77");
    fs::create_dir_all(&txn).unwrap();
    fs::write(
        txn.join("plan.toml"),
        b"[[add]]\nname = \"kernel\"\nsubpkg = \"bin\"\nvariant = \"6.1.0-1\"\n\
          [[remove]]\nname = \"kernel\"\nsubpkg = \"bin/6.1.0-1\"\n",
    )
    .unwrap();

    let state = State::open(tmp.path()).expect("recovery must not error");
    assert!(
        state.get(&id).is_some(),
        "the pre-commit manifest is the only copy and must survive"
    );
    assert_staging_empty(tmp.path(), "recovery must clean up the orphan txn dir");
}

fn commit_one(root: &std::path::Path, m: pkg_format::Manifest) {
    let mut state = State::open(root).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();
}

#[test]
fn begin_recovers_an_orphan_before_committing_over_it() {
    // A dead writer's add landed without its marker. A State opened before
    // it died must not commit on top: the next open would drop our add.
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let orphan = manifest("x", "bin", vec![regular("/usr/bin/x")]);
    let txn_dir = tmp.path().join("installed.staging/txn-99999-81");
    fs::create_dir_all(&txn_dir).unwrap();
    fs::write(
        txn_dir.join("plan.toml"),
        b"[[add]]\nname = \"x\"\nsubpkg = \"bin\"\n",
    )
    .unwrap();
    fs::create_dir_all(tmp.path().join("installed/x/bin")).unwrap();
    fs::write(
        tmp.path().join("installed/x/bin/manifest.toml"),
        pkg_format::canonical_bytes(&orphan),
    )
    .unwrap();

    let mut ours = orphan.clone();
    ours.package.version = "2.0.0".into();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(ours).unwrap();
    txn.commit().unwrap();

    let state = State::open(tmp.path()).unwrap();
    let got = state.get(&PackageId::new("x", "bin")).expect("our add survives");
    assert_eq!(got.package.version, "2.0.0");
    assert_staging_empty(tmp.path(), "the orphan is gone");
}

#[test]
fn begin_judges_an_alias_against_the_store_not_the_snapshot() {
    let tmp = TempDir::new().unwrap();
    let mut stale = State::open(tmp.path()).unwrap();
    commit_one(
        tmp.path(),
        manifest("kernel", "bin/6.1.0-1", vec![regular("/boot/a")]),
    );

    let mut txn = stale.begin_transaction().unwrap();
    let err = txn
        .add(multi_installable_manifest(
            "kernel",
            "bin",
            "6.1.0",
            1,
            vec![regular("/boot/b")],
        ))
        .expect_err("the alias landed after the snapshot");
    assert!(matches!(err, pkg_state::Error::UntrackableId { .. }), "{err}");
}

#[test]
fn begin_judges_a_mode_conflict_against_the_store_not_the_snapshot() {
    let tmp = TempDir::new().unwrap();
    let mut stale = State::open(tmp.path()).unwrap();
    commit_one(
        tmp.path(),
        manifest("kernel", "bin", vec![regular("/boot/a")]),
    );

    let mut txn = stale.begin_transaction().unwrap();
    let err = txn
        .add(multi_installable_manifest(
            "kernel",
            "bin",
            "6.1.0",
            1,
            vec![regular("/boot/b")],
        ))
        .expect_err("the single-instance package landed after the snapshot");
    assert!(matches!(err, pkg_state::Error::ModeConflict { .. }), "{err}");
}

#[test]
fn commit_refuses_to_displace_a_manifest_of_another_id() {
    // Belt and braces for the add-time alias check: whatever sits at the
    // add's directory is backed up under the add's id only if it is that id.
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(multi_installable_manifest(
        "kernel",
        "bin",
        "6.1.0",
        1,
        vec![regular("/boot/b")],
    ))
    .unwrap();

    let squatter = manifest("kernel", "bin/6.1.0-1", vec![regular("/boot/a")]);
    let dir = tmp.path().join("installed/kernel/bin/6.1.0-1");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("manifest.toml"),
        pkg_format::canonical_bytes(&squatter),
    )
    .unwrap();

    let err = txn.commit().expect_err("must not overwrite another id");
    assert!(matches!(err, pkg_state::Error::UntrackableId { .. }), "{err}");
    assert_eq!(
        fs::read(dir.join("manifest.toml")).unwrap(),
        pkg_format::canonical_bytes(&squatter)
    );
    assert_staging_empty(tmp.path(), "nothing was planned");
}

#[test]
fn recovery_stops_on_a_plan_it_cannot_stat() {
    // A plan whose stat fails for any reason but ENOENT is not "no plan":
    // discarding the txn dir would lose the backup/ it guards.
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();
    let txn = tmp.path().join("installed.staging/txn-99999-82");
    fs::create_dir_all(txn.join("backup/foo/bin")).unwrap();
    fs::write(txn.join("backup/foo/bin/manifest.toml"), b"x").unwrap();
    std::os::unix::fs::symlink("plan.toml", txn.join("plan.toml")).unwrap();

    assert!(State::open(tmp.path()).is_err(), "ELOOP must stop recovery");
    assert!(txn.join("backup/foo/bin/manifest.toml").is_file());
}

// Only ENOENT reads as "no txn dir": one that cannot be stat'd may still
// hold the only copy of a removed manifest.
#[test]
fn recovery_stops_on_a_txn_dir_it_cannot_stat() {
    let tmp = TempDir::new().unwrap();
    let mut s = State::open(tmp.path()).unwrap();
    let txn = tmp.path().join("installed.staging/txn-99999-94");
    std::os::unix::fs::symlink("txn-99999-94", &txn).unwrap();

    assert!(State::open(tmp.path()).is_err(), "ELOOP must stop recovery");
    assert!(s.begin_transaction().is_err(), "and begin must not commit over it");
    assert!(State::open_readonly(tmp.path()).is_err(), "nor a reader guess");
    assert!(fs::symlink_metadata(&txn).is_ok(), "the entry survives");
}

// A commit killed part way through a loop over several entries: some of
// the renames landed, some did not. Readers and recovery must both give
// back exactly the pre-state.
fn plant_manifest(dir: &std::path::Path, m: &pkg_format::Manifest) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("manifest.toml"), pkg_format::canonical_bytes(m)).unwrap();
}

fn versioned(name: &str, version: &str) -> pkg_format::Manifest {
    let mut m = manifest(name, "bin", vec![regular(&format!("/usr/bin/{name}"))]);
    m.package.version = version.into();
    m
}

fn assert_versions(root: &std::path::Path, want: &[(&str, &str)]) {
    let got = |s: &State| -> Vec<(String, String)> {
        s.list()
            .map(|(id, m)| (id.name.clone(), m.package.version.clone()))
            .collect()
    };
    let want: Vec<(String, String)> = want
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();
    assert_eq!(got(&State::open_readonly(root).unwrap()), want, "reader");
    assert_eq!(got(&State::open(root).unwrap()), want, "recovery");
    assert_staging_empty(root, "recovery retires the txn dir");
}

const UPGRADE_P_Q: &[u8] = b"[[add]]\nname = \"p\"\nsubpkg = \"bin\"\n\
    [[add]]\nname = \"q\"\nsubpkg = \"bin\"\n\
    [[remove]]\nname = \"p\"\nsubpkg = \"bin\"\n\
    [[remove]]\nname = \"q\"\nsubpkg = \"bin\"\n";

#[test]
fn recovery_of_one_of_two_removes_landed() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let _seed = State::open(root).unwrap();
    let txn = root.join("installed.staging/txn-99999-90");
    fs::create_dir_all(&txn).unwrap();
    fs::write(txn.join("plan.toml"), UPGRADE_P_Q).unwrap();
    plant_manifest(&txn.join("backup/p/bin"), &versioned("p", "1.0.0"));
    plant_manifest(&root.join("installed/q/bin"), &versioned("q", "1.0.0"));

    assert_versions(root, &[("p", "1.0.0"), ("q", "1.0.0")]);
}

#[test]
fn recovery_of_one_of_two_adds_landed_after_both_removes() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let _seed = State::open(root).unwrap();
    let txn = root.join("installed.staging/txn-99999-91");
    fs::create_dir_all(&txn).unwrap();
    fs::write(txn.join("plan.toml"), UPGRADE_P_Q).unwrap();
    plant_manifest(&txn.join("backup/p/bin"), &versioned("p", "1.0.0"));
    plant_manifest(&txn.join("backup/q/bin"), &versioned("q", "1.0.0"));
    plant_manifest(&root.join("installed/p/bin"), &versioned("p", "2.0.0"));

    assert_versions(root, &[("p", "1.0.0"), ("q", "1.0.0")]);
}

#[test]
fn recovery_of_one_of_two_fresh_adds_landed() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    commit_one(root, versioned("s", "1.0.0"));
    let txn = root.join("installed.staging/txn-99999-92");
    fs::create_dir_all(&txn).unwrap();
    fs::write(
        txn.join("plan.toml"),
        b"[[add]]\nname = \"x\"\nsubpkg = \"bin\"\n[[add]]\nname = \"y\"\nsubpkg = \"bin\"\n",
    )
    .unwrap();
    plant_manifest(&root.join("installed/x/bin"), &versioned("x", "1.0.0"));

    assert_versions(root, &[("s", "1.0.0")]);
}

// The old roots.toml used to be parked at backup/roots.toml, where the
// remove loop had already made a directory for a package of that name.
#[test]
fn a_package_named_roots_toml_can_be_removed_while_editing_roots() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let m = manifest("roots.toml", "bin", vec![regular("/usr/bin/r")]);
    let id = PackageId::from_manifest(&m);
    let mut s = State::open(root).unwrap();
    let mut txn = s.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.roots_mut().add_package("roots.toml");
    txn.commit().unwrap();

    let mut txn = s.begin_transaction().unwrap();
    txn.remove(&id).unwrap();
    txn.roots_mut().remove_package("roots.toml");
    txn.commit().expect("remove and unroot in one transaction");

    let s = State::open(root).unwrap();
    assert!(s.get(&id).is_none());
    assert!(!s.roots().contains_package("roots.toml"));
    assert_staging_empty(root, "commit retired its txn dir");
}

#[test]
fn recovery_restores_roots_parked_beside_a_package_named_roots_toml() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let _seed = State::open(root).unwrap();
    let txn = root.join("installed.staging/txn-99999-93");
    fs::create_dir_all(&txn).unwrap();
    fs::write(
        txn.join("plan.toml"),
        b"[[remove]]\nname = \"roots.toml\"\nsubpkg = \"bin\"\n[roots]\nexisted = true\n",
    )
    .unwrap();
    plant_manifest(&txn.join("backup/roots.toml/bin"), &versioned("roots.toml", "1.0.0"));
    fs::write(txn.join("roots.old.toml"), "packages = [\"roots.toml\"]\n").unwrap();

    let has = |s: State| s.roots().contains_package("roots.toml");
    assert!(has(State::open_readonly(root).unwrap()), "reader");
    assert_versions(root, &[("roots.toml", "1.0.0")]);
    assert!(has(State::open(root).unwrap()), "recovery");
}

// A record a newer pkg wrote (pkg rolled back since) is named as such, never
// reported as a corrupt manifest.
#[test]
fn an_installed_record_in_a_newer_schema_says_a_newer_pkg_wrote_it() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(manifest("foo", "bin", vec![regular("/usr/bin/foo")])).unwrap();
    txn.commit().unwrap();
    drop(state);

    let record = tmp.path().join("installed/foo/bin/manifest.toml");
    let body = fs::read(&record).unwrap();
    fs::write(&record, [b"schema = 9\n\n".as_slice(), &body].concat()).unwrap();

    let Err(err) = State::open(tmp.path()) else { panic!("a newer record is refused") };
    match &err {
        pkg_state::Error::NewerSchema { path, found, supported } => {
            assert_eq!((path, *found, *supported), (&record, 9, pkg_format::SCHEMA));
        }
        other => panic!("want NewerSchema, got {other:?}"),
    }
    assert!(err.to_string().contains("a newer pkg managed this system"), "{err}");
}

#[test]
fn a_malformed_installed_record_is_still_a_parse_error() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(manifest("foo", "bin", vec![regular("/usr/bin/foo")])).unwrap();
    txn.commit().unwrap();
    drop(state);
    fs::write(tmp.path().join("installed/foo/bin/manifest.toml"), b"not = [toml").unwrap();
    let Err(err) = State::open(tmp.path()) else { panic!("refused") };
    assert!(matches!(err, pkg_state::Error::Parse { .. }), "{err:?}");
}

