// Targeted tests for edge cases that broader scenario tests don't
// reach: PackageId formatting, State accessors, recovery paths for
// crafted plan.toml files (no helper subprocess needed).

mod common;

use std::fs;

use common::{manifest, multi_installable_manifest, regular};
use pkg_state::{PackageId, State};
use tempfile::TempDir;

#[test]
fn package_id_with_variant_constructor_sets_variant() {
    let id = PackageId::with_variant("kernel", "main", "6.1.0-1");
    assert_eq!(id.name, "kernel");
    assert_eq!(id.subpkg, "main");
    assert_eq!(id.variant.as_deref(), Some("6.1.0-1"));
}

#[test]
fn package_id_display_single_instance() {
    let id = PackageId::new("foo", "main");
    assert_eq!(format!("{}", id), "foo/main");
}

#[test]
fn package_id_display_with_variant() {
    let id = PackageId::with_variant("kernel", "main", "6.1.0-1");
    assert_eq!(format!("{}", id), "kernel/main/6.1.0-1");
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
        b"[[add]]\nname = \"ghost\"\nsubpkg = \"main\"\n",
    )
    .unwrap();
    let state = State::open(tmp.path()).expect("missing-target rollback must succeed");
    assert_eq!(state.list().count(), 0);
    assert!(!txn.exists(), "recovery must clean up the orphan txn dir");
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
        b"[[remove]]\nname = \"ghost\"\nsubpkg = \"main\"\n",
    )
    .unwrap();
    let state = State::open(tmp.path()).expect("missing-backup rollback must succeed");
    assert_eq!(state.list().count(), 0);
    assert!(!txn.exists());
}

#[test]
fn recovery_rollback_remove_clears_existing_target_then_restores_backup() {
    // Plan a remove for foo/main, with both backup/ AND installed/ entries
    // present. Exercises the "target.exists() -> remove first" branch of
    // roll_back_per_plan's remove-restore loop.
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();

    let m = manifest("foo", "main", vec![regular("/usr/bin/foo")]);
    let id = PackageId::from_manifest(&m);
    let canonical = pkg_format::canonical_bytes(&m);

    let installed_pkg = tmp.path().join("installed/foo/main");
    fs::create_dir_all(&installed_pkg).unwrap();
    fs::write(installed_pkg.join("manifest.toml"), b"stale-bytes").unwrap();
    fs::write(installed_pkg.join("stray"), b"leftover").unwrap();

    let txn = tmp.path().join("installed.staging/txn-99999-5");
    let backup_pkg = txn.join("backup/foo/main");
    fs::create_dir_all(&backup_pkg).unwrap();
    fs::write(backup_pkg.join("manifest.toml"), &canonical).unwrap();
    fs::write(
        txn.join("plan.toml"),
        b"[[remove]]\nname = \"foo\"\nsubpkg = \"main\"\n",
    )
    .unwrap();

    let state = State::open(tmp.path()).expect("rollback must clear stale target");
    assert!(state.get(&id).is_some(), "backup must replace stale target");
    assert!(
        !installed_pkg.join("stray").exists(),
        "stale files must be wiped before backup is restored"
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

    let m = multi_installable_manifest("kernel", "main", "6.1.0", 1, vec![]);
    let id = PackageId::from_manifest(&m);
    let canonical = pkg_format::canonical_bytes(&m);

    let backup_pkg = tmp
        .path()
        .join("installed.staging/txn-99999-4/backup/kernel/main/6.1.0-1");
    fs::create_dir_all(&backup_pkg).unwrap();
    fs::write(backup_pkg.join("manifest.toml"), &canonical).unwrap();

    let txn = tmp.path().join("installed.staging/txn-99999-4");
    fs::write(
        txn.join("plan.toml"),
        b"[[remove]]\nname = \"kernel\"\nsubpkg = \"main\"\nvariant = \"6.1.0-1\"\n",
    )
    .unwrap();

    let state = State::open(tmp.path()).expect("variant rollback must succeed");
    assert!(state.get(&id).is_some(), "restored variant must be visible");
    assert!(
        tmp.path()
            .join("installed/kernel/main/6.1.0-1/manifest.toml")
            .exists()
    );
    assert!(!txn.exists(), "recovery must clean up the orphan txn dir");
}

#[test]
fn corrupt_manifest_under_installed_returns_parse_error() {
    let tmp = TempDir::new().unwrap();
    let _seed = State::open(tmp.path()).unwrap();
    let pkg_dir = tmp.path().join("installed/foo/main");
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
    let m = manifest("foo", "main", vec![regular("/usr/bin/foo")]);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();

    let staging = tmp.path().join("installed.staging");
    let txn_dir = staging
        .read_dir()
        .unwrap()
        .next()
        .expect("one staged txn dir")
        .unwrap()
        .path();
    fs::remove_dir_all(&txn_dir).expect("rip the dir out from under rollback");

    let err = txn.rollback().expect_err("rollback must surface the io error");
    assert!(matches!(err, pkg_state::Error::Io { .. }), "{err}");
}

#[test]
fn add_without_commit_then_drop_cleans_only_own_txn() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let m = manifest("foo", "main", vec![regular("/usr/bin/foo")]);

    {
        let mut txn = state.begin_transaction().unwrap();
        txn.add(m).unwrap();
    }

    let staging = tmp.path().join("installed.staging");
    let leftover: Vec<_> = staging.read_dir().unwrap().collect();
    assert!(
        leftover.is_empty(),
        "Drop without commit must remove its own txn dir"
    );
}

#[test]
fn commit_error_mid_rename_preserves_backups_for_recovery() {
    // Regression: pre-fix, Transaction's Drop impl ran
    // `remove_dir_all(&self.txn_dir)` whenever `self.finished == false`.
    // commit() only set `finished = true` on its very last line, so a
    // transient I/O error during the rename loop caused Drop to delete
    // the txn_dir -- taking `backup/<id>/` with it. The next State::open
    // then saw no orphan txn and the renamed-out packages were gone
    // forever.
    //
    // The fix sets `finished = true` immediately after plan.toml is
    // durable. Any subsequent error leaves the txn_dir intact so
    // recover_orphan_txns can roll back from `backup/`.
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path();
    let id_a = PackageId::new("pkg-a", "main");

    // Seed: install pkg-a so we have something to remove.
    {
        let mut state = State::open(state_root).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        txn.add(manifest("pkg-a", "main", vec![regular("/usr/bin/a")]))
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
        txn.add(manifest("pkg-b", "main", vec![regular("/usr/bin/b")]))
            .unwrap();

        // Find the txn_dir (single entry under installed.staging/).
        let staging = state_root.join("installed.staging");
        let txn_dir = staging
            .read_dir()
            .unwrap()
            .next()
            .expect("one staged txn dir")
            .unwrap()
            .path();
        // Rip the staged add out from under commit.
        fs::remove_dir_all(txn_dir.join("add").join("pkg-b")).unwrap();

        let err = txn.commit().expect_err("commit must fail mid-rename");
        assert!(matches!(err, pkg_state::Error::Io { .. }), "{err}");
    }

    // After the failed commit, the txn_dir MUST still be on disk so
    // the next open can roll back. Pre-fix, Drop had already removed it.
    let staging = state_root.join("installed.staging");
    let orphan_count = staging.read_dir().unwrap().count();
    assert_eq!(
        orphan_count, 1,
        "txn_dir must survive commit-error so recovery can run"
    );

    // Reopen: recovery reads plan.toml and restores pkg-a from backup.
    let state = State::open(state_root).unwrap();
    assert!(
        state.get(&id_a).is_some(),
        "pkg-a must be restored from backup by recover_orphan_txns"
    );

    // Recovery also cleans up the orphan txn dir.
    let after_recovery: Vec<_> = staging.read_dir().unwrap().collect();
    assert!(
        after_recovery.is_empty(),
        "recovery must remove the orphan txn dir after rolling back"
    );
}
