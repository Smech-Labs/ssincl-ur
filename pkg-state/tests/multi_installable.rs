// Multi-installable packages get versioned PackageIds and versioned
// install paths, so two builds of the same name+subpkg can coexist.
// See docs/design/install.md "Multi-version support".

mod common;

use common::{manifest, multi_installable_manifest, regular};
use pkg_state::{PackageId, State};
use tempfile::TempDir;

#[test]
fn two_variants_coexist() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let v1 = multi_installable_manifest(
        "kernel",
        "bin",
        "6.1.0",
        1,
        vec![regular("/boot/vmlinuz-6.1.0-1")],
    );
    let v2 = multi_installable_manifest(
        "kernel",
        "bin",
        "6.2.0",
        1,
        vec![regular("/boot/vmlinuz-6.2.0-1")],
    );
    let id1 = PackageId::from_manifest(&v1);
    let id2 = PackageId::from_manifest(&v2);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(v1).unwrap();
    txn.add(v2).unwrap();
    txn.commit().unwrap();

    assert_eq!(state.list().count(), 2, "both variants must be present");
    assert!(state.get(&id1).is_some(), "variant 6.1.0-1 must be visible");
    assert!(state.get(&id2).is_some(), "variant 6.2.0-1 must be visible");
    assert_ne!(id1, id2, "variants must have distinct ids");
    assert!(
        tmp.path()
            .join("installed/kernel/bin/6.1.0-1/manifest.toml")
            .exists()
    );
    assert!(
        tmp.path()
            .join("installed/kernel/bin/6.2.0-1/manifest.toml")
            .exists()
    );
}

#[test]
fn variant_id_includes_version_release() {
    let m = multi_installable_manifest("kernel", "bin", "6.1.0", 3, vec![]);
    let id = PackageId::from_manifest(&m);
    assert_eq!(id.variant.as_deref(), Some("6.1.0-3"));
}

#[test]
fn remove_one_variant_keeps_the_other() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let v1 = multi_installable_manifest("kernel", "bin", "6.1.0", 1, vec![]);
    let v2 = multi_installable_manifest("kernel", "bin", "6.2.0", 1, vec![]);
    let id1 = PackageId::from_manifest(&v1);
    let id2 = PackageId::from_manifest(&v2);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(v1).unwrap();
    txn.add(v2).unwrap();
    txn.commit().unwrap();

    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&id1).unwrap();
    txn.commit().unwrap();

    assert!(state.get(&id1).is_none());
    assert!(state.get(&id2).is_some());
    assert!(
        !tmp.path()
            .join("installed/kernel/bin/6.1.0-1")
            .exists()
    );
    assert!(
        tmp.path()
            .join("installed/kernel/bin/6.2.0-1/manifest.toml")
            .exists()
    );
}

#[test]
fn reopen_recovers_both_variants() {
    let tmp = TempDir::new().unwrap();
    let v1 = multi_installable_manifest("kernel", "bin", "6.1.0", 1, vec![]);
    let v2 = multi_installable_manifest("kernel", "bin", "6.2.0", 1, vec![]);
    let id1 = PackageId::from_manifest(&v1);
    let id2 = PackageId::from_manifest(&v2);

    {
        let mut state = State::open(tmp.path()).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        txn.add(v1).unwrap();
        txn.add(v2).unwrap();
        txn.commit().unwrap();
    }

    let state = State::open(tmp.path()).unwrap();
    assert_eq!(state.list().count(), 2);
    assert!(state.get(&id1).is_some());
    assert!(state.get(&id2).is_some());
}

// A given (name, subpkg) is either always single-instance or always
// multi-installable. Per docs/design/install.md the mode is a per-
// package property; the walker would surface both manifests on read,
// but committing both in one transaction would collide on rename.
// Transaction::add rejects the combination at stage time with a
// ModeConflict error so callers see the failure before commit.

#[test]
fn add_multi_after_single_in_same_txn_errors() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let single = manifest("kernel", "bin", vec![regular("/boot/vmlinuz")]);
    let multi = multi_installable_manifest("kernel", "bin", "6.1.0", 1, vec![]);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(single).unwrap();
    let err = txn.add(multi).unwrap_err();
    match err {
        pkg_state::Error::ModeConflict {
            name,
            subpkg,
            existing,
            attempted,
        } => {
            assert_eq!(name, "kernel");
            assert_eq!(subpkg, "bin");
            assert!(
                existing.contains("single-instance"),
                "existing={existing}"
            );
            assert!(
                attempted.contains("multi-installable"),
                "attempted={attempted}"
            );
            assert!(attempted.contains("6.1.0-1"), "attempted={attempted}");
        }
        other => panic!("expected ModeConflict, got {other:?}"),
    }
}

#[test]
fn add_single_after_multi_in_same_txn_errors() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let multi = multi_installable_manifest("kernel", "bin", "6.1.0", 1, vec![]);
    let single = manifest("kernel", "bin", vec![regular("/boot/vmlinuz")]);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(multi).unwrap();
    let err = txn.add(single).unwrap_err();
    match err {
        pkg_state::Error::ModeConflict {
            existing,
            attempted,
            ..
        } => {
            assert!(
                existing.contains("multi-installable"),
                "existing={existing}"
            );
            assert!(existing.contains("6.1.0-1"), "existing={existing}");
            assert!(
                attempted.contains("single-instance"),
                "attempted={attempted}"
            );
        }
        other => panic!("expected ModeConflict, got {other:?}"),
    }
}

#[test]
fn add_multi_when_single_already_installed_errors() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let single = manifest("kernel", "bin", vec![regular("/boot/vmlinuz")]);
    let mut txn = state.begin_transaction().unwrap();
    txn.add(single).unwrap();
    txn.commit().unwrap();

    let multi = multi_installable_manifest("kernel", "bin", "6.1.0", 1, vec![]);
    let mut txn = state.begin_transaction().unwrap();
    let err = txn.add(multi).unwrap_err();
    assert!(matches!(err, pkg_state::Error::ModeConflict { .. }));
}

#[test]
fn add_single_when_multi_already_installed_errors() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let multi = multi_installable_manifest("kernel", "bin", "6.1.0", 1, vec![]);
    let mut txn = state.begin_transaction().unwrap();
    txn.add(multi).unwrap();
    txn.commit().unwrap();

    let single = manifest("kernel", "bin", vec![regular("/boot/vmlinuz")]);
    let mut txn = state.begin_transaction().unwrap();
    let err = txn.add(single).unwrap_err();
    assert!(matches!(err, pkg_state::Error::ModeConflict { .. }));
}

#[test]
fn add_multi_variants_for_same_subpkg_does_not_conflict() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let v1 = multi_installable_manifest("kernel", "bin", "6.1.0", 1, vec![]);
    let v2 = multi_installable_manifest("kernel", "bin", "6.2.0", 1, vec![]);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(v1).unwrap();
    txn.add(v2).unwrap();
    txn.commit().expect("two variants must coexist");
}

#[test]
fn mode_conflict_does_not_apply_across_distinct_subpkgs() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let single = manifest("kernel", "bin", vec![regular("/boot/vmlinuz")]);
    let multi = multi_installable_manifest("kernel", "headers", "6.1.0", 1, vec![]);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(single).expect("single kernel/bin must stage");
    txn.add(multi).expect("multi kernel/headers is a different subpkg");
    txn.commit().expect("distinct subpkgs do not conflict");
}

// A mode change is a remove plus an add of the same (name, subpkg).
// `commit` runs its remove loop before its add loop, so by the time the
// add lands the old-mode entry is gone from installed/ -- which is why
// the same pair split across two transactions has always worked.

#[test]
fn mode_change_single_to_multi_in_one_txn() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let single = manifest("kernel", "bin", vec![regular("/boot/vmlinuz")]);
    let single_id = PackageId::from_manifest(&single);
    let mut txn = state.begin_transaction().unwrap();
    txn.add(single).unwrap();
    txn.commit().unwrap();

    let multi = multi_installable_manifest("kernel", "bin", "6.2.0", 1, vec![]);
    let multi_id = PackageId::from_manifest(&multi);
    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&single_id).unwrap();
    txn.add(multi)
        .expect("the single-instance entry is staged for removal, so it is not a conflict");
    txn.commit().expect("the mode change must commit");

    assert!(state.get(&single_id).is_none(), "the old mode is gone");
    assert!(state.get(&multi_id).is_some(), "the new variant is installed");
    assert_eq!(state.list().count(), 1);
    assert!(
        tmp.path()
            .join("installed/kernel/bin/6.2.0-1/manifest.toml")
            .exists()
    );
    assert!(!tmp.path().join("installed/kernel/bin/manifest.toml").exists());

    let reopened = State::open(tmp.path()).unwrap();
    assert_eq!(reopened.list().count(), 1);
    assert!(reopened.get(&multi_id).is_some());
}

#[test]
fn mode_change_multi_to_single_in_one_txn() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let v1 = multi_installable_manifest("kernel", "bin", "6.1.0", 1, vec![]);
    let v2 = multi_installable_manifest("kernel", "bin", "6.2.0", 1, vec![]);
    let v1_id = PackageId::from_manifest(&v1);
    let v2_id = PackageId::from_manifest(&v2);
    let mut txn = state.begin_transaction().unwrap();
    txn.add(v1).unwrap();
    txn.add(v2).unwrap();
    txn.commit().unwrap();

    let single = manifest("kernel", "bin", vec![regular("/boot/vmlinuz")]);
    let single_id = PackageId::from_manifest(&single);
    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&v1_id).unwrap();
    txn.remove(&v2_id).unwrap();
    txn.add(single).expect("every variant is staged for removal");
    txn.commit().expect("the mode change must commit");

    assert_eq!(state.list().count(), 1);
    assert!(state.get(&single_id).is_some());
    assert!(
        tmp.path()
            .join("installed/kernel/bin/manifest.toml")
            .exists()
    );
}

#[test]
fn add_multi_alongside_a_retained_single_still_errors() {
    // The single-instance entry is not staged for removal, so both modes
    // would coexist post-commit. Still refused.
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let keeper = manifest("kernel", "bin", vec![regular("/boot/vmlinuz")]);
    let other = manifest("kernel", "headers", vec![]);
    let other_id = PackageId::from_manifest(&other);
    let mut txn = state.begin_transaction().unwrap();
    txn.add(keeper).unwrap();
    txn.add(other).unwrap();
    txn.commit().unwrap();

    let multi = multi_installable_manifest("kernel", "bin", "6.2.0", 1, vec![]);
    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&other_id).unwrap();
    let err = txn.add(multi).unwrap_err();
    assert!(matches!(err, pkg_state::Error::ModeConflict { .. }), "{err:?}");
}

#[test]
fn add_single_alongside_a_retained_variant_still_errors() {
    // Only one of two installed variants is staged for removal, so the
    // survivor would coexist with the single-instance add.
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let v1 = multi_installable_manifest("kernel", "bin", "6.1.0", 1, vec![]);
    let v2 = multi_installable_manifest("kernel", "bin", "6.2.0", 1, vec![]);
    let v1_id = PackageId::from_manifest(&v1);
    let mut txn = state.begin_transaction().unwrap();
    txn.add(v1).unwrap();
    txn.add(v2).unwrap();
    txn.commit().unwrap();

    let single = manifest("kernel", "bin", vec![regular("/boot/vmlinuz")]);
    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&v1_id).unwrap();
    let err = txn.add(single).unwrap_err();
    match err {
        pkg_state::Error::ModeConflict {
            existing,
            attempted,
            ..
        } => {
            assert!(existing.contains("6.2.0-1"), "the survivor is named: {existing}");
            assert!(attempted.contains("single-instance"), "{attempted}");
        }
        other => panic!("expected ModeConflict, got {other:?}"),
    }
}

#[test]
fn a_mode_change_must_stage_its_remove_before_its_add() {
    // The check is evaluated per add against the removes staged so far, so
    // it is conservative about ordering rather than order-independent. The
    // one consumer, pkg-install, stages every remove first.
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let single = manifest("kernel", "bin", vec![regular("/boot/vmlinuz")]);
    let single_id = PackageId::from_manifest(&single);
    let mut txn = state.begin_transaction().unwrap();
    txn.add(single).unwrap();
    txn.commit().unwrap();

    let multi = multi_installable_manifest("kernel", "bin", "6.2.0", 1, vec![]);
    let mut txn = state.begin_transaction().unwrap();
    let err = txn.add(multi).unwrap_err();
    assert!(matches!(err, pkg_state::Error::ModeConflict { .. }), "{err:?}");
    let _ = single_id;
}
