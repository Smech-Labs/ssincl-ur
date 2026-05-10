// Multi-installable packages get versioned PackageIds and versioned
// install paths, so two builds of the same name+subpkg can coexist.
// See docs/design/install.md "Multi-version support".

mod common;

use common::{multi_installable_manifest, regular};
use pkg_state::{PackageId, State};
use tempfile::TempDir;

#[test]
fn two_variants_coexist() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let v1 = multi_installable_manifest(
        "kernel",
        "main",
        "6.1.0",
        1,
        vec![regular("/boot/vmlinuz-6.1.0-1")],
    );
    let v2 = multi_installable_manifest(
        "kernel",
        "main",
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
            .join("installed/kernel/main/6.1.0-1/manifest.toml")
            .exists()
    );
    assert!(
        tmp.path()
            .join("installed/kernel/main/6.2.0-1/manifest.toml")
            .exists()
    );
}

#[test]
fn variant_id_includes_version_release() {
    let m = multi_installable_manifest("kernel", "main", "6.1.0", 3, vec![]);
    let id = PackageId::from_manifest(&m);
    assert_eq!(id.variant.as_deref(), Some("6.1.0-3"));
}

#[test]
fn remove_one_variant_keeps_the_other() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let v1 = multi_installable_manifest("kernel", "main", "6.1.0", 1, vec![]);
    let v2 = multi_installable_manifest("kernel", "main", "6.2.0", 1, vec![]);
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
            .join("installed/kernel/main/6.1.0-1")
            .exists()
    );
    assert!(
        tmp.path()
            .join("installed/kernel/main/6.2.0-1/manifest.toml")
            .exists()
    );
}

#[test]
fn reopen_recovers_both_variants() {
    let tmp = TempDir::new().unwrap();
    let v1 = multi_installable_manifest("kernel", "main", "6.1.0", 1, vec![]);
    let v2 = multi_installable_manifest("kernel", "main", "6.2.0", 1, vec![]);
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

// Note: the combination "single-instance + multi-installable variant at
// the same name+subpkg" is not supported. Per docs/design/install.md a
// given (name, subpkg) is either always single-instance or always
// multi-installable. The walker would surface both manifests on read,
// but committing them together in one transaction collides on the
// parent rename. If this configuration ever needs to be supported,
// txn.add() should reject the combination with a clear error.
