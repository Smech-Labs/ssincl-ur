mod common;

use std::path::Path;

use common::{dir, manifest, regular, symlink};
use pkg_state::{PackageId, State};
use tempfile::TempDir;

#[test]
fn open_creates_layout_when_empty() {
    let tmp = TempDir::new().unwrap();
    let _state = State::open(tmp.path()).unwrap();
    assert!(tmp.path().join("installed").is_dir());
    assert!(tmp.path().join("installed.staging").is_dir());
    assert!(tmp.path().join("index").is_dir());
}

#[test]
fn empty_state_has_no_packages() {
    let tmp = TempDir::new().unwrap();
    let state = State::open(tmp.path()).unwrap();
    assert_eq!(state.list().count(), 0);
    assert!(state.get(&PackageId::new("foo", "main")).is_none());
    assert!(state.owner_of(Path::new("/usr/bin/anything")).is_none());
}

#[test]
fn add_then_commit_makes_package_visible() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let m = manifest("foo", "main", vec![regular("/usr/bin/foo")]);
    let id = PackageId::from_manifest(&m);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(m.clone()).unwrap();
    txn.commit().unwrap();

    assert!(state.get(&id).is_some());
    assert_eq!(state.list().count(), 1);
    assert_eq!(state.owner_of(Path::new("/usr/bin/foo")), Some(&id));
}

#[test]
fn rollback_drops_staged_state() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let m = manifest("foo", "main", vec![regular("/usr/bin/foo")]);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.rollback().unwrap();

    assert_eq!(state.list().count(), 0);
    let staging = tmp.path().join("installed.staging");
    assert!(staging.read_dir().unwrap().next().is_none());
}

#[test]
fn drop_without_commit_cleans_staging() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let m = manifest("foo", "main", vec![regular("/usr/bin/foo")]);

    {
        let mut txn = state.begin_transaction().unwrap();
        txn.add(m).unwrap();
    }

    let staging = tmp.path().join("installed.staging");
    assert!(staging.read_dir().unwrap().next().is_none());
}

#[test]
fn remove_then_commit_drops_package() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let m = manifest("foo", "main", vec![regular("/usr/bin/foo")]);
    let id = PackageId::from_manifest(&m);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();

    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&id).unwrap();
    txn.commit().unwrap();

    assert!(state.get(&id).is_none());
    assert!(!tmp.path().join("installed/foo/main").exists());
}

#[test]
fn reopen_recovers_persisted_state() {
    let tmp = TempDir::new().unwrap();
    let m_a = manifest("foo", "main", vec![regular("/usr/bin/foo")]);
    let m_b = manifest(
        "bar",
        "lib",
        vec![
            symlink("/usr/lib64/libbar.so", "libbar.so.1"),
            dir("/usr/share/doc/bar"),
        ],
    );
    let id_a = PackageId::from_manifest(&m_a);
    let id_b = PackageId::from_manifest(&m_b);

    {
        let mut state = State::open(tmp.path()).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        txn.add(m_a).unwrap();
        txn.add(m_b).unwrap();
        txn.commit().unwrap();
    }

    let state = State::open(tmp.path()).unwrap();
    assert!(state.get(&id_a).is_some());
    assert!(state.get(&id_b).is_some());
    assert_eq!(
        state.owner_of(Path::new("/usr/lib64/libbar.so")),
        Some(&id_b)
    );
    assert_eq!(
        state.owner_of(Path::new("/usr/share/doc/bar")),
        Some(&id_b)
    );
}

#[test]
fn manifest_on_disk_is_canonical_bytes() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let m = manifest("foo", "main", vec![regular("/usr/bin/foo")]);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(m.clone()).unwrap();
    txn.commit().unwrap();

    let on_disk = std::fs::read(tmp.path().join("installed/foo/main/manifest.toml")).unwrap();
    assert_eq!(on_disk, pkg_format::canonical_bytes(&m));
}

#[test]
fn remove_unknown_package_errors() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    let err = txn.remove(&PackageId::new("ghost", "main")).unwrap_err();
    assert!(matches!(err, pkg_state::Error::NotInstalled(_)));
}

#[test]
fn duplicate_add_in_same_txn_errors() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let m = manifest("foo", "main", vec![regular("/usr/bin/foo")]);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(m.clone()).unwrap();
    let err = txn.add(m).unwrap_err();
    assert!(matches!(err, pkg_state::Error::AlreadyStaged(_)));
}

#[test]
fn upgrade_via_remove_and_add_in_one_transaction() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let v1 = manifest("foo", "main", vec![regular("/usr/bin/foo")]);
    let id = PackageId::from_manifest(&v1);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(v1).unwrap();
    txn.commit().unwrap();

    let mut v2 = manifest("foo", "main", vec![regular("/usr/bin/foo-v2")]);
    v2.package.version = "2.0.0".into();
    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&id).unwrap();
    txn.add(v2.clone()).unwrap();
    txn.commit().unwrap();

    assert_eq!(state.get(&id).unwrap().package.version, "2.0.0");
    assert!(state.owner_of(Path::new("/usr/bin/foo")).is_none());
    assert_eq!(state.owner_of(Path::new("/usr/bin/foo-v2")), Some(&id));
}

#[test]
fn nested_subpkg_directory_is_supported() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let m = manifest("python", "lib/3.12", vec![regular("/usr/bin/python3.12")]);
    let id = PackageId::from_manifest(&m);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();

    assert!(state.get(&id).is_some());
    assert!(
        tmp.path()
            .join("installed/python/lib/3.12/manifest.toml")
            .exists()
    );
}
