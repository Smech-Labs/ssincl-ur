mod common;

use std::path::Path;

use common::{assert_staging_empty, dir, manifest, regular, symlink};
use pkg_state::{PackageId, State};
use tempfile::TempDir;

#[test]
fn open_creates_layout_when_empty() {
    let tmp = TempDir::new().unwrap();
    let _state = State::open(tmp.path()).unwrap();
    assert!(tmp.path().join("installed").is_dir());
    assert!(tmp.path().join("installed.staging").is_dir());
    assert!(!tmp.path().join("index").exists(), "the index lives in memory");
}

#[test]
fn empty_state_has_no_packages() {
    let tmp = TempDir::new().unwrap();
    let state = State::open(tmp.path()).unwrap();
    assert_eq!(state.list().count(), 0);
    assert!(state.get(&PackageId::new("foo", "bin")).is_none());
    assert!(state.owner_of(Path::new("/usr/bin/anything")).is_none());
}

#[test]
fn add_then_commit_makes_package_visible() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let m = manifest("foo", "bin", vec![regular("/usr/bin/foo")]);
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
    let m = manifest("foo", "bin", vec![regular("/usr/bin/foo")]);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.rollback().unwrap();

    assert_eq!(state.list().count(), 0);
    assert_staging_empty(tmp.path(), "rollback must leave staging empty");
}

#[test]
fn drop_without_commit_cleans_staging() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let m = manifest("foo", "bin", vec![regular("/usr/bin/foo")]);

    {
        let mut txn = state.begin_transaction().unwrap();
        txn.add(m).unwrap();
    }

    assert_staging_empty(tmp.path(), "rollback must leave staging empty");
}

#[test]
fn remove_then_commit_drops_package() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let m = manifest("foo", "bin", vec![regular("/usr/bin/foo")]);
    let id = PackageId::from_manifest(&m);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();

    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&id).unwrap();
    txn.commit().unwrap();

    assert!(state.get(&id).is_none());
    assert!(!tmp.path().join("installed/foo/bin").exists());
}

#[test]
fn reopen_recovers_persisted_state() {
    let tmp = TempDir::new().unwrap();
    let m_a = manifest("foo", "bin", vec![regular("/usr/bin/foo")]);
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
    let m = manifest("foo", "bin", vec![regular("/usr/bin/foo")]);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(m.clone()).unwrap();
    txn.commit().unwrap();

    let on_disk = std::fs::read(tmp.path().join("installed/foo/bin/manifest.toml")).unwrap();
    assert_eq!(on_disk, pkg_format::canonical_bytes(&m));
}

#[test]
fn remove_unknown_package_errors() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    let err = txn.remove(&PackageId::new("ghost", "bin")).unwrap_err();
    assert!(matches!(err, pkg_state::Error::NotInstalled(_)));
}

#[test]
fn duplicate_add_in_same_txn_errors() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let m = manifest("foo", "bin", vec![regular("/usr/bin/foo")]);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(m.clone()).unwrap();
    let err = txn.add(m).unwrap_err();
    assert!(matches!(err, pkg_state::Error::AlreadyStaged(_)));
}

#[test]
fn upgrade_via_remove_and_add_in_one_transaction() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let v1 = manifest("foo", "bin", vec![regular("/usr/bin/foo")]);
    let id = PackageId::from_manifest(&v1);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(v1).unwrap();
    txn.commit().unwrap();

    let mut v2 = manifest("foo", "bin", vec![regular("/usr/bin/foo-v2")]);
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
fn staged_views_expose_pending_adds_and_removes() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let installed_m = manifest("old", "bin", vec![regular("/usr/bin/old")]);
    let installed_id = PackageId::from_manifest(&installed_m);

    let mut prep = state.begin_transaction().unwrap();
    prep.add(installed_m).unwrap();
    prep.commit().unwrap();

    let new_a = manifest("new", "a", vec![regular("/usr/bin/a")]);
    let new_b = manifest("new", "b", vec![regular("/usr/bin/b")]);
    let new_a_id = PackageId::from_manifest(&new_a);
    let new_b_id = PackageId::from_manifest(&new_b);

    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&installed_id).unwrap();
    txn.add(new_a.clone()).unwrap();
    txn.add(new_b.clone()).unwrap();

    let adds: Vec<&PackageId> = txn.staged_adds().map(|(id, _)| id).collect();
    assert_eq!(adds, vec![&new_a_id, &new_b_id]);
    let add_paths: Vec<&str> = txn
        .staged_adds()
        .flat_map(|(_, m)| m.files.iter())
        .filter_map(|fe| match fe {
            pkg_format::FileEntry::Regular(r) => Some(r.path.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(add_paths, vec!["/usr/bin/a", "/usr/bin/b"]);

    let removes: Vec<&PackageId> = txn.staged_removes().collect();
    assert_eq!(removes, vec![&installed_id]);
}

#[test]
fn staged_views_are_empty_on_fresh_transaction() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let txn = state.begin_transaction().unwrap();
    assert_eq!(txn.staged_adds().count(), 0);
    assert_eq!(txn.staged_removes().count(), 0);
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

// The index maps a path to one owner, and packages may legitimately
// claim the same path (a shared doc dir, a co-owned directory entry).
// Built in ascending PackageId order, so the greatest claimant wins --
// a property nothing else in the suite pins, and one the index's map
// type must not change.
#[test]
fn a_path_claimed_by_two_packages_resolves_to_the_greater_id() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let shared = "/usr/share/doc/shared";
    let a = manifest("alpha", "bin", vec![regular(shared), regular("/usr/bin/a")]);
    let z = manifest("zeta", "bin", vec![regular(shared), regular("/usr/bin/z")]);
    let a_id = PackageId::from_manifest(&a);
    let z_id = PackageId::from_manifest(&z);
    assert!(a_id < z_id, "fixture assumes alpha/bin sorts before zeta/bin");

    let mut txn = state.begin_transaction().unwrap();
    txn.add(z).unwrap();
    txn.add(a).unwrap();
    txn.commit().unwrap();

    assert_eq!(state.owner_of(Path::new(shared)), Some(&z_id));
    assert_eq!(state.owner_of(Path::new("/usr/bin/a")), Some(&a_id));
    assert_eq!(state.owner_of(Path::new("/usr/bin/z")), Some(&z_id));

    // Removing the winner hands the path back to the remaining claimant.
    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&z_id).unwrap();
    txn.commit().unwrap();
    assert_eq!(state.owner_of(Path::new(shared)), Some(&a_id));
}
