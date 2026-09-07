// Shapes where one package's directory sits inside another's.
//
// `installed/<name>/<subpkg>/` is not the exclusive property of the id
// that names it: a subpkg that is a path prefix of another subpkg
// ("lang" and "lang/en") nests one package's directory inside the
// other's, and a multi-installable variant nests under the plain
// (name, subpkg) path. Every mutation that touches a whole subtree --
// the commit's remove rename, the rollback's restore -- has to be
// precise about which manifest it is moving.

mod common;

use std::path::Path;

use common::{manifest, regular};
use pkg_state::{PackageId, State};
use tempfile::TempDir;

fn seed(state: &mut State, name: &str, subpkg: &str, file: &str) -> PackageId {
    let m = manifest(name, subpkg, vec![regular(file)]);
    let id = PackageId::from_manifest(&m);
    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();
    id
}

#[test]
fn removing_a_prefix_subpkg_spares_the_deeper_one() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let outer = seed(&mut state, "foo", "lang", "/usr/share/locale/foo.mo");
    let inner = seed(&mut state, "foo", "lang/en", "/usr/share/locale/en/foo.mo");

    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&outer).unwrap();
    txn.commit().unwrap();

    assert!(state.get(&outer).is_none(), "the removed package is gone");
    assert!(
        state.get(&inner).is_some(),
        "foo/lang/en was never staged for removal"
    );
    assert!(
        tmp.path()
            .join("installed/foo/lang/en/manifest.toml")
            .exists(),
        "and its manifest must still be on disk"
    );

    let reopened = State::open(tmp.path()).unwrap();
    assert!(
        reopened.get(&inner).is_some(),
        "a reopen must still find foo/lang/en"
    );
    assert_eq!(
        reopened.owner_of(Path::new("/usr/share/locale/en/foo.mo")),
        Some(&inner)
    );
}

#[test]
fn removing_both_a_prefix_subpkg_and_the_deeper_one_commits() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let outer = seed(&mut state, "foo", "lang", "/usr/share/locale/foo.mo");
    let inner = seed(&mut state, "foo", "lang/en", "/usr/share/locale/en/foo.mo");

    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&outer).unwrap();
    txn.remove(&inner).unwrap();
    txn.commit().unwrap();

    assert_eq!(state.list().count(), 0, "both removes committed");

    let reopened = State::open(tmp.path()).unwrap();
    assert_eq!(reopened.list().count(), 0, "and the store reopens empty");
    assert!(
        tmp.path()
            .join("installed.staging")
            .read_dir()
            .unwrap()
            .next()
            .is_none(),
        "no orphan transaction is left behind"
    );
}

#[test]
fn upgrading_a_prefix_subpkg_spares_the_deeper_one() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let outer = seed(&mut state, "foo", "lang", "/usr/share/locale/foo.mo");
    let inner = seed(&mut state, "foo", "lang/en", "/usr/share/locale/en/foo.mo");

    let mut v2 = manifest("foo", "lang", vec![regular("/usr/share/locale/foo-v2.mo")]);
    v2.package.version = "2.0.0".into();

    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&outer).unwrap();
    txn.add(v2).unwrap();
    txn.commit().unwrap();

    assert_eq!(state.get(&outer).unwrap().package.version, "2.0.0");
    assert!(
        state.get(&inner).is_some(),
        "the deeper subpkg survives the swap"
    );

    let reopened = State::open(tmp.path()).unwrap();
    assert_eq!(reopened.get(&outer).unwrap().package.version, "2.0.0");
    assert!(reopened.get(&inner).is_some());
}

#[test]
fn removing_a_single_instance_id_spares_an_unrelated_deeper_variant_dir() {
    // installed/kernel/bin/ holds the manifest of the single-instance
    // kernel:bin. A directory beneath it that pkg-state did not put
    // there (a stale variant dir left by an interrupted mode change,
    // say) must not make the remove take the whole subtree with it --
    // and must not make it fail either.
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let id = seed(&mut state, "kernel", "bin", "/boot/vmlinuz");
    let stale = tmp.path().join("installed/kernel/bin/6.1.0-1");
    std::fs::create_dir_all(&stale).unwrap();
    std::fs::write(stale.join("leftover"), b"x").unwrap();

    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&id).unwrap();
    txn.commit().unwrap();

    assert!(state.get(&id).is_none());
    assert!(
        stale.join("leftover").exists(),
        "the remove must not carry off a subtree it did not back up"
    );
}
