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

// ---------------------------------------------------------------------
// A variant is a path segment, and so is the last segment of a subpkg,
// so two different ids can resolve to one directory: multi-installable
// kernel:bin at 6.1.0-1 and single-instance kernel:bin/6.1.0-1 both
// live at installed/kernel/bin/6.1.0-1/. pkg-format admits both.
// ---------------------------------------------------------------------

fn variant_form() -> pkg_format::Manifest {
    common::multi_installable_manifest("kernel", "bin", "6.1.0", 1, vec![regular("/boot/v")])
}

fn subpkg_form() -> pkg_format::Manifest {
    manifest("kernel", "bin/6.1.0-1", vec![regular("/boot/s")])
}

#[test]
fn two_ids_that_name_one_directory_cannot_both_be_staged() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let mut txn = state.begin_transaction().unwrap();
    txn.add(subpkg_form()).unwrap();
    let err = txn.add(variant_form()).expect_err("the second must be refused");
    assert!(
        matches!(err, pkg_state::Error::UntrackableId { .. }),
        "{err:?}"
    );
}

#[test]
fn adding_a_variant_over_an_installed_alias_is_refused() {
    // The silent one: committing this overwrote the installed manifest
    // in place. No error, no backup, and the in-memory map went on
    // listing both packages while the store held one.
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let installed = seed(&mut state, "kernel", "bin/6.1.0-1", "/boot/s");

    let mut txn = state.begin_transaction().unwrap();
    let err = txn.add(variant_form()).expect_err("the alias must be refused");
    assert!(
        matches!(err, pkg_state::Error::UntrackableId { .. }),
        "{err:?}"
    );
    drop(txn);

    assert_eq!(state.list().count(), 1);
    assert!(state.get(&installed).is_some());
}

#[test]
fn adding_a_subpkg_over_an_installed_variant_alias_is_refused() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    {
        let mut txn = state.begin_transaction().unwrap();
        txn.add(variant_form()).unwrap();
        txn.commit().unwrap();
    }

    let mut txn = state.begin_transaction().unwrap();
    let err = txn.add(subpkg_form()).expect_err("the alias must be refused");
    assert!(
        matches!(err, pkg_state::Error::UntrackableId { .. }),
        "{err:?}"
    );
}

#[test]
fn removing_the_alias_in_the_same_transaction_lets_the_split_change() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let old = seed(&mut state, "kernel", "bin/6.1.0-1", "/boot/s");
    let new = PackageId::with_variant("kernel", "bin", "6.1.0-1");

    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&old).unwrap();
    txn.add(variant_form()).unwrap();
    txn.commit().unwrap();

    let reopened = State::open(tmp.path()).unwrap();
    assert_eq!(reopened.list().count(), 1);
    assert!(reopened.get(&new).is_some(), "the variant form is installed");
    assert_eq!(state.list().count(), 1, "and the live view agrees");
}

#[test]
fn a_subpkg_segment_cannot_be_the_stores_own_file_name() {
    // installed/foo/bin/manifest.toml is foo:bin's manifest. A subpkg
    // "bin/manifest.toml" wants a directory at that exact path, so the
    // add's rename failed with EISDIR, its rollback's remove_file failed
    // the same way, and State::open -- which replays that rollback on
    // every open -- never succeeded again.
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    seed(&mut state, "foo", "bin", "/usr/bin/foo");

    let mut txn = state.begin_transaction().unwrap();
    let err = txn
        .add(manifest("foo", "bin/manifest.toml", vec![regular("/usr/bin/x")]))
        .expect_err("the reserved name must be refused");
    assert!(
        matches!(err, pkg_state::Error::UntrackableId { .. }),
        "{err:?}"
    );
    drop(txn);

    State::open(tmp.path()).expect("and the store must still open");
}
