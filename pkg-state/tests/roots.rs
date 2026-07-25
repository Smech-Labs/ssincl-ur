use pkg_state::{Roots, State};
use tempfile::TempDir;

#[test]
fn empty_state_has_no_roots() {
    let tmp = TempDir::new().unwrap();
    let state = State::open(tmp.path()).unwrap();
    assert!(state.roots().is_empty());
}

#[test]
fn roots_persist_across_reopen() {
    let tmp = TempDir::new().unwrap();
    {
        let mut state = State::open(tmp.path()).unwrap();
        let mut roots = state.roots().clone();
        roots.add_package("gcc");
        roots.add_set("dev-tools");
        state.write_roots(&roots).unwrap();
        // in-memory view updates immediately, no reopen needed
        assert!(state.roots().contains_package("gcc"));
        assert!(state.roots().contains_set("dev-tools"));
    }
    assert!(tmp.path().join("roots.toml").is_file());

    let reopened = State::open(tmp.path()).unwrap();
    assert!(reopened.roots().contains_package("gcc"));
    assert!(reopened.roots().contains_set("dev-tools"));
    assert_eq!(reopened.roots().packages().collect::<Vec<_>>(), vec!["gcc"]);
    assert_eq!(reopened.roots().sets().collect::<Vec<_>>(), vec!["dev-tools"]);
}

#[test]
fn write_roots_overwrites_previous() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let mut roots = Roots::default();
    roots.add_package("gcc");
    roots.add_package("make");
    state.write_roots(&roots).unwrap();

    // A departed root is gone after the next write -- the file is the whole
    // truth, not an append log.
    let mut fewer = Roots::default();
    fewer.add_package("gcc");
    state.write_roots(&fewer).unwrap();

    let reopened = State::open(tmp.path()).unwrap();
    assert!(reopened.roots().contains_package("gcc"));
    assert!(!reopened.roots().contains_package("make"));
}

#[test]
fn write_roots_surfaces_io_errors() {
    // write_roots is a durability boundary: if the atomic temp-write into
    // the state root can't happen, it must error rather than silently drop
    // the intent. Force it by making the state root unwritable.
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();

    let mut ro = std::fs::metadata(tmp.path()).unwrap().permissions();
    ro.set_mode(0o500); // r-x: no write, so the temp file can't be created
    std::fs::set_permissions(tmp.path(), ro).unwrap();

    let mut roots = Roots::default();
    roots.add_package("gcc");
    let result = state.write_roots(&roots);

    // Restore before assert/drop so TempDir cleanup succeeds either way.
    let mut rw = std::fs::metadata(tmp.path()).unwrap().permissions();
    rw.set_mode(0o700);
    std::fs::set_permissions(tmp.path(), rw).unwrap();

    assert!(matches!(result, Err(pkg_state::Error::Io { .. })), "{result:?}");
}

#[test]
fn roots_are_independent_of_installed_manifests() {
    // A root may name a package that is not installed (intent precedes
    // reality; converge installs it later). pkg-state stores the intent
    // without cross-checking the installed set.
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let mut roots = Roots::default();
    roots.add_package("not-yet-installed");
    state.write_roots(&roots).unwrap();
    assert_eq!(state.list().count(), 0);
    assert!(state.roots().contains_package("not-yet-installed"));
}
