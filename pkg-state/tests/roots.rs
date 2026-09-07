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

// The lost update this method exists to close. Two processes each open a
// State (both snapshot the same empty roots), each do a long transaction,
// then each record their root. A read-modify-write off the pre-lock
// snapshot writes the second one's snapshot over the first one's write and
// vim is gone -- and a root that vanishes turns an explicitly-requested
// package into a dependency the next converge sweep may remove.
#[test]
fn interleaved_updates_do_not_lose_a_root() {
    let tmp = TempDir::new().unwrap();
    let mut p1 = State::open(tmp.path()).unwrap();
    let mut p2 = State::open(tmp.path()).unwrap();

    p1.update_roots(|r| r.add_package("vim")).unwrap();
    p2.update_roots(|r| r.add_package("gcc")).unwrap();

    let reopened = State::open(tmp.path()).unwrap();
    assert!(reopened.roots().contains_package("vim"), "vim was lost");
    assert!(reopened.roots().contains_package("gcc"));
}

// The closure sees what is on disk under the lock, not what `open` read.
#[test]
fn update_roots_reads_disk_truth_not_the_open_snapshot() {
    let tmp = TempDir::new().unwrap();
    let mut stale = State::open(tmp.path()).unwrap();

    let mut other = State::open(tmp.path()).unwrap();
    other.update_roots(|r| r.add_package("gcc")).unwrap();

    let seen = stale
        .update_roots(|r| (r.contains_package("gcc"), r.remove_package("gcc")))
        .unwrap();
    assert_eq!(seen, (true, true), "the closure must see the newer write");
    assert!(!State::open(tmp.path()).unwrap().roots().contains_package("gcc"));
}

// A closure that changes nothing must not rewrite the file. atomic_write
// renames a fresh temp file into place, so an untouched inode is proof no
// write happened.
#[test]
fn update_roots_does_not_write_when_nothing_changed() {
    use std::os::unix::fs::MetadataExt;

    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    state.update_roots(|r| r.add_package("gcc")).unwrap();

    let path = tmp.path().join("roots.toml");
    let before = std::fs::metadata(&path).unwrap();
    let bytes = std::fs::read(&path).unwrap();

    // Already a root: add_package returns false and leaves the set alone.
    assert!(!state.update_roots(|r| r.add_package("gcc")).unwrap());
    // And a closure that touches nothing at all.
    state.update_roots(|_| ()).unwrap();

    let after = std::fs::metadata(&path).unwrap();
    assert_eq!(before.ino(), after.ino(), "roots.toml was rewritten");
    assert_eq!(before.mtime(), after.mtime());
    assert_eq!(bytes, std::fs::read(&path).unwrap());
}

#[test]
fn update_roots_returns_the_closures_value() {
    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    let added: Vec<String> = state
        .update_roots(|r| {
            ["gcc", "make"]
                .into_iter()
                .filter(|n| r.add_package(*n))
                .map(str::to_string)
                .collect()
        })
        .unwrap();
    assert_eq!(added, vec!["gcc", "make"]);
}

#[test]
fn update_roots_surfaces_io_errors() {
    // update_roots is a durability boundary: if the atomic temp-write into
    // the state root can't happen, it must error rather than silently drop
    // the intent. Force it by making the state root unwritable.
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    // The lock file must already exist and be writable, or acquire fails
    // first and the write path is never reached.
    state.update_roots(|r| r.add_package("seed")).unwrap();

    let mut ro = std::fs::metadata(tmp.path()).unwrap().permissions();
    ro.set_mode(0o500); // r-x: no write, so the temp file can't be created
    std::fs::set_permissions(tmp.path(), ro).unwrap();

    let result = state.update_roots(|r| r.add_package("gcc"));

    // Restore before assert/drop so TempDir cleanup succeeds either way.
    let mut rw = std::fs::metadata(tmp.path()).unwrap().permissions();
    rw.set_mode(0o700);
    std::fs::set_permissions(tmp.path(), rw).unwrap();

    assert!(matches!(result, Err(pkg_state::Error::Io { .. })), "{result:?}");
}

// Taking the lock to write roots must not have made reading them need one.
#[test]
fn open_readonly_reads_roots_without_the_lock() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let mut state = State::open(tmp.path()).unwrap();
    state.update_roots(|r| r.add_package("gcc")).unwrap();

    let lock = tmp.path().join(".lock");
    let mut perms = std::fs::metadata(&lock).unwrap().permissions();
    perms.set_mode(0o400);
    std::fs::set_permissions(&lock, perms).unwrap();

    let reader = State::open_readonly(tmp.path()).expect("a reader must not need the lock");
    assert!(reader.roots().contains_package("gcc"));
}
