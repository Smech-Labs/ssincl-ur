//! Scaffold-level tests. Verify the public surface matches the spec
//! and the constructors capture every parameter. Trait-body behavior
//! moves into its own suite once the pkg-install delegation lands.

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use compose_fhs::{DEFAULT_MODE, FhsComposer, PayloadStore, RepoIndex};

/// Minimal in-memory PayloadStore. The scaffold tests never call
/// `open` on it; this is only here so the constructors get a real
/// `&dyn PayloadStore` to capture. Same shape pkg-install tests use.
struct EmptyStore;

impl PayloadStore for EmptyStore {
    fn open(&self, _sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }
}

fn empty_repo() -> RepoIndex {
    RepoIndex::new()
}

#[test]
fn open_defaults_target_root_to_slash() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = empty_repo();
    let store = EmptyStore;
    let composer = FhsComposer::open(tmp.path(), &repo, &store).expect("open");
    assert_eq!(composer.state_root(), tmp.path());
    assert_eq!(composer.target_root(), Path::new("/"));
    assert!(composer.is_online());
}

#[test]
fn open_at_captures_state_and_target_independently() {
    let state = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    let repo = empty_repo();
    let store = EmptyStore;
    let composer =
        FhsComposer::open_at(state.path(), target.path(), &repo, &store).expect("open_at");
    assert_eq!(composer.state_root(), state.path());
    assert_eq!(composer.target_root(), target.path());
    assert!(!composer.is_online());
}

#[test]
fn open_at_with_slash_target_is_equivalent_to_open() {
    let state = tempfile::tempdir().unwrap();
    let repo = empty_repo();
    let store = EmptyStore;
    let a = FhsComposer::open(state.path(), &repo, &store).unwrap();
    let b = FhsComposer::open_at(state.path(), Path::new("/"), &repo, &store).unwrap();
    assert_eq!(a.state_root(), b.state_root());
    assert_eq!(a.target_root(), b.target_root());
    assert!(a.is_online() && b.is_online());
}

#[test]
fn buildroot_target_is_not_online() {
    let state = tempfile::tempdir().unwrap();
    let buildroot = PathBuf::from("/tmp/buildroot-XYZ");
    let repo = empty_repo();
    let store = EmptyStore;
    let composer = FhsComposer::open_at(state.path(), &buildroot, &repo, &store).unwrap();
    assert!(!composer.is_online());
}

#[test]
fn default_trigger_mode_is_online() {
    // The FHS backend's natural mode is Online. compose-disk / -oci /
    // -slice override to Prebake; FHS does not.
    assert_eq!(DEFAULT_MODE, compose_core::TriggerMode::Online);
}

#[test]
fn open_at_captures_repo_and_store_borrows() {
    // Pin the constructor contract: the &RepoIndex and &dyn PayloadStore
    // borrows are held verbatim and observable through the doc(hidden)
    // accessors. This is what lets the (future) Composer bodies hand them
    // straight to pkg_install::open without rebinding.
    let state = tempfile::tempdir().unwrap();
    let repo = empty_repo();
    let store = EmptyStore;
    let composer = FhsComposer::open(state.path(), &repo, &store).unwrap();
    assert!(std::ptr::eq(composer.repo(), &repo));
    assert!(std::ptr::eq(
        composer.store() as *const _ as *const (),
        &store as *const _ as *const (),
    ));
}
