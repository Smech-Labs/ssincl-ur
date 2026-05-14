//! Scaffold-level tests. Verify the public surface matches the spec
//! and the constructors capture paths. Trait-body behavior moves into
//! its own suite once the pkg-install delegation lands.

use std::path::{Path, PathBuf};

use compose_fhs::{DEFAULT_MODE, FhsComposer};

#[test]
fn open_defaults_target_root_to_slash() {
    let tmp = tempfile::tempdir().unwrap();
    let composer = FhsComposer::open(tmp.path()).expect("open(state_root)");
    assert_eq!(composer.state_root(), tmp.path());
    assert_eq!(composer.target_root(), Path::new("/"));
    assert!(composer.is_online());
}

#[test]
fn open_at_captures_state_and_target_independently() {
    let state = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    let composer = FhsComposer::open_at(state.path(), target.path()).expect("open_at");
    assert_eq!(composer.state_root(), state.path());
    assert_eq!(composer.target_root(), target.path());
    assert!(!composer.is_online());
}

#[test]
fn open_at_with_slash_target_is_equivalent_to_open() {
    let state = tempfile::tempdir().unwrap();
    let a = FhsComposer::open(state.path()).unwrap();
    let b = FhsComposer::open_at(state.path(), Path::new("/")).unwrap();
    assert_eq!(a.state_root(), b.state_root());
    assert_eq!(a.target_root(), b.target_root());
    assert!(a.is_online() && b.is_online());
}

#[test]
fn buildroot_target_is_not_online() {
    let state = tempfile::tempdir().unwrap();
    let buildroot = PathBuf::from("/tmp/buildroot-XYZ");
    let composer = FhsComposer::open_at(state.path(), &buildroot).unwrap();
    assert!(!composer.is_online());
}

#[test]
fn default_trigger_mode_is_online() {
    // The FHS backend's natural mode is Online. compose-disk / -oci /
    // -slice override to Prebake; FHS does not.
    assert_eq!(DEFAULT_MODE, compose_core::TriggerMode::Online);
}
