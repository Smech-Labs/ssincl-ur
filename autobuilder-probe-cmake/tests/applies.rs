use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_cmake::probe;

fn touch(dir: &std::path::Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

#[test]
fn applies_when_cmakelists_present() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "CMakeLists.txt");
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_empty_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_autotools_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "configure");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_meson_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "meson.build");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cmakelists_as_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("CMakeLists.txt")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_subdir_cmakelists_without_root() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("sub")).unwrap();
    touch(&t.path().join("sub"), "CMakeLists.txt");
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_cmake() {
    assert_eq!(probe().name(), "cmake");
}
