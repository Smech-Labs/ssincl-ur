use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_meson::probe;

fn touch(dir: &std::path::Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

#[test]
fn applies_with_meson_build() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "meson.build");
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_empty_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cmake_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "CMakeLists.txt");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_autotools_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "configure.ac");
    touch(t.path(), "Makefile.am");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_meson_build_as_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("meson.build")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_meson() {
    assert_eq!(probe().name(), "meson");
}
