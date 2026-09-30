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

#[test]
fn applies_through_symlink_to_real_file() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "real.build");
    std::os::unix::fs::symlink("real.build", t.path().join("meson.build")).unwrap();
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_dangling_symlink() {
    let t = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("missing.build", t.path().join("meson.build")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_meson_build_only_in_subdir() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("sub")).unwrap();
    touch(&t.path().join("sub"), "meson.build");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_nonexistent_source_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(&t.path().join("nope")));
}

#[test]
fn rejects_case_variant() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "Meson.build");
    assert!(!probe().applies(t.path()));
}

#[test]
fn applies_alongside_cmake() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "meson.build");
    touch(t.path(), "CMakeLists.txt");
    assert!(probe().applies(t.path()));
}
