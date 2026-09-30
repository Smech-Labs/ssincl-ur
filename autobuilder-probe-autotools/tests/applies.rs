//! `applies()` detection: positive shapes, negative shapes, edge cases.

use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_autotools::probe;

fn touch(dir: &std::path::Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

#[test]
fn applies_when_configure_script_present() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "configure");
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_when_configure_ac_paired_with_makefile_am() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "configure.ac");
    touch(t.path(), "Makefile.am");
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_with_legacy_configure_in() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "configure.in");
    touch(t.path(), "Makefile.am");
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_empty_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_configure_ac_without_makefile_am() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "configure.ac");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_makefile_am_without_autoconf_input() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "Makefile.am");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cmake_project() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "CMakeLists.txt");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_meson_project() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "meson.build");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cargo_project() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "Cargo.toml");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_plain_makefile_only() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "Makefile");
    assert!(!probe().applies(t.path()));
}

#[test]
fn configure_must_be_file_not_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("configure")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_autotools() {
    assert_eq!(probe().name(), "autotools");
}

#[test]
fn configure_ac_must_be_file_not_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("configure.ac")).unwrap();
    touch(t.path(), "Makefile.am");
    assert!(!probe().applies(t.path()));
}

#[test]
fn makefile_am_must_be_file_not_directory() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "configure.ac");
    fs::create_dir(t.path().join("Makefile.am")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn applies_when_configure_is_symlink_to_file() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "configure.real");
    std::os::unix::fs::symlink("configure.real", t.path().join("configure")).unwrap();
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_dangling_configure_symlink() {
    let t = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("missing", t.path().join("configure")).unwrap();
    assert!(!probe().applies(t.path()));
}
