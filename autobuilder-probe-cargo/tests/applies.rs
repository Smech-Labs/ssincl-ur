use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_cargo::probe;

fn write(dir: &std::path::Path, name: &str, body: &str) {
    fs::write(dir.join(name), body).unwrap();
}

#[test]
fn applies_to_cargo_package_root() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\n");
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_workspace_only_cargo_toml() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[workspace]\nmembers = [\"a\"]\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_empty_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_autotools_tree() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "configure", "#!/bin/sh\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cmake_tree() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "CMakeLists.txt", "");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cargo_toml_as_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("Cargo.toml")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_cargo() {
    assert_eq!(probe().name(), "cargo");
}
