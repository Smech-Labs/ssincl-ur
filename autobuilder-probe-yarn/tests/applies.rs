use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_yarn::probe;

fn touch(dir: &std::path::Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

#[test]
fn applies_with_package_json_and_yarn_lock() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    touch(t.path(), "yarn.lock");
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_package_json_without_yarn_lock() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_yarn_lock_without_package_json() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "yarn.lock");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_empty_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cargo_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "Cargo.toml");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_yarn_lock_as_directory() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    fs::create_dir(t.path().join("yarn.lock")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_yarn() {
    assert_eq!(probe().name(), "yarn");
}
