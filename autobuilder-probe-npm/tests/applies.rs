use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_npm::probe;

fn touch(dir: &std::path::Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

#[test]
fn applies_with_package_json_only() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_with_package_json_and_npm_lock() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    touch(t.path(), "package-lock.json");
    assert!(probe().applies(t.path()));
}

#[test]
fn yields_to_yarn_when_yarn_lock_present() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    touch(t.path(), "yarn.lock");
    assert!(!probe().applies(t.path()));
}

#[test]
fn yields_to_pnpm_when_pnpm_lock_present() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    touch(t.path(), "pnpm-lock.yaml");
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
fn rejects_package_json_as_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("package.json")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_npm() {
    assert_eq!(probe().name(), "npm");
}
