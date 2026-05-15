use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_pep517::probe;

fn touch(dir: &std::path::Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

#[test]
fn applies_with_pyproject_toml() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "pyproject.toml");
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_when_pyproject_paired_with_setup_py() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "pyproject.toml");
    touch(t.path(), "setup.py");
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_empty_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_setup_py_only() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "setup.py");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cargo_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "Cargo.toml");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_pyproject_as_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("pyproject.toml")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_pep517() {
    assert_eq!(probe().name(), "pep517");
}
