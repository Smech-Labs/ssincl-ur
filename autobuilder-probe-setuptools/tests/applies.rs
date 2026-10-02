use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_setuptools::probe;

fn touch(dir: &std::path::Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

#[test]
fn applies_with_setup_py_alone() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "setup.py");
    assert!(probe().applies(t.path()));
}

#[test]
fn yields_to_pep517_when_pyproject_declares_a_build_system() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "setup.py");
    fs::write(t.path().join("pyproject.toml"), "[build-system]\nrequires = [\"setuptools\"]\n").unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn yields_to_pep517_beside_a_tool_only_pyproject() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "setup.py");
    fs::write(t.path().join("pyproject.toml"), "[tool.ruff]\nline-length = 79\n").unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn yields_to_pep517_beside_an_empty_pyproject() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "setup.py");
    touch(t.path(), "pyproject.toml");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_empty_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_pyproject_only() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "pyproject.toml");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cargo_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "Cargo.toml");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_setup_py_as_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("setup.py")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_setuptools() {
    assert_eq!(probe().name(), "setuptools");
}
