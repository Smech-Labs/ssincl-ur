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

#[test]
fn pep517_ranks_ahead_of_setuptools_in_policy_order() {
    let order = autobuilder_core::ProbePolicy::active().probe_order();
    let pos = |n: &str| order.iter().position(|p| p == n).unwrap();
    assert!(pos("pep517") < pos("setuptools"));
}

#[test]
fn applies_with_symlinked_pyproject_toml() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "real-pyproject.toml");
    std::os::unix::fs::symlink("real-pyproject.toml", t.path().join("pyproject.toml")).unwrap();
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_a_dangling_pyproject_symlink() {
    let t = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("missing.toml", t.path().join("pyproject.toml")).unwrap();
    touch(t.path(), "setup.py");
    assert!(!probe().applies(t.path()));
}

#[test]
fn applies_to_a_tool_only_pyproject_without_build_system() {
    let t = tempfile::tempdir().unwrap();
    fs::write(t.path().join("pyproject.toml"), b"[tool.black]\nline-length = 88\n").unwrap();
    touch(t.path(), "setup.py");
    assert!(probe().applies(t.path()));
}
