use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_go::probe;

fn touch(dir: &std::path::Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

#[test]
fn applies_with_go_mod() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "go.mod");
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_empty_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_legacy_gopath_layout_without_go_mod() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "main.go");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cargo_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "Cargo.toml");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_go_mod_as_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("go.mod")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_go() {
    assert_eq!(probe().name(), "go");
}

#[cfg(unix)]
#[test]
fn applies_when_go_mod_is_symlink_to_file() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "real.mod");
    std::os::unix::fs::symlink("real.mod", t.path().join("go.mod")).unwrap();
    assert!(probe().applies(t.path()));
}

#[cfg(unix)]
#[test]
fn rejects_dangling_go_mod_symlink() {
    let t = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("missing.mod", t.path().join("go.mod")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_go_mod_only_in_subdirectory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("sub")).unwrap();
    touch(&t.path().join("sub"), "go.mod");
    assert!(!probe().applies(t.path()));
}
