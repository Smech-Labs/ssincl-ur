use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_maven::probe;

fn touch(dir: &std::path::Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

#[test]
fn applies_with_pom_xml() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "pom.xml");
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_empty_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_gradle_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "build.gradle");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cargo_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "Cargo.toml");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_pom_xml_as_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("pom.xml")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_subdir_pom_without_root_pom() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("sub")).unwrap();
    touch(&t.path().join("sub"), "pom.xml");
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_maven() {
    assert_eq!(probe().name(), "maven");
}
