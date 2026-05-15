use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_gradle::probe;

fn touch(dir: &std::path::Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

#[test]
fn applies_with_build_gradle() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "build.gradle");
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_with_build_gradle_kts() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "build.gradle.kts");
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_with_settings_gradle() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "settings.gradle");
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_with_settings_gradle_kts() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "settings.gradle.kts");
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_empty_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_maven_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "pom.xml");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cargo_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "Cargo.toml");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_build_gradle_as_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("build.gradle")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_gradle() {
    assert_eq!(probe().name(), "gradle");
}
