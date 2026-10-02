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

#[test]
fn rejects_package_json_as_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("package.json")).unwrap();
    touch(t.path(), "yarn.lock");
    assert!(!probe().applies(t.path()));
}

#[test]
fn applies_with_symlinked_package_json_and_yarn_lock() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "real-package.json");
    touch(t.path(), "real-yarn.lock");
    std::os::unix::fs::symlink("real-package.json", t.path().join("package.json")).unwrap();
    std::os::unix::fs::symlink("real-yarn.lock", t.path().join("yarn.lock")).unwrap();
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_a_dangling_yarn_lock_symlink() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    std::os::unix::fs::symlink("missing.lock", t.path().join("yarn.lock")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_a_dangling_package_json_symlink() {
    let t = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("missing.json", t.path().join("package.json")).unwrap();
    touch(t.path(), "yarn.lock");
    assert!(!probe().applies(t.path()));
}

fn yarn_tree(dir: &std::path::Path, package_json: &str) {
    fs::write(dir.join("package.json"), package_json).unwrap();
    touch(dir, "yarn.lock");
}

#[test]
fn rejects_berry_tree_with_yarnrc_yml() {
    let t = tempfile::tempdir().unwrap();
    yarn_tree(t.path(), "{}");
    fs::write(t.path().join(".yarnrc.yml"), "nodeLinker: node-modules\n").unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_berry_tree_with_yarn_releases_dir() {
    let t = tempfile::tempdir().unwrap();
    yarn_tree(t.path(), "{}");
    fs::create_dir_all(t.path().join(".yarn/releases")).unwrap();
    touch(&t.path().join(".yarn/releases"), "yarn-4.5.0.cjs");
    assert!(!probe().applies(t.path()));
}

#[test]
fn applies_with_yarn_dir_without_releases() {
    let t = tempfile::tempdir().unwrap();
    yarn_tree(t.path(), "{}");
    fs::create_dir_all(t.path().join(".yarn/cache")).unwrap();
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_package_manager_yarn_2_and_later() {
    for pm in ["yarn@2.4.3", "yarn@3.6.4", "yarn@4.5.0+sha512.abcdef", "yarn@10.0.0"] {
        let t = tempfile::tempdir().unwrap();
        yarn_tree(t.path(), &format!(r#"{{"name": "x", "packageManager": "{pm}"}}"#));
        assert!(!probe().applies(t.path()), "{pm}");
    }
}

#[test]
fn applies_with_package_manager_yarn_classic() {
    for pm in ["yarn@1.22.22", "yarn@1.22.19+sha1.4ba7fc5c6e704fce2066ecbfb0b0d8976fe62447"] {
        let t = tempfile::tempdir().unwrap();
        yarn_tree(t.path(), &format!(r#"{{"name": "x", "packageManager": "{pm}"}}"#));
        assert!(probe().applies(t.path()), "{pm}");
    }
}

#[test]
fn package_manager_naming_another_tool_or_unparsable_is_not_berry() {
    for pm in ["pnpm@9.1.0", "npm@10.2.0", "yarn@", "yarn@berry", "yarn"] {
        let t = tempfile::tempdir().unwrap();
        yarn_tree(t.path(), &format!(r#"{{"packageManager": "{pm}"}}"#));
        assert!(probe().applies(t.path()), "{pm}");
    }
}

#[test]
fn rejects_berry_package_manager_behind_a_bom() {
    let t = tempfile::tempdir().unwrap();
    yarn_tree(t.path(), "\u{feff}{\"packageManager\": \"yarn@4.1.0\"}");
    assert!(!probe().applies(t.path()));
}

#[test]
fn applies_with_unparsable_or_non_string_package_manager() {
    for body in ["not json", r#"{"packageManager": 4}"#, "[]"] {
        let t = tempfile::tempdir().unwrap();
        yarn_tree(t.path(), body);
        assert!(probe().applies(t.path()), "{body}");
    }
}

#[test]
fn package_manager_in_a_nested_object_is_ignored() {
    let t = tempfile::tempdir().unwrap();
    yarn_tree(t.path(), r#"{"config": {"packageManager": "yarn@4.0.0"}}"#);
    assert!(probe().applies(t.path()));
}
