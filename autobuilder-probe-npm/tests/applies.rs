use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_npm::probe;

fn touch(dir: &std::path::Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

// `npm ci --offline` cannot run without a lockfile and cannot make one,
// so a bare package.json tree is a false positive, not a match.
#[test]
fn declines_a_package_json_tree_with_no_lockfile() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    assert!(!probe().applies(t.path()));
}

#[test]
fn applies_with_package_json_and_npm_lock() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    touch(t.path(), "package-lock.json");
    assert!(probe().applies(t.path()));
}

// `npm ci` accepts either lockfile name.
#[test]
fn applies_with_shrinkwrap_instead_of_package_lock() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    touch(t.path(), "npm-shrinkwrap.json");
    assert!(probe().applies(t.path()));
}

#[test]
fn declines_when_the_lockfile_is_a_directory() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    fs::create_dir(t.path().join("package-lock.json")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn declines_a_lockfile_with_no_package_json() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package-lock.json");
    assert!(!probe().applies(t.path()));
}

// Both yield tests stock a package-lock.json too, so the foreign lockfile
// is the only thing that can be turning applies() off.
#[test]
fn yields_to_yarn_when_yarn_lock_present() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    touch(t.path(), "package-lock.json");
    touch(t.path(), "yarn.lock");
    assert!(!probe().applies(t.path()));
}

#[test]
fn yields_to_pnpm_when_pnpm_lock_present() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    touch(t.path(), "package-lock.json");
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
    touch(t.path(), "package-lock.json");
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_npm() {
    assert_eq!(probe().name(), "npm");
}

#[test]
fn applies_with_symlinked_package_json_and_lockfile() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "real-package.json");
    touch(t.path(), "real-lock.json");
    std::os::unix::fs::symlink("real-package.json", t.path().join("package.json")).unwrap();
    std::os::unix::fs::symlink("real-lock.json", t.path().join("package-lock.json")).unwrap();
    assert!(probe().applies(t.path()));
}

#[test]
fn declines_a_dangling_lockfile_symlink() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "package.json");
    std::os::unix::fs::symlink("missing.json", t.path().join("package-lock.json")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn declines_a_dangling_package_json_symlink() {
    let t = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("missing.json", t.path().join("package.json")).unwrap();
    touch(t.path(), "package-lock.json");
    assert!(!probe().applies(t.path()));
}
