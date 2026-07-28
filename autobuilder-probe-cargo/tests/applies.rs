use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_cargo::probe;

fn write(dir: &std::path::Path, name: &str, body: &str) {
    fs::write(dir.join(name), body).unwrap();
}

fn write_src(dir: &std::path::Path, name: &str, body: &str) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src").join(name), body).unwrap();
}

#[test]
fn applies_to_cargo_package_with_main_rs() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\n");
    write(t.path(), "Cargo.lock", "version = 4\n");
    write_src(t.path(), "main.rs", "fn main() {}\n");
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_to_cargo_package_with_explicit_bin() {
    let t = tempfile::tempdir().unwrap();
    write(
        t.path(),
        "Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\n[[bin]]\nname = \"x\"\npath = \"x.rs\"\n",
    );
    write(t.path(), "Cargo.lock", "version = 4\n");
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_to_cargo_package_with_src_bin_entry() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\n");
    write(t.path(), "Cargo.lock", "version = 4\n");
    fs::create_dir_all(t.path().join("src/bin")).unwrap();
    fs::write(t.path().join("src/bin/tool.rs"), "fn main() {}\n").unwrap();
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_library_only_package() {
    // [package] with only src/lib.rs and no bin target: `cargo install`
    // would fail "nothing to install", so the cargo probe must not apply.
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\n[lib]\n");
    write(t.path(), "Cargo.lock", "version = 4\n");
    write_src(t.path(), "lib.rs", "pub fn f() {}\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_workspace_only_cargo_toml() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[workspace]\nmembers = [\"a\"]\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_workspace_root_even_with_main_rs() {
    // A workspace-only Cargo.toml (no [package]) is not a cargo package
    // even when a stray src/main.rs would otherwise look like a binary
    // target: the [package] block is the gate, not the binary heuristic.
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[workspace]\nmembers = [\"a\"]\n");
    write_src(t.path(), "main.rs", "fn main() {}\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_empty_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_autotools_tree() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "configure", "#!/bin/sh\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cmake_tree() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "CMakeLists.txt", "");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cargo_toml_as_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("Cargo.toml")).unwrap();
    assert!(!probe().applies(t.path()));
}

// Every phase passes `--locked --frozen`, which refuses to create a
// missing lockfile and exits nonzero. Such a tree belongs to the
// rustcrate probe, which needs no lockfile.
#[test]
fn declines_a_binary_package_with_no_lockfile() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\n");
    write_src(t.path(), "main.rs", "fn main() {}\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn declines_when_the_lockfile_is_a_directory() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\n");
    fs::create_dir(t.path().join("Cargo.lock")).unwrap();
    write_src(t.path(), "main.rs", "fn main() {}\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn declines_a_lockfile_with_no_manifest() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.lock", "version = 4\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_cargo() {
    assert_eq!(probe().name(), "cargo");
}
