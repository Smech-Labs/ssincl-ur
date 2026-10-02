use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_go::probe;

fn touch(dir: &std::path::Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

fn vendor_dir(dir: &std::path::Path) {
    fs::create_dir(dir.join("vendor")).unwrap();
}

#[test]
fn applies_with_go_mod_and_vendor_dir() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "go.mod");
    vendor_dir(t.path());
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
    vendor_dir(t.path());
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
    vendor_dir(t.path());
    assert!(probe().applies(t.path()));
}

#[cfg(unix)]
#[test]
fn rejects_dangling_go_mod_symlink() {
    let t = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("missing.mod", t.path().join("go.mod")).unwrap();
    vendor_dir(t.path());
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_go_mod_only_in_subdirectory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("sub")).unwrap();
    touch(&t.path().join("sub"), "go.mod");
    vendor_dir(t.path());
    assert!(!probe().applies(t.path()));
}

fn write(dir: &std::path::Path, rel: &str, body: &str) {
    let p = dir.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn go_module_tree(dir: &std::path::Path, vendored: bool) {
    write(
        dir,
        "go.mod",
        "module example.com/hello\n\ngo 1.22\n\nrequire golang.org/x/text v0.14.0\n",
    );
    write(dir, "go.sum", "golang.org/x/text v0.14.0 h1:abc=\n");
    write(dir, "cmd/hello/main.go", "package main\n\nfunc main() {}\n");
    write(dir, "internal/greet/greet.go", "package greet\n");
    if vendored {
        write(
            dir,
            "vendor/modules.txt",
            "# golang.org/x/text v0.14.0\n## explicit; go 1.18\ngolang.org/x/text/language\n",
        );
        write(dir, "vendor/golang.org/x/text/language/doc.go", "package language\n");
    }
}

#[test]
fn applies_to_vendored_module_tree() {
    let t = tempfile::tempdir().unwrap();
    go_module_tree(t.path(), true);
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_module_tree_without_vendor() {
    let t = tempfile::tempdir().unwrap();
    go_module_tree(t.path(), false);
    assert!(!probe().applies(t.path()));
}

#[test]
fn applies_to_multi_module_tree_with_root_go_mod() {
    let t = tempfile::tempdir().unwrap();
    go_module_tree(t.path(), true);
    write(t.path(), "tools/go.mod", "module example.com/hello/tools\n\ngo 1.22\n");
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_go_work_without_root_go_mod() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "go.work", "go 1.22\n\nuse ./a\n");
    write(t.path(), "a/go.mod", "module example.com/a\n\ngo 1.22\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_go_mod_with_vendor_as_file() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "go.mod");
    touch(t.path(), "vendor");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_go_mod_with_vendor_only_in_subdirectory() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "go.mod");
    fs::create_dir_all(t.path().join("sub/vendor")).unwrap();
    assert!(!probe().applies(t.path()));
}
