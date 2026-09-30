use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_cmake::probe;

fn touch(dir: &std::path::Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

#[test]
fn applies_when_cmakelists_present() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "CMakeLists.txt");
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_empty_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_autotools_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "configure");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_meson_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "meson.build");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cmakelists_as_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("CMakeLists.txt")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_subdir_cmakelists_without_root() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("sub")).unwrap();
    touch(&t.path().join("sub"), "CMakeLists.txt");
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_cmake() {
    assert_eq!(probe().name(), "cmake");
}

#[cfg(unix)]
#[test]
fn applies_when_cmakelists_is_symlink_to_file() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "real.txt");
    std::os::unix::fs::symlink("real.txt", t.path().join("CMakeLists.txt")).unwrap();
    assert!(probe().applies(t.path()));
}

#[cfg(unix)]
#[test]
fn rejects_dangling_cmakelists_symlink() {
    let t = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("missing.txt", t.path().join("CMakeLists.txt")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cmakelists_name_variants() {
    for name in ["cmakelists.txt", "CMakeLists.txt.in"] {
        let t = tempfile::tempdir().unwrap();
        touch(t.path(), name);
        assert!(!probe().applies(t.path()), "{name}");
    }
}
