mod common;

use common::write_proc_modules;
use tempfile::tempdir;

#[test]
fn parses_loaded_modules() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("proc");
    write_proc_modules(&proc_dir, &["nvme", "ext4", "xfs"]);
    let mut loaded = pkg_gc::proc_modules::loaded(&proc_dir).unwrap();
    loaded.sort();
    assert_eq!(loaded, vec!["ext4", "nvme", "xfs"]);
}

#[test]
fn missing_modules_file_returns_empty() {
    let dir = tempdir().unwrap();
    let loaded = pkg_gc::proc_modules::loaded(dir.path()).unwrap();
    assert!(loaded.is_empty());
}

#[test]
fn empty_modules_file_returns_empty() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("modules"), "").unwrap();
    let loaded = pkg_gc::proc_modules::loaded(dir.path()).unwrap();
    assert!(loaded.is_empty());
}
