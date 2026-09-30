//! `license-api seed-reference` paths that need no network.

use std::path::Path;
use std::process::Command;

fn seed(args: &[&str], root: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_license-api"))
        .arg("seed-reference")
        .args(args)
        .arg("--root")
        .arg(root)
        .output()
        .expect("spawn license-api")
}

#[test]
fn if_empty_leaves_a_seeded_dir_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("var/lib/dispatcher/license/reference");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("MIT.txt"), "local").unwrap();

    let out = seed(&["--if-empty"], tmp.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("left untouched"));
    assert_eq!(std::fs::read_to_string(dir.join("MIT.txt")).unwrap(), "local");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
}

#[test]
fn an_unknown_flag_exits_two() {
    let tmp = tempfile::tempdir().unwrap();
    let out = seed(&["--force"], tmp.path());
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unexpected argument \"--force\""));
    assert!(!tmp.path().join("var").exists());
}
