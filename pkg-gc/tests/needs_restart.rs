mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;

use common::{manifest, regular, write_proc_pid, write_proc_pid_deleted, write_proc_pid_raw_maps};
use pkg_gc::Scanner;
use pkg_state::{PackageId, State};
use tempfile::tempdir;

#[test]
fn flags_pid_mapping_an_updated_path() {
    let proc_dir = tempdir().unwrap();
    write_proc_pid(
        proc_dir.path(),
        333,
        "sshd",
        &["/usr/lib64/libcrypto.so.3", "/usr/sbin/sshd"],
    );
    write_proc_pid(proc_dir.path(), 444, "bash", &["/usr/bin/bash"]);

    let scanner = Scanner::new("/", proc_dir.path());
    let updated: BTreeSet<PathBuf> =
        [PathBuf::from("/usr/lib64/libcrypto.so.3")].into_iter().collect();
    let restart = scanner.needs_restart_for_paths(&updated).unwrap();
    assert_eq!(restart.len(), 1);
    assert_eq!(restart[0].pid, 333);
    assert_eq!(restart[0].command, "sshd");
    assert_eq!(
        restart[0].stale_mappings,
        vec![PathBuf::from("/usr/lib64/libcrypto.so.3")]
    );
}

#[test]
fn no_processes_means_empty_restart_list() {
    let proc_dir = tempdir().unwrap();
    let scanner = Scanner::new("/", proc_dir.path());
    let updated: BTreeSet<PathBuf> = [PathBuf::from("/usr/lib/x")].into_iter().collect();
    assert!(scanner.needs_restart_for_paths(&updated).unwrap().is_empty());
}

#[test]
fn fails_closed_when_proc_scan_errors() {
    // proc_dir is a regular file -> read_dir errors with a non-NotFound
    // kind. The restart scan must not report "nothing needs restart": it
    // returns a typed error, never a fake process.
    let proc_file = tempdir().unwrap();
    let proc_path = proc_file.path().join("not-a-dir");
    std::fs::write(&proc_path, b"x").unwrap();
    let scanner = Scanner::new("/", &proc_path);
    let updated: BTreeSet<PathBuf> = [PathBuf::from("/usr/lib/x")].into_iter().collect();
    let err = scanner.needs_restart_for_paths(&updated).unwrap_err();
    assert!(err.to_string().contains("restart scan unavailable"), "{err}");
}

/// Only a process that exited may be skipped: one whose maps cannot be read
/// for any other reason fails the scan (EISDIR here, regardless of uid).
#[test]
fn an_unreadable_process_fails_the_scan_instead_of_vanishing() {
    let proc_dir = tempdir().unwrap();
    write_proc_pid(proc_dir.path(), 7, "ok", &["/usr/lib/x"]);
    std::fs::create_dir_all(proc_dir.path().join("42/maps")).unwrap();
    let scanner = Scanner::new("/", proc_dir.path());
    let updated: BTreeSet<PathBuf> = [PathBuf::from("/usr/lib/x")].into_iter().collect();
    let err = scanner.needs_restart_for_paths(&updated).unwrap_err();
    assert!(err.what.contains("pid 42"), "{err}");

    // A pid directory that is simply gone is the exited case: skipped.
    let gone = tempdir().unwrap();
    write_proc_pid(gone.path(), 7, "ok", &["/usr/lib/x"]);
    std::fs::create_dir_all(gone.path().join("43")).unwrap();
    let ok = Scanner::new("/", gone.path()).needs_restart_for_paths(&updated).unwrap();
    assert_eq!(ok.len(), 1);
}

#[test]
fn empty_updated_set_yields_empty_result() {
    let proc_dir = tempdir().unwrap();
    write_proc_pid(proc_dir.path(), 1, "init", &["/sbin/init"]);
    let scanner = Scanner::new("/", proc_dir.path());
    let updated: BTreeSet<PathBuf> = BTreeSet::new();
    assert!(scanner.needs_restart_for_paths(&updated).unwrap().is_empty());
}

#[test]
fn flags_pid_holding_deleted_inode_of_updated_path() {
    // Regression: the upgrade-in-progress shape. After an upgrade
    // promotes a new library onto rootfs, processes that started
    // against the old version show the old library path with a
    // " (deleted)" suffix in /proc/<pid>/maps. needs_restart must
    // still match the suffixed mapping against the (clean) updated
    // path so the operator gets told which processes to restart;
    // pre-fix the set-membership lookup never matched and the
    // restart list came back empty for this canonical case.
    let proc_dir = tempdir().unwrap();
    write_proc_pid_deleted(
        proc_dir.path(),
        222,
        "sshd",
        &["/usr/lib64/libcrypto.so.3"],
    );

    let scanner = Scanner::new("/", proc_dir.path());
    let updated: BTreeSet<PathBuf> =
        [PathBuf::from("/usr/lib64/libcrypto.so.3")].into_iter().collect();
    let restart = scanner.needs_restart_for_paths(&updated).unwrap();
    assert_eq!(restart.len(), 1, "expected one needs-restart entry, got {restart:?}");
    assert_eq!(restart[0].pid, 222);
    assert_eq!(
        restart[0].stale_mappings,
        vec![PathBuf::from("/usr/lib64/libcrypto.so.3")],
        "the deleted suffix must not survive into the report payload"
    );
}

#[test]
fn transaction_add_drives_restart_detection() {
    // Staging a new manifest in a Transaction; the new files should be
    // treated as touched paths and any process mapping them should be
    // flagged.
    let pkg_root = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();
    write_proc_pid(
        proc_dir.path(),
        555,
        "nginx",
        &["/usr/sbin/nginx", "/usr/lib64/libssl.so.3"],
    );
    write_proc_pid(proc_dir.path(), 777, "bash", &["/usr/bin/bash"]);

    let mut txn = state.begin_transaction().unwrap();
    txn.add(manifest(
        "openssl",
        "lib",
        "3.2",
        vec![regular("/usr/lib64/libssl.so.3")],
    ))
    .unwrap();

    let scanner = Scanner::new("/", proc_dir.path());
    let restart = scanner.needs_restart(&txn).unwrap();
    assert_eq!(restart.len(), 1);
    assert_eq!(restart[0].pid, 555);
    assert_eq!(
        restart[0].stale_mappings,
        vec![PathBuf::from("/usr/lib64/libssl.so.3")]
    );
}

#[test]
fn transaction_remove_drives_restart_detection() {
    // Staging a remove of an installed package: any process still mapping
    // its files needs restart (the mapping will be stale once the file
    // is gone).
    let pkg_root = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    let m = manifest(
        "olddaemon",
        "bin",
        "1.0",
        vec![regular("/usr/sbin/olddaemon"), regular("/usr/lib/libold.so.1")],
    );
    let id = PackageId::from_manifest(&m);
    let mut prep = state.begin_transaction().unwrap();
    prep.add(m).unwrap();
    prep.commit().unwrap();

    write_proc_pid(proc_dir.path(), 200, "olddaemon", &["/usr/sbin/olddaemon"]);
    write_proc_pid(proc_dir.path(), 300, "other", &["/usr/bin/other"]);

    let mut txn = state.begin_transaction().unwrap();
    txn.remove(&id).unwrap();

    let scanner = Scanner::new("/", proc_dir.path());
    let restart = scanner.needs_restart(&txn).unwrap();
    assert_eq!(restart.len(), 1);
    assert_eq!(restart[0].pid, 200);
}

#[test]
fn empty_transaction_means_no_restart() {
    let pkg_root = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();
    write_proc_pid(proc_dir.path(), 1, "init", &["/sbin/init"]);

    let txn = state.begin_transaction().unwrap();
    let scanner = Scanner::new("/", proc_dir.path());
    assert!(scanner.needs_restart(&txn).unwrap().is_empty());
}

#[test]
fn a_non_utf8_mapping_does_not_hide_a_stale_process() {
    let proc_dir = tempdir().unwrap();
    let maps = b"7f00-7f01 r--p 00000000 fd:00 11     /home/u/x\xff\n\
7f01-7f02 r-xp 00000000 fd:00 12     /usr/lib/libssl.so.3\n";
    write_proc_pid_raw_maps(proc_dir.path(), 88, "indexer", maps);

    let scanner = Scanner::new("/", proc_dir.path());
    let updated: BTreeSet<PathBuf> = [PathBuf::from("/usr/lib/libssl.so.3")].into_iter().collect();
    let restart = scanner.needs_restart_for_paths(&updated).unwrap();
    assert_eq!(restart.len(), 1);
    assert_eq!(restart[0].pid, 88);
    assert_eq!(restart[0].stale_mappings, vec![PathBuf::from("/usr/lib/libssl.so.3")]);
}
