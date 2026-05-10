mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;

use common::write_proc_pid;
use pkg_gc::Scanner;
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
    let restart = scanner.needs_restart_for_paths(&updated);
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
    assert!(scanner.needs_restart_for_paths(&updated).is_empty());
}

#[test]
fn empty_updated_set_yields_empty_result() {
    let proc_dir = tempdir().unwrap();
    write_proc_pid(proc_dir.path(), 1, "init", &["/sbin/init"]);
    let scanner = Scanner::new("/", proc_dir.path());
    let updated: BTreeSet<PathBuf> = BTreeSet::new();
    assert!(scanner.needs_restart_for_paths(&updated).is_empty());
}
