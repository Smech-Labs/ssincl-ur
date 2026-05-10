mod common;

use common::write_proc_pid;
use tempfile::tempdir;

#[test]
fn extracts_mapped_paths() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("proc");
    write_proc_pid(
        &proc_dir,
        1234,
        "myapp",
        &["/usr/lib64/libfoo.so.1", "/usr/bin/myapp"],
    );

    let entries = pkg_gc::proc_maps::scan(&proc_dir).unwrap();
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e.pid, 1234);
    assert_eq!(e.command, "myapp");
    assert!(e.mapped_paths.iter().any(|p| p.to_str() == Some("/usr/lib64/libfoo.so.1")));
    assert!(e.mapped_paths.iter().any(|p| p.to_str() == Some("/usr/bin/myapp")));
}

#[test]
fn skips_anonymous_mappings() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("proc");
    write_proc_pid(&proc_dir, 5, "x", &["/usr/lib/libx.so"]);

    let entries = pkg_gc::proc_maps::scan(&proc_dir).unwrap();
    let paths = &entries[0].mapped_paths;
    // [stack] line was added by helper; should be filtered out
    assert!(paths.iter().all(|p| !p.to_str().unwrap().starts_with('[')));
}

#[test]
fn ignores_non_numeric_proc_entries() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("proc");
    std::fs::create_dir_all(proc_dir.join("self")).unwrap();
    std::fs::write(proc_dir.join("self/maps"), "not parsed").unwrap();
    write_proc_pid(&proc_dir, 7, "x", &["/usr/lib/libx.so"]);

    let entries = pkg_gc::proc_maps::scan(&proc_dir).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].pid, 7);
}

#[test]
fn entries_sorted_by_pid() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("proc");
    for &pid in &[42, 7, 999, 1] {
        write_proc_pid(&proc_dir, pid, "x", &["/usr/lib/libx.so"]);
    }
    let entries = pkg_gc::proc_maps::scan(&proc_dir).unwrap();
    let pids: Vec<i32> = entries.iter().map(|e| e.pid).collect();
    assert_eq!(pids, vec![1, 7, 42, 999]);
}

#[test]
fn missing_proc_dir_returns_empty() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("does-not-exist");
    let entries = pkg_gc::proc_maps::scan(&proc_dir).unwrap();
    assert!(entries.is_empty());
}

#[test]
fn pid_dir_without_maps_is_skipped() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("proc");
    let pid_dir = proc_dir.join("100");
    std::fs::create_dir_all(&pid_dir).unwrap();
    // simulates a pid that exited between read_dir and read_to_string
    let entries = pkg_gc::proc_maps::scan(&proc_dir).unwrap();
    assert!(entries.is_empty());
}
