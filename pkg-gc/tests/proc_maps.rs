mod common;

use common::{write_proc_pid, write_proc_pid_deleted, write_proc_pid_raw_maps};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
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

#[test]
fn deleted_suffix_is_stripped_from_mapped_paths() {
    // Regression: the Linux kernel marks a mapping whose backing file
    // has been unlinked or replaced with a " (deleted)" suffix on the
    // /proc/<pid>/maps line. Pre-fix, parse_line kept the suffix in the
    // PathBuf -- every downstream consumer (check_removable's
    // process_blocker, needs_restart) compared mapped_paths to clean
    // manifest paths and got no match for the exact upgrade-pinned-
    // process case the scanners are built to surface. The fix strips
    // the suffix so set membership against manifest paths works.
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("proc");
    write_proc_pid_deleted(
        &proc_dir,
        4321,
        "stale-app",
        &["/usr/lib64/libfoo.so.1", "/usr/bin/stale-app"],
    );

    let entries = pkg_gc::proc_maps::scan(&proc_dir).unwrap();
    assert_eq!(entries.len(), 1);
    let paths = &entries[0].mapped_paths;
    assert!(
        paths.contains(&PathBuf::from("/usr/lib64/libfoo.so.1")),
        "expected clean path, got {paths:?}"
    );
    assert!(
        paths.contains(&PathBuf::from("/usr/bin/stale-app")),
        "expected clean path, got {paths:?}"
    );
    // Belt-and-suspenders: ensure no path retained the suffix.
    for p in paths {
        assert!(
            !p.to_string_lossy().contains("(deleted)"),
            "suffix leaked through into PathBuf: {p:?}"
        );
    }
}

#[test]
fn non_utf8_mapping_does_not_hide_the_process() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("proc");
    let maps = b"7f00-7f01 r--p 00000000 fd:00 11     /home/u/x\xff\n\
7f01-7f02 r-xp 00000000 fd:00 12     /usr/lib/libssl.so.3\n";
    write_proc_pid_raw_maps(&proc_dir, 88, "indexer", maps);

    let entries = pkg_gc::proc_maps::scan(&proc_dir).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].mapped_paths,
        vec![
            PathBuf::from(OsStr::from_bytes(b"/home/u/x\xff")),
            PathBuf::from("/usr/lib/libssl.so.3"),
        ]
    );
}

#[test]
fn whitespace_in_paths_round_trips_exactly() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("proc");
    let paths = ["/opt/a  b/lib.so", "/opt/tab\there.so", "/opt/trailing.so ", "/opt/x\r"];
    let mut maps = String::new();
    for (i, p) in paths.iter().enumerate() {
        maps.push_str(&format!("7f0{i}-7f1{i} r-xp 00000000 fd:00 {i}     {p}\n"));
    }
    maps.push_str("7f20-7f21 r-xp 00000000 fd:00 9     /opt/d  d.so (deleted)\n");
    write_proc_pid_raw_maps(&proc_dir, 9, "x", maps.as_bytes());

    let entries = pkg_gc::proc_maps::scan(&proc_dir).unwrap();
    let mut want: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    want.push(PathBuf::from("/opt/d  d.so"));
    assert_eq!(entries[0].mapped_paths, want);
}

#[test]
fn control_characters_in_comm_are_escaped() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("proc");
    write_proc_pid(&proc_dir, 3, "a\x1b[2K\x07\x7fb", &["/usr/lib/libx.so"]);

    let entries = pkg_gc::proc_maps::scan(&proc_dir).unwrap();
    let cmd = &entries[0].command;
    assert!(cmd.chars().all(|c| !c.is_control()), "{cmd:?}");
    assert_eq!(cmd, "a\\u{1b}[2K\\u{7}\\u{7f}b");
}

#[test]
fn control_characters_in_cmdline_fallback_are_escaped() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("proc");
    let pid_dir = proc_dir.join("4");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(pid_dir.join("maps"), "").unwrap();
    std::fs::write(pid_dir.join("cmdline"), b"x\x1b]0;t\x07\0arg").unwrap();

    let entries = pkg_gc::proc_maps::scan(&proc_dir).unwrap();
    let cmd = &entries[0].command;
    assert!(cmd.chars().all(|c| !c.is_control()), "{cmd:?}");
    assert_eq!(cmd, "x\\u{1b}]0;t\\u{7}");
}
