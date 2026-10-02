mod common;

use common::{
    directory, install, manifest, place_file, regular, write_proc_modules, write_proc_pid,
    write_proc_pid_deleted, write_proc_pid_raw_maps,
};
use elf_read::fixtures::build_elf64;
use std::collections::BTreeSet;

use pkg_gc::{RemoveBlocker, Scanner};
use pkg_state::{PackageId, State};
use tempfile::tempdir;

#[test]
fn fails_closed_when_proc_maps_scan_errors() {
    // A non-NotFound /proc failure (here: proc_dir is a regular file, so
    // read_dir returns NotADirectory) must block the removal rather than
    // be swallowed into "no running process holds this".
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_file = tempdir().unwrap();
    let proc_path = proc_file.path().join("not-a-dir");
    std::fs::write(&proc_path, b"x").unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(rootfs.path(), "/usr/bin/foo", b"\x7fELF placeholder");
    install(
        &mut state,
        manifest("foo", "bin", "1.0", vec![regular("/usr/bin/foo")]),
    );

    let scanner = Scanner::new(rootfs.path(), &proc_path);
    let err = scanner
        .check_removable(&state, &PackageId::new("foo", "bin"))
        .unwrap_err();
    assert!(
        matches!(err, RemoveBlocker::ScanUnavailable { .. }),
        "expected ScanUnavailable, got {err:?}"
    );
}

#[test]
fn fails_closed_when_proc_modules_read_errors() {
    // proc_dir/modules is a directory, so reading it errors with a
    // non-NotFound kind; a package shipping a .ko must then fail closed.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    std::fs::create_dir(proc_dir.path().join("modules")).unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(rootfs.path(), "/usr/lib/modules/myfs.ko", b"elf");
    install(
        &mut state,
        manifest("myfs", "mod", "1.0", vec![regular("/usr/lib/modules/myfs.ko")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("myfs", "mod"))
        .unwrap_err();
    assert!(
        matches!(&err, RemoveBlocker::ScanUnavailable { what } if what.contains("modules")),
        "expected ScanUnavailable, got {err:?}"
    );
}

#[test]
fn removable_when_no_other_package_uses_lib() {
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(
        rootfs.path(),
        "/usr/lib64/libfoo.so.1",
        &build_elf64(Some("libfoo.so.1"), &[]),
    );
    install(
        &mut state,
        manifest("foo", "lib", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    scanner
        .check_removable(&state, &PackageId::new("foo", "lib"))
        .unwrap();
}

#[test]
fn refuses_when_other_binary_dt_needs_our_soname() {
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(
        rootfs.path(),
        "/usr/lib64/libfoo.so.1",
        &build_elf64(Some("libfoo.so.1"), &[]),
    );
    place_file(
        rootfs.path(),
        "/usr/bin/userapp",
        &build_elf64(None, &["libfoo.so.1"]),
    );
    install(
        &mut state,
        manifest("foo", "lib", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]),
    );
    install(
        &mut state,
        manifest("user", "bin", "1.0", vec![regular("/usr/bin/userapp")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("foo", "lib"))
        .unwrap_err();
    match err {
        RemoveBlocker::InstalledBinaryNeeds { binary, soname } => {
            assert_eq!(binary.to_str().unwrap(), "/usr/bin/userapp");
            assert_eq!(soname, "libfoo.so.1");
        }
        other => panic!("expected InstalledBinaryNeeds, got {other:?}"),
    }
}

#[test]
fn refuses_when_running_process_maps_a_file() {
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(
        rootfs.path(),
        "/usr/lib64/libfoo.so.1",
        &build_elf64(Some("libfoo.so.1"), &[]),
    );
    install(
        &mut state,
        manifest("foo", "lib", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]),
    );
    write_proc_pid(proc_dir.path(), 4242, "longrunning", &["/usr/lib64/libfoo.so.1"]);

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("foo", "lib"))
        .unwrap_err();
    match err {
        RemoveBlocker::RunningProcessHolds { pid, mapped_path } => {
            assert_eq!(pid, 4242);
            assert_eq!(mapped_path.to_str().unwrap(), "/usr/lib64/libfoo.so.1");
        }
        other => panic!("expected RunningProcessHolds, got {other:?}"),
    }
}

#[test]
fn refuses_when_running_process_holds_a_deleted_inode() {
    // Regression: the upgrade case. When a package upgrade replaces a
    // library file, processes that still have the old inode mapped
    // show the path with a " (deleted)" suffix in /proc/<pid>/maps.
    // Pre-fix, proc_maps kept the suffix in the PathBuf, so set
    // membership against the clean manifest path silently missed --
    // and check_removable returned Ok despite a process holding the
    // file. That left the upgrade-pinned-process case (the canonical
    // thing the scanner is built to surface) entirely invisible.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(
        rootfs.path(),
        "/usr/lib64/libfoo.so.1",
        &build_elf64(Some("libfoo.so.1"), &[]),
    );
    install(
        &mut state,
        manifest("foo", "lib", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]),
    );
    write_proc_pid_deleted(
        proc_dir.path(),
        7777,
        "stale-app",
        &["/usr/lib64/libfoo.so.1"],
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("foo", "lib"))
        .unwrap_err();
    match err {
        RemoveBlocker::RunningProcessHolds { pid, mapped_path } => {
            assert_eq!(pid, 7777);
            // The clean path: the deleted suffix must NOT survive
            // into the blocker payload either.
            assert_eq!(mapped_path.to_str().unwrap(), "/usr/lib64/libfoo.so.1");
        }
        other => panic!("expected RunningProcessHolds for deleted mapping, got {other:?}"),
    }
}

#[test]
fn refuses_when_kernel_module_loaded() {
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(rootfs.path(), "/usr/lib/modules/6.7.0/extra/myfs.ko", b"\0");
    install(
        &mut state,
        manifest(
            "myfs",
            "module",
            "1.0",
            vec![regular("/usr/lib/modules/6.7.0/extra/myfs.ko")],
        ),
    );
    write_proc_modules(proc_dir.path(), &["myfs", "ext4"]);

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("myfs", "module"))
        .unwrap_err();
    match err {
        RemoveBlocker::KernelModuleHolds { module, path } => {
            assert_eq!(module, "myfs");
            // The path is what tells an upgrade (same path, file replaced)
            // from a removal (path gone), so it has to be the .ko that
            // matched, not just any file in the package.
            assert_eq!(
                path,
                std::path::PathBuf::from("/usr/lib/modules/6.7.0/extra/myfs.ko")
            );
        }
        other => panic!("expected KernelModuleHolds, got {other:?}"),
    }
}

#[test]
fn refuses_when_compressed_kernel_module_loaded() {
    // The shipped file is .ko.zst; /proc/modules lists the bare module name
    // (no extension, with dashes mapped to underscores). The basename
    // computation must strip both the compression suffix and the .ko.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(
        rootfs.path(),
        "/usr/lib/modules/6.7.0/extra/my-fs.ko.zst",
        b"\0",
    );
    install(
        &mut state,
        manifest(
            "myfs",
            "module",
            "1.0",
            vec![regular("/usr/lib/modules/6.7.0/extra/my-fs.ko.zst")],
        ),
    );
    write_proc_modules(proc_dir.path(), &["my_fs", "ext4"]);

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("myfs", "module"))
        .unwrap_err();
    match err {
        RemoveBlocker::KernelModuleHolds { module, path } => {
            assert_eq!(module, "my_fs");
            assert_eq!(
                path,
                std::path::PathBuf::from("/usr/lib/modules/6.7.0/extra/my-fs.ko.zst")
            );
        }
        other => panic!("expected KernelModuleHolds, got {other:?}"),
    }
}

#[test]
fn non_ko_file_matching_a_loaded_module_name_does_not_block() {
    // module_blocker only treats .ko / .ko.* files as kernel modules. A
    // regular non-module file whose basename coincides with a loaded module
    // name must not be mistaken for one -- replacing the .ko guard with
    // `true` would block this removal.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(rootfs.path(), "/usr/bin/ext4", b"not a kernel module");
    install(
        &mut state,
        manifest("tools", "bin", "1.0", vec![regular("/usr/bin/ext4")]),
    );
    write_proc_modules(proc_dir.path(), &["ext4"]);

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    scanner
        .check_removable(&state, &PackageId::new("tools", "bin"))
        .unwrap();
}

#[test]
fn non_library_file_with_a_soname_does_not_provide_it() {
    // sonames_provided only inspects library-path files (.so / .so.*). A
    // non-library ELF that happens to carry a DT_SONAME must not be treated
    // as providing that soname -- replacing is_library_path with `true`
    // would collect it and falsely block on a consumer that needs it.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(
        rootfs.path(),
        "/usr/bin/oddly-soname",
        &build_elf64(Some("libweird.so.1"), &[]),
    );
    place_file(
        rootfs.path(),
        "/usr/bin/consumer",
        &build_elf64(None, &["libweird.so.1"]),
    );
    install(
        &mut state,
        manifest("odd", "bin", "1.0", vec![regular("/usr/bin/oddly-soname")]),
    );
    install(
        &mut state,
        manifest("user", "bin", "1.0", vec![regular("/usr/bin/consumer")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    scanner
        .check_removable(&state, &PackageId::new("odd", "bin"))
        .unwrap();
}

#[test]
fn module_not_loaded_does_not_block() {
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(rootfs.path(), "/usr/lib/modules/6.7.0/extra/unloaded.ko", b"\0");
    install(
        &mut state,
        manifest(
            "unloaded",
            "module",
            "1.0",
            vec![regular("/usr/lib/modules/6.7.0/extra/unloaded.ko")],
        ),
    );
    write_proc_modules(proc_dir.path(), &["ext4"]);

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    scanner
        .check_removable(&state, &PackageId::new("unloaded", "module"))
        .unwrap();
}

#[test]
fn unknown_package_is_trivially_removable() {
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let state = State::open(pkg_root.path()).unwrap();

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    scanner
        .check_removable(&state, &PackageId::new("ghost", "bin"))
        .unwrap();
}

#[test]
fn cascade_set_unblocks_when_dependent_is_also_removed() {
    // foo:libs provides libfoo.so.1; user:main DT_NEEDs it. Removing foo:libs
    // alone is blocked. Removing both together is fine.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(
        rootfs.path(),
        "/usr/lib64/libfoo.so.1",
        &build_elf64(Some("libfoo.so.1"), &[]),
    );
    place_file(
        rootfs.path(),
        "/usr/bin/userapp",
        &build_elf64(None, &["libfoo.so.1"]),
    );
    install(
        &mut state,
        manifest("foo", "lib", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]),
    );
    install(
        &mut state,
        manifest("user", "bin", "1.0", vec![regular("/usr/bin/userapp")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let solo: BTreeSet<PackageId> =
        [PackageId::new("foo", "lib")].into_iter().collect();
    let blocked = scanner.check_removable_set(&state, &solo);
    assert!(blocked.contains_key(&PackageId::new("foo", "lib")));

    let pair: BTreeSet<PackageId> = [
        PackageId::new("foo", "lib"),
        PackageId::new("user", "bin"),
    ]
    .into_iter()
    .collect();
    let blocked = scanner.check_removable_set(&state, &pair);
    assert!(
        blocked.is_empty(),
        "cascade should clear binary blocker, got {blocked:?}"
    );
}

#[test]
fn cascade_does_not_unblock_running_process() {
    // Even if every other installed package is removed, a live mapping is
    // still a hard blocker -- you cannot wish a running process away by
    // adding it to the removal set.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(
        rootfs.path(),
        "/usr/lib64/libfoo.so.1",
        &build_elf64(Some("libfoo.so.1"), &[]),
    );
    install(
        &mut state,
        manifest("foo", "lib", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]),
    );
    write_proc_pid(proc_dir.path(), 99, "leftover", &["/usr/lib64/libfoo.so.1"]);

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let pair: BTreeSet<PackageId> = [PackageId::new("foo", "lib")].into_iter().collect();
    let blocked = scanner.check_removable_set(&state, &pair);
    match blocked.get(&PackageId::new("foo", "lib")).map(Vec::as_slice) {
        Some([RemoveBlocker::RunningProcessHolds { .. }]) => {}
        other => panic!("expected RunningProcessHolds, got {other:?}"),
    }
}

#[test]
fn does_not_block_on_self_dt_needed() {
    // an internal binary in the candidate package requires the candidate's
    // own library; that does not count as "another package needs us".
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(
        rootfs.path(),
        "/usr/lib64/libfoo.so.1",
        &build_elf64(Some("libfoo.so.1"), &[]),
    );
    place_file(
        rootfs.path(),
        "/usr/bin/foo-tool",
        &build_elf64(None, &["libfoo.so.1"]),
    );
    install(
        &mut state,
        manifest(
            "foo",
            "bin",
            "1.0",
            vec![
                regular("/usr/lib64/libfoo.so.1"),
                regular("/usr/bin/foo-tool"),
            ],
        ),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    scanner
        .check_removable(&state, &PackageId::new("foo", "bin"))
        .unwrap();
}

#[test]
fn fails_closed_when_a_retained_binary_is_malformed_elf() {
    // libfoo is removable only if nothing retained DT_NEEDs libfoo.so.1.
    // bar's binary carries ELF magic but does not parse, so its DT_NEEDED
    // list is unknown -- that must block, not read as "bar needs nothing".
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    write_proc_modules(proc_dir.path(), &[]);
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(
        rootfs.path(),
        "/usr/lib/libfoo.so.1",
        &build_elf64(Some("libfoo.so.1"), &[]),
    );
    install(
        &mut state,
        manifest("foo", "lib", "1.0", vec![regular("/usr/lib/libfoo.so.1")]),
    );

    place_file(rootfs.path(), "/usr/bin/bar", b"\x7fELF\x09truncated");
    install(
        &mut state,
        manifest("bar", "bin", "1.0", vec![regular("/usr/bin/bar")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("foo", "lib"))
        .unwrap_err();
    assert!(
        matches!(&err, RemoveBlocker::ScanUnavailable { what } if what.contains("/usr/bin/bar")),
        "expected ScanUnavailable, got {err:?}"
    );
}

#[test]
fn fails_closed_when_a_retained_binary_is_unreadable() {
    // Same shape as above, but the failure is EACCES rather than a parse
    // error -- both are "we do not know what this binary needs".
    use std::os::unix::fs::PermissionsExt;
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    write_proc_modules(proc_dir.path(), &[]);
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(
        rootfs.path(),
        "/usr/lib/libfoo.so.1",
        &build_elf64(Some("libfoo.so.1"), &[]),
    );
    install(
        &mut state,
        manifest("foo", "lib", "1.0", vec![regular("/usr/lib/libfoo.so.1")]),
    );

    place_file(
        rootfs.path(),
        "/usr/bin/bar",
        &build_elf64(None, &["libfoo.so.1"]),
    );
    let bar = rootfs.path().join("usr/bin/bar");
    std::fs::set_permissions(&bar, std::fs::Permissions::from_mode(0o000)).unwrap();
    install(
        &mut state,
        manifest("bar", "bin", "1.0", vec![regular("/usr/bin/bar")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let result = scanner.check_removable(&state, &PackageId::new("foo", "lib"));
    let _ = std::fs::set_permissions(&bar, std::fs::Permissions::from_mode(0o644));
    let err = result.unwrap_err();
    assert!(
        matches!(err, RemoveBlocker::ScanUnavailable { .. }),
        "expected ScanUnavailable, got {err:?}"
    );
}

#[test]
fn fails_closed_when_the_candidates_own_library_is_malformed() {
    // If the candidate's .so does not parse, its soname is unknown, so
    // binary_blocker has nothing to match retained DT_NEEDEDs against --
    // the fail-open shape on the producing side.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    write_proc_modules(proc_dir.path(), &[]);
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(rootfs.path(), "/usr/lib/libfoo.so.1", b"\x7fELF\x09truncated");
    install(
        &mut state,
        manifest("foo", "lib", "1.0", vec![regular("/usr/lib/libfoo.so.1")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("foo", "lib"))
        .unwrap_err();
    assert!(
        matches!(err, RemoveBlocker::ScanUnavailable { .. }),
        "expected ScanUnavailable, got {err:?}"
    );
}

#[test]
fn an_unreadable_retained_binary_does_not_block_a_candidate_with_no_sonames() {
    // Fail-closed, not fail-paranoid: a candidate that ships no shared
    // library cannot be DT_NEEDed by anything, so an incomplete DT_NEEDED
    // index over other packages cannot change its answer.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    write_proc_modules(proc_dir.path(), &[]);
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(rootfs.path(), "/usr/share/foo/data.txt", b"just data");
    install(
        &mut state,
        manifest("foo", "data", "1.0", vec![regular("/usr/share/foo/data.txt")]),
    );

    place_file(rootfs.path(), "/usr/bin/bar", b"\x7fELF\x09truncated");
    install(
        &mut state,
        manifest("bar", "bin", "1.0", vec![regular("/usr/bin/bar")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    scanner
        .check_removable(&state, &PackageId::new("foo", "data"))
        .expect("no sonames provided -- nothing can need it");
}

#[test]
fn a_concrete_binary_blocker_wins_over_an_incomplete_scan() {
    // The fail-closed marker is the fallback, not a short circuit: when a
    // readable binary really does DT_NEED the candidate, say so by name.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    write_proc_modules(proc_dir.path(), &[]);
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(
        rootfs.path(),
        "/usr/lib/libfoo.so.1",
        &build_elf64(Some("libfoo.so.1"), &[]),
    );
    install(
        &mut state,
        manifest("foo", "lib", "1.0", vec![regular("/usr/lib/libfoo.so.1")]),
    );

    place_file(rootfs.path(), "/usr/bin/aaa-broken", b"\x7fELF\x09truncated");
    install(
        &mut state,
        manifest("aaa", "bin", "1.0", vec![regular("/usr/bin/aaa-broken")]),
    );

    place_file(
        rootfs.path(),
        "/usr/bin/zzz-user",
        &build_elf64(None, &["libfoo.so.1"]),
    );
    install(
        &mut state,
        manifest("zzz", "bin", "1.0", vec![regular("/usr/bin/zzz-user")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("foo", "lib"))
        .unwrap_err();
    match err {
        RemoveBlocker::InstalledBinaryNeeds { binary, soname } => {
            assert_eq!(binary, std::path::PathBuf::from("/usr/bin/zzz-user"));
            assert_eq!(soname, "libfoo.so.1");
        }
        other => panic!("expected InstalledBinaryNeeds, got {other:?}"),
    }
}

#[test]
fn a_candidate_with_no_regular_files_never_walks_proc() {
    // /proc is only walked once a candidate has paths worth matching, so a
    // candidate shipping nothing mappable must not turn a broken /proc into
    // ScanUnavailable. proc_dir is a regular file here: any walk errors.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_file = tempdir().unwrap();
    let proc_path = proc_file.path().join("not-a-dir");
    std::fs::write(&proc_path, b"x").unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    install(
        &mut state,
        manifest("foo", "data", "1.0", vec![directory("/usr/share/foo")]),
    );

    let scanner = Scanner::new(rootfs.path(), &proc_path);
    assert!(
        scanner
            .check_removable(&state, &PackageId::new("foo", "data"))
            .is_ok()
    );
}

#[test]
fn a_candidate_with_no_kernel_module_never_reads_proc_modules() {
    // /proc/modules is only read for a candidate that actually ships a .ko,
    // so an unreadable one must not fail an ordinary package closed. Here
    // proc_dir/modules is a directory: any read of it errors.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    std::fs::create_dir(proc_dir.path().join("modules")).unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(rootfs.path(), "/usr/bin/foo", b"not elf");
    install(
        &mut state,
        manifest("foo", "bin", "1.0", vec![regular("/usr/bin/foo")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    assert!(
        scanner
            .check_removable(&state, &PackageId::new("foo", "bin"))
            .is_ok()
    );
}

#[test]
fn a_non_utf8_mapping_does_not_hide_a_holder() {
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();
    install(
        &mut state,
        manifest("ssl", "lib", "3.0", vec![regular("/usr/lib/libssl.so.3")]),
    );
    let maps = b"7f00-7f01 r--p 00000000 fd:00 11     /home/u/x\xff\n\
7f01-7f02 r-xp 00000000 fd:00 12     /usr/lib/libssl.so.3\n";
    write_proc_pid_raw_maps(proc_dir.path(), 88, "indexer", maps);

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("ssl", "lib"))
        .unwrap_err();
    assert_eq!(
        err,
        RemoveBlocker::RunningProcessHolds {
            pid: 88,
            mapped_path: "/usr/lib/libssl.so.3".into()
        }
    );
}

#[test]
fn fails_closed_when_a_retained_regular_file_is_a_directory_on_disk() {
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    write_proc_modules(proc_dir.path(), &[]);
    let mut state = State::open(pkg_root.path()).unwrap();
    place_file(
        rootfs.path(),
        "/usr/lib/libfoo.so.1",
        &build_elf64(Some("libfoo.so.1"), &[]),
    );
    install(
        &mut state,
        manifest("foo", "lib", "1.0", vec![regular("/usr/lib/libfoo.so.1")]),
    );
    std::fs::create_dir_all(rootfs.path().join("usr/bin/bar")).unwrap();
    install(&mut state, manifest("bar", "bin", "1.0", vec![regular("/usr/bin/bar")]));

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("foo", "lib"))
        .unwrap_err();
    assert!(
        matches!(&err, RemoveBlocker::ScanUnavailable { what } if what.contains("/usr/bin/bar")),
        "expected ScanUnavailable naming the directory, got {err:?}"
    );
}

/// A loaded module (which an upgrade may forgive) must not hide the soname
/// a retained binary still needs: every reason is reported.
#[test]
fn a_module_reason_does_not_hide_a_soname_reason() {
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(rootfs.path(), "/usr/lib/modules/6.7.0/extra/drv.ko", b"\0");
    place_file(rootfs.path(), "/usr/lib/libdrv.so.1", &build_elf64(Some("libdrv.so.1"), &[]));
    install(
        &mut state,
        manifest(
            "drv",
            "lib",
            "1.0",
            vec![regular("/usr/lib/modules/6.7.0/extra/drv.ko"), regular("/usr/lib/libdrv.so.1")],
        ),
    );
    place_file(rootfs.path(), "/usr/bin/tool", &build_elf64(None, &["libdrv.so.1"]));
    install(&mut state, manifest("tool", "bin", "1.0", vec![regular("/usr/bin/tool")]));
    write_proc_modules(proc_dir.path(), &["drv"]);

    let set: BTreeSet<PackageId> = [PackageId::new("drv", "lib")].into_iter().collect();
    let reasons = Scanner::new(rootfs.path(), proc_dir.path())
        .check_removable_set(&state, &set)
        .remove(&PackageId::new("drv", "lib"))
        .expect("blocked");
    assert!(reasons.iter().any(|r| matches!(r, RemoveBlocker::KernelModuleHolds { .. })), "{reasons:?}");
    assert!(
        reasons.iter().any(|r| matches!(r, RemoveBlocker::InstalledBinaryNeeds { soname, .. } if soname == "libdrv.so.1")),
        "{reasons:?}"
    );
}

/// A concrete reason must not hide a failed /proc walk: an unverifiable
/// live state still fails closed if the concrete reason is forgiven.
#[test]
fn a_concrete_reason_does_not_hide_a_failed_proc_walk() {
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let not_proc = tempdir().unwrap();
    let proc_file = not_proc.path().join("proc");
    std::fs::write(&proc_file, b"not a directory").unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(rootfs.path(), "/usr/lib/libx.so.1", &build_elf64(Some("libx.so.1"), &[]));
    install(&mut state, manifest("x", "lib", "1.0", vec![regular("/usr/lib/libx.so.1")]));
    place_file(rootfs.path(), "/usr/bin/user", &build_elf64(None, &["libx.so.1"]));
    install(&mut state, manifest("user", "bin", "1.0", vec![regular("/usr/bin/user")]));

    let set: BTreeSet<PackageId> = [PackageId::new("x", "lib")].into_iter().collect();
    let reasons = Scanner::new(rootfs.path(), &proc_file)
        .check_removable_set(&state, &set)
        .remove(&PackageId::new("x", "lib"))
        .expect("blocked");
    assert!(matches!(reasons.first(), Some(RemoveBlocker::InstalledBinaryNeeds { .. })), "{reasons:?}");
    assert!(reasons.iter().any(|r| matches!(r, RemoveBlocker::ScanUnavailable { .. })), "{reasons:?}");
}
