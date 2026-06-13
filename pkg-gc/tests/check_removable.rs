mod common;

use common::{
    build_elf_with_needed, manifest, place_file, regular, write_proc_modules, write_proc_pid,
    write_proc_pid_deleted,
};
use std::collections::BTreeSet;

use pkg_gc::{RemoveBlocker, Scanner};
use pkg_state::{PackageId, State};
use tempfile::tempdir;

fn install(state: &mut State, m: pkg_format::Manifest) {
    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();
}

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
        matches!(err, RemoveBlocker::ScanUnavailable { .. }),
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
        &build_elf_with_needed(Some("libfoo.so.1"), &[]),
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
        &build_elf_with_needed(Some("libfoo.so.1"), &[]),
    );
    place_file(
        rootfs.path(),
        "/usr/bin/userapp",
        &build_elf_with_needed(None, &["libfoo.so.1"]),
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
        &build_elf_with_needed(Some("libfoo.so.1"), &[]),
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
        &build_elf_with_needed(Some("libfoo.so.1"), &[]),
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
        RemoveBlocker::KernelModuleHolds { module } => assert_eq!(module, "myfs"),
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
        RemoveBlocker::KernelModuleHolds { module } => assert_eq!(module, "my_fs"),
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
        &build_elf_with_needed(Some("libweird.so.1"), &[]),
    );
    place_file(
        rootfs.path(),
        "/usr/bin/consumer",
        &build_elf_with_needed(None, &["libweird.so.1"]),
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
        &build_elf_with_needed(Some("libfoo.so.1"), &[]),
    );
    place_file(
        rootfs.path(),
        "/usr/bin/userapp",
        &build_elf_with_needed(None, &["libfoo.so.1"]),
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
        &build_elf_with_needed(Some("libfoo.so.1"), &[]),
    );
    install(
        &mut state,
        manifest("foo", "lib", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]),
    );
    write_proc_pid(proc_dir.path(), 99, "leftover", &["/usr/lib64/libfoo.so.1"]);

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let pair: BTreeSet<PackageId> = [PackageId::new("foo", "lib")].into_iter().collect();
    let blocked = scanner.check_removable_set(&state, &pair);
    match blocked.get(&PackageId::new("foo", "lib")) {
        Some(RemoveBlocker::RunningProcessHolds { .. }) => {}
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
        &build_elf_with_needed(Some("libfoo.so.1"), &[]),
    );
    place_file(
        rootfs.path(),
        "/usr/bin/foo-tool",
        &build_elf_with_needed(None, &["libfoo.so.1"]),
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
