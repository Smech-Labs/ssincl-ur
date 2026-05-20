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
        manifest("foo", "libs", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    scanner
        .check_removable(&state, &PackageId::new("foo", "libs"))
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
        manifest("foo", "libs", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]),
    );
    install(
        &mut state,
        manifest("user", "main", "1.0", vec![regular("/usr/bin/userapp")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("foo", "libs"))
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
        manifest("foo", "libs", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]),
    );
    write_proc_pid(proc_dir.path(), 4242, "longrunning", &["/usr/lib64/libfoo.so.1"]);

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("foo", "libs"))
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
        manifest("foo", "libs", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]),
    );
    write_proc_pid_deleted(
        proc_dir.path(),
        7777,
        "stale-app",
        &["/usr/lib64/libfoo.so.1"],
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("foo", "libs"))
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
        .check_removable(&state, &PackageId::new("ghost", "main"))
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
        manifest("foo", "libs", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]),
    );
    install(
        &mut state,
        manifest("user", "main", "1.0", vec![regular("/usr/bin/userapp")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let solo: BTreeSet<PackageId> =
        [PackageId::new("foo", "libs")].into_iter().collect();
    let blocked = scanner.check_removable_set(&state, &solo);
    assert!(blocked.contains_key(&PackageId::new("foo", "libs")));

    let pair: BTreeSet<PackageId> = [
        PackageId::new("foo", "libs"),
        PackageId::new("user", "main"),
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
        manifest("foo", "libs", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]),
    );
    write_proc_pid(proc_dir.path(), 99, "leftover", &["/usr/lib64/libfoo.so.1"]);

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let pair: BTreeSet<PackageId> = [PackageId::new("foo", "libs")].into_iter().collect();
    let blocked = scanner.check_removable_set(&state, &pair);
    match blocked.get(&PackageId::new("foo", "libs")) {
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
            "main",
            "1.0",
            vec![
                regular("/usr/lib64/libfoo.so.1"),
                regular("/usr/bin/foo-tool"),
            ],
        ),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    scanner
        .check_removable(&state, &PackageId::new("foo", "main"))
        .unwrap();
}
