mod common;

use std::fs;
use std::path::PathBuf;

use common::{
    build_elf_with_needed, manifest, place_file, regular, symlink, write_proc_modules,
};
use pkg_gc::{RemoveBlocker, Scanner};
use pkg_state::{PackageId, State};
use tempfile::tempdir;

fn install(state: &mut State, m: pkg_format::Manifest) {
    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();
}

#[test]
fn remove_blocker_display_for_each_variant() {
    let installed = RemoveBlocker::InstalledBinaryNeeds {
        binary: PathBuf::from("/usr/bin/userapp"),
        soname: "libfoo.so.1".into(),
    };
    assert_eq!(
        format!("{installed}"),
        "/usr/bin/userapp still requires 'libfoo.so.1'"
    );

    let proc = RemoveBlocker::RunningProcessHolds {
        pid: 4242,
        mapped_path: PathBuf::from("/usr/lib/libx.so"),
    };
    assert_eq!(format!("{proc}"), "pid 4242 maps /usr/lib/libx.so");

    let module = RemoveBlocker::KernelModuleHolds {
        module: "ext4".into(),
        path: PathBuf::from("/usr/lib/modules/6.7.0/kernel/fs/ext4/ext4.ko"),
    };
    assert_eq!(format!("{module}"), "kernel module 'ext4' is loaded");
}

#[test]
fn free_check_removable_uses_real_root() {
    // The free function delegates to Scanner::default() which points at "/"
    // and "/proc". For a package the real system has never heard of, every
    // blocker check returns clean and we see Ok(()).
    let pkg_root = tempdir().unwrap();
    let state = State::open(pkg_root.path()).unwrap();
    pkg_gc::check_removable(&state, &PackageId::new("definitely-not-installed", "bin"))
        .unwrap();
}

#[test]
fn free_needs_restart_uses_real_proc() {
    // Empty transaction -> nothing touched -> empty result. Hits the
    // free `needs_restart` entry point that constructs a default Scanner.
    let pkg_root = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();
    let txn = state.begin_transaction().unwrap();
    assert!(pkg_gc::needs_restart(&txn).is_empty());
}

#[test]
fn scanner_default_points_at_real_root() {
    let s = Scanner::default();
    assert_eq!(s.rootfs, PathBuf::from("/"));
    assert_eq!(s.proc_dir, PathBuf::from("/proc"));
}

#[test]
fn proc_maps_scan_on_a_file_returns_error() {
    // proc_dir is a regular file; read_dir returns a non-NotFound error
    // (NotADirectory on Linux). The scanner propagates it.
    let dir = tempdir().unwrap();
    let path = dir.path().join("not-a-dir");
    fs::write(&path, b"\0").unwrap();
    let err = pkg_gc::proc_maps::scan(&path).unwrap_err();
    assert_ne!(err.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn proc_maps_skips_anon_inode_and_pathless_lines() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("proc");
    let pid_dir = proc_dir.join("123");
    fs::create_dir_all(&pid_dir).unwrap();
    fs::write(pid_dir.join("comm"), "x\n").unwrap();
    // Lines covering: real path, anon_inode, pathless (only addr/perms/etc),
    // and a heap label (already exercised elsewhere but kept here for clarity).
    let maps = "\
7f0000000000-7f0000001000 r-xp 00000000 fd:00 1   /usr/lib/libreal.so\n\
7f0000001000-7f0000002000 r--p 00000000 00:00 0   anon_inode:[eventfd]\n\
7f0000002000-7f0000003000 rw-p 00000000 00:00 0\n\
7ffe00000000-7ffe00021000 rw-p 00000000 00:00 0   [heap]\n";
    fs::write(pid_dir.join("maps"), maps).unwrap();

    let entries = pkg_gc::proc_maps::scan(&proc_dir).unwrap();
    assert_eq!(entries.len(), 1);
    let paths: Vec<&str> = entries[0]
        .mapped_paths
        .iter()
        .map(|p| p.to_str().unwrap())
        .collect();
    assert_eq!(paths, vec!["/usr/lib/libreal.so"]);
}

#[test]
fn proc_maps_falls_back_to_cmdline_when_comm_missing() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("proc");
    let pid_dir = proc_dir.join("77");
    fs::create_dir_all(&pid_dir).unwrap();
    // No /proc/77/comm; cmdline is the fallback (NUL-terminated args).
    fs::write(pid_dir.join("cmdline"), b"/sbin/init\0--switched-root\0").unwrap();
    fs::write(
        pid_dir.join("maps"),
        "7f0000000000-7f0000001000 r-xp 00000000 fd:00 1   /sbin/init\n",
    )
    .unwrap();
    let entries = pkg_gc::proc_maps::scan(&proc_dir).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].command, "/sbin/init");
}

#[test]
fn module_filter_skips_non_module_files_in_same_manifest() {
    // A package with both a regular non-.ko file and a .ko module exercises
    // the filter_map's non-matching arm; only the .ko entry feeds into the
    // module-loaded check.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(rootfs.path(), "/usr/share/doc/myfs/README", b"hello\n");
    place_file(rootfs.path(), "/usr/lib/modules/6.7.0/extra/myfs.ko", b"\0");
    install(
        &mut state,
        manifest(
            "myfs",
            "module",
            "1.0",
            vec![
                regular("/usr/share/doc/myfs/README"),
                regular("/usr/lib/modules/6.7.0/extra/myfs.ko"),
            ],
        ),
    );
    write_proc_modules(proc_dir.path(), &["myfs"]);

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    let err = scanner
        .check_removable(&state, &PackageId::new("myfs", "module"))
        .unwrap_err();
    assert!(matches!(err, RemoveBlocker::KernelModuleHolds { .. }));
}

#[test]
fn process_blocker_skips_when_manifest_has_no_regular_files() {
    // Symlink-only manifest -> process_blocker's candidate_paths is empty
    // and the function early-returns without scanning /proc.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    install(
        &mut state,
        manifest(
            "linkonly",
            "bin",
            "1.0",
            vec![symlink("/usr/bin/foo", "/usr/bin/bar")],
        ),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    scanner
        .check_removable(&state, &PackageId::new("linkonly", "bin"))
        .unwrap();
}

#[test]
fn binary_blocker_skips_non_elf_files_in_other_packages() {
    // The candidate provides a library; another package contains a regular
    // file at a normal binary path that is not actually an ELF (e.g. a
    // generated shell wrapper). binary_blocker should silently skip it
    // rather than failing the scan -- exercises the read_deps -> None path.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(
        rootfs.path(),
        "/usr/lib64/libfoo.so.1",
        &build_elf_with_needed(Some("libfoo.so.1"), &[]),
    );
    place_file(rootfs.path(), "/usr/bin/wrapper", b"#!/bin/sh\nexec /usr/bin/foo\n");
    install(
        &mut state,
        manifest("foo", "lib", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]),
    );
    install(
        &mut state,
        manifest("user", "bin", "1.0", vec![regular("/usr/bin/wrapper")]),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    scanner
        .check_removable(&state, &PackageId::new("foo", "lib"))
        .unwrap();
}

#[test]
fn sonames_provided_skips_library_paths_that_lack_soname() {
    // /usr/lib/libnodynamic.so looks like a library by name but is not an
    // ELF -- read_deps returns Ok(None) and the let-else falls through.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(rootfs.path(), "/usr/lib/libnodynamic.so", b"not an elf\n");
    install(
        &mut state,
        manifest(
            "noelflib",
            "bin",
            "1.0",
            vec![regular("/usr/lib/libnodynamic.so")],
        ),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    scanner
        .check_removable(&state, &PackageId::new("noelflib", "bin"))
        .unwrap();
}

#[test]
fn proc_modules_propagates_non_notfound_errors() {
    // Pass a regular file as proc_dir; <file>/modules is not traversable,
    // surfacing a non-NotFound IO error rather than the empty-list shortcut.
    let dir = tempdir().unwrap();
    let path = dir.path().join("notadir");
    fs::write(&path, b"\0").unwrap();
    let err = pkg_gc::proc_modules::loaded(&path).unwrap_err();
    assert_ne!(err.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn library_path_classifier_ignores_non_so_files() {
    // A regular file whose path coincidentally mentions ".so" but is not a
    // shared library (e.g. ".soup") must not be parsed as one. Build an ELF
    // (so we can prove read_deps would find a soname if asked) and put it
    // at a non-.so path; check_removable must succeed because no soname is
    // ever attributed to the candidate.
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();

    place_file(
        rootfs.path(),
        "/usr/share/data.soup",
        &build_elf_with_needed(Some("libfoo.so.1"), &[]),
    );
    install(
        &mut state,
        manifest(
            "soupy",
            "bin",
            "1.0",
            vec![regular("/usr/share/data.soup")],
        ),
    );

    let scanner = Scanner::new(rootfs.path(), proc_dir.path());
    scanner
        .check_removable(&state, &PackageId::new("soupy", "bin"))
        .unwrap();
}
