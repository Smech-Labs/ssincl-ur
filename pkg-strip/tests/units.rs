use std::fs;

use pkg_strip::{
    build_id_link_path, debug_file_path, eu_strip_argv, is_elf, read_build_id, scan,
};

#[test]
fn is_elf_detects_magic() {
    assert!(is_elf(b"\x7fELF\x02\x01\x01\x00"));
    assert!(!is_elf(b"#!/bin/sh\n"));
    assert!(!is_elf(b"\x7fEL"));
}

#[test]
fn read_build_id_non_elf_is_none() {
    assert_eq!(read_build_id(b"plain text").unwrap(), None);
}

#[test]
fn read_build_id_malformed_elf_errors() {
    // ELF magic + ELFCLASS64, then nothing parseable.
    let mut data = b"\x7fELF\x02".to_vec();
    data.extend(std::iter::repeat_n(0u8, 8));
    assert!(read_build_id(&data).is_err());
}

#[test]
fn read_build_id_bad_class_errors() {
    assert!(read_build_id(b"\x7fELF\x09junk").is_err());
}

#[test]
fn debug_file_path_mirrors_under_usr_lib_debug() {
    assert_eq!(
        debug_file_path("/usr/lib64/libfoo.so.1"),
        "/usr/lib/debug/usr/lib64/libfoo.so.1.debug"
    );
}

#[test]
fn build_id_link_path_splits_first_byte() {
    assert_eq!(
        build_id_link_path("abcdef0123").as_deref(),
        Some("/usr/lib/debug/.build-id/ab/cdef0123.debug")
    );
}

#[test]
fn build_id_link_path_rejects_short_and_nonhex() {
    assert_eq!(build_id_link_path("ab"), None);
    assert_eq!(build_id_link_path("zzggxx"), None);
}

#[test]
fn eu_strip_argv_shape() {
    assert_eq!(
        eu_strip_argv("/usr/bin/foo", "/usr/lib/debug/usr/bin/foo.debug"),
        vec![
            "eu-strip",
            "--remove-comment",
            "-f",
            "/usr/lib/debug/usr/bin/foo.debug",
            "/usr/bin/foo",
        ]
    );
}

#[test]
fn scan_finds_elf_and_skips_non_elf() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    fs::create_dir_all(root.path().join("usr/share/doc")).unwrap();
    // ELF magic + class byte; build-id unreadable -> reported with None.
    fs::write(root.path().join("usr/bin/foo"), b"\x7fELF\x02rest").unwrap();
    fs::write(root.path().join("usr/share/doc/README"), b"hello\n").unwrap();

    let found = scan(root.path()).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].install_path, "/usr/bin/foo");
    assert_eq!(found[0].build_id, None);
}

#[test]
fn scan_empty_tree_is_empty() {
    let root = tempfile::tempdir().unwrap();
    assert!(scan(root.path()).unwrap().is_empty());
}
