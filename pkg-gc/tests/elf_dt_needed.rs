mod common;

use common::{build_elf32_with_needed, build_elf_with_needed};
use tempfile::tempdir;

#[test]
fn parses_dt_needed_and_dt_soname() {
    let bytes = build_elf_with_needed(Some("libfoo.so.2"), &["libc.so.6", "libm.so.6"]);
    let dir = tempdir().unwrap();
    let path = dir.path().join("libfoo.so.2.4.1");
    std::fs::write(&path, &bytes).unwrap();

    let deps = pkg_gc::elf::read_deps(&path).unwrap().unwrap();
    assert_eq!(deps.soname.as_deref(), Some("libfoo.so.2"));
    assert_eq!(deps.needed, vec!["libc.so.6", "libm.so.6"]);
}

#[test]
fn elf_with_no_dynamic_section_returns_empty_deps() {
    // dynamic section is mandatory in our builder; for "no DT_NEEDED" we
    // pass an empty list and verify both soname and needed come back empty.
    let bytes = build_elf_with_needed(None, &[]);
    let dir = tempdir().unwrap();
    let path = dir.path().join("nodeps.so");
    std::fs::write(&path, &bytes).unwrap();

    let deps = pkg_gc::elf::read_deps(&path).unwrap().unwrap();
    assert!(deps.soname.is_none());
    assert!(deps.needed.is_empty());
}

#[test]
fn non_elf_returns_none() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("script.sh");
    std::fs::write(&path, b"#!/bin/sh\necho hi\n").unwrap();
    let deps = pkg_gc::elf::read_deps(&path).unwrap();
    assert!(deps.is_none());
}

#[test]
fn missing_file_returns_none_not_error() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("missing");
    let deps = pkg_gc::elf::read_deps(&path).unwrap();
    assert!(deps.is_none());
}

#[test]
fn parses_elfclass32_dt_needed_and_dt_soname() {
    let bytes = build_elf32_with_needed(Some("libfoo.so.2"), &["libc.so.6", "libm.so.6"]);
    let dir = tempdir().unwrap();
    let path = dir.path().join("libfoo32.so.2.4.1");
    std::fs::write(&path, &bytes).unwrap();

    let deps = pkg_gc::elf::read_deps(&path).unwrap().unwrap();
    assert_eq!(deps.soname.as_deref(), Some("libfoo.so.2"));
    assert_eq!(deps.needed, vec!["libc.so.6", "libm.so.6"]);
}

#[test]
fn elfclass32_with_no_dynamic_entries_returns_empty() {
    let bytes = build_elf32_with_needed(None, &[]);
    let dir = tempdir().unwrap();
    let path = dir.path().join("nodeps32.so");
    std::fs::write(&path, &bytes).unwrap();

    let deps = pkg_gc::elf::read_deps(&path).unwrap().unwrap();
    assert!(deps.soname.is_none());
    assert!(deps.needed.is_empty());
}

#[test]
fn unknown_elf_class_errors() {
    // EI_MAG, EI_CLASS=99 (neither ELFCLASS32 nor ELFCLASS64)
    let dir = tempdir().unwrap();
    let path = dir.path().join("alien.so");
    let mut bytes = vec![0x7f, b'E', b'L', b'F', 99, 1, 1];
    bytes.extend_from_slice(&[0u8; 16]);
    std::fs::write(&path, &bytes).unwrap();
    let err = pkg_gc::elf::read_deps(&path).err().unwrap();
    assert!(format!("{err:?}").contains("Malformed"));
}

#[test]
fn truncated_elf_errors() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("truncated.so");
    std::fs::write(&path, b"\x7fELF\x02\x01\x01").unwrap();
    let err = pkg_gc::elf::read_deps(&path).err().unwrap();
    let s = format!("{err:?}");
    assert!(s.contains("Malformed") || s.contains("Io"), "got {s}");
}
