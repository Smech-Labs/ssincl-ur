//! The separate-debuginfo linkage check: `.gnu_debuglink` CRC verification.
//!
//! The CRC branches need real ELF -- eu-strip is the only thing that writes a
//! `.gnu_debuglink`, and gdb's rule is about the bytes it stamps -- so those
//! tests shell out to gcc and eu-strip and skip when either is absent.

use std::path::{Path, PathBuf};
use std::process::Command;

use pkg_strip::{
    crc32, scan, strip_entries, verify_debug_links, EuStripSeparator, StripConfig, StrippedBinary,
};

#[test]
fn crc32_matches_known_vectors() {
    // The check-string vector every CRC-32/ISO-HDLC implementation agrees on,
    // plus the empty input and a byte range that exercises every table slot.
    assert_eq!(crc32(b""), 0x0000_0000);
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(crc32(b"debug"), 0x6ca5_47a7);
    let all: Vec<u8> = (0..=255u8).collect();
    assert_eq!(crc32(&all), 0x2905_8c73);
}

#[test]
fn verify_reports_an_elf_with_no_debuglink() {
    let staging = tempfile::tempdir().unwrap();
    let bin = staging.path().join("usr/bin/foo");
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    std::fs::write(&bin, elf_read::fixtures::build_elf64(None, &[])).unwrap();

    let stripped = vec![StrippedBinary {
        install_path: "/usr/bin/foo".into(),
        build_id: None,
    }];
    let problems = verify_debug_links(staging.path(), &stripped).unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert_eq!(problems[0].install_path, "/usr/bin/foo");
    assert!(
        problems[0].message.contains("no .gnu_debuglink"),
        "{}",
        problems[0].message
    );
}

/// A file with ELF magic that does not parse is a hard error, not a quiet
/// pass: the check must never report "linkage fine" for something it could
/// not read.
#[test]
fn verify_errors_on_malformed_elf() {
    let staging = tempfile::tempdir().unwrap();
    let bin = staging.path().join("usr/bin/foo");
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    let mut data = b"\x7fELF\x02\x01\x01\x00".to_vec();
    data.extend(std::iter::repeat_n(0u8, 8));
    std::fs::write(&bin, data).unwrap();

    let stripped = vec![StrippedBinary {
        install_path: "/usr/bin/foo".into(),
        build_id: None,
    }];
    assert!(verify_debug_links(staging.path(), &stripped).is_err());
}

/// A non-ELF file that somehow reached the stripped list is skipped, not
/// reported -- there is no debuginfo linkage to be wrong about.
#[test]
fn verify_skips_non_elf() {
    let staging = tempfile::tempdir().unwrap();
    let bin = staging.path().join("usr/bin/foo");
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    std::fs::write(&bin, b"#!/bin/sh\n").unwrap();

    let stripped = vec![StrippedBinary {
        install_path: "/usr/bin/foo".into(),
        build_id: None,
    }];
    assert!(verify_debug_links(staging.path(), &stripped).unwrap().is_empty());
}

// ---- real-ELF tests --------------------------------------------------

fn have(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Compile a two-function C program with debug info and a build-id into
/// `<staging>/usr/bin/hello`, from a source tree rooted at `<root>/build`.
/// Returns the staging root and the build-tree root.
fn build_hello(dir: &Path) -> (PathBuf, PathBuf) {
    let build = dir.join("build");
    let staging = dir.join("staging");
    std::fs::create_dir_all(build.join("sub")).unwrap();
    std::fs::create_dir_all(staging.join("usr/bin")).unwrap();
    std::fs::write(
        build.join("sub/hello.c"),
        b"#include <stdio.h>\nint helper(int x){ return x*2; }\nint main(void){ printf(\"%d\\n\", helper(21)); return 0; }\n",
    )
    .unwrap();
    let status = Command::new("gcc")
        .current_dir(&build)
        .args([
            "-g",
            "-O0",
            "-Wl,--build-id=sha1",
            "-o",
            staging.join("usr/bin/hello").to_str().unwrap(),
            "sub/hello.c",
        ])
        .status()
        .unwrap();
    assert!(status.success(), "gcc failed");
    (staging, build)
}

#[test]
fn real_strip_produces_a_matching_debuglink_and_keeps_the_build_id() {
    if !have("gcc") || !have("eu-strip") {
        eprintln!("skipping: gcc or eu-strip unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (staging, _build) = build_hello(dir.path());

    let entries = scan(&staging).unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(
        entries[0].build_id.is_some(),
        "the link line passed --build-id=sha1, so the scan must see a note"
    );

    let outcome =
        strip_entries(&staging, &entries, &EuStripSeparator, &StripConfig::default()).unwrap();
    assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);

    let problems = verify_debug_links(&staging, &outcome.stripped).unwrap();
    assert!(problems.is_empty(), "{problems:?}");
}

#[test]
fn real_verify_catches_a_debug_file_modified_after_the_split() {
    if !have("gcc") || !have("eu-strip") {
        eprintln!("skipping: gcc or eu-strip unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (staging, _build) = build_hello(dir.path());
    let entries = scan(&staging).unwrap();
    let outcome =
        strip_entries(&staging, &entries, &EuStripSeparator, &StripConfig::default()).unwrap();

    // Any post-split rewrite of the .debug -- one appended byte stands in for
    // the debugedit comp-dir rewrite -- leaves the recorded CRC describing
    // bytes that no longer ship. gdb discards such a debug file in silence.
    let debug = staging.join("usr/lib/debug/usr/bin/hello.debug");
    let mut bytes = std::fs::read(&debug).unwrap();
    bytes.push(0);
    std::fs::write(&debug, &bytes).unwrap();

    let problems = verify_debug_links(&staging, &outcome.stripped).unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].message.contains("CRC"),
        "{}",
        problems[0].message
    );
}

#[test]
fn real_verify_reports_a_missing_debug_file() {
    if !have("gcc") || !have("eu-strip") {
        eprintln!("skipping: gcc or eu-strip unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (staging, _build) = build_hello(dir.path());
    let entries = scan(&staging).unwrap();
    let outcome =
        strip_entries(&staging, &entries, &EuStripSeparator, &StripConfig::default()).unwrap();

    std::fs::remove_file(staging.join("usr/lib/debug/usr/bin/hello.debug")).unwrap();
    let problems = verify_debug_links(&staging, &outcome.stripped).unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].message.contains("no debug file ships"),
        "{}",
        problems[0].message
    );
}
