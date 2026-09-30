//! The separate-debuginfo linkage check: `.gnu_debuglink` CRC verification.
//!
//! The CRC branches need real ELF -- eu-strip is the only thing that writes a
//! `.gnu_debuglink`, and gdb's rule is about the bytes it stamps -- so those
//! tests shell out to gcc and eu-strip and skip when either is absent.

use std::path::{Path, PathBuf};
use std::process::Command;

use pkg_strip::{
    generate_debugsrc, read_build_id, scan, strip_entries, verify_debug_links, DebugsrcConfig,
    StripConfig, StrippedBinary,
};

mod common;
use common::{DebugeditEditor, EuStripSeparator};

#[test]
fn verify_reports_an_elf_with_no_debuglink() {
    let staging = tempfile::tempdir().unwrap();
    let bin = staging.path().join("usr/bin/foo");
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    std::fs::write(&bin, elf_read::fixtures::build_elf64(None, &[])).unwrap();

    let stripped = vec![StrippedBinary {
        install_path: "/usr/bin/foo".into(),
        build_id: None,
        debug_file: "/usr/lib/debug/usr/bin/foo.debug".into(),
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
        debug_file: "/usr/lib/debug/usr/bin/foo.debug".into(),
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
        debug_file: "/usr/lib/debug/usr/bin/foo.debug".into(),
    }];
    assert!(verify_debug_links(staging.path(), &stripped).unwrap().is_empty());
}

fn stage_debuglink(staging: &Path, file: &str, crc: u32) -> Vec<StrippedBinary> {
    let bin = staging.join("usr/bin/foo");
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    std::fs::write(&bin, common::elf_debuglink(file, crc)).unwrap();
    vec![StrippedBinary {
        install_path: "/usr/bin/foo".into(),
        build_id: None,
        debug_file: "/usr/lib/debug/usr/bin/foo.debug".into(),
    }]
}

fn write_debug(staging: &Path, body: &[u8]) -> PathBuf {
    let debug = staging.join("usr/lib/debug/usr/bin/foo.debug");
    std::fs::create_dir_all(debug.parent().unwrap()).unwrap();
    std::fs::write(&debug, body).unwrap();
    debug
}

#[test]
fn verify_reports_a_debuglink_naming_another_file() {
    let staging = tempfile::tempdir().unwrap();
    write_debug(staging.path(), b"debug");
    let stripped = stage_debuglink(staging.path(), "other.debug", 0x6ca5_47a7);
    let problems = verify_debug_links(staging.path(), &stripped).unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].message.contains("\"other.debug\""), "{}", problems[0].message);
    assert!(problems[0].message.contains("\"foo.debug\""), "{}", problems[0].message);
}

#[test]
fn verify_accepts_a_matching_synthetic_debuglink() {
    let staging = tempfile::tempdir().unwrap();
    write_debug(staging.path(), b"debug");
    let stripped = stage_debuglink(staging.path(), "foo.debug", 0x6ca5_47a7);
    assert!(verify_debug_links(staging.path(), &stripped).unwrap().is_empty());
}

#[test]
fn verify_reports_a_crc_mismatch_on_synthetic_elf() {
    let staging = tempfile::tempdir().unwrap();
    write_debug(staging.path(), b"debug, rewritten");
    let stripped = stage_debuglink(staging.path(), "foo.debug", 0x6ca5_47a7);
    let problems = verify_debug_links(staging.path(), &stripped).unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].message.contains("0x6ca547a7"), "{}", problems[0].message);
}

#[test]
fn verify_reports_a_missing_synthetic_debug_file() {
    let staging = tempfile::tempdir().unwrap();
    let stripped = stage_debuglink(staging.path(), "foo.debug", 0);
    let problems = verify_debug_links(staging.path(), &stripped).unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].message.contains("no debug file ships"), "{}", problems[0].message);
}

#[test]
fn verify_errors_on_a_missing_binary() {
    let staging = tempfile::tempdir().unwrap();
    let stripped = vec![StrippedBinary {
        install_path: "/usr/bin/gone".into(),
        build_id: None,
        debug_file: "/usr/lib/debug/usr/bin/gone.debug".into(),
    }];
    match verify_debug_links(staging.path(), &stripped).unwrap_err() {
        pkg_strip::Error::Io { path, .. } => assert!(path.ends_with("usr/bin/gone")),
        other => panic!("{other}"),
    }
}

#[test]
fn verify_errors_on_an_unreadable_debug_file() {
    use std::os::unix::fs::PermissionsExt;
    let staging = tempfile::tempdir().unwrap();
    let debug = write_debug(staging.path(), b"debug");
    std::fs::set_permissions(&debug, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&debug).is_ok() {
        return; // CAP_DAC_OVERRIDE: the file stays readable
    }
    let stripped = stage_debuglink(staging.path(), "foo.debug", 0x6ca5_47a7);
    match verify_debug_links(staging.path(), &stripped).unwrap_err() {
        pkg_strip::Error::Io { path, .. } => assert_eq!(path, debug),
        other => panic!("{other}"),
    }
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

/// The defect this whole check exists for, reproduced with the real tools.
///
/// Running debugedit on the separated `.debug` -- the order the pass used
/// until 2026-09-12 -- rewrites bytes that the `.gnu_debuglink` CRC already
/// describes. Nothing fails; the binary and the debug file both look fine;
/// gdb silently refuses to use the debug file.
#[test]
fn real_debugedit_after_the_split_breaks_the_debuglink() {
    if !have("gcc") || !have("eu-strip") || !have("debugedit") {
        eprintln!("skipping: gcc, eu-strip or debugedit unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (staging, build) = build_hello(dir.path());
    let entries = scan(&staging).unwrap();
    let outcome =
        strip_entries(&staging, &entries, &EuStripSeparator, &StripConfig::default()).unwrap();
    assert!(verify_debug_links(&staging, &outcome.stripped)
        .unwrap()
        .is_empty());

    let debug = staging.join("usr/lib/debug/usr/bin/hello.debug");
    let status = Command::new("debugedit")
        .args([
            "-b",
            build.to_str().unwrap(),
            "-d",
            "/usr/src/debug/hello-1.0",
            "-l",
            dir.path().join("srclist").to_str().unwrap(),
            debug.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let problems = verify_debug_links(&staging, &outcome.stripped).unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].message.contains("CRC"), "{}", problems[0].message);
}

/// The qttools `qtdiag`/`qtdiag6` defect, reproduced with the real tools.
///
/// The pair is one inode under two names. Separating per path ran eu-strip
/// over it twice: the second pass had no debug sections left to split, wrote
/// a stub `.debug`, and -- because `.gnu_debuglink` lives in the inode both
/// names share -- repointed *both* at that stub, orphaning the real debug
/// file the first pass had written. gdb would have found nothing to load.
#[test]
fn real_strip_of_a_hardlinked_pair_leaves_one_usable_debug_file() {
    if !have("gcc") || !have("eu-strip") {
        eprintln!("skipping: gcc or eu-strip unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (staging, _build) = build_hello(dir.path());
    std::fs::hard_link(staging.join("usr/bin/hello"), staging.join("usr/bin/hello2")).unwrap();

    let entries = scan(&staging).unwrap();
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert_eq!(
        entries[0].build_id, entries[1].build_id,
        "one inode, so necessarily one build-id"
    );

    let outcome =
        strip_entries(&staging, &entries, &EuStripSeparator, &StripConfig::default()).unwrap();
    assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
    let problems = verify_debug_links(&staging, &outcome.stripped).unwrap();
    assert!(problems.is_empty(), "{problems:?}");

    // One debug file, and it is the real one: a stub separated from an
    // already-stripped binary carries no `.debug_info`.
    let debug = staging.join("usr/lib/debug/usr/bin/hello.debug");
    assert!(!staging.join("usr/lib/debug/usr/bin/hello2.debug").exists());
    let bytes = std::fs::read(&debug).unwrap();
    assert!(
        bytes.windows(11).any(|w| w == b".debug_info"),
        "the shipped .debug must carry DWARF, not be a stub"
    );

    // Both names still resolve -- through the one debuglink the shared
    // inode carries, and through the single build-id symlink.
    let id = entries[0].build_id.clone().expect("build-id");
    let link = staging.join(format!(
        "usr/lib/debug/.build-id/{}/{}.debug",
        &id[..2],
        &id[2..]
    ));
    assert_eq!(
        std::fs::read_link(&link).unwrap().to_str().unwrap(),
        "../../usr/bin/hello.debug"
    );
}

/// The fix: with the comp-dir rewrite ahead of the split, the CRC eu-strip
/// stamps describes the `.debug` that ships, the DWARF in it already points
/// at `/usr/src/debug`, and the build-id survives untouched in both files.
#[test]
fn real_debugsrc_before_the_split_keeps_the_debuglink_intact() {
    if !have("gcc") || !have("eu-strip") || !have("debugedit") {
        eprintln!("skipping: gcc, eu-strip or debugedit unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (staging, build) = build_hello(dir.path());
    let entries = scan(&staging).unwrap();
    let before = entries[0].build_id.clone().expect("build-id");

    let cfg = DebugsrcConfig {
        name: "hello".into(),
        version: "1.0".into(),
        base_dir: build.to_string_lossy().into_owned(),
        source_root: build.clone(),
    };
    let dout = generate_debugsrc(&staging, &entries, &DebugeditEditor, &cfg).unwrap();
    assert_eq!(dout.sources, vec!["/usr/src/debug/hello-1.0/sub/hello.c"]);
    assert!(staging.join("usr/src/debug/hello-1.0/sub/hello.c").is_file());

    let outcome =
        strip_entries(&staging, &entries, &EuStripSeparator, &StripConfig::default()).unwrap();
    let problems = verify_debug_links(&staging, &outcome.stripped).unwrap();
    assert!(problems.is_empty(), "{problems:?}");

    // debugedit ran without -i, so the id scan() read is still the id both
    // the stripped binary and its .debug carry -- the build-id lookup path
    // and the debuglink path resolve to the same file.
    let after = read_build_id(&std::fs::read(staging.join("usr/bin/hello")).unwrap())
        .unwrap()
        .expect("stripped binary keeps its build-id");
    assert_eq!(after, before);
    let dbg_id = read_build_id(
        &std::fs::read(staging.join("usr/lib/debug/usr/bin/hello.debug")).unwrap(),
    )
    .unwrap()
    .expect(".debug keeps the same build-id");
    assert_eq!(dbg_id, before);
    assert!(staging
        .join(format!(
            "usr/lib/debug/.build-id/{}/{}.debug",
            &before[..2],
            &before[2..]
        ))
        .is_symlink());

    // No scratch source-list left behind anywhere in staging.
    assert!(!staging.join("usr/bin/hello.srclist").exists());
}
