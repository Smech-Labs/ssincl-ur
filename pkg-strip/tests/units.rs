use std::fs;
use std::path::Path;

use pkg_strip::{
    build_id_link_path, build_id_link_target, debug_file_path, eu_strip_argv, is_elf,
    read_build_id, scan, strip_entries, ElfScan, Separator, StripConfig,
};

/// Records the inputs it was handed and writes a placeholder debug file,
/// standing in for eu-strip without needing the real tool.
struct MockSeparator {
    calls: std::cell::RefCell<Vec<(std::path::PathBuf, std::path::PathBuf)>>,
}

impl MockSeparator {
    fn new() -> Self {
        Self { calls: std::cell::RefCell::new(Vec::new()) }
    }
}

impl Separator for MockSeparator {
    fn separate(&self, input: &Path, debug_out: &Path) -> Result<(), pkg_strip::Error> {
        self.calls
            .borrow_mut()
            .push((input.to_path_buf(), debug_out.to_path_buf()));
        fs::write(debug_out, b"debug").unwrap();
        Ok(())
    }
}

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
    // A file shorter than the 4-byte magic must be skipped, not error
    // (exercises the magic-read EOF path).
    fs::write(root.path().join("usr/share/doc/tiny"), b"\x7fE").unwrap();

    let found = scan(root.path()).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].install_path, "/usr/bin/foo");
    assert_eq!(found[0].build_id, None);
}

#[test]
fn scan_skips_relocatable_objects() {
    // crtbegin.o/crtend.o carry ELF magic but are ET_REL relocatable
    // objects. eu-strip on them destroys link-time sections, so scan must
    // not report them -- even though they pass the 4-byte magic check.
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/lib/gcc")).unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();

    // ELFCLASS64, little-endian, e_type at offset 16.
    let header = |etype: u8| {
        let mut h = vec![0u8; 20];
        h[..6].copy_from_slice(b"\x7fELF\x02\x01");
        h[16] = etype;
        h
    };
    fs::write(root.path().join("usr/lib/gcc/crtbegin.o"), header(1)).unwrap(); // ET_REL
    fs::write(root.path().join("usr/bin/tool"), header(2)).unwrap(); // ET_EXEC

    let found = scan(root.path()).unwrap();
    assert_eq!(found.len(), 1, "ET_REL skipped, ET_EXEC kept");
    assert_eq!(found[0].install_path, "/usr/bin/tool");
}

#[test]
fn scan_empty_tree_is_empty() {
    let root = tempfile::tempdir().unwrap();
    assert!(scan(root.path()).unwrap().is_empty());
}

#[test]
fn build_id_link_target_climbs_two_dirs() {
    assert_eq!(build_id_link_target("/usr/bin/foo"), "../../usr/bin/foo.debug");
}

#[test]
fn strip_entries_with_build_id_writes_debug_and_symlink() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    fs::write(root.path().join("usr/bin/foo"), b"\x7fELF\x02binary").unwrap();

    let entries = vec![ElfScan {
        install_path: "/usr/bin/foo".into(),
        build_id: Some("abcd1234".into()),
    }];
    let sep = MockSeparator::new();
    let outcome = strip_entries(root.path(), &entries, &sep, &StripConfig::default()).unwrap();

    assert_eq!(outcome.warnings, vec![]);
    assert_eq!(outcome.stripped.len(), 1);
    assert_eq!(outcome.stripped[0].build_id.as_deref(), Some("abcd1234"));

    let debug = root.path().join("usr/lib/debug/usr/bin/foo.debug");
    assert!(debug.is_file(), "debug file written");

    let link = root.path().join("usr/lib/debug/.build-id/ab/cd1234.debug");
    let target = fs::read_link(&link).expect("symlink created");
    assert_eq!(target.to_str().unwrap(), "../../usr/bin/foo.debug");

    // The separator was handed the real install path and debug-out path.
    let calls = sep.calls.borrow();
    assert_eq!(calls[0].0, root.path().join("usr/bin/foo"));
    assert_eq!(calls[0].1, debug);
}

#[test]
fn strip_entries_shares_one_symlink_across_identical_build_ids() {
    // glibc installs the same getconf binary under several names; they
    // share a content-hash build-id. The per-path .debug files are
    // distinct, but the .build-id symlink must be created once -- a second
    // attempt previously failed EEXIST and crashed the whole strip pass.
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    fs::create_dir_all(root.path().join("usr/libexec/getconf")).unwrap();
    fs::write(root.path().join("usr/bin/getconf"), b"\x7fELF\x02bin").unwrap();
    fs::write(
        root.path().join("usr/libexec/getconf/POSIX_V7_LP64_OFF64"),
        b"\x7fELF\x02bin",
    )
    .unwrap();

    // Sorted scan order: /usr/bin/getconf precedes the libexec copy.
    let entries = vec![
        ElfScan { install_path: "/usr/bin/getconf".into(), build_id: Some("ff432c".into()) },
        ElfScan {
            install_path: "/usr/libexec/getconf/POSIX_V7_LP64_OFF64".into(),
            build_id: Some("ff432c".into()),
        },
    ];
    let outcome =
        strip_entries(root.path(), &entries, &MockSeparator::new(), &StripConfig::default())
            .expect("shared build-id must not collide");

    assert_eq!(outcome.warnings, vec![]);
    assert_eq!(outcome.stripped.len(), 2, "both binaries stripped");

    // Both per-path debug files exist.
    assert!(root.path().join("usr/lib/debug/usr/bin/getconf.debug").is_file());
    assert!(
        root.path()
            .join("usr/lib/debug/usr/libexec/getconf/POSIX_V7_LP64_OFF64.debug")
            .is_file()
    );

    // Exactly one .build-id symlink, pointing at the first (sorted) install.
    let link = root.path().join("usr/lib/debug/.build-id/ff/432c.debug");
    let target = fs::read_link(&link).expect("symlink created once");
    assert_eq!(target.to_str().unwrap(), "../../usr/bin/getconf.debug");
    assert_eq!(
        outcome.debug_files.iter().filter(|p| p.contains("/.build-id/")).count(),
        1,
        "build-id symlink recorded once"
    );
}

#[test]
fn strip_entries_without_build_id_warns_and_skips_symlink() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    fs::write(root.path().join("usr/bin/bar"), b"\x7fELF\x02").unwrap();

    let entries = vec![ElfScan {
        install_path: "/usr/bin/bar".into(),
        build_id: None,
    }];
    let outcome =
        strip_entries(root.path(), &entries, &MockSeparator::new(), &StripConfig::default())
            .unwrap();

    assert_eq!(outcome.warnings.len(), 1);
    assert_eq!(outcome.warnings[0].install_path, "/usr/bin/bar");
    assert!(root.path().join("usr/lib/debug/usr/bin/bar.debug").is_file());
    assert!(!root.path().join("usr/lib/debug/.build-id").exists());
}

#[test]
fn strip_entries_short_build_id_warns() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    fs::write(root.path().join("usr/bin/baz"), b"\x7fELF\x02").unwrap();

    let entries = vec![ElfScan {
        install_path: "/usr/bin/baz".into(),
        build_id: Some("ab".into()),
    }];
    let outcome =
        strip_entries(root.path(), &entries, &MockSeparator::new(), &StripConfig::default())
            .unwrap();

    assert_eq!(outcome.warnings.len(), 1);
    assert!(outcome.warnings[0].message.contains("too short"));
    assert!(!root.path().join("usr/lib/debug/.build-id").exists());
}

#[test]
fn strip_config_can_silence_missing_build_id_warning() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    fs::write(root.path().join("usr/bin/q"), b"\x7fELF\x02").unwrap();

    let entries = vec![ElfScan { install_path: "/usr/bin/q".into(), build_id: None }];
    let cfg = StripConfig { warn_missing_build_id: false };
    let outcome =
        strip_entries(root.path(), &entries, &MockSeparator::new(), &cfg).unwrap();
    assert!(outcome.warnings.is_empty());
}
