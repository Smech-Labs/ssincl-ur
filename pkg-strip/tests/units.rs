use std::fs;
use std::path::Path;

use pkg_strip::{
    build_id_link_path, build_id_link_target, debug_file_path, debugedit_argv, debugsrc_dest_path,
    debugsrc_dir, eu_strip_argv, generate_debugsrc, is_strip_exempt, read_build_id, scan,
    strip_entries, DebugEditor, DebugsrcConfig, ElfScan, Separator, StripConfig,
};

mod common;

fn elf_with_build_id(id: &[u8]) -> Vec<u8> {
    common::elf_note(id, id.len() as u32)
}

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
fn strip_exempt_covers_rustlib_and_firmware() {
    assert!(is_strip_exempt("/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libfoo.so"));
    assert!(is_strip_exempt("/usr/lib/firmware/ath11k/QCA6390/hw2.0/amss.bin"));
    assert!(is_strip_exempt("/usr/lib/firmware/regulatory.db"));
}

#[test]
fn strip_exempt_rejects_ordinary_install_paths() {
    assert!(!is_strip_exempt("/usr/bin/ls"));
    assert!(!is_strip_exempt("/usr/lib/libc.so.6"));
    assert!(!is_strip_exempt("/usr/lib/NetworkManager/1.50.0/libnm-device-plugin-wifi.so"));
}

/// The match is a prefix on the directory, so a sibling whose name merely
/// starts with the same letters is not exempt, and neither is the bare
/// directory path without its trailing slash.
#[test]
fn strip_exempt_does_not_match_sibling_or_bare_dir() {
    assert!(!is_strip_exempt("/usr/lib/firmware-tools/loader"));
    assert!(!is_strip_exempt("/usr/lib/rustlib-extra/thing.so"));
    assert!(!is_strip_exempt("/usr/lib/firmware"));
    assert!(!is_strip_exempt(""));
}

/// A firmware path that only appears mid-string must not be exempted --
/// the predicate anchors at the start of the install path.
#[test]
fn strip_exempt_is_anchored_at_the_start() {
    assert!(!is_strip_exempt("/opt/vendor/usr/lib/firmware/blob.bin"));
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
    assert_eq!(build_id_link_path("ABCDEF"), None);
    assert_eq!(build_id_link_path("abcDef"), None);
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
fn scan_reads_e_type_big_endian() {
    // A big-endian (ELFDATA2MSB) image: e_type is read with the MSB arm. The
    // ET_REL object must be skipped and the ET_EXEC kept -- which only holds
    // if the big-endian arm survives (deleting it makes elf_object_type
    // return None, so the ET_REL would slip through as a kept binary).
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/lib/gcc")).unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();

    // ELFCLASS64, big-endian; e_type at offsets 16..18 in big-endian order.
    let header = |etype: u8| {
        let mut h = vec![0u8; 20];
        h[..6].copy_from_slice(b"\x7fELF\x02\x02");
        h[17] = etype; // big-endian low byte
        h
    };
    fs::write(root.path().join("usr/lib/gcc/crtbegin.o"), header(1)).unwrap(); // ET_REL
    fs::write(root.path().join("usr/bin/tool"), header(2)).unwrap(); // ET_EXEC

    let found = scan(root.path()).unwrap();
    assert_eq!(found.len(), 1, "BE ET_REL skipped, BE ET_EXEC kept");
    assert_eq!(found[0].install_path, "/usr/bin/tool");
}

#[test]
fn build_id_link_path_accepts_minimum_length_three() {
    // The guard is `len < 3`: exactly three hex chars must pass, splitting
    // into a two-char prefix and a one-char rest. `< -> <=` would reject it.
    assert_eq!(
        build_id_link_path("abc").as_deref(),
        Some("/usr/lib/debug/.build-id/ab/c.debug")
    );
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
    fs::write(root.path().join("usr/bin/foo"), elf_with_build_id(&[0xab, 0xcd, 0x12, 0x34])).unwrap();

    let entries = vec![ElfScan {
        install_path: "/usr/bin/foo".into(),
        build_id: Some("abcd1234".into()),
        build_id_error: None,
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
fn strip_entries_strips_a_hardlinked_pair_once() {
    // qttools installs qtdiag and qtdiag6 as one inode under two names. A
    // second separation pass over that inode has no debug sections left to
    // split, and the .gnu_debuglink it writes lands in the shared inode --
    // repointing BOTH names at a stub and orphaning the real debug file.
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    let primary = root.path().join("usr/bin/qtdiag");
    fs::write(&primary, elf_with_build_id(&[0xff, 0x43, 0x2c])).unwrap();
    fs::hard_link(&primary, root.path().join("usr/bin/qtdiag6")).unwrap();

    let entries = scan(root.path()).unwrap();
    assert_eq!(
        entries.iter().map(|e| e.install_path.as_str()).collect::<Vec<_>>(),
        ["/usr/bin/qtdiag", "/usr/bin/qtdiag6"],
        "the scan reports every name: they are separate files once installed"
    );
    assert!(entries.iter().all(|e| e.build_id.as_deref() == Some("ff432c")));

    let sep = MockSeparator::new();
    let outcome = strip_entries(root.path(), &entries, &sep, &StripConfig::default()).unwrap();

    assert_eq!(outcome.warnings, vec![]);
    assert_eq!(sep.calls.borrow().len(), 1, "one inode, one separation");
    assert_eq!(sep.calls.borrow()[0].0, primary, "the first name wins");

    // Both names are reported -- pkg-build records a build_id for each --
    // and the alias resolves to the debug file the shared debuglink names.
    assert_eq!(outcome.stripped.len(), 2);
    assert_eq!(outcome.stripped[0].install_path, "/usr/bin/qtdiag");
    assert_eq!(outcome.stripped[1].install_path, "/usr/bin/qtdiag6");
    for b in &outcome.stripped {
        assert_eq!(b.debug_file, "/usr/lib/debug/usr/bin/qtdiag.debug");
    }

    assert!(root.path().join("usr/lib/debug/usr/bin/qtdiag.debug").is_file());
    assert!(
        !root.path().join("usr/lib/debug/usr/bin/qtdiag6.debug").exists(),
        "the second name ships no stub of its own"
    );
    assert_eq!(
        outcome.debug_files,
        vec![
            "/usr/lib/debug/.build-id/ff/432c.debug",
            "/usr/lib/debug/usr/bin/qtdiag.debug",
        ]
    );
    assert_eq!(
        fs::read_link(root.path().join("usr/lib/debug/.build-id/ff/432c.debug"))
            .unwrap()
            .to_str()
            .unwrap(),
        "../../usr/bin/qtdiag.debug"
    );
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
    let getconf = elf_with_build_id(&[0xff, 0x43, 0x2c]);
    fs::write(root.path().join("usr/bin/getconf"), &getconf).unwrap();
    fs::write(root.path().join("usr/libexec/getconf/POSIX_V7_LP64_OFF64"), &getconf).unwrap();

    // Sorted scan order: /usr/bin/getconf precedes the libexec copy.
    let entries = vec![
        ElfScan { install_path: "/usr/bin/getconf".into(), build_id: Some("ff432c".into()), build_id_error: None },
        ElfScan {
            install_path: "/usr/libexec/getconf/POSIX_V7_LP64_OFF64".into(),
            build_id: Some("ff432c".into()),
            build_id_error: None,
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
        build_id_error: None,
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
    fs::write(root.path().join("usr/bin/baz"), elf_with_build_id(&[0xab])).unwrap();

    let entries = vec![ElfScan {
        install_path: "/usr/bin/baz".into(),
        build_id: Some("ab".into()),
        build_id_error: None,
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

    let entries = vec![ElfScan { install_path: "/usr/bin/q".into(), build_id: None, build_id_error: None }];
    let cfg = StripConfig { warn_missing_build_id: false };
    let outcome =
        strip_entries(root.path(), &entries, &MockSeparator::new(), &cfg).unwrap();
    assert!(outcome.warnings.is_empty());
}

/// Stands in for debugedit: records the `.debug` files it was handed and writes
/// a fixed source list to `list_out`, joined by `sep` with a trailing
/// separator -- exercising the empty-entry filter and the chosen split arm.
struct MockDebugEditor {
    sources: Vec<String>,
    sep: &'static str,
    calls: std::cell::RefCell<Vec<std::path::PathBuf>>,
}

impl MockDebugEditor {
    /// NUL-separated, as real debugedit `-l` writes.
    fn new(sources: Vec<String>) -> Self {
        Self::with_sep(sources, "\0")
    }

    fn with_sep(sources: Vec<String>, sep: &'static str) -> Self {
        Self { sources, sep, calls: std::cell::RefCell::new(Vec::new()) }
    }
}

impl DebugEditor for MockDebugEditor {
    fn rewrite_and_list(
        &self,
        elf: &Path,
        _base_dir: &str,
        _dest_dir: &str,
        list_out: &Path,
    ) -> Result<(), pkg_strip::Error> {
        self.calls.borrow_mut().push(elf.to_path_buf());
        let body = format!("{}{}", self.sources.join(self.sep), self.sep);
        fs::write(list_out, body).unwrap();
        Ok(())
    }
}

/// The unstripped binary the debugsrc pass mines. It runs before the split,
/// so what has to exist in staging is the binary, not a `.debug` file.
fn touch_binary(staging: &Path, install_path: &str) {
    let bin = staging.join(install_path.trim_start_matches('/'));
    fs::create_dir_all(bin.parent().unwrap()).unwrap();
    fs::write(&bin, b"elf").unwrap();
}

#[test]
fn debugsrc_dir_shape() {
    assert_eq!(debugsrc_dir("bc", "1.08.2"), "/usr/src/debug/bc-1.08.2");
}

#[test]
fn debugedit_argv_shape() {
    assert_eq!(
        debugedit_argv(
            "/usr/lib/debug/usr/bin/foo.debug",
            "/build",
            "/usr/src/debug/bc-1.08.2",
            "/tmp/foo.srclist",
        ),
        vec![
            "debugedit",
            "-b",
            "/build",
            "-d",
            "/usr/src/debug/bc-1.08.2",
            "-l",
            "/tmp/foo.srclist",
            "/usr/lib/debug/usr/bin/foo.debug",
        ]
    );
}

#[test]
fn debugsrc_dest_path_joins_relative_under_dest() {
    assert_eq!(
        debugsrc_dest_path("/usr/src/debug/bc-1.08.2", "bc/main.c").as_deref(),
        Some("/usr/src/debug/bc-1.08.2/bc/main.c")
    );
    assert_eq!(
        debugsrc_dest_path("/dst", "a.c").as_deref(),
        Some("/dst/a.c")
    );
}

#[test]
fn debugsrc_dest_path_rejects_absolute_empty_and_traversal() {
    // Absolute paths are rejected (debugedit already strips the -b base).
    assert_eq!(debugsrc_dest_path("/dst", "/build/foo"), None);
    assert_eq!(debugsrc_dest_path("/dst", ""), None);
    // `..` and empty components are rejected so the result stays under dest.
    assert_eq!(debugsrc_dest_path("/dst", "../etc/passwd"), None);
    assert_eq!(debugsrc_dest_path("/dst", "a//b"), None);
}

#[test]
fn generate_debugsrc_mines_a_hardlinked_pair_once() {
    // The comp-dir rewrite lands in the shared inode, so a second pass over
    // the other name has nothing left to match and lists no sources.
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    let primary = root.path().join("usr/bin/qtdiag");
    fs::write(&primary, b"\x7fELF\x02bin").unwrap();
    fs::hard_link(&primary, root.path().join("usr/bin/qtdiag6")).unwrap();

    let entries = scan(root.path()).unwrap();
    let editor = MockDebugEditor::new(vec!["src/main.c".into()]);
    let src_root = tempfile::tempdir().unwrap();
    fs::create_dir_all(src_root.path().join("src")).unwrap();
    fs::write(src_root.path().join("src/main.c"), b"int main(void){return 0;}\n").unwrap();

    let cfg = DebugsrcConfig {
        name: "qttools".into(),
        version: "6.11.2".into(),
        base_dir: "/build".into(),
        source_root: src_root.path().to_path_buf(),
    };
    let outcome = generate_debugsrc(root.path(), &entries, &editor, &cfg).unwrap();

    assert_eq!(editor.calls.borrow().len(), 1, "one inode, one rewrite");
    assert_eq!(editor.calls.borrow()[0], primary);
    assert_eq!(outcome.sources, vec!["/usr/src/debug/qttools-6.11.2/src/main.c"]);
}

#[test]
fn generate_debugsrc_copies_listed_sources() {
    let staging = tempfile::tempdir().unwrap();
    let build = tempfile::tempdir().unwrap();
    touch_binary(staging.path(), "/usr/bin/foo");

    fs::create_dir_all(build.path().join("bc")).unwrap();
    fs::write(build.path().join("bc/main.c"), b"int main(){}\n").unwrap();
    fs::write(build.path().join("bc/util.c"), b"void u(){}\n").unwrap();

    // debugedit emits base-stripped relative paths, listed out of sorted
    // order: the outcome must come back sorted.
    let editor = MockDebugEditor::new(vec!["bc/util.c".into(), "bc/main.c".into()]);
    let cfg = DebugsrcConfig {
        name: "bc".into(),
        version: "1.08.2".into(),
        base_dir: "/build".into(),
        source_root: build.path().to_path_buf(),
    };
    let binaries = vec![ElfScan {
        install_path: "/usr/bin/foo".into(),
        build_id: Some("abcd".into()),
        build_id_error: None,
    }];

    let out = generate_debugsrc(staging.path(), &binaries, &editor, &cfg).unwrap();

    assert_eq!(out.warnings, vec![]);
    assert_eq!(
        out.sources,
        vec![
            "/usr/src/debug/bc-1.08.2/bc/main.c".to_string(),
            "/usr/src/debug/bc-1.08.2/bc/util.c".to_string(),
        ]
    );
    assert_eq!(
        fs::read_to_string(staging.path().join("usr/src/debug/bc-1.08.2/bc/main.c")).unwrap(),
        "int main(){}\n"
    );
    // The editor was pointed at the unstripped binary -- not a .debug file,
    // which does not exist yet at this point in the pass -- and the scratch
    // list beside it was reaped.
    assert_eq!(out.sources.len(), 2);
    assert_eq!(
        editor.calls.borrow().as_slice(),
        [staging.path().join("usr/bin/foo")]
    );
    let srclist = staging.path().join("usr/bin/foo.srclist");
    assert!(!srclist.exists(), "scratch list file removed");
}

#[test]
fn generate_debugsrc_warns_on_absent_source() {
    let staging = tempfile::tempdir().unwrap();
    let build = tempfile::tempdir().unwrap();
    touch_binary(staging.path(), "/usr/bin/foo");

    // One never created on disk (a generated/temporary source), and one that
    // resolves to a directory rather than a regular file. Both are skipped
    // with a warning, not a hard failure.
    fs::create_dir_all(build.path().join("subdir")).unwrap();
    let editor = MockDebugEditor::new(vec!["gen/parser.c".into(), "subdir".into()]);
    let cfg = DebugsrcConfig {
        name: "p".into(),
        version: "1".into(),
        base_dir: "/build".into(),
        source_root: build.path().to_path_buf(),
    };
    let binaries = vec![ElfScan { install_path: "/usr/bin/foo".into(), build_id: None, build_id_error: None }];

    let out = generate_debugsrc(staging.path(), &binaries, &editor, &cfg).unwrap();
    assert!(out.sources.is_empty());
    assert_eq!(out.warnings.len(), 2);
    assert!(out.warnings.iter().all(|w| w.message.contains("absent on disk")));
}

#[test]
fn generate_debugsrc_propagates_unexpected_io_error() {
    // A source path whose parent is a regular file yields ENOTDIR (not
    // NotFound) when stat'd. That is a real failure, not a missing source --
    // it must abort the pass, not degrade to a warning.
    let staging = tempfile::tempdir().unwrap();
    let build = tempfile::tempdir().unwrap();
    touch_binary(staging.path(), "/usr/bin/foo");

    fs::write(build.path().join("notadir"), b"i am a file\n").unwrap();
    let editor = MockDebugEditor::new(vec!["notadir/child.c".into()]);
    let cfg = DebugsrcConfig {
        name: "p".into(),
        version: "1".into(),
        base_dir: "/build".into(),
        source_root: build.path().to_path_buf(),
    };
    let binaries = vec![ElfScan { install_path: "/usr/bin/foo".into(), build_id: None, build_id_error: None }];

    assert!(generate_debugsrc(staging.path(), &binaries, &editor, &cfg).is_err());
}

#[test]
fn generate_debugsrc_warns_on_absolute_or_unsafe_listed_path() {
    // debugedit normally emits base-stripped relative paths; an absolute or
    // traversing entry is rejected defensively so nothing escapes dest.
    let staging = tempfile::tempdir().unwrap();
    let build = tempfile::tempdir().unwrap();
    touch_binary(staging.path(), "/usr/bin/foo");

    let editor = MockDebugEditor::new(vec!["/usr/include/stdio.h".into(), "../escape.c".into()]);
    let cfg = DebugsrcConfig {
        name: "p".into(),
        version: "1".into(),
        base_dir: "/build".into(),
        source_root: build.path().to_path_buf(),
    };
    let binaries = vec![ElfScan { install_path: "/usr/bin/foo".into(), build_id: None, build_id_error: None }];

    let out = generate_debugsrc(staging.path(), &binaries, &editor, &cfg).unwrap();
    assert!(out.sources.is_empty());
    assert_eq!(out.warnings.len(), 2);
    assert!(out.warnings.iter().all(|w| w.message.contains("unsafe or non-relative")));
}

#[test]
fn generate_debugsrc_skips_directory_entries_silently() {
    // debugedit -l lists directory markers (trailing slash) next to files;
    // those are not sources and must be skipped without a warning.
    let staging = tempfile::tempdir().unwrap();
    let build = tempfile::tempdir().unwrap();
    touch_binary(staging.path(), "/usr/bin/foo");
    fs::write(build.path().join("real.c"), b"int x;\n").unwrap();

    let editor = MockDebugEditor::new(vec!["bc/".into(), "build/lib/".into(), "real.c".into()]);
    let cfg = DebugsrcConfig {
        name: "p".into(),
        version: "1".into(),
        base_dir: "/build".into(),
        source_root: build.path().to_path_buf(),
    };
    let binaries = vec![ElfScan { install_path: "/usr/bin/foo".into(), build_id: None, build_id_error: None }];

    let out = generate_debugsrc(staging.path(), &binaries, &editor, &cfg).unwrap();
    assert_eq!(out.sources, vec!["/usr/src/debug/p-1/real.c".to_string()]);
    assert!(out.warnings.is_empty(), "directory entries must be skipped without a warning");
}

#[test]
fn generate_debugsrc_dedupes_sources_shared_across_binaries() {
    let staging = tempfile::tempdir().unwrap();
    let build = tempfile::tempdir().unwrap();
    touch_binary(staging.path(), "/usr/bin/foo");
    touch_binary(staging.path(), "/usr/bin/bar");

    fs::write(build.path().join("common.c"), b"shared\n").unwrap();

    // Both binaries reference the same source file. Newline-separated list
    // here exercises read_source_list's other split arm.
    let editor = MockDebugEditor::with_sep(vec!["common.c".into()], "\n");
    let cfg = DebugsrcConfig {
        name: "x".into(),
        version: "9".into(),
        base_dir: "/build".into(),
        source_root: build.path().to_path_buf(),
    };
    let binaries = vec![
        ElfScan { install_path: "/usr/bin/foo".into(), build_id: None, build_id_error: None },
        ElfScan { install_path: "/usr/bin/bar".into(), build_id: None, build_id_error: None },
    ];

    let out = generate_debugsrc(staging.path(), &binaries, &editor, &cfg).unwrap();
    assert_eq!(out.warnings, vec![]);
    assert_eq!(out.sources, vec!["/usr/src/debug/x-9/common.c".to_string()]);
    assert_eq!(editor.calls.borrow().len(), 2, "both binaries mined");
}

#[test]
fn generate_debugsrc_skips_a_binary_that_is_not_there() {
    let staging = tempfile::tempdir().unwrap();
    let build = tempfile::tempdir().unwrap();
    // Nothing at /usr/bin/foo in staging -> nothing to mine.

    let editor = MockDebugEditor::new(vec![]);
    let cfg = DebugsrcConfig {
        name: "x".into(),
        version: "1".into(),
        base_dir: "/build".into(),
        source_root: build.path().to_path_buf(),
    };
    let binaries = vec![ElfScan { install_path: "/usr/bin/foo".into(), build_id: None, build_id_error: None }];

    let out = generate_debugsrc(staging.path(), &binaries, &editor, &cfg).unwrap();
    assert!(out.sources.is_empty());
    assert!(out.warnings.is_empty());
    assert!(editor.calls.borrow().is_empty(), "editor not invoked without a binary");
}

#[test]
fn elf_with_build_id_fixture_reads_back() {
    assert_eq!(
        read_build_id(&elf_with_build_id(&[0xab, 0xcd, 0x12, 0x34])).unwrap().as_deref(),
        Some("abcd1234")
    );
}

/// Stands in for a separator that rewrites the build-id note of the binary it
/// strips, which would leave the .build-id symlink naming the wrong file.
struct RewritingSeparator(Vec<u8>);

impl Separator for RewritingSeparator {
    fn separate(&self, input: &Path, debug_out: &Path) -> Result<(), pkg_strip::Error> {
        fs::write(debug_out, b"debug").unwrap();
        fs::write(input, &self.0).unwrap();
        Ok(())
    }
}

#[test]
fn strip_entries_errors_when_the_split_changes_the_build_id() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    fs::write(root.path().join("usr/bin/foo"), elf_with_build_id(&[0xab, 0xcd, 0x12, 0x34])).unwrap();
    let entries = scan(root.path()).unwrap();

    let changed = RewritingSeparator(elf_with_build_id(&[0x99, 0x88, 0x77]));
    let err = strip_entries(root.path(), &entries, &changed, &StripConfig::default()).unwrap_err();
    assert!(err.to_string().contains("build-id changed"), "{err}");

    let dropped = RewritingSeparator(elf_read::fixtures::build_elf64(None, &[]));
    fs::write(root.path().join("usr/bin/foo"), elf_with_build_id(&[0xab, 0xcd, 0x12, 0x34])).unwrap();
    let err = strip_entries(root.path(), &entries, &dropped, &StripConfig::default()).unwrap_err();
    assert!(err.to_string().contains("None after"), "{err}");
}

#[test]
fn scan_reports_a_malformed_build_id_note_distinctly() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    fs::write(root.path().join("usr/bin/bad"), common::elf_note(&[0xab, 0xcd], 4096)).unwrap();

    let entries = scan(root.path()).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].build_id, None);
    assert!(entries[0].build_id_error.is_some(), "the parse failure is kept, not coalesced");

    let cfg = StripConfig { warn_missing_build_id: false };
    let outcome = strip_entries(root.path(), &entries, &MockSeparator::new(), &cfg).unwrap();
    assert_eq!(outcome.warnings.len(), 1);
    assert!(outcome.warnings[0].message.contains("build-id unreadable"), "{:?}", outcome.warnings);
    assert!(!outcome.warnings[0].message.contains("no build-id"));
}

/// Writes `list` as the source list, then makes the directory holding it
/// read-only so the scratch list cannot be removed.
struct LockingDebugEditor {
    list: &'static [u8],
}

impl DebugEditor for LockingDebugEditor {
    fn rewrite_and_list(
        &self,
        _elf: &Path,
        _base_dir: &str,
        _dest_dir: &str,
        list_out: &Path,
    ) -> Result<(), pkg_strip::Error> {
        fs::write(list_out, self.list).unwrap();
        let dir = list_out.parent().unwrap();
        fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o555)).unwrap();
        Ok(())
    }
}

fn debugsrc_with_locking_editor(
    list: &'static [u8],
) -> Option<Result<pkg_strip::DebugsrcOutcome, pkg_strip::Error>> {
    let staging = tempfile::tempdir().unwrap();
    let build = tempfile::tempdir().unwrap();
    touch_binary(staging.path(), "/usr/bin/foo");
    fs::write(build.path().join("a.c"), b"int a;\n").unwrap();
    let cfg = DebugsrcConfig {
        name: "p".into(),
        version: "1".into(),
        base_dir: "/build".into(),
        source_root: build.path().to_path_buf(),
    };
    let binaries = vec![ElfScan { install_path: "/usr/bin/foo".into(), build_id: None, build_id_error: None }];
    let res = generate_debugsrc(staging.path(), &binaries, &LockingDebugEditor { list }, &cfg);
    let bin_dir = staging.path().join("usr/bin");
    let locked = bin_dir.join("foo.srclist").exists();
    fs::set_permissions(&bin_dir, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    // With CAP_DAC_OVERRIDE the lock does not hold and there is nothing to test.
    locked.then_some(res)
}

#[test]
fn generate_debugsrc_errors_when_the_scratch_list_cannot_be_removed() {
    let Some(res) = debugsrc_with_locking_editor(b"a.c\0") else { return };
    match res.unwrap_err() {
        pkg_strip::Error::Io { path, source } => {
            assert!(path.ends_with("foo.srclist"));
            assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
        }
        other => panic!("{other}"),
    }
}

#[test]
fn generate_debugsrc_reports_the_list_read_error_before_the_cleanup_error() {
    let Some(res) = debugsrc_with_locking_editor(b"\xff\xfe\0") else { return };
    match res.unwrap_err() {
        pkg_strip::Error::Io { source, .. } => assert_eq!(source.kind(), std::io::ErrorKind::InvalidData),
        other => panic!("{other}"),
    }
}

#[test]
fn strip_entries_accepts_a_preexisting_identical_build_id_link() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    fs::create_dir_all(root.path().join("usr/lib/debug/.build-id/ab")).unwrap();
    fs::write(root.path().join("usr/bin/foo"), elf_with_build_id(&[0xab, 0xcd])).unwrap();
    let link = root.path().join("usr/lib/debug/.build-id/ab/cd.debug");
    std::os::unix::fs::symlink("../../usr/bin/foo.debug", &link).unwrap();

    let entries = scan(root.path()).unwrap();
    let outcome =
        strip_entries(root.path(), &entries, &MockSeparator::new(), &StripConfig::default()).unwrap();
    assert!(outcome.debug_files.contains(&"/usr/lib/debug/.build-id/ab/cd.debug".to_string()));
    assert_eq!(fs::read_link(&link).unwrap().to_str().unwrap(), "../../usr/bin/foo.debug");
}

#[test]
fn strip_entries_rejects_a_preexisting_build_id_link_to_another_file() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    fs::create_dir_all(root.path().join("usr/lib/debug/.build-id/ab")).unwrap();
    fs::write(root.path().join("usr/bin/foo"), elf_with_build_id(&[0xab, 0xcd])).unwrap();
    let link = root.path().join("usr/lib/debug/.build-id/ab/cd.debug");
    std::os::unix::fs::symlink("../../usr/bin/other.debug", &link).unwrap();

    let entries = scan(root.path()).unwrap();
    let err = strip_entries(root.path(), &entries, &MockSeparator::new(), &StripConfig::default())
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("other.debug") && msg.contains("foo.debug"), "{msg}");
}

#[test]
fn generate_debugsrc_keeps_surrounding_whitespace_in_listed_names() {
    let staging = tempfile::tempdir().unwrap();
    let build = tempfile::tempdir().unwrap();
    touch_binary(staging.path(), "/usr/bin/foo");
    fs::write(build.path().join(" a.c "), b"spaced\n").unwrap();
    fs::write(build.path().join("a.c"), b"other\n").unwrap();

    let editor = MockDebugEditor::new(vec![" a.c ".into()]);
    let cfg = DebugsrcConfig {
        name: "p".into(),
        version: "1".into(),
        base_dir: "/build".into(),
        source_root: build.path().to_path_buf(),
    };
    let binaries = vec![ElfScan { install_path: "/usr/bin/foo".into(), build_id: None, build_id_error: None }];
    let out = generate_debugsrc(staging.path(), &binaries, &editor, &cfg).unwrap();
    assert_eq!(out.sources, vec!["/usr/src/debug/p-1/ a.c ".to_string()]);
    assert_eq!(fs::read(staging.path().join("usr/src/debug/p-1/ a.c ")).unwrap(), b"spaced\n");
    assert!(!staging.path().join("usr/src/debug/p-1/a.c").exists());
}

#[test]
fn scan_errors_on_a_non_utf8_elf_name() {
    use std::os::unix::ffi::OsStrExt;
    let root = tempfile::tempdir().unwrap();
    let name = std::ffi::OsStr::from_bytes(b"bad\xff");
    fs::write(root.path().join(name), elf_with_build_id(&[0xab, 0xcd])).unwrap();
    match scan(root.path()).unwrap_err() {
        pkg_strip::Error::NonUtf8Path(p) => assert_eq!(p, root.path().join(name)),
        other => panic!("{other}"),
    }
}

#[test]
fn scan_errors_on_an_unreadable_directory() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let locked = root.path().join("locked");
    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::read_dir(&locked).is_ok();
    let res = scan(root.path());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    if readable {
        return; // CAP_DAC_OVERRIDE: the lock does not hold
    }
    match res.unwrap_err() {
        pkg_strip::Error::Io { path, .. } => assert_eq!(path, locked),
        other => panic!("{other}"),
    }
}

#[test]
fn strip_entries_propagates_a_separator_error() {
    struct Failing;
    impl Separator for Failing {
        fn separate(&self, input: &Path, _: &Path) -> Result<(), pkg_strip::Error> {
            Err(pkg_strip::Error::Separator { input: input.to_path_buf(), message: "boom".into() })
        }
    }
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    fs::write(root.path().join("usr/bin/foo"), elf_with_build_id(&[0xab, 0xcd])).unwrap();
    let entries = scan(root.path()).unwrap();
    let err = strip_entries(root.path(), &entries, &Failing, &StripConfig::default()).unwrap_err();
    assert!(err.to_string().contains("boom"), "{err}");
}

#[test]
fn strip_entries_errors_when_the_debug_dir_cannot_be_created() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    fs::create_dir_all(root.path().join("usr/lib")).unwrap();
    fs::write(root.path().join("usr/lib/debug"), b"a file, not a dir").unwrap();
    fs::write(root.path().join("usr/bin/foo"), elf_with_build_id(&[0xab, 0xcd])).unwrap();
    let entries = scan(root.path()).unwrap();
    let err = strip_entries(root.path(), &entries, &MockSeparator::new(), &StripConfig::default())
        .unwrap_err();
    assert!(matches!(err, pkg_strip::Error::Io { .. }), "{err}");
}

#[test]
fn scan_errors_on_an_unreadable_file() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let f = root.path().join("secret");
    fs::write(&f, b"\x7fELF").unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&f).is_ok() {
        return; // CAP_DAC_OVERRIDE: the file stays readable
    }
    match scan(root.path()).unwrap_err() {
        pkg_strip::Error::Io { path, .. } => assert_eq!(path, f),
        other => panic!("{other}"),
    }
}

#[test]
fn generate_debugsrc_errors_when_the_editor_writes_no_list() {
    struct Silent;
    impl DebugEditor for Silent {
        fn rewrite_and_list(&self, _: &Path, _: &str, _: &str, _: &Path) -> Result<(), pkg_strip::Error> {
            Ok(())
        }
    }
    let staging = tempfile::tempdir().unwrap();
    touch_binary(staging.path(), "/usr/bin/foo");
    let cfg = DebugsrcConfig {
        name: "p".into(),
        version: "1".into(),
        base_dir: "/build".into(),
        source_root: staging.path().to_path_buf(),
    };
    let binaries = vec![ElfScan { install_path: "/usr/bin/foo".into(), build_id: None, build_id_error: None }];
    match generate_debugsrc(staging.path(), &binaries, &Silent, &cfg).unwrap_err() {
        pkg_strip::Error::Io { path, source } => {
            assert!(path.ends_with("foo.srclist"));
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
        }
        other => panic!("{other}"),
    }
}


fn debugsrc_cfg(build: &Path) -> DebugsrcConfig {
    DebugsrcConfig {
        name: "p".into(),
        version: "1".into(),
        base_dir: "/build".into(),
        source_root: build.to_path_buf(),
    }
}

fn foo_binary() -> Vec<ElfScan> {
    vec![ElfScan { install_path: "/usr/bin/foo".into(), build_id: None, build_id_error: None }]
}

#[test]
fn generate_debugsrc_does_not_write_through_a_staged_destination_symlink() {
    let staging = tempfile::tempdir().unwrap();
    let build = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    touch_binary(staging.path(), "/usr/bin/foo");
    fs::write(build.path().join("a.c"), b"src\n").unwrap();
    fs::create_dir_all(build.path().join("sub")).unwrap();
    fs::write(build.path().join("sub/b.c"), b"src\n").unwrap();
    fs::create_dir_all(staging.path().join("usr/src/debug/p-1")).unwrap();
    let victim = outside.path().join("victim");
    std::os::unix::fs::symlink(&victim, staging.path().join("usr/src/debug/p-1/a.c")).unwrap();
    std::os::unix::fs::symlink(outside.path(), staging.path().join("usr/src/debug/p-1/sub")).unwrap();

    let editor = MockDebugEditor::new(vec!["a.c".into(), "sub/b.c".into()]);
    let out = generate_debugsrc(staging.path(), &foo_binary(), &editor, &debugsrc_cfg(build.path())).unwrap();

    assert!(out.sources.is_empty(), "{:?}", out.sources);
    assert_eq!(out.warnings.len(), 2, "{:?}", out.warnings);
    assert!(out.warnings.iter().all(|w| w.message.contains("symlink")));
    assert!(!victim.exists(), "wrote through the file symlink");
    assert!(!outside.path().join("b.c").exists(), "wrote through the directory symlink");
}

#[test]
fn generate_debugsrc_skips_symlinked_and_dangling_sources() {
    let staging = tempfile::tempdir().unwrap();
    let build = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    touch_binary(staging.path(), "/usr/bin/foo");
    fs::write(outside.path().join("secret.c"), b"secret\n").unwrap();
    std::os::unix::fs::symlink(outside.path().join("secret.c"), build.path().join("out.c")).unwrap();
    std::os::unix::fs::symlink(build.path().join("missing.c"), build.path().join("dangling.c")).unwrap();

    let editor = MockDebugEditor::new(vec!["out.c".into(), "dangling.c".into()]);
    let out = generate_debugsrc(staging.path(), &foo_binary(), &editor, &debugsrc_cfg(build.path())).unwrap();

    assert!(out.sources.is_empty());
    assert_eq!(out.warnings.len(), 2);
    assert!(out.warnings.iter().all(|w| w.message.contains("absent on disk")));
    assert!(!staging.path().join("usr/src/debug/p-1/out.c").exists());
    assert!(!staging.path().join("usr/src/debug/p-1/dangling.c").exists());
}

#[test]
fn generate_debugsrc_rejects_absolute_and_nul_split_entries() {
    let staging = tempfile::tempdir().unwrap();
    let build = tempfile::tempdir().unwrap();
    touch_binary(staging.path(), "/usr/bin/foo");
    fs::write(build.path().join("ok.c"), b"x\n").unwrap();

    // An embedded NUL splits the entry; the absolute half is refused.
    let editor = MockDebugEditor::new(vec!["ok.c\0/etc/passwd".into(), "/abs.c".into()]);
    let out = generate_debugsrc(staging.path(), &foo_binary(), &editor, &debugsrc_cfg(build.path())).unwrap();

    assert_eq!(out.sources, vec!["/usr/src/debug/p-1/ok.c".to_string()]);
    assert_eq!(out.warnings.len(), 2, "{:?}", out.warnings);
    assert!(out.warnings.iter().all(|w| w.message.contains("unsafe or non-relative")));
    assert!(!staging.path().join("etc/passwd").exists());
}

#[test]
fn generate_debugsrc_survives_a_huge_listed_entry() {
    let staging = tempfile::tempdir().unwrap();
    let build = tempfile::tempdir().unwrap();
    touch_binary(staging.path(), "/usr/bin/foo");

    let huge = "a".repeat(1 << 20);
    let editor = MockDebugEditor::new(vec![huge]);
    let res = generate_debugsrc(staging.path(), &foo_binary(), &editor, &debugsrc_cfg(build.path()));
    match res {
        Ok(out) => {
            assert!(out.sources.is_empty());
            assert_eq!(out.warnings.len(), 1);
        }
        Err(pkg_strip::Error::Io { .. }) => {}
        Err(other) => panic!("{other}"),
    }
}
