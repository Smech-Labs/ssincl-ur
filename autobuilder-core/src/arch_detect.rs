//! Per-subpackage arch detection.
//!
//! Specified in `docs/design/arch.md`. A subpackage is `noarch` iff
//! no regular file in it carries an arch-specific binary magic.
//! Otherwise it inherits the package-level target arch.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use autobuilder_classify::{ArchNeutral, ArchSpecific};
use pkg_format::FileEntry;

/// Compute the arch string for a single subpackage's file list.
///
/// `merged_root` is the staging tree the pipeline already
/// materializes for `pkg-payload`; `target_arch` is the package's
/// declared arch (from `recipe.toml`'s `[recipe].arch`, defaulted to
/// the build host's arch upstream).
///
/// `arch_neutral` names paths whose contents are an arch object by
/// magic but payload by intent -- firmware images, prebuilt sample and
/// test binaries. They are skipped, so they cannot by themselves stamp
/// an otherwise arch-neutral tree with the build target. The same set
/// is subtracted from the classifier's arch-object set, so routing and
/// this stamp always agree.
///
/// `arch_specific` is the converse: paths carrying none of the magic
/// below, yet built for one machine -- a kernel inside an erofs image,
/// a bare bzImage. They stamp without their bytes being read. It is
/// consumed here and nowhere else; unlike `arch_neutral` it does not
/// touch the classifier's arch-object set, because a file with no arch
/// magic was never in it.
///
/// `arch_neutral` wins where a recipe names one path in both. That is a
/// contradiction, and the reading that does not stamp a whole tree is
/// the safe one.
pub fn subpackage_arch(
    files: &[FileEntry],
    merged_root: &Path,
    target_arch: &str,
    arch_neutral: &ArchNeutral,
    arch_specific: &ArchSpecific,
) -> String {
    for entry in files {
        let FileEntry::Regular(r) = entry else {
            continue;
        };
        if arch_neutral.matches(&r.path) {
            continue;
        }
        if arch_specific.matches(&r.path) {
            return target_arch.to_string();
        }
        let abs = merged_root.join(r.path.trim_start_matches('/'));
        if is_arch_specific(&abs) {
            return target_arch.to_string();
        }
    }
    "noarch".to_string()
}

/// True iff the file's first bytes match one of the arch-specific
/// magics enumerated in `docs/design/arch.md`: ELF, ar archive,
/// PE/PE32+ (MZ + `PE\0\0` at the offset stored at 0x3C), or Linux
/// a.out (OMAGIC / NMAGIC / ZMAGIC).
///
/// Returns `false` on any IO error or empty file. Callers treat
/// "can't read" as "not arch-specific" -- the staging tree is
/// pipeline-owned, so a read failure here is itself a bug, not a
/// security concern.
pub fn is_arch_specific(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut head = [0u8; 64];
    let Ok(n) = f.read(&mut head) else {
        return false;
    };
    let head = &head[..n];

    if elf_read::is_elf(head) {
        return true;
    }
    if head.len() >= 8 && &head[..8] == b"!<arch>\n" {
        return true;
    }
    if head.len() >= 2 {
        let magic = u16::from_le_bytes([head[0], head[1]]);
        if matches!(magic, 0x0107 | 0x0108 | 0x010B) {
            return true;
        }
    }
    if head.len() >= 0x40 && &head[..2] == b"MZ" {
        let pe_off =
            u32::from_le_bytes(head[0x3C..0x40].try_into().expect("4-byte slice")) as usize;
        let mut pe_sig = [0u8; 4];
        // Try satisfying the read from the buffer first, then fall
        // back to a fresh seek+read. Skipping the file IO when the
        // signature is already in `head` keeps the hot path single-
        // syscall for typical small PE headers.
        if pe_off + 4 <= head.len() {
            pe_sig.copy_from_slice(&head[pe_off..pe_off + 4]);
        } else if f.seek(SeekFrom::Start(pe_off as u64)).is_ok()
            && f.read_exact(&mut pe_sig).is_ok()
        {
            // pe_sig populated
        } else {
            return false;
        }
        if &pe_sig == b"PE\0\0" {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::RegularFile;
    use std::io::Write;

    fn write_file(dir: &Path, rel: &str, bytes: &[u8]) -> std::path::PathBuf {
        let abs = dir.join(rel);
        if let Some(parent) = abs.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let mut f = File::create(&abs).unwrap();
        f.write_all(bytes).unwrap();
        abs
    }

    fn reg(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.to_string(),
            mode: 0o644,
            sha256: "0".repeat(64),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })
    }

    #[test]
    fn elf_is_arch_specific() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(tmp.path(), "bin/x", b"\x7FELF\x02\x01\x01\x00rest");
        assert!(is_arch_specific(&p));
    }

    #[test]
    fn ar_archive_is_arch_specific() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(tmp.path(), "lib/libfoo.a", b"!<arch>\nfooobody");
        assert!(is_arch_specific(&p));
    }

    #[test]
    fn aout_zmagic_is_arch_specific() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(tmp.path(), "bin/old", &[0x0B, 0x01, 0x64, 0x00, 0, 0, 0, 0]);
        assert!(is_arch_specific(&p));
    }

    #[test]
    fn aout_omagic_and_nmagic_too() {
        let tmp = tempfile::tempdir().unwrap();
        let p1 = write_file(tmp.path(), "bin/a", &[0x07, 0x01, 0, 0]);
        let p2 = write_file(tmp.path(), "bin/b", &[0x08, 0x01, 0, 0]);
        assert!(is_arch_specific(&p1));
        assert!(is_arch_specific(&p2));
    }

    #[test]
    fn pe_with_signature_in_head_is_arch_specific() {
        // MZ at 0, e_lfanew=0x40, PE\0\0 at 0x40 (we need >=64 bytes).
        let mut buf = vec![0u8; 0x44];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(tmp.path(), "win/foo.exe", &buf);
        // Only the first 64 bytes are read up front; PE sig at exactly
        // 0x40 needs the seek+read fallback path.
        assert!(is_arch_specific(&p));
    }

    #[test]
    fn pe_with_signature_in_buffered_window() {
        // PE\0\0 at 0x10, still inside the 64-byte head buffer.
        let mut buf = vec![0u8; 0x40];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3C..0x40].copy_from_slice(&0x10u32.to_le_bytes());
        buf[0x10..0x14].copy_from_slice(b"PE\0\0");
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(tmp.path(), "win/inline.exe", &buf);
        assert!(is_arch_specific(&p));
    }

    #[test]
    fn dos_mz_without_pe_signature_is_arch_neutral() {
        // MZ but no PE\0\0 at the offset. Bare DOS executables don't
        // exist in real Linux packages; verifying we don't trip on
        // ambient `MZ` byte pairs.
        let mut buf = vec![0u8; 0x44];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        // Leave 0x40.. as zeros.
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(tmp.path(), "x", &buf);
        assert!(!is_arch_specific(&p));
    }

    #[test]
    fn plaintext_is_arch_neutral() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(tmp.path(), "doc/README", b"Hello, world!\n");
        assert!(!is_arch_specific(&p));
    }

    #[test]
    fn java_class_is_arch_neutral() {
        // CAFEBABE collides with Mach-O FAT but we deliberately don't
        // detect Mach-O in v1; class files must come out as noarch.
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(
            tmp.path(),
            "java/Foo.class",
            &[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 50],
        );
        assert!(!is_arch_specific(&p));
    }

    #[test]
    fn wasm_is_arch_neutral() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(
            tmp.path(),
            "w/x.wasm",
            &[0x00, 0x61, 0x73, 0x6D, 1, 0, 0, 0],
        );
        assert!(!is_arch_specific(&p));
    }

    #[test]
    fn empty_file_is_arch_neutral() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(tmp.path(), "z/empty", &[]);
        assert!(!is_arch_specific(&p));
    }

    #[test]
    fn missing_file_is_arch_neutral() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!is_arch_specific(&tmp.path().join("nope")));
    }

    #[test]
    fn subpackage_arch_doc_only_is_noarch() {
        let tmp = tempfile::tempdir().unwrap();
        write_file(tmp.path(), "usr/share/man/man1/foo.1", b".TH FOO 1\n");
        write_file(tmp.path(), "usr/share/doc/foo/README", b"hello\n");
        let files = vec![
            reg("/usr/share/man/man1/foo.1"),
            reg("/usr/share/doc/foo/README"),
        ];
        assert_eq!(
            subpackage_arch(&files, tmp.path(), "x86_64", &ArchNeutral::default(), &ArchSpecific::default()),
            "noarch"
        );
    }

    #[test]
    fn subpackage_arch_with_one_elf_is_target_arch() {
        let tmp = tempfile::tempdir().unwrap();
        write_file(tmp.path(), "usr/share/man/man1/foo.1", b".TH FOO 1\n");
        write_file(tmp.path(), "usr/bin/foo", b"\x7FELF\x02\x01\x01\x00rest");
        let files = vec![reg("/usr/share/man/man1/foo.1"), reg("/usr/bin/foo")];
        assert_eq!(
            subpackage_arch(&files, tmp.path(), "x86_64", &ArchNeutral::default(), &ArchSpecific::default()),
            "x86_64"
        );
    }

    #[test]
    fn subpackage_arch_ignores_symlinks_and_dirs() {
        // Symlinks and directories aren't read; only Regular entries
        // contribute. An entry that points to nothing on disk shouldn't
        // flip a doc subpackage to arch-specific.
        let tmp = tempfile::tempdir().unwrap();
        write_file(tmp.path(), "usr/share/man/man1/foo.1", b".TH FOO 1\n");
        let files = vec![
            reg("/usr/share/man/man1/foo.1"),
            FileEntry::Symlink(pkg_format::SymlinkEntry {
                path: "/usr/share/man/man1/bar.1".into(),
                target: "foo.1".into(),
                uid: 0,
                gid: 0,
            }),
            FileEntry::Directory(pkg_format::DirectoryEntry {
                path: "/usr/share/man/man1".into(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            }),
        ];
        assert_eq!(
            subpackage_arch(&files, tmp.path(), "aarch64", &ArchNeutral::default(), &ArchSpecific::default()),
            "noarch"
        );
    }

    #[test]
    fn arch_specific_stamps_a_file_carrying_no_magic() {
        // The kernel case: an erofs superblock at offset 0, an x86_64
        // kernel and 2489 modules inside. Detection reads the first 16
        // bytes and correctly sees nothing it knows -- which is exactly
        // why the recipe has to say so.
        let tmp = tempfile::tempdir().unwrap();
        let erofs = "/usr/lib/kernels/7.1.5-stable.erofs";
        write_file(tmp.path(), erofs.trim_start_matches('/'), b"\x00\x00\x00\x00\xe2\xe1\xf5\xe0not-elf");
        let files = vec![reg(erofs)];

        assert_eq!(
            subpackage_arch(&files, tmp.path(), "x86_64", &ArchNeutral::default(), &ArchSpecific::default()),
            "noarch",
            "undeclared, this is the bug the knob exists to fix"
        );

        let declared = ArchSpecific {
            patterns: vec![autobuilder_classify::Pattern::compile("/usr/lib/kernels/*.erofs")],
        };
        assert_eq!(
            subpackage_arch(&files, tmp.path(), "x86_64", &ArchNeutral::default(), &declared),
            "x86_64"
        );
    }

    #[test]
    fn arch_specific_stamps_without_reading_the_file() {
        // The glob is a declaration, not a hint to go looking: a path
        // that does not exist on disk at all still stamps. Anything else
        // would make the knob depend on the very read it exists to
        // bypass.
        let tmp = tempfile::tempdir().unwrap();
        let declared = ArchSpecific {
            patterns: vec![autobuilder_classify::Pattern::compile("/usr/lib/kernels/**")],
        };
        assert_eq!(
            subpackage_arch(
                &[reg("/usr/lib/kernels/absent.erofs")],
                tmp.path(),
                "aarch64",
                &ArchNeutral::default(),
                &declared,
            ),
            "aarch64"
        );
    }

    #[test]
    fn arch_neutral_wins_when_a_path_is_named_by_both() {
        // A recipe stating both about one path is stating a
        // contradiction. Resolve toward not stamping: a wrongly-noarch
        // subpackage is visible on install, a wrongly-stamped one
        // silently duplicates a tree per arch.
        let tmp = tempfile::tempdir().unwrap();
        let p = "/usr/lib/kernels/k.erofs";
        write_file(tmp.path(), p.trim_start_matches('/'), b"not-magic-at-all");
        let pat = |g: &str| autobuilder_classify::Pattern::compile(g);
        assert_eq!(
            subpackage_arch(
                &[reg(p)],
                tmp.path(),
                "x86_64",
                &ArchNeutral { patterns: vec![pat(p)] },
                &ArchSpecific { patterns: vec![pat(p)] },
            ),
            "noarch"
        );
    }

    #[test]
    fn arch_specific_does_not_rescue_a_genuinely_neutral_sibling() {
        // Scoping: the glob binds the files it names, not the
        // subpackage. A doc file next to a declared image stays exactly
        // as arch-neutral as it was, so removing the image from a future
        // release flips the subpackage back to noarch on its own.
        let tmp = tempfile::tempdir().unwrap();
        write_file(tmp.path(), "usr/share/doc/k/README", b"hello\n");
        let declared = ArchSpecific {
            patterns: vec![autobuilder_classify::Pattern::compile("/usr/lib/kernels/**")],
        };
        assert_eq!(
            subpackage_arch(
                &[reg("/usr/share/doc/k/README")],
                tmp.path(),
                "x86_64",
                &ArchNeutral::default(),
                &declared,
            ),
            "noarch"
        );
    }

    #[test]
    fn subpackage_arch_empty_file_list_is_noarch() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            subpackage_arch(&[], tmp.path(), "x86_64", &ArchNeutral::default(), &ArchSpecific::default()),
            "noarch"
        );
    }
}
