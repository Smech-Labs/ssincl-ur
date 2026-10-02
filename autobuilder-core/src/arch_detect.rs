//! Per-subpackage arch detection.
//!
//! Specified in `docs/design/arch.md`. A subpackage is `noarch` iff
//! no regular file in it is an arch object ([`crate::elf::is_arch_object`]).
//! Otherwise it inherits the package-level target arch.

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
        if crate::pipeline::resolve_in_root(merged_root, &r.path)
            .is_some_and(|abs| crate::elf::is_arch_object(&abs))
        {
            return target_arch.to_string();
        }
    }
    "noarch".to_string()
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
        let mut f = std::fs::File::create(&abs).unwrap();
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
    fn aout_magic_data_file_stays_noarch() {
        let tmp = tempfile::tempdir().unwrap();
        let mut files = Vec::new();
        for (i, head) in [[0x07u8, 0x01], [0x0B, 0x01], [0xCC, 0x00], [0x08, 0x01]].iter().enumerate() {
            let rel = format!("usr/share/foo/data{i}.bin");
            write_file(tmp.path(), &rel, &[head[0], head[1], 0x64, 0x00, 0, 0, 0, 0]);
            files.push(reg(&format!("/{rel}")));
        }
        let arch = subpackage_arch(
            &files,
            tmp.path(),
            "x86_64",
            &ArchNeutral::default(),
            &ArchSpecific::default(),
        );
        assert_eq!(arch, "noarch");
    }

    #[test]
    fn symlink_to_a_host_dir_is_never_sniffed() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tempfile::tempdir().unwrap();
        write_file(host.path(), "libfoo.so", b"\x7fELF\x02\x01\x01\x00");
        std::fs::create_dir_all(tmp.path().join("usr")).unwrap();
        std::os::unix::fs::symlink(host.path(), tmp.path().join("usr/lib64")).unwrap();
        let arch = subpackage_arch(
            &[reg("/usr/lib64/libfoo.so")],
            tmp.path(),
            "x86_64",
            &ArchNeutral::default(),
            &ArchSpecific::default(),
        );
        assert_eq!(arch, "noarch");
    }

    #[test]
    fn ar_and_pe_stamp_target_arch() {
        let mut pe = vec![0u8; 0x44];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..].copy_from_slice(b"PE\0\0");
        for (rel, bytes) in [
            ("usr/lib64/libfoo.a", b"!<arch>\nbody".as_slice()),
            ("usr/lib/systemd/boot/efi/x.efi", pe.as_slice()),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            write_file(tmp.path(), rel, bytes);
            let arch = subpackage_arch(
                &[reg(&format!("/{rel}"))],
                tmp.path(),
                "x86_64",
                &ArchNeutral::default(),
                &ArchSpecific::default(),
            );
            assert_eq!(arch, "x86_64", "{rel}");
        }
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
