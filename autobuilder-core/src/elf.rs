//! ELF `DT_NEEDED` / `DT_SONAME` extraction for the soname autodep pass.
//!
//! Runtime requires/provides are derived from real linkage, not from
//! filesystem layout (see `docs/design/autobuilder.md` "Directory
//! co-ownership and runtime requires"). At manifest-emit each shipped ELF
//! object contributes: its `DT_SONAME` becomes a `soname` *provide*; each
//! `DT_NEEDED` becomes a `soname` *require*. Resolution later binds a
//! soname require to whichever package provides that soname.
//!
//! Parsing lives in the shared `elf-read` foundation crate; this module
//! keeps only the autobuilder's log-and-skip policy around it.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub use elf_read::DynInfo as ElfDeps;

/// The one arch-object predicate (docs/design/arch.md "Arch-specific magic
/// bytes"): ELF of any `e_type`, an `ar` archive, or PE/PE32+ (`MZ` plus
/// `PE\0\0` at the `e_lfanew` offset). It feeds both subpackage arch
/// detection and the classifier's `[elf]` set, so the two always agree. A
/// missing or unreadable file reads as `false`: the staging tree is
/// pipeline-owned, so that is a non-fatal skip like [`read_elf_deps`].
pub fn is_arch_object(path: &Path) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut head = Vec::with_capacity(64);
    if (&mut f).take(64).read_to_end(&mut head).is_err() {
        return false;
    }
    if elf_read::is_elf(&head) || head.starts_with(b"!<arch>\n") {
        return true;
    }
    if head.len() < 0x40 || !head.starts_with(b"MZ") {
        return false;
    }
    let pe_off = u32::from_le_bytes([head[0x3C], head[0x3D], head[0x3E], head[0x3F]]) as u64;
    let mut sig = [0u8; 4];
    if f.seek(SeekFrom::Start(pe_off)).is_err() || f.read_exact(&mut sig).is_err() {
        return false;
    }
    &sig == b"PE\0\0"
}

/// Read an ELF object's soname dependencies. Returns `None` for a missing,
/// unreadable, non-ELF, or malformed file -- the autobuilder built these
/// artifacts itself, so anything unparseable is skipped (and logged)
/// rather than aborting the emit. The result is a deterministic function
/// of the bytes on disk.
///
/// The 4-byte magic check happens before any full read: a non-ELF file
/// costs one open and a 4-byte read, never a whole-file slurp.
pub fn read_elf_deps(path: &Path) -> Option<ElfDeps> {
    let buf = read_elf_image(path, "soname-scan")?;
    match elf_read::dynamic_deps(&buf) {
        Ok(deps) => Some(deps),
        Err(e) => {
            eprintln!(
                "autobuilder-core: soname-scan: malformed ELF {}: {e}",
                path.display()
            );
            None
        }
    }
}

/// An ELF object's FDO dlopen-metadata payloads, raw JSON. Empty for a
/// missing, unreadable, non-ELF or malformed file, with the same
/// log-and-skip policy as [`read_elf_deps`].
pub fn read_dlopen_notes(path: &Path) -> Vec<String> {
    let Some(buf) = read_elf_image(path, "dlopen-scan") else {
        return Vec::new();
    };
    elf_read::dlopen_notes(&buf).unwrap_or_else(|e| {
        eprintln!(
            "autobuilder-core: dlopen-scan: malformed ELF {}: {e}",
            path.display()
        );
        Vec::new()
    })
}

fn read_elf_image(path: &Path, label: &str) -> Option<Vec<u8>> {
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            if open_failure_is_logged(&e) {
                eprintln!("autobuilder-core: {label}: read {}: {e}", path.display());
            }
            return None;
        }
    };
    // A directory opens cleanly on Linux but reads as EISDIR; a symlink
    // resolving to one (zoneinfo's `posix -> .`) is non-ELF, not an error.
    if matches!(f.metadata(), Ok(m) if m.is_dir()) {
        return None;
    }
    match elf_read::is_elf_file(&mut f) {
        Ok(true) => {}
        Ok(false) => return None,
        Err(e) => {
            eprintln!("autobuilder-core: {label}: read {}: {e}", path.display());
            return None;
        }
    }
    // is_elf_file leaves the cursor at offset 4; seed the buffer with the
    // magic and read the rest so the full image parses without a seek.
    let mut buf = b"\x7fELF".to_vec();
    if let Err(e) = f.read_to_end(&mut buf) {
        eprintln!("autobuilder-core: {label}: read {}: {e}", path.display());
        return None;
    }
    Some(buf)
}

// A dangling symlink in the staging tree is expected; anything else is worth a log line.
fn open_failure_is_logged(e: &std::io::Error) -> bool {
    e.kind() != std::io::ErrorKind::NotFound
}

#[cfg(test)]
mod tests {
    use super::*;
    use elf_read::fixtures::build_elf64;

    #[test]
    fn open_errors_other_than_not_found_are_skipped() {
        let (_d, p) = write_tmp(&build_elf64(Some("libx.so.1"), &[]));
        assert!(read_elf_deps(&p.join("child")).is_none(), "ENOTDIR");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&p).is_err() {
            assert!(read_elf_deps(&p).is_none(), "EACCES");
        }
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_elf_deps(&p).is_some());
    }

    fn write_tmp(bytes: &[u8]) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("obj");
        std::fs::write(&path, bytes).unwrap();
        (dir, path)
    }

    #[test]
    fn reads_soname_and_needed() {
        let (_d, p) = write_tmp(&build_elf64(
            Some("libfoo.so.2"),
            &["libc.so.6", "libm.so.6"],
        ));
        let deps = read_elf_deps(&p).expect("elf parses");
        assert_eq!(deps.soname.as_deref(), Some("libfoo.so.2"));
        assert_eq!(deps.needed, vec!["libc.so.6", "libm.so.6"]);
    }

    #[test]
    fn no_soname_no_needed_is_empty() {
        let (_d, p) = write_tmp(&build_elf64(None, &[]));
        let deps = read_elf_deps(&p).expect("elf parses");
        assert!(deps.soname.is_none());
        assert!(deps.needed.is_empty());
    }

    #[test]
    fn non_elf_returns_none() {
        let (_d, p) = write_tmp(b"#!/bin/sh\necho hi\n");
        assert!(read_elf_deps(&p).is_none());
    }

    #[test]
    fn short_non_elf_returns_none() {
        let (_d, p) = write_tmp(b"\x7fE");
        assert!(read_elf_deps(&p).is_none());
    }

    #[test]
    fn truncated_elf_is_logged_and_skipped() {
        // Magic alone passes is_elf_file; the full parse then fails as
        // malformed and the file is skipped, not fatal.
        let (_d, p) = write_tmp(b"\x7fELF");
        assert!(read_elf_deps(&p).is_none());
    }

    #[test]
    fn missing_file_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_elf_deps(&dir.path().join("nope")).is_none());
    }

    #[test]
    fn directory_returns_none_without_eisdir() {
        // A symlink-to-directory (e.g. zoneinfo's `posix -> .`) resolves to a
        // dir; it opens cleanly but is non-ELF, so it skips quietly.
        let dir = tempfile::tempdir().unwrap();
        assert!(read_elf_deps(dir.path()).is_none());
    }

    #[test]
    fn arch_object_detects_elf_regardless_of_type_or_build_id() {
        // Full ET_REL relocatable (crt*.o shape) -- no build-id note.
        let (_d, p) = write_tmp(&build_elf64(None, &[]));
        assert!(is_arch_object(&p));
        // Bare magic alone is enough; the classifier only needs the verdict.
        let (_d2, p2) = write_tmp(b"\x7fELF\x02\x01\x01\x00");
        assert!(is_arch_object(&p2));
    }

    #[test]
    fn arch_object_magic_table() {
        let mut pe_far = vec![0u8; 0x44];
        pe_far[..2].copy_from_slice(b"MZ");
        pe_far[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe_far[0x40..].copy_from_slice(b"PE\0\0");
        let mut pe_near = vec![0u8; 0x40];
        pe_near[..2].copy_from_slice(b"MZ");
        pe_near[0x3C..0x40].copy_from_slice(&0x10u32.to_le_bytes());
        pe_near[0x10..0x14].copy_from_slice(b"PE\0\0");
        let mut dos = pe_far.clone();
        dos[0x40..].copy_from_slice(&[0; 4]);
        let mut pe_past_eof = pe_far.clone();
        pe_past_eof[0x3C..0x40].copy_from_slice(&0x1000u32.to_le_bytes());
        let cases: &[(&str, &[u8], bool)] = &[
            ("elf", b"\x7fELF\x02\x01\x01\x00rest", true),
            ("ar", b"!<arch>\n", true),
            ("ar with member", b"!<arch>\nfoo.o/  body", true),
            ("pe sig past head", &pe_far, true),
            ("pe sig inside head", &pe_near, true),
            ("dos mz without pe", &dos, false),
            ("pe offset past eof", &pe_past_eof, false),
            ("short mz", b"MZ\x90\x00", false),
            ("aout omagic", &[0x07, 0x01, 0x64, 0x00, 0, 0, 0, 0], false),
            ("aout nmagic", &[0x08, 0x01, 0, 0], false),
            ("aout zmagic", &[0x0B, 0x01, 0x64, 0x00], false),
            ("aout qmagic", &[0xCC, 0x00, 0x64, 0x00], false),
            ("script", b"#!/bin/sh\necho hi\n", false),
            ("short elf", b"\x7fE", false),
            ("short ar", b"!<arch>", false),
            ("java class", &[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 50], false),
            ("wasm", &[0x00, 0x61, 0x73, 0x6D, 1, 0, 0, 0], false),
            ("empty", b"", false),
        ];
        for (name, bytes, want) in cases {
            let (_d, p) = write_tmp(bytes);
            assert_eq!(is_arch_object(&p), *want, "{name}");
        }
    }

    #[test]
    fn arch_object_directory_is_false() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_arch_object(dir.path()));
    }

    #[test]
    fn arch_object_missing_file_is_false() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_arch_object(&dir.path().join("nope")));
    }

    #[test]
    fn only_a_missing_file_opens_quietly() {
        use std::io::{Error, ErrorKind};
        assert!(!open_failure_is_logged(&Error::from(ErrorKind::NotFound)));
        assert!(open_failure_is_logged(&Error::from(ErrorKind::PermissionDenied)));
        assert!(open_failure_is_logged(&Error::from(ErrorKind::NotADirectory)));
    }
}
