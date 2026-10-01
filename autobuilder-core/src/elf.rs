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

use std::io::Read;
use std::path::Path;

pub use elf_read::DynInfo as ElfDeps;

/// True when `path`'s leading bytes are a recognized architecture-specific
/// binary object: ELF (any `e_type` -- executables, shared objects, and
/// `ET_REL` relocatables alike, with or without a build-id) or classic
/// a.out. The classifier uses this to keep arch objects out of noarch
/// `data` subpackages; it is a content check, not a path or build-id
/// heuristic (relocatable `crt*.o` and unstamped plugin `.so`s carry no
/// build-id). A missing or unreadable file reads as `false` -- the
/// autobuilder produced these artifacts itself, so an unreadable one is a
/// non-fatal skip, consistent with [`read_elf_deps`].
pub fn is_arch_object(path: &Path) -> bool {
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut prefix = [0u8; 4];
    let mut filled = 0;
    while filled < prefix.len() {
        match f.read(&mut prefix[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => return false,
        }
    }
    let prefix = &prefix[..filled];
    elf_read::is_elf(prefix) || is_aout(prefix)
}

/// Classic a.out: the 32-bit `a_info` word at offset 0 carries the magic in
/// its low 16 bits. Recognizes OMAGIC/NMAGIC/ZMAGIC/QMAGIC -- the values
/// binutils and file(1) sniff for. a.out is never cross-endian on a given
/// target; read little-endian for x86_64.
fn is_aout(prefix: &[u8]) -> bool {
    let info = match prefix {
        [a, b, c, d, ..] => u32::from_le_bytes([*a, *b, *c, *d]),
        _ => return false,
    };
    matches!(info & 0xffff, 0o407 | 0o410 | 0o413 | 0o314)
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
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            eprintln!(
                "autobuilder-core: soname-scan: read {}: {e}",
                path.display()
            );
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
            eprintln!(
                "autobuilder-core: soname-scan: read {}: {e}",
                path.display()
            );
            return None;
        }
    }
    // is_elf_file leaves the cursor at offset 4; seed the buffer with the
    // magic and read the rest so the full image parses without a seek.
    let mut buf = b"\x7fELF".to_vec();
    if let Err(e) = f.read_to_end(&mut buf) {
        eprintln!(
            "autobuilder-core: soname-scan: read {}: {e}",
            path.display()
        );
        return None;
    }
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
    fn arch_object_detects_classic_aout_magics() {
        for magic in [0o407u16, 0o410, 0o413, 0o314] {
            let info = (magic as u32).to_le_bytes();
            let (_d, p) = write_tmp(&info);
            assert!(is_arch_object(&p), "a.out magic {magic:o} not detected");
        }
    }

    #[test]
    fn arch_object_rejects_scripts_archives_and_short_files() {
        let (_d, p) = write_tmp(b"#!/bin/sh\necho hi\n");
        assert!(!is_arch_object(&p));
        // `ar` static archive: classified by the `.a` path rule, not here.
        let (_d2, p2) = write_tmp(b"!<arch>\n");
        assert!(!is_arch_object(&p2));
        let (_d3, p3) = write_tmp(b"\x7fE");
        assert!(!is_arch_object(&p3));
    }

    #[test]
    fn arch_object_missing_file_is_false() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_arch_object(&dir.path().join("nope")));
    }
}
