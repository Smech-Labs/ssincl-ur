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
    use crate::test_elf::build_elf64;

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
}
