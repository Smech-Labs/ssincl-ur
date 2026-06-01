//! ELF `DT_NEEDED` / `DT_SONAME` extraction for the soname autodep pass.
//!
//! Runtime requires/provides are derived from real linkage, not from
//! filesystem layout (see `docs/design/autobuilder.md` "Directory
//! co-ownership and runtime requires"). At manifest-emit each shipped ELF
//! object contributes: its `DT_SONAME` becomes a `soname` *provide*; each
//! `DT_NEEDED` becomes a `soname` *require*. Resolution later binds a
//! soname require to whichever package provides that soname.

use std::path::Path;

use object::Endianness;
use object::elf;
use object::read::elf::{Dyn, FileHeader};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ElfDeps {
    /// This object's own `DT_SONAME`, if it declares one (shared libs do).
    pub soname: Option<String>,
    /// The `DT_NEEDED` sonames this object links at runtime.
    pub needed: Vec<String>,
}

/// Read an ELF object's soname dependencies. Returns `None` for a missing,
/// unreadable, non-ELF, or malformed file -- the autobuilder built these
/// artifacts itself, so anything unparseable is skipped (and logged)
/// rather than aborting the emit. The result is a deterministic function
/// of the bytes on disk.
pub fn read_elf_deps(path: &Path) -> Option<ElfDeps> {
    let buf = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            eprintln!("autobuilder-core: soname-scan: read {}: {e}", path.display());
            return None;
        }
    };
    if buf.len() < 4 || &buf[0..4] != b"\x7fELF" {
        return None;
    }
    match parse(&buf) {
        Ok(deps) => Some(deps),
        Err(message) => {
            eprintln!("autobuilder-core: soname-scan: malformed ELF {}: {message}", path.display());
            None
        }
    }
}

fn parse(data: &[u8]) -> Result<ElfDeps, String> {
    match *data.get(4).ok_or("truncated ident")? {
        elf::ELFCLASS32 => parse_with::<elf::FileHeader32<Endianness>>(data),
        elf::ELFCLASS64 => parse_with::<elf::FileHeader64<Endianness>>(data),
        other => Err(format!("unknown ELF class {other}")),
    }
}

fn parse_with<H: FileHeader<Endian = Endianness>>(data: &[u8]) -> Result<ElfDeps, String> {
    let header = H::parse(data).map_err(|e| e.to_string())?;
    let endian = header.endian().map_err(|e| e.to_string())?;
    let sections = header.sections(endian, data).map_err(|e| e.to_string())?;
    let Some((entries, str_index)) = sections.dynamic(endian, data).map_err(|e| e.to_string())?
    else {
        return Ok(ElfDeps::default());
    };
    let strtab = sections.strings(endian, data, str_index).map_err(|e| e.to_string())?;
    let mut out = ElfDeps::default();
    for entry in entries {
        let tag = entry.d_tag(endian).into();
        match tag {
            elf::DT_NEEDED => {
                let val: u64 = entry.d_val(endian).into();
                if let Ok(name) = strtab.get(val as u32) {
                    out.needed.push(String::from_utf8_lossy(name).into_owned());
                }
            }
            elf::DT_SONAME => {
                let val: u64 = entry.d_val(endian).into();
                if let Ok(name) = strtab.get(val as u32) {
                    out.soname = Some(String::from_utf8_lossy(name).into_owned());
                }
            }
            elf::DT_NULL => break,
            _ => {}
        }
    }
    Ok(out)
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
        let (_d, p) = write_tmp(&build_elf64(Some("libfoo.so.2"), &["libc.so.6", "libm.so.6"]));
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
    fn missing_file_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_elf_deps(&dir.path().join("nope")).is_none());
    }
}
