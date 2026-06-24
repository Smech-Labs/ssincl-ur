#![forbid(unsafe_code)]

//! The shared ELF preamble: magic check, EI_CLASS dispatch, and the common
//! read-only questions (DT_NEEDED/DT_SONAME, GNU build-id) on the `object`
//! crate. Reads only the bytes a question needs -- `is_elf_file` reads 4
//! bytes; full parses take caller-provided buffers so the caller controls IO.
//! Spec: docs/components/elf-read.md.

#[cfg(feature = "fixtures")]
pub mod fixtures;

use std::fs::File;
use std::io::{self, Read};

use object::read::elf::{Dyn, ElfFile, FileHeader};
use object::{Endianness, Object, elf};

const MAGIC: &[u8; 4] = b"\x7fELF";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not an ELF file")]
    NotElf,
    #[error("malformed ELF: {0}")]
    Malformed(String),
}

/// True when `prefix` begins with the four-byte ELF magic.
pub fn is_elf(prefix: &[u8]) -> bool {
    prefix.len() >= 4 && prefix[..4] == *MAGIC
}

/// Check the 4-byte magic by reading exactly 4 bytes from `f`. Never reads
/// more; a file shorter than 4 bytes is simply not ELF. On `Ok(true)` the
/// cursor sits at offset 4, so a caller can `read_to_end` into a buffer
/// seeded with the magic and parse the whole file without a seek.
pub fn is_elf_file(f: &mut File) -> io::Result<bool> {
    let mut magic = [0u8; 4];
    match f.read_exact(&mut magic) {
        Ok(()) => Ok(magic == *MAGIC),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Elf32,
    Elf64,
}

/// EI_CLASS of an ELF image. `None` for non-ELF data, data too short to
/// carry an ident, or an unknown class byte.
pub fn class(data: &[u8]) -> Option<Class> {
    if !is_elf(data) {
        return None;
    }
    match *data.get(4)? {
        elf::ELFCLASS32 => Some(Class::Elf32),
        elf::ELFCLASS64 => Some(Class::Elf64),
        _ => None,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DynInfo {
    pub needed: Vec<String>,
    pub soname: Option<String>,
}

/// DT_NEEDED and DT_SONAME of an ELF image. An ELF with no dynamic section
/// yields an empty `DynInfo`; non-ELF data is `Error::NotElf`.
pub fn dynamic_deps(data: &[u8]) -> Result<DynInfo, Error> {
    dispatch(data, DynamicDeps)
}

/// The GNU build-id note of an ELF image, raw bytes. `Ok(None)` for an ELF
/// that carries no build-id note; non-ELF data is `Error::NotElf`.
pub fn build_id(data: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    dispatch(data, BuildId)
}

trait Question {
    type Output;
    fn ask<H: FileHeader<Endian = Endianness>>(self, data: &[u8]) -> Result<Self::Output, Error>;
}

fn dispatch<Q: Question>(data: &[u8], q: Q) -> Result<Q::Output, Error> {
    if !is_elf(data) {
        return Err(Error::NotElf);
    }
    match data.get(4) {
        Some(&elf::ELFCLASS32) => q.ask::<elf::FileHeader32<Endianness>>(data),
        Some(&elf::ELFCLASS64) => q.ask::<elf::FileHeader64<Endianness>>(data),
        Some(other) => Err(Error::Malformed(format!("unknown ELF class {other}"))),
        None => Err(Error::Malformed("truncated ident".into())),
    }
}

fn obj_err(e: object::Error) -> Error {
    Error::Malformed(e.to_string())
}

struct DynamicDeps;

impl Question for DynamicDeps {
    type Output = DynInfo;

    fn ask<H: FileHeader<Endian = Endianness>>(self, data: &[u8]) -> Result<DynInfo, Error> {
        let header = H::parse(data).map_err(obj_err)?;
        let endian = header.endian().map_err(obj_err)?;
        let sections = header.sections(endian, data).map_err(obj_err)?;
        let Some((entries, str_index)) = sections.dynamic(endian, data).map_err(obj_err)? else {
            return Ok(DynInfo::default());
        };
        let strtab = sections.strings(endian, data, str_index).map_err(obj_err)?;
        let mut out = DynInfo::default();
        for entry in entries {
            let tag: i64 = entry.d_tag(endian).into();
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
}

struct BuildId;

impl Question for BuildId {
    type Output = Option<Vec<u8>>;

    fn ask<H: FileHeader<Endian = Endianness>>(
        self,
        data: &[u8],
    ) -> Result<Option<Vec<u8>>, Error> {
        let f = ElfFile::<H>::parse(data).map_err(obj_err)?;
        Ok(f.build_id().map_err(obj_err)?.map(<[u8]>::to_vec))
    }
}
