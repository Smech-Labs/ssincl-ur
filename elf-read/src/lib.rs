#![forbid(unsafe_code)]

#[cfg(feature = "fixtures")]
pub mod fixtures;

use std::fs::File;
use std::io::{self, Read};

use object::read::elf::{Dyn, ElfFile, FileHeader};
use object::{Endianness, Object, ObjectSection, elf};

const MAGIC: &[u8; 4] = b"\x7fELF";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not an ELF file")]
    NotElf,
    #[error("malformed ELF: {0}")]
    Malformed(String),
}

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

/// The `.gnu_debuglink` section: the separated debug file's basename and the
/// CRC-32 of that file's contents, as recorded by the stripper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugLink {
    pub name: String,
    pub crc: u32,
}

/// The `.gnu_debuglink` of an ELF image. `Ok(None)` for an ELF that carries
/// no such section; non-ELF data is `Error::NotElf`.
///
/// The section is a NUL-terminated name padded to a 4-byte boundary followed
/// by the CRC in the image's own byte order.
pub fn gnu_debuglink(data: &[u8]) -> Result<Option<DebugLink>, Error> {
    dispatch(data, GnuDebugLink)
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
                    out.needed.push(dyn_str(strtab, "DT_NEEDED", entry.d_val(endian).into())?);
                }
                elf::DT_SONAME => {
                    out.soname = Some(dyn_str(strtab, "DT_SONAME", entry.d_val(endian).into())?);
                }
                elf::DT_NULL => break,
                _ => {}
            }
        }
        Ok(out)
    }
}

fn dyn_str(strtab: object::read::StringTable<'_>, tag: &str, val: u64) -> Result<String, Error> {
    u32::try_from(val)
        .ok()
        .and_then(|off| strtab.get(off).ok())
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .ok_or_else(|| Error::Malformed(format!("{tag} string offset {val:#x} is outside .dynstr")))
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

struct GnuDebugLink;

impl Question for GnuDebugLink {
    type Output = Option<DebugLink>;

    fn ask<H: FileHeader<Endian = Endianness>>(
        self,
        data: &[u8],
    ) -> Result<Option<DebugLink>, Error> {
        let f = ElfFile::<H>::parse(data).map_err(obj_err)?;
        let Some(section) = f.section_by_name(".gnu_debuglink") else {
            return Ok(None);
        };
        let bytes = section.data().map_err(obj_err)?;
        let end = bytes
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| Error::Malformed(".gnu_debuglink name is not NUL-terminated".into()))?;
        let name = std::str::from_utf8(&bytes[..end])
            .map_err(|_| Error::Malformed(".gnu_debuglink name is not utf-8".into()))?
            .to_string();
        let off = (end + 4) & !3;
        let raw: [u8; 4] = bytes
            .get(off..off + 4)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| Error::Malformed(".gnu_debuglink is truncated before its CRC".into()))?;
        let crc = match f.endianness() {
            Endianness::Little => u32::from_le_bytes(raw),
            Endianness::Big => u32::from_be_bytes(raw),
        };
        Ok(Some(DebugLink { name, crc }))
    }
}
