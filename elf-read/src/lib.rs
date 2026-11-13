#![forbid(unsafe_code)]

#[cfg(feature = "fixtures")]
pub mod fixtures;

use std::fs::File;
use std::io::{self, Read};

use object::read::elf::{Dyn, ElfFile, FileHeader, SectionHeader};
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

/// Reads exactly 4 bytes; on `Ok(true)` the cursor is left at offset 4.
pub fn is_elf_file(f: &mut File) -> io::Result<bool> {
    let mut magic = [0u8; 4];
    match f.read_exact(&mut magic) {
        Ok(()) => Ok(magic == *MAGIC),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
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

/// [`dynamic_deps`] of an open file, reading only the byte ranges the answer
/// lives in -- the ELF and section headers, `.dynamic` and the names it
/// points into `.dynstr` -- rather than the whole file. A shared library
/// can run to hundreds of MiB (a browser's libxul, libLLVM); its dynamic
/// section is a few KiB. Every verdict is the one [`dynamic_deps`] gives the
/// same bytes in memory; a read error is `Error::Malformed`.
pub fn dynamic_deps_file(file: &File) -> Result<DynInfo, Error> {
    use object::ReadRef;
    let unreadable = |what: &str| Error::Malformed(format!("cannot read the file's {what}"));
    let cache = object::read::ReadCache::new(file);
    let len = (&cache).len().map_err(|()| unreadable("length"))?;
    let ident = (&cache).read_bytes_at(0, len.min(5)).map_err(|()| unreadable("ident"))?;
    // The same verdicts as `dispatch` gives the same bytes in memory.
    if !is_elf(ident) {
        return Err(Error::NotElf);
    }
    match ident.get(4) {
        Some(&elf::ELFCLASS32) => dynamic_deps_in::<elf::FileHeader32<Endianness>, _>(&cache),
        Some(&elf::ELFCLASS64) => dynamic_deps_in::<elf::FileHeader64<Endianness>, _>(&cache),
        Some(other) => Err(Error::Malformed(format!("unknown ELF class {other}"))),
        None => Err(Error::Malformed("truncated ident".into())),
    }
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
pub fn gnu_debuglink(data: &[u8]) -> Result<Option<DebugLink>, Error> {
    dispatch(data, GnuDebugLink)
}

/// The FDO dlopen-metadata payloads of an ELF image (`SD_ELF_NOTE_DLOPEN`,
/// owner `FDO`, type `0x407c0c0a`): one raw JSON string per note, in file
/// order, for the caller to parse. Empty for an ELF with no such note;
/// non-ELF data is `Error::NotElf`.
pub fn dlopen_notes(data: &[u8]) -> Result<Vec<String>, Error> {
    dispatch(data, DlopenNotes)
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
        dynamic_deps_in::<H, _>(data)
    }
}

/// DT_NEEDED and DT_SONAME through any [`object::ReadRef`]: a whole image in
/// memory, or a [`object::read::ReadCache`] over a file that reads on demand.
fn dynamic_deps_in<'d, H, R>(data: R) -> Result<DynInfo, Error>
where
    H: FileHeader<Endian = Endianness>,
    R: object::ReadRef<'d>,
{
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

fn dyn_str<'d, R: object::ReadRef<'d>>(
    strtab: object::read::StringTable<'d, R>,
    tag: &str,
    val: u64,
) -> Result<String, Error> {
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

const NT_FDO_DLOPEN_METADATA: u32 = 0x407c_0c0a;

struct DlopenNotes;

impl Question for DlopenNotes {
    type Output = Vec<String>;

    fn ask<H: FileHeader<Endian = Endianness>>(self, data: &[u8]) -> Result<Vec<String>, Error> {
        let header = H::parse(data).map_err(obj_err)?;
        let endian = header.endian().map_err(obj_err)?;
        let sections = header.sections(endian, data).map_err(obj_err)?;
        let mut out = Vec::new();
        for section in sections.iter() {
            let Some(notes) = section.notes(endian, data).map_err(obj_err)? else {
                continue;
            };
            for note in notes {
                let note = note.map_err(obj_err)?;
                if note.name() != b"FDO" || note.n_type(endian) != NT_FDO_DLOPEN_METADATA {
                    continue;
                }
                let mut desc = note.desc();
                while let [rest @ .., 0] = desc {
                    desc = rest;
                }
                let json = std::str::from_utf8(desc)
                    .map_err(|_| Error::Malformed("FDO dlopen note is not utf-8".into()))?;
                out.push(json.to_string());
            }
        }
        Ok(out)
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
