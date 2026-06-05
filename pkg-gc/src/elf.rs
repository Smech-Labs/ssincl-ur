use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use object::Endianness;
use object::elf;
use object::read::elf::{Dyn, FileHeader};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ElfDeps {
    pub soname: Option<String>,
    pub needed: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ElfError {
    #[error("io error reading {path}: {source}")]
    Io { path: std::path::PathBuf, source: io::Error },

    #[error("malformed ELF at {path}: {message}")]
    Malformed { path: std::path::PathBuf, message: String },
}

/// Returns Ok(None) if the file is not ELF (script, text, missing). Errors
/// only on I/O failure or genuinely malformed ELF headers.
pub fn read_deps(path: &Path) -> Result<Option<ElfDeps>, ElfError> {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ElfError::Io { path: path.to_path_buf(), source: e }),
    };
    // Read only the 4-byte ELF magic first. Most files in an install
    // tree are non-ELF (scripts, fonts, firmware, data blobs) and must
    // not be slurped whole just to be rejected -- that is an unbounded
    // memory/IO cost per scan. A file shorter than 4 bytes can't be ELF.
    let mut magic = [0u8; 4];
    if let Err(e) = f.read_exact(&mut magic) {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            return Ok(None);
        }
        return Err(ElfError::Io { path: path.to_path_buf(), source: e });
    }
    if &magic != b"\x7fELF" {
        return Ok(None);
    }
    // Confirmed ELF: read the rest for section parsing. The cursor is at
    // offset 4, so appending continues the file -- no seek, no re-read.
    let mut buf = magic.to_vec();
    f.read_to_end(&mut buf)
        .map_err(|e| ElfError::Io { path: path.to_path_buf(), source: e })?;
    parse(&buf, path).map(Some)
}

fn parse(data: &[u8], path: &Path) -> Result<ElfDeps, ElfError> {
    let class = *data.get(4).ok_or_else(|| ElfError::Malformed {
        path: path.to_path_buf(),
        message: "truncated ident".into(),
    })?;
    match class {
        elf::ELFCLASS32 => parse_with::<elf::FileHeader32<Endianness>>(data, path),
        elf::ELFCLASS64 => parse_with::<elf::FileHeader64<Endianness>>(data, path),
        other => Err(ElfError::Malformed {
            path: path.to_path_buf(),
            message: format!("unknown ELF class {other}"),
        }),
    }
}

fn parse_with<H: FileHeader<Endian = Endianness>>(
    data: &[u8],
    path: &Path,
) -> Result<ElfDeps, ElfError> {
    let header = H::parse(data).map_err(|e| ElfError::Malformed {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    let endian = header.endian().map_err(|e| ElfError::Malformed {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    let sections = header.sections(endian, data).map_err(|e| ElfError::Malformed {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    let dyn_table = sections
        .dynamic(endian, data)
        .map_err(|e| ElfError::Malformed { path: path.to_path_buf(), message: e.to_string() })?.map(|(entries, str_index)| (entries, str_index));
    let Some((entries, str_index)) = dyn_table else {
        return Ok(ElfDeps::default());
    };
    let strtab = sections
        .strings(endian, data, str_index)
        .map_err(|e| ElfError::Malformed { path: path.to_path_buf(), message: e.to_string() })?;
    let mut out = ElfDeps::default();
    for entry in entries {
        let tag = entry.d_tag(endian).into();
        match tag {
            elf::DT_NEEDED => {
                let val = entry.d_val(endian).into();
                if let Ok(name) = strtab.get(val as u32) {
                    out.needed.push(String::from_utf8_lossy(name).into_owned());
                }
            }
            elf::DT_SONAME => {
                let val = entry.d_val(endian).into();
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
