use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

pub use elf_read::DynInfo as ElfDeps;

#[derive(Debug, thiserror::Error)]
pub enum ElfError {
    #[error("io error reading {path}: {source}")]
    Io {
        path: std::path::PathBuf,
        source: io::Error,
    },

    #[error("malformed ELF at {path}: {message}")]
    Malformed {
        path: std::path::PathBuf,
        message: String,
    },
}

/// Returns Ok(None) if the file is not ELF (script, text, missing). Errors
/// only on I/O failure or genuinely malformed ELF headers.
pub fn read_deps(path: &Path) -> Result<Option<ElfDeps>, ElfError> {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(ElfError::Io {
                path: path.to_path_buf(),
                source: e,
            });
        }
    };
    // Check only the 4-byte ELF magic first. Most files in an install
    // tree are non-ELF (scripts, fonts, firmware, data blobs) and must
    // not be slurped whole just to be rejected -- that is an unbounded
    // memory/IO cost per scan.
    let is_elf = elf_read::is_elf_file(&mut f).map_err(|e| ElfError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    if !is_elf {
        return Ok(None);
    }
    // Confirmed ELF: read the rest for parsing. is_elf_file left the
    // cursor at offset 4, so seeding the buffer with the magic and
    // appending continues the file -- no seek, no re-read.
    let mut buf = b"\x7fELF".to_vec();
    f.read_to_end(&mut buf).map_err(|e| ElfError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    match elf_read::dynamic_deps(&buf) {
        Ok(deps) => Ok(Some(deps)),
        Err(elf_read::Error::NotElf) => Ok(None),
        Err(elf_read::Error::Malformed(message)) => Err(ElfError::Malformed {
            path: path.to_path_buf(),
            message,
        }),
    }
}
