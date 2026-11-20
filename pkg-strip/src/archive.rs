//! GCC LTO bytecode in shipped static archives. Spec: debuginfo.md,
//! "What gets stripped". Only archives with an LTO member are touched.

use std::fs;
use std::io::Read;
use std::path::Path;

use object::read::archive::ArchiveFile;
use object::{Object, ObjectSection, ObjectSymbol};

use crate::{install_path_of, under, Error};

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const LTO_SECTION_PREFIXES: [&str; 2] = [".gnu.lto_", ".gnu.debuglto_"];
const SLIM_MARKER: &str = "__gnu_lto_slim";

/// A static archive with at least one member carrying GCC LTO sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LtoArchive {
    /// Path relative to the staging root, with a leading `/`.
    pub install_path: String,
    /// The first member that is slim LTO (bytecode and no code), if any.
    pub slim_member: Option<String>,
}

/// Removes the LTO sections from an archive in place. Implemented by the
/// caller so `objcopy` runs inside pkg-build's sandbox.
pub trait LtoStripper {
    fn strip_lto(&self, archive: &Path) -> Result<(), Error>;
}

/// The canonical objcopy invocation; `argv[0]` is the bare tool name.
pub fn lto_strip_argv(archive: &str) -> Vec<String> {
    [
        "objcopy",
        "-D",
        "-R",
        ".gnu.lto_*",
        "-R",
        ".gnu.debuglto_*",
        "-N",
        "__gnu_lto_v1",
        "-N",
        SLIM_MARKER,
        archive,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

#[derive(Debug, Default, PartialEq, Eq)]
struct LtoContent {
    has_lto: bool,
    slim_member: Option<String>,
}

fn is_lto_section(name: &str) -> bool {
    LTO_SECTION_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn lto_content(path: &Path, data: &[u8]) -> Result<LtoContent, Error> {
    let bad = |message: String| Error::Archive { path: path.to_path_buf(), message };
    let archive = ArchiveFile::parse(data).map_err(|e| bad(e.to_string()))?;
    let mut out = LtoContent::default();
    for member in archive.members() {
        let member = member.map_err(|e| bad(e.to_string()))?;
        let bytes = member.data(data).map_err(|e| bad(e.to_string()))?;
        if !elf_read::is_elf(bytes) {
            continue;
        }
        let name = String::from_utf8_lossy(member.name()).into_owned();
        let obj = object::File::parse(bytes).map_err(|e| bad(format!("member {name}: {e}")))?;
        if !obj.sections().any(|s| s.name().is_ok_and(is_lto_section)) {
            continue;
        }
        out.has_lto = true;
        if out.slim_member.is_none() && obj.symbols().any(|s| s.name() == Ok(SLIM_MARKER)) {
            out.slim_member = Some(name);
        }
    }
    Ok(out)
}

fn read_archive(path: &Path) -> Result<Option<Vec<u8>>, Error> {
    let io = |source| Error::Io { path: path.to_path_buf(), source };
    let mut f = fs::File::open(path).map_err(io)?;
    let mut magic = [0u8; 8];
    match f.read_exact(&mut magic) {
        Ok(()) if magic == *AR_MAGIC => {}
        Ok(()) => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(io(e)),
    }
    let mut data = magic.to_vec();
    f.read_to_end(&mut data).map_err(io)?;
    Ok(Some(data))
}

/// Every archive in the staging tree that carries GCC LTO sections, sorted
/// by install path. Symlinks and thin archives are skipped.
pub fn scan_lto_archives(staging: &Path) -> Result<Vec<LtoArchive>, Error> {
    let mut out = Vec::new();
    scan_dir(staging, staging, &mut out)?;
    out.sort_by(|a, b| a.install_path.cmp(&b.install_path));
    Ok(out)
}

fn scan_dir(root: &Path, dir: &Path, out: &mut Vec<LtoArchive>) -> Result<(), Error> {
    let io = |path: &Path, source| Error::Io { path: path.to_path_buf(), source };
    for entry in fs::read_dir(dir).map_err(|e| io(dir, e))? {
        let path = entry.map_err(|e| io(dir, e))?.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| io(&path, e))?;
        if meta.is_dir() {
            scan_dir(root, &path, out)?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let Some(data) = read_archive(&path)? else {
            continue;
        };
        let content = lto_content(&path, &data)?;
        if content.has_lto {
            out.push(LtoArchive {
                install_path: install_path_of(root, &path)?,
                slim_member: content.slim_member,
            });
        }
    }
    Ok(())
}

/// Strip the LTO sections from each archive. A slim member is refused up
/// front, before anything is rewritten, and an archive that still carries
/// an LTO section afterwards is an error.
pub fn strip_lto_archives(
    staging: &Path,
    archives: &[LtoArchive],
    stripper: &dyn LtoStripper,
) -> Result<(), Error> {
    if let Some(a) = archives.iter().find(|a| a.slim_member.is_some()) {
        return Err(Error::SlimLto {
            path: a.install_path.clone(),
            member: a.slim_member.clone().unwrap_or_default(),
        });
    }
    for a in archives {
        let abs = under(staging, &a.install_path);
        stripper.strip_lto(&abs)?;
        let data = read_archive(&abs)?.ok_or_else(|| Error::Archive {
            path: abs.clone(),
            message: "no longer an archive after the LTO strip".into(),
        })?;
        if lto_content(&abs, &data)?.has_lto {
            return Err(Error::LtoLeft { path: a.install_path.clone() });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lto_section_prefixes() {
        assert!(is_lto_section(".gnu.lto_.decls.1f2e"));
        assert!(is_lto_section(".gnu.debuglto_.debug_info"));
        assert!(!is_lto_section(".gnu.lto"));
        assert!(!is_lto_section(".text"));
        assert!(!is_lto_section(".llvmbc"));
    }
}
