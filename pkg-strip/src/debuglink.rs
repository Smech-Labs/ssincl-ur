//! Verification of the separate-debuginfo linkage a strip pass leaves behind.
//!
//! `eu-strip -f` stamps a `.gnu_debuglink` into the stripped binary holding
//! the debug file's basename and a CRC-32 of its bytes *at that moment*. gdb
//! recomputes that CRC when it opens the debug file and **silently discards**
//! a debug file whose CRC disagrees -- no warning, just unsymbolised frames.
//! So any later step that rewrites the `.debug` invalidates the link without
//! failing anything. This module makes that state detectable.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::{Error, StripWarning, StrippedBinary, under};

const CRC_TABLE: [u32; 256] = crc_table();

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

fn update(mut c: u32, data: &[u8]) -> u32 {
    for b in data {
        c = CRC_TABLE[((c ^ u32::from(*b)) & 0xff) as usize] ^ (c >> 8);
    }
    c
}

fn finish(c: u32) -> u32 {
    c ^ 0xffff_ffff
}

/// CRC-32/ISO-HDLC (zlib's `crc32`, the one `.gnu_debuglink` records) over a
/// file's bytes, read in chunks -- a `.debug` file routinely
/// runs to hundreds of megabytes, so it is never slurped whole.
fn crc32_file(path: &Path) -> Result<u32, Error> {
    let io = |source| Error::Io {
        path: path.to_path_buf(),
        source,
    };
    let mut f = File::open(path).map_err(io)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut c = 0xffff_ffff;
    loop {
        let n = f.read(&mut buf).map_err(io)?;
        if n == 0 {
            return Ok(finish(c));
        }
        c = update(c, &buf[..n]);
    }
}

/// Check that every stripped binary still resolves to the `.debug` file
/// shipped beside it, and report each one that does not.
///
/// An empty result means the debug subpackage is usable. A non-empty one is a
/// pipeline defect, not a property of the package being built: `eu-strip`
/// always writes a correct CRC, so a mismatch means something rewrote the
/// `.debug` after the split (the `debugedit` comp-dir rewrite is the step that
/// did it -- see [`crate::generate_debugsrc`]).
///
/// Deliberately not checked here: a missing build-id. The spec allows a
/// prebuilt blob to ship debuglink-only, so that stays the `strip_entries`
/// warning it already is.
pub fn verify_debug_links(
    staging: &Path,
    stripped: &[StrippedBinary],
) -> Result<Vec<StripWarning>, Error> {
    let mut problems = Vec::new();
    for b in stripped {
        let bin_abs = under(staging, &b.install_path);
        let mut bytes = Vec::new();
        File::open(&bin_abs)
            .and_then(|mut f| f.read_to_end(&mut bytes))
            .map_err(|source| Error::Io {
                path: bin_abs.clone(),
                source,
            })?;
        let problem = |message: String| StripWarning {
            install_path: b.install_path.clone(),
            message,
        };

        // Not `debug_file_path(install_path)`: a hardlink alias ships no
        // `.debug` of its own and its debuglink names the one the inode was
        // stripped under. `strip_entries` recorded which that is.
        let debug_rel = b.debug_file.as_str();
        let expected = debug_rel.rsplit('/').next().unwrap_or(debug_rel).to_string();
        let link = match elf_read::gnu_debuglink(&bytes) {
            Ok(Some(link)) => link,
            Ok(None) => {
                problems.push(problem(
                    "stripped binary carries no .gnu_debuglink; gdb cannot find its .debug"
                        .into(),
                ));
                continue;
            }
            Err(elf_read::Error::NotElf) => continue,
            Err(elf_read::Error::Malformed(msg)) => return Err(Error::Elf(msg)),
        };
        if link.name != expected {
            problems.push(problem(format!(
                ".gnu_debuglink names {:?}, but the shipped debug file is {expected:?}",
                link.name
            )));
            continue;
        }

        let debug_abs = under(staging, debug_rel);
        if !debug_abs.is_file() {
            problems.push(problem(format!(
                ".gnu_debuglink names {expected:?} but no debug file ships at {debug_rel}"
            )));
            continue;
        }
        let actual = crc32_file(&debug_abs)?;
        if actual != link.crc {
            problems.push(problem(format!(
                ".gnu_debuglink CRC {recorded:#010x} does not match {debug_rel} \
                 (actual {actual:#010x}); gdb will silently discard the debug file",
                recorded = link.crc
            )));
        }
    }
    Ok(problems)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crc32(data: &[u8]) -> u32 {
        finish(update(0xffff_ffff, data))
    }

    #[test]
    fn crc32_matches_known_vectors() {
        assert_eq!(crc32(b""), 0x0000_0000);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b"debug"), 0x6ca5_47a7);
        let all: Vec<u8> = (0..=255u8).collect();
        assert_eq!(crc32(&all), 0x2905_8c73);
    }

    #[test]
    fn crc_table_is_the_reflected_0xedb88320_table() {
        let t = crc_table();
        assert_eq!(t, CRC_TABLE);
        assert_eq!((t[0], t[1], t[128], t[255]), (0, 0x7707_3096, 0xedb8_8320, 0x2d02_ef8d));
    }

    #[test]
    fn crc32_file_matches_in_memory_crc() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        assert_eq!(crc32_file(&p).unwrap(), crc32(&data));
    }
}
