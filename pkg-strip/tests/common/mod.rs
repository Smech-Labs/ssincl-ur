#![allow(dead_code)]

use std::path::Path;
use std::process::Command;

use pkg_strip::{debugedit_argv, eu_strip_argv, DebugEditor, Error, Separator};

pub struct EuStripSeparator;

impl Separator for EuStripSeparator {
    fn separate(&self, input: &Path, debug_out: &Path) -> Result<(), Error> {
        let argv = eu_strip_argv(input.to_str().unwrap(), debug_out.to_str().unwrap());
        let status = Command::new(&argv[0]).args(&argv[1..]).status().map_err(|source| {
            Error::Separator { input: input.to_path_buf(), message: format!("spawning eu-strip: {source}") }
        })?;
        if !status.success() {
            return Err(Error::Separator {
                input: input.to_path_buf(),
                message: format!("eu-strip exited with {status}"),
            });
        }
        Ok(())
    }
}

pub struct DebugeditEditor;

impl DebugEditor for DebugeditEditor {
    fn rewrite_and_list(
        &self,
        elf: &Path,
        base_dir: &str,
        dest_dir: &str,
        list_out: &Path,
    ) -> Result<(), Error> {
        let argv = debugedit_argv(elf.to_str().unwrap(), base_dir, dest_dir, list_out.to_str().unwrap());
        let status = Command::new(&argv[0]).args(&argv[1..]).status().map_err(|source| {
            Error::DebugEdit { input: elf.to_path_buf(), message: format!("spawning debugedit: {source}") }
        })?;
        if !status.success() {
            return Err(Error::DebugEdit {
                input: elf.to_path_buf(),
                message: format!("debugedit exited with {status}"),
            });
        }
        Ok(())
    }
}

/// Minimal ELF64 LE with one named section after `.shstrtab`.
pub fn elf_with_section(name: &str, sh_type: u32, content: &[u8]) -> Vec<u8> {
    let mut shstr = b"\0.shstrtab\0".to_vec();
    shstr.extend_from_slice(name.as_bytes());
    shstr.push(0);
    let shstr_off = 64u64;
    let sec_off = (shstr_off + shstr.len() as u64).next_multiple_of(8);
    let shoff = (sec_off + content.len() as u64).next_multiple_of(8);

    let mut out = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    out.extend_from_slice(&3u16.to_le_bytes());
    out.extend_from_slice(&0x3eu16.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&shoff.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for v in [64u16, 0, 0, 64, 3, 1] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&shstr);
    out.resize(sec_off as usize, 0);
    out.extend_from_slice(content);
    out.resize(shoff as usize, 0);
    out.extend_from_slice(&[0u8; 64]);
    for (name, ty, off, size, align) in
        [(1u32, 3u32, shstr_off, shstr.len() as u64, 1u64), (11, sh_type, sec_off, content.len() as u64, 4)]
    {
        out.extend_from_slice(&name.to_le_bytes());
        out.extend_from_slice(&ty.to_le_bytes());
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&align.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
    }
    out
}

/// ELF carrying a `.note.gnu.build-id`. `desc_len` is the descsz written into
/// the note header; a value past the section end makes the note malformed.
pub fn elf_note(id: &[u8], desc_len: u32) -> Vec<u8> {
    let mut note = Vec::new();
    note.extend_from_slice(&4u32.to_le_bytes());
    note.extend_from_slice(&desc_len.to_le_bytes());
    note.extend_from_slice(&3u32.to_le_bytes());
    note.extend_from_slice(b"GNU\0");
    note.extend_from_slice(id);
    while note.len() % 4 != 0 {
        note.push(0);
    }
    elf_with_section(".note.gnu.build-id", 7, &note)
}

/// ELF carrying a `.gnu_debuglink` naming `file` with `crc`.
pub fn elf_debuglink(file: &str, crc: u32) -> Vec<u8> {
    let mut sec = file.as_bytes().to_vec();
    sec.push(0);
    while sec.len() % 4 != 0 {
        sec.push(0);
    }
    sec.extend_from_slice(&crc.to_le_bytes());
    elf_with_section(".gnu_debuglink", 1, &sec)
}
