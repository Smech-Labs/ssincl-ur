//! A minimal newc cpio archive, written directly.
//!
//! The read-only-root shape needs an initramfs, and it needs exactly one thing
//! in it: the init that mounts the erofs, overlays the persistence partition
//! and switch_roots. No modules, no shell, no udev.
//!
//! Written here rather than shelled out to `cpio` for the same reason
//! `qemu-img` being absent blocks a qcow2 compose -- a composer's tools have to
//! be packaged, and `cpio` is a dependency this crate does not otherwise have.
//! The newc format is 110 bytes of ASCII hex per entry; the code to emit it is
//! shorter than the code to check for the tool.
//!
//! Uncompressed on purpose. The kernel detects a bare cpio, so an uncompressed
//! image needs no `CONFIG_RD_*` decompressor at all, and the payload is one
//! statically linked binary. Compressing it would trade a kernel-config
//! dependency for a megabyte.

use std::io::Write;
use std::path::Path;

use crate::error::Error;

/// Directories the init expects to exist. It creates what it needs, so these
/// are belt and braces -- but an initramfs with no `/dev` is a confusing thing
/// to debug when the first mount fails.
const DIRS: [&str; 6] = ["dev", "proc", "sys", "lower", "persist", "newroot"];

const MAGIC: &[u8] = b"070701";
const TRAILER: &str = "TRAILER!!!";

/// A file to place in the archive, with its mode.
struct Entry<'a> {
    name: &'a str,
    mode: u32,
    data: Vec<u8>,
}

/// `PT_INTERP`: the program header that names a dynamic loader.
const PT_INTERP: u32 = 3;

const EM_X86_64: usize = 0x3e;

/// Whether the ELF at `path` asks for a dynamic loader, which an initramfs
/// holding nothing but `/init` does not have. Anything that is not a
/// little-endian ELF64 is refused outright: a script needs a shell the
/// archive does not carry either.
pub(crate) fn interpreter(path: &Path) -> Result<bool, Error> {
    let b = std::fs::read(path).map_err(|e| Error::io(path, e))?;
    let not_elf = || Error::Layout(format!("{} is not an x86-64 ELF executable", path.display()));
    if b.len() < 64 || &b[..4] != b"\x7fELF" || b[4] != 2 || b[5] != 1 {
        return Err(not_elf());
    }
    let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as usize;
    if u16_at(0x12) != EM_X86_64 {
        return Err(not_elf());
    }
    let phoff = u64::from_le_bytes(b[0x20..0x28].try_into().map_err(|_| not_elf())?);
    let phoff = usize::try_from(phoff).map_err(|_| not_elf())?;
    let (entsize, count) = (u16_at(0x36), u16_at(0x38));
    for i in 0..count {
        let at = i.checked_mul(entsize).and_then(|o| o.checked_add(phoff));
        let Some(p_type) = at.and_then(|at| b.get(at..at.checked_add(4)?)) else {
            return Err(not_elf());
        };
        if u32::from_le_bytes(p_type.try_into().map_err(|_| not_elf())?) == PT_INTERP {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Build an initramfs at `out` whose `/init` is the binary at `init`.
///
/// Deterministic: fixed mtimes, sequential inode numbers, uid/gid zero. The
/// same init binary yields byte-identical archive bytes.
pub fn build(out: &Path, init: &Path) -> Result<u64, Error> {
    let data = std::fs::read(init).map_err(|e| Error::io(init, e))?;
    let mut entries: Vec<Entry> = DIRS
        .iter()
        .map(|d| Entry {
            name: d,
            mode: 0o040755,
            data: Vec::new(),
        })
        .collect();
    entries.push(Entry {
        name: "init",
        mode: 0o100755,
        data,
    });

    let mut buf: Vec<u8> = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        // Inode numbers start at 1 because 0 reads as unset, and nlink 2 for a
        // directory is what every other cpio writer emits for a leaf dir.
        let nlink = if e.mode & 0o040000 != 0 { 2 } else { 1 };
        write_entry(&mut buf, i as u32 + 1, e.name, e.mode, nlink, &e.data);
    }
    write_entry(&mut buf, 0, TRAILER, 0, 1, &[]);

    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
    }
    let mut f = std::fs::File::create(out).map_err(|e| Error::io(out, e))?;
    f.write_all(&buf).map_err(|e| Error::io(out, e))?;
    Ok(buf.len() as u64)
}

fn write_entry(buf: &mut Vec<u8>, ino: u32, name: &str, mode: u32, nlink: u32, data: &[u8]) {
    // c_namesize counts the terminating NUL; every reader relies on that.
    let namesize = name.len() as u32 + 1;
    buf.extend_from_slice(MAGIC);
    for field in [
        ino,
        mode,
        0, // uid
        0, // gid
        nlink,
        0, // mtime
        data.len() as u32,
        0, // devmajor
        0, // devminor
        0, // rdevmajor
        0, // rdevminor
        namesize,
        0, // c_check, unused by the newc format
    ] {
        buf.extend_from_slice(format!("{field:08X}").as_bytes());
    }
    buf.extend_from_slice(name.as_bytes());
    buf.push(0);
    // The name is padded relative to the start of the header, and the header
    // is 110 bytes -- not a multiple of 4, so this is not the same as padding
    // the name on its own.
    pad4(buf);
    buf.extend_from_slice(data);
    pad4(buf);
}

fn pad4(buf: &mut Vec<u8>) {
    buf.resize(buf.len().next_multiple_of(4), 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn built() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let init = dir.path().join("live-init");
        std::fs::write(&init, b"\x7fELF not really, but bytes are bytes").unwrap();
        let out = dir.path().join("initramfs.img");
        build(&out, &init).unwrap();
        (dir, out)
    }

    /// A minimal ELF64 header with one program header of `p_type`.
    fn elf_with(p_type: u32) -> Vec<u8> {
        let mut b = vec![0u8; 64 + 56];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[0x12] = 0x3e;
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
        b[64..68].copy_from_slice(&p_type.to_le_bytes());
        b
    }

    fn interp_of(bytes: &[u8]) -> Result<bool, Error> {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("init");
        std::fs::write(&p, bytes).unwrap();
        interpreter(&p)
    }

    #[test]
    fn a_loader_header_marks_a_dynamic_init() {
        assert!(interp_of(&elf_with(PT_INTERP)).unwrap());
        assert!(!interp_of(&elf_with(1)).unwrap(), "PT_LOAD alone is static");
    }

    #[test]
    fn a_real_dynamic_binary_is_seen_as_one() {
        assert!(interpreter(Path::new("/bin/sh")).unwrap());
    }

    #[test]
    fn a_script_or_a_truncated_header_is_not_an_init() {
        assert!(matches!(interp_of(b"#!/bin/sh\n"), Err(Error::Layout(m)) if m.contains("not an x86-64 ELF")));
        let mut short = elf_with(1);
        short[0x38..0x3a].copy_from_slice(&9u16.to_le_bytes());
        assert!(interp_of(&short).is_err(), "program headers past the end");
    }

    #[test]
    fn a_hostile_program_header_offset_is_refused_without_a_panic() {
        let mut far = elf_with(PT_INTERP);
        far[0x20..0x28].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(interp_of(&far).is_err());
        let mut wide = elf_with(PT_INTERP);
        wide[0x20..0x28].copy_from_slice(&(u64::MAX - 8).to_le_bytes());
        wide[0x38..0x3a].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(interp_of(&wide).is_err());
    }

    #[test]
    fn an_elf_for_another_machine_is_not_an_init() {
        let mut arm = elf_with(PT_INTERP);
        arm[0x12] = 0xb7;
        assert!(matches!(interp_of(&arm), Err(Error::Layout(m)) if m.contains("not an x86-64 ELF")));
    }

    #[test]
    fn the_archive_starts_with_a_newc_header_and_ends_with_a_trailer() {
        let (_d, out) = built();
        let bytes = std::fs::read(&out).unwrap();
        assert_eq!(&bytes[..6], MAGIC);
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains(TRAILER), "no trailer entry");
        assert!(text.contains("init"), "no init entry");
    }

    #[test]
    fn every_entry_starts_on_a_four_byte_boundary() {
        let (_d, out) = built();
        let bytes = std::fs::read(&out).unwrap();
        // Each magic must land on a multiple of 4; a padding bug shows up here
        // and nowhere else until the kernel refuses the archive.
        let mut found = 0;
        for i in 0..bytes.len().saturating_sub(6) {
            if &bytes[i..i + 6] == MAGIC {
                assert_eq!(i % 4, 0, "header at {i} is not 4-byte aligned");
                found += 1;
            }
        }
        assert_eq!(found, DIRS.len() + 2, "expected one header per entry plus the trailer");
    }

    #[test]
    fn the_same_input_yields_the_same_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let init = dir.path().join("live-init");
        std::fs::write(&init, b"deterministic").unwrap();
        let a = dir.path().join("a.img");
        let b = dir.path().join("b.img");
        build(&a, &init).unwrap();
        build(&b, &init).unwrap();
        assert_eq!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
    }

    #[test]
    fn a_missing_init_binary_is_an_error_naming_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("initramfs.img");
        let missing = dir.path().join("nope");
        let err = build(&out, &missing).unwrap_err();
        assert!(err.to_string().contains("nope"), "error did not name the path: {err}");
    }

    #[test]
    fn each_header_check_refuses_on_its_own() {
        let mut none = elf_with(1);
        none[0x38..0x3a].copy_from_slice(&0u16.to_le_bytes());
        assert!(!interp_of(&none[..64]).unwrap(), "a bare 64-byte header is enough");
        assert!(interp_of(&none[..63]).is_err(), "one byte short of a header");
        let mut magic = elf_with(1);
        magic[1] = b'X';
        assert!(interp_of(&magic).is_err());
        let mut class32 = elf_with(1);
        class32[4] = 1;
        assert!(interp_of(&class32).is_err());
        let mut big = elf_with(1);
        big[5] = 2;
        assert!(interp_of(&big).is_err());
        assert!(interp_of(&elf_with(1)[..20]).is_err());
    }

    #[test]
    fn header_fields_are_read_as_little_endian_pairs() {
        let mut b = elf_with(PT_INTERP);
        b[0x11] = 0xff;
        assert!(interp_of(&b).unwrap(), "a processor-specific e_type is not the machine");
    }

    fn parse(bytes: &[u8]) -> Vec<(u32, u32, u32, String)> {
        let field = |at: usize, i: usize| {
            let h = std::str::from_utf8(&bytes[at + 6 + i * 8..at + 14 + i * 8]).unwrap();
            u32::from_str_radix(h, 16).unwrap()
        };
        let mut out = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let (ino, mode, nlink, size, namesize) =
                (field(at, 0), field(at, 1), field(at, 4), field(at, 6), field(at, 11));
            let name = String::from_utf8_lossy(&bytes[at + 110..at + 109 + namesize as usize]);
            out.push((ino, mode, nlink, name.into_owned()));
            at = (at + 110 + namesize as usize).next_multiple_of(4);
            at = (at + size as usize).next_multiple_of(4);
        }
        out
    }

    #[test]
    fn entries_are_numbered_from_one_and_only_directories_have_two_links() {
        let (_d, out) = built();
        let entries = parse(&std::fs::read(&out).unwrap());
        let mut want: Vec<(u32, u32, u32, String)> = DIRS
            .iter()
            .enumerate()
            .map(|(i, d)| (i as u32 + 1, 0o040755, 2, d.to_string()))
            .collect();
        want.push((7, 0o100755, 1, "init".into()));
        want.push((0, 0, 1, TRAILER.into()));
        assert_eq!(entries, want);
    }
}
