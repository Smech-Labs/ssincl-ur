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
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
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
}
