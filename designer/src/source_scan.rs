//! Enumerate the files inside a verified source artifact for the
//! pre-build license scan -- WITHOUT extracting anything to disk.
//!
//! The trust model (docs/components/designer.md "license scan
//! gate") requires the daemon to scan exactly the bytes it fetched
//! and verified itself. Reading tar entries in memory keeps the
//! chain of custody trivial and sidesteps every extraction hazard
//! (path traversal, hardlink rebase, permission bits): nothing the
//! archive says ever touches the filesystem. The lone exception is
//! xz, whose decoder is whole-stream; it decompresses to a private
//! temp file under the caller's work dir, which is then read as a
//! plain tar and deleted.
//!
//! Per-file bytes are capped at [`MAX_SCAN_FILE_BYTES`] (the
//! license-mcp per-submission limit); license text lives at the
//! head of a file, so the cap loses nothing the scan ladder could
//! use. Non-regular entries (dirs, links, pax metadata) are
//! skipped -- they carry no license text.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use crate::error::Error;

/// Per-file byte cap, mirroring license-mcp's MAX_FILE_BYTES. A
/// larger file contributes its head only.
pub const MAX_SCAN_FILE_BYTES: usize = 1 << 20; // 1 MiB

/// Compression container detected from magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Container {
    Gzip,
    Xz,
    Bzip2,
    Zstd,
    PlainTar,
}

fn detect_container(path: &Path) -> Result<Container, Error> {
    let mut head = [0u8; 6];
    let n = File::open(path)?.read(&mut head)?;
    let head = &head[..n];
    if head.starts_with(&[0x1f, 0x8b]) {
        Ok(Container::Gzip)
    } else if head.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) {
        Ok(Container::Xz)
    } else if head.starts_with(b"BZh") {
        Ok(Container::Bzip2)
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Ok(Container::Zstd)
    } else {
        // No compression magic: accept it as a plain tar and let
        // the tar reader's own header validation reject garbage.
        Ok(Container::PlainTar)
    }
}

/// Walk every regular-file entry in the (possibly compressed) tar
/// archive at `path`, handing `(label, bytes)` to `sink`. Labels
/// are the entry paths with any leading `./` trimmed. Returns the
/// number of files visited.
///
/// `work_dir` is only touched for xz archives (whole-stream
/// decode to a temp file, deleted before returning).
pub fn for_each_archive_file(
    path: &Path,
    work_dir: &Path,
    sink: &mut dyn FnMut(String, Vec<u8>) -> Result<(), Error>,
) -> Result<usize, Error> {
    match detect_container(path)? {
        Container::Gzip => {
            let r = flate2::read::GzDecoder::new(BufReader::new(File::open(path)?));
            walk_tar(r, sink)
        }
        Container::Bzip2 => {
            let r = bzip2::read::BzDecoder::new(BufReader::new(File::open(path)?));
            walk_tar(r, sink)
        }
        Container::Zstd => {
            let r = zstd::stream::read::Decoder::new(File::open(path)?)?;
            walk_tar(r, sink)
        }
        Container::Xz => {
            std::fs::create_dir_all(work_dir)?;
            let tmp = work_dir.join(format!("{}.tar", ulid::Ulid::new()));
            let result = (|| {
                let mut input = BufReader::new(File::open(path)?);
                let mut out = File::create(&tmp)?;
                lzma_rs::xz_decompress(&mut input, &mut out)
                    .map_err(|e| Error::LicenseScan(format!("xz decompress {}: {e:?}", path.display())))?;
                drop(out);
                walk_tar(BufReader::new(File::open(&tmp)?), sink)
            })();
            let _ = std::fs::remove_file(&tmp);
            result
        }
        Container::PlainTar => walk_tar(BufReader::new(File::open(path)?), sink),
    }
}

fn walk_tar(
    reader: impl Read,
    sink: &mut dyn FnMut(String, Vec<u8>) -> Result<(), Error>,
) -> Result<usize, Error> {
    let mut archive = tar::Archive::new(reader);
    let mut count = 0usize;
    for entry in archive.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let label = {
            let p = entry.path()?;
            let s = p.to_string_lossy();
            s.strip_prefix("./").unwrap_or(&s).to_string()
        };
        if label.is_empty() {
            continue;
        }
        let mut bytes = Vec::new();
        // Cap the read; the tar reader skips the remainder of an
        // entry on its own when the iterator advances.
        entry
            .by_ref()
            .take(MAX_SCAN_FILE_BYTES as u64)
            .read_to_end(&mut bytes)?;
        sink(label, bytes)?;
        count += 1;
    }
    Ok(count)
}

/// Walk every regular file under `dir` (recursively), handing
/// `(label, bytes)` to `sink` with labels relative to `dir`.
/// Symlinks are skipped. Used for `path =` sources (in-tree
/// recipes with local payloads).
pub fn for_each_dir_file(
    dir: &Path,
    sink: &mut dyn FnMut(String, Vec<u8>) -> Result<(), Error>,
) -> Result<usize, Error> {
    fn walk(
        root: &Path,
        dir: &Path,
        sink: &mut dyn FnMut(String, Vec<u8>) -> Result<(), Error>,
        count: &mut usize,
    ) -> Result<(), Error> {
        let mut entries: Vec<_> =
            std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let ft = entry.file_type()?;
            let path = entry.path();
            if ft.is_dir() {
                walk(root, &path, sink, count)?;
            } else if ft.is_file() {
                let label = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .into_owned();
                let mut bytes = Vec::new();
                File::open(&path)?
                    .take(MAX_SCAN_FILE_BYTES as u64)
                    .read_to_end(&mut bytes)?;
                sink(label, bytes)?;
                *count += 1;
            }
        }
        Ok(())
    }
    let mut count = 0usize;
    walk(dir, dir, sink, &mut count)?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tar_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, bytes) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, *bytes).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn collect(path: &Path, work: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        for_each_archive_file(path, work, &mut |label, bytes| {
            out.push((label, bytes));
            Ok(())
        })
        .unwrap();
        out
    }

    #[test]
    fn plain_tar_enumerates_regular_files() {
        let tmp = tempfile::tempdir().unwrap();
        let tarball = tmp.path().join("src.tar");
        std::fs::write(&tarball, tar_bytes(&[
            ("pkg-1.0/LICENSE", b"MIT License"),
            ("pkg-1.0/src/main.c", b"int main(void){}"),
        ]))
        .unwrap();
        let files = collect(&tarball, tmp.path());
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].0, "pkg-1.0/LICENSE");
        assert_eq!(files[0].1, b"MIT License");
        assert_eq!(files[1].0, "pkg-1.0/src/main.c");
    }

    #[test]
    fn gzip_tar_enumerates() {
        let tmp = tempfile::tempdir().unwrap();
        let tarball = tmp.path().join("src.tar.gz");
        let mut enc =
            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&tar_bytes(&[("a/COPYING", b"GPL text here")])).unwrap();
        std::fs::write(&tarball, enc.finish().unwrap()).unwrap();
        let files = collect(&tarball, tmp.path());
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, "a/COPYING");
    }

    #[test]
    fn bzip2_tar_enumerates() {
        let tmp = tempfile::tempdir().unwrap();
        let tarball = tmp.path().join("src.tar.bz2");
        let mut enc =
            bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        enc.write_all(&tar_bytes(&[("a/README", b"hello")])).unwrap();
        std::fs::write(&tarball, enc.finish().unwrap()).unwrap();
        let files = collect(&tarball, tmp.path());
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, "a/README");
    }

    #[test]
    fn zstd_tar_enumerates() {
        let tmp = tempfile::tempdir().unwrap();
        let tarball = tmp.path().join("src.tar.zst");
        let compressed =
            zstd::stream::encode_all(&tar_bytes(&[("a/x.c", b"int x;")])[..], 1).unwrap();
        std::fs::write(&tarball, compressed).unwrap();
        let files = collect(&tarball, tmp.path());
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, "a/x.c");
    }

    #[test]
    fn oversize_entry_contributes_its_head_only() {
        let tmp = tempfile::tempdir().unwrap();
        let big = vec![b'x'; MAX_SCAN_FILE_BYTES + 4096];
        let tarball = tmp.path().join("src.tar");
        std::fs::write(
            &tarball,
            tar_bytes(&[("a/blob.bin", big.as_slice()), ("a/after.c", b"int y;")]),
        )
        .unwrap();
        let files = collect(&tarball, tmp.path());
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].1.len(), MAX_SCAN_FILE_BYTES);
        // The capped read must not desync the tar stream: the next
        // entry still comes out intact.
        assert_eq!(files[1].0, "a/after.c");
        assert_eq!(files[1].1, b"int y;");
    }

    #[test]
    fn non_file_entries_are_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        // A directory entry.
        let mut dir_header = tar::Header::new_gnu();
        dir_header.set_entry_type(tar::EntryType::Directory);
        dir_header.set_size(0);
        dir_header.set_mode(0o755);
        dir_header.set_cksum();
        builder.append_data(&mut dir_header, "pkg/", &b""[..]).unwrap();
        // A symlink entry.
        let mut link_header = tar::Header::new_gnu();
        link_header.set_entry_type(tar::EntryType::Symlink);
        link_header.set_size(0);
        link_header.set_cksum();
        builder
            .append_link(&mut link_header, "pkg/link", "target")
            .unwrap();
        // One real file.
        let mut header = tar::Header::new_gnu();
        header.set_size(5);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, "pkg/real", &b"bytes"[..]).unwrap();
        let tarball = tmp.path().join("src.tar");
        std::fs::write(&tarball, builder.into_inner().unwrap()).unwrap();

        let files = collect(&tarball, tmp.path());
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, "pkg/real");
    }

    #[test]
    fn dot_slash_prefix_is_trimmed_from_labels() {
        let tmp = tempfile::tempdir().unwrap();
        let tarball = tmp.path().join("src.tar");
        std::fs::write(&tarball, tar_bytes(&[("./a/file.c", b"int z;")])).unwrap();
        let files = collect(&tarball, tmp.path());
        assert_eq!(files[0].0, "a/file.c");
    }

    #[test]
    fn dir_walk_labels_relative_and_skips_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("payload");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("LICENSE"), b"ISC").unwrap();
        std::fs::write(root.join("sub/x.c"), b"int x;").unwrap();
        std::os::unix::fs::symlink("LICENSE", root.join("lnk")).unwrap();

        let mut out = Vec::new();
        let n = for_each_dir_file(&root, &mut |label, bytes| {
            out.push((label, bytes));
            Ok(())
        })
        .unwrap();
        assert_eq!(n, 2);
        out.sort();
        assert_eq!(out[0].0, "LICENSE");
        assert_eq!(out[1].0, "sub/x.c");
    }

    #[test]
    fn sink_error_propagates() {
        let tmp = tempfile::tempdir().unwrap();
        let tarball = tmp.path().join("src.tar");
        std::fs::write(&tarball, tar_bytes(&[("a", b"x")])).unwrap();
        let err = for_each_archive_file(&tarball, tmp.path(), &mut |_, _| {
            Err(Error::LicenseScan("sink says no".into()))
        })
        .unwrap_err();
        assert!(err.to_string().contains("sink says no"));
    }
}
