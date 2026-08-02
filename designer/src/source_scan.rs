//! Enumerate the files inside a verified source artifact for the
//! pre-build license and malware scans -- WITHOUT extracting anything
//! to disk.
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
//! use.
//!
//! Two walks, one implementation. [`for_each_archive_entry`] reports
//! every entry with the header the archive actually carried;
//! [`for_each_archive_file`] is the license path's older view, regular
//! files only. The license scan wants text and nothing else, while the
//! malware scan's `archive.anomaly` rule exists precisely to notice the
//! entries that carry no text: a setuid bit, a symlink pointing out of
//! the tree, a device node. Those are choices someone made, and they
//! are invisible in a `(path, bytes)` sink.
//!
//! Header facts are reported as `autobuilder_malware::EntryMeta` rather
//! than a local mirror of it. Designer already links that crate for the
//! gate itself, and a parallel enum plus a conversion function is the
//! "almost the same" duplication the workspace notes warn about.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use autobuilder_malware::{EntryKind, EntryMeta};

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
    let mut files = 0usize;
    for_each_archive_entry(path, work_dir, &mut |label, meta, bytes| {
        if meta.kind != EntryKind::Regular {
            return Ok(());
        }
        files += 1;
        sink(label, bytes)
    })?;
    Ok(files)
}

/// Walk every entry in the (possibly compressed) tar archive at `path`,
/// handing `(label, meta, bytes)` to `sink`. Labels are the entry paths
/// with any leading `./` trimmed. Non-regular entries are reported with
/// empty `bytes` -- they have no content, only headers, and the headers
/// are the point. Returns the number of entries visited.
///
/// Header-only tar records (pax extended headers, GNU long-name
/// records) are skipped: they describe the next entry rather than
/// being one, and reporting them would put the tar format's own
/// scaffolding in front of a detector as though the archive's author
/// had chosen it.
///
/// `work_dir` is only touched for xz archives (whole-stream decode to a
/// temp file, deleted before returning).
pub fn for_each_archive_entry(
    path: &Path,
    work_dir: &Path,
    sink: &mut dyn FnMut(String, EntryMeta, Vec<u8>) -> Result<(), Error>,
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

/// Map a tar entry type onto the detector-facing vocabulary. Sparse and
/// contiguous files are regular files with a storage trick; the tar
/// reader hands back their logical contents either way.
fn entry_kind(t: tar::EntryType) -> Option<EntryKind> {
    use tar::EntryType as T;
    match t {
        T::Regular | T::Continuous | T::GNUSparse => Some(EntryKind::Regular),
        T::Directory => Some(EntryKind::Directory),
        T::Symlink => Some(EntryKind::Symlink),
        T::Link => Some(EntryKind::Hardlink),
        T::Char | T::Block => Some(EntryKind::Device),
        T::Fifo => Some(EntryKind::Fifo),
        // Header-only records describing the NEXT entry.
        T::XHeader | T::XGlobalHeader | T::GNULongName | T::GNULongLink => None,
        _ => Some(EntryKind::Other),
    }
}

fn walk_tar(
    reader: impl Read,
    sink: &mut dyn FnMut(String, EntryMeta, Vec<u8>) -> Result<(), Error>,
) -> Result<usize, Error> {
    let mut archive = tar::Archive::new(reader);
    let mut count = 0usize;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let Some(kind) = entry_kind(entry.header().entry_type()) else {
            continue;
        };
        // Read every header fact before touching the entry mutably.
        // A corrupt mode or size field is reported as it was found
        // rather than defaulted: the archive said what it said.
        let mode = entry.header().mode().unwrap_or(0);
        let size = entry.header().size().unwrap_or(0);
        let link_target = entry
            .link_name()
            .ok()
            .flatten()
            .map(|p| p.to_string_lossy().into_owned());
        let label = {
            let p = entry.path()?;
            let s = p.to_string_lossy();
            s.strip_prefix("./").unwrap_or(&s).to_string()
        };
        if label.is_empty() {
            continue;
        }
        let mut bytes = Vec::new();
        if kind == EntryKind::Regular {
            // Cap the read; the tar reader skips the remainder of an
            // entry on its own when the iterator advances.
            entry
                .by_ref()
                .take(MAX_SCAN_FILE_BYTES as u64)
                .read_to_end(&mut bytes)?;
        }
        sink(
            label,
            EntryMeta {
                mode,
                kind,
                link_target,
                size,
            },
            bytes,
        )?;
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
    let mut files = 0usize;
    for_each_dir_entry(dir, &mut |label, meta, bytes| {
        if meta.kind != EntryKind::Regular {
            return Ok(());
        }
        files += 1;
        sink(label, bytes)
    })?;
    Ok(files)
}

/// Walk everything under `dir` recursively, handing
/// `(label, meta, bytes)` to `sink` with labels relative to `dir`.
///
/// Symlinks are reported with their target rather than skipped, and
/// regular files carry their real mode. A recipe's in-tree payload is
/// checked into the recipe repo by a human, so a setuid bit or a link
/// pointing at `/etc` there is at least as interesting as the same
/// thing inside an upstream tarball.
pub fn for_each_dir_entry(
    dir: &Path,
    sink: &mut dyn FnMut(String, EntryMeta, Vec<u8>) -> Result<(), Error>,
) -> Result<usize, Error> {
    fn walk(
        root: &Path,
        dir: &Path,
        sink: &mut dyn FnMut(String, EntryMeta, Vec<u8>) -> Result<(), Error>,
        count: &mut usize,
    ) -> Result<(), Error> {
        let mut entries: Vec<_> =
            std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let ft = entry.file_type()?;
            let path = entry.path();
            let label = || {
                path.strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .into_owned()
            };
            if ft.is_dir() {
                walk(root, &path, sink, count)?;
            } else if ft.is_symlink() {
                // Never followed -- read the link itself. Following it
                // would scan whatever it points at, which is the exact
                // confusion the anomaly rule is looking for.
                let target = std::fs::read_link(&path)
                    .ok()
                    .map(|t| t.to_string_lossy().into_owned());
                sink(
                    label(),
                    EntryMeta {
                        mode: 0o777,
                        kind: EntryKind::Symlink,
                        link_target: target,
                        size: 0,
                    },
                    Vec::new(),
                )?;
                *count += 1;
            } else if ft.is_file() {
                use std::os::unix::fs::PermissionsExt;
                let md = entry.metadata()?;
                let mut bytes = Vec::new();
                File::open(&path)?
                    .take(MAX_SCAN_FILE_BYTES as u64)
                    .read_to_end(&mut bytes)?;
                sink(
                    label(),
                    EntryMeta {
                        mode: md.permissions().mode(),
                        kind: EntryKind::Regular,
                        link_target: None,
                        size: md.len(),
                    },
                    bytes,
                )?;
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

    fn collect_entries(path: &Path, work: &Path) -> Vec<(String, EntryMeta)> {
        let mut out = Vec::new();
        for_each_archive_entry(path, work, &mut |label, meta, _| {
            out.push((label, meta));
            Ok(())
        })
        .unwrap();
        out
    }

    /// The headers the anomaly rule reads must survive the walk. Before
    /// this the sink was `(path, bytes)`, so a setuid bit, a symlink
    /// target and a device node were all invisible and the rule could
    /// only ever fire on path shape.
    #[test]
    fn entry_walk_reports_mode_kind_and_link_target() {
        let tmp = tempfile::tempdir().unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let mut suid = tar::Header::new_gnu();
        suid.set_size(2);
        suid.set_mode(0o4755);
        suid.set_cksum();
        builder.append_data(&mut suid, "pkg/tool", &b"hi"[..]).unwrap();

        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_size(0);
        link.set_cksum();
        builder
            .append_link(&mut link, "pkg/escape", "../../../etc/passwd")
            .unwrap();

        let mut dev = tar::Header::new_gnu();
        dev.set_entry_type(tar::EntryType::Char);
        dev.set_size(0);
        dev.set_cksum();
        builder.append_data(&mut dev, "pkg/null", &b""[..]).unwrap();

        let tarball = tmp.path().join("src.tar");
        std::fs::write(&tarball, builder.into_inner().unwrap()).unwrap();

        let entries = collect_entries(&tarball, tmp.path());
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].0, "pkg/tool");
        assert_eq!(entries[0].1.mode & 0o7777, 0o4755);
        assert_eq!(entries[0].1.kind, EntryKind::Regular);
        assert_eq!(entries[1].1.kind, EntryKind::Symlink);
        assert_eq!(
            entries[1].1.link_target.as_deref(),
            Some("../../../etc/passwd")
        );
        assert_eq!(entries[2].1.kind, EntryKind::Device);
    }

    /// The license path must not notice any of this: it asked for
    /// regular files and still gets exactly those.
    #[test]
    fn the_file_walk_still_sees_only_regular_files() {
        let tmp = tempfile::tempdir().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_size(0);
        link.set_cksum();
        builder.append_link(&mut link, "pkg/l", "t").unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_size(3);
        h.set_mode(0o644);
        h.set_cksum();
        builder.append_data(&mut h, "pkg/f", &b"abc"[..]).unwrap();
        let tarball = tmp.path().join("src.tar");
        std::fs::write(&tarball, builder.into_inner().unwrap()).unwrap();

        let mut seen = 0usize;
        let n = for_each_archive_file(&tarball, tmp.path(), &mut |label, bytes| {
            assert_eq!(label, "pkg/f");
            assert_eq!(bytes, b"abc");
            seen += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!((n, seen), (1, 1));
    }

    /// A pax extended header describes the entry after it. Reporting
    /// one would hand a detector the tar format's own scaffolding as
    /// though the archive's author had chosen it.
    #[test]
    fn header_only_records_are_not_reported_as_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let long = format!("pkg/{}/deep.c", "d".repeat(120));
        let mut h = tar::Header::new_gnu();
        h.set_size(2);
        h.set_mode(0o644);
        h.set_cksum();
        // A path this long forces the writer to emit a GNU long-name
        // record ahead of the real entry.
        builder.append_data(&mut h, &long, &b"xy"[..]).unwrap();
        let tarball = tmp.path().join("src.tar");
        std::fs::write(&tarball, builder.into_inner().unwrap()).unwrap();

        let entries = collect_entries(&tarball, tmp.path());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, long);
        assert_eq!(entries[0].1.kind, EntryKind::Regular);
    }

    /// In-tree payloads get the same treatment: a symlink is reported
    /// with its target rather than followed, and a mode is a mode.
    #[test]
    fn dir_walk_reports_symlinks_and_modes() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("payload");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("tool"), b"x").unwrap();
        std::fs::set_permissions(root.join("tool"), std::fs::Permissions::from_mode(0o4755))
            .unwrap();
        std::os::unix::fs::symlink("/etc/shadow", root.join("lnk")).unwrap();

        let mut out = Vec::new();
        let n = for_each_dir_entry(&root, &mut |label, meta, _| {
            out.push((label, meta));
            Ok(())
        })
        .unwrap();
        assert_eq!(n, 2);
        out.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(out[0].0, "lnk");
        assert_eq!(out[0].1.kind, EntryKind::Symlink);
        assert_eq!(out[0].1.link_target.as_deref(), Some("/etc/shadow"));
        assert_eq!(out[1].0, "tool");
        assert_eq!(out[1].1.mode & 0o7777, 0o4755);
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
