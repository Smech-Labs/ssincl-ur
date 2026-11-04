use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::Error;

/// Archive compression / container shape, detected from the file's
/// magic bytes (not the URL or extension -- upstream filenames lie).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArchiveFormat {
    TarGzip,
    TarXz,
    TarBzip2,
    TarZstd,
    Tar,
    Zip,
}

/// Identify an archive by reading its first few bytes. The magic
/// numbers are stable across container versions.
pub(crate) fn detect_format(path: &Path) -> Result<ArchiveFormat, Error> {
    let mut head = Vec::with_capacity(TAR_MAGIC_END);
    let f = fs::File::open(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })?;
    f.take(TAR_MAGIC_END as u64).read_to_end(&mut head).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })?;
    detect_format_bytes(&head).ok_or_else(|| Error::UnpackUnknownFormat {
        path: path.to_path_buf(),
    })
}

// POSIX "ustar\0" and GNU "ustar  " share these five bytes; a pre-POSIX v7 tar has no magic and stays unknown.
const TAR_MAGIC: &[u8] = b"ustar";
const TAR_MAGIC_AT: usize = 257;
const TAR_MAGIC_END: usize = TAR_MAGIC_AT + TAR_MAGIC.len();

fn detect_format_bytes(head: &[u8]) -> Option<ArchiveFormat> {
    match head {
        // gzip: 1f 8b
        [0x1f, 0x8b, ..] => Some(ArchiveFormat::TarGzip),
        // xz:   fd 37 7a 58 5a 00
        [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, ..] => Some(ArchiveFormat::TarXz),
        // bzip2: 42 5a 68 ("BZh") + 1 byte block size + signature
        [0x42, 0x5a, 0x68, ..] => Some(ArchiveFormat::TarBzip2),
        // zstd:  28 b5 2f fd
        [0x28, 0xb5, 0x2f, 0xfd, ..] => Some(ArchiveFormat::TarZstd),
        // zip:   50 4b ?? ??  (PK header, three legitimate forms)
        [0x50, 0x4b, 0x03, 0x04, ..]
        | [0x50, 0x4b, 0x05, 0x06, ..]
        | [0x50, 0x4b, 0x07, 0x08, ..] => Some(ArchiveFormat::Zip),
        _ if head.get(TAR_MAGIC_AT..TAR_MAGIC_END) == Some(TAR_MAGIC) => Some(ArchiveFormat::Tar),
        _ => None,
    }
}

/// Unpack an archive into `dest`. `dest` is created if missing.
///
/// Path-traversal safety: every entry path is rejected if it is
/// absolute or contains a `..` segment (`check_safe_relative`), and
/// every hard-link target gets the same rejection before it is rebased
/// onto `dest` (`rebase_link_target`) -- both are explicit pre-checks
/// at this layer. Symlinks are written verbatim, but no write may land
/// through one that resolves outside `dest` (`resolves_inside`).
/// Zip entry paths go through `enclosed_name`.
/// On success, returns the leading directory component that was
/// stripped (the rpmbuild `%setup` convention, when every entry
/// shares a single top-level directory). Returns `None` when no
/// strip applied (mixed-shape archive, single-file archive, or
/// zip). Callers can use the stripped name as a name-version
/// fallback for package-identity resolution.
pub fn unpack(archive: &Path, dest: &Path) -> Result<Option<String>, Error> {
    unpack_with_limit(archive, dest, decompress_limit(archive)?)
}

fn unpack_with_limit(archive: &Path, dest: &Path, limit: u64) -> Result<Option<String>, Error> {
    fs::create_dir_all(dest).map_err(|source| Error::Read {
        path: dest.to_path_buf(),
        source,
    })?;
    let fmt = detect_format(archive)?;
    if fmt == ArchiveFormat::Zip {
        unpack_zip(archive, dest, limit)?;
        return Ok(None);
    }
    let file = fs::File::open(archive).map_err(|source| Error::Read {
        path: archive.to_path_buf(),
        source,
    })?;
    if fmt == ArchiveFormat::Tar {
        if is_gem(&file, archive)? {
            unpack_gem(&file, archive, dest, limit)?;
            return Ok(None);
        }
        return unpack_tar(&file, archive, dest, true);
    }
    let spooled = decompress_to_spool(fmt, file, archive, dest, limit)?;
    unpack_tar(&spooled, archive, dest, true)
}

fn decompress_to_spool(
    fmt: ArchiveFormat,
    file: fs::File,
    archive: &Path,
    dest: &Path,
    limit: u64,
) -> Result<fs::File, Error> {
    let mut out = CappedWriter::new(io::BufWriter::new(open_spool(dest)?), limit);
    match fmt {
        ArchiveFormat::TarGzip => spool(flate2::read::GzDecoder::new(file), &mut out, archive)?,
        ArchiveFormat::TarZstd => {
            let dec = zstd::Decoder::new(file).map_err(|source| Error::Read {
                path: archive.to_path_buf(),
                source,
            })?;
            spool(dec, &mut out, archive)?
        }
        ArchiveFormat::TarBzip2 => spool(bzip2::read::BzDecoder::new(file), &mut out, archive)?,
        ArchiveFormat::TarXz => {
            let mut buffered = io::BufReader::new(file);
            match lzma_rs::xz_decompress(&mut buffered, &mut out) {
                Ok(()) => {}
                Err(_) if out.exceeded() => {
                    return Err(Error::UnpackTooLarge { path: archive.to_path_buf(), limit });
                }
                Err(e) => {
                    return Err(Error::UnpackDecompress {
                        path: archive.to_path_buf(),
                        message: e.to_string(),
                    });
                }
            }
        }
        ArchiveFormat::Tar | ArchiveFormat::Zip => unreachable!(),
    }
    out.into_inner().into_inner().map_err(|e| Error::Read {
        path: dest.to_path_buf(),
        source: e.into_error(),
    })
}

fn is_gem(file: &fs::File, archive: &Path) -> Result<bool, Error> {
    let mut ar = rewound(file, archive)?;
    let mut members: Vec<(String, bool)> = Vec::new();
    for entry in ar.entries_with_seek().map_err(|source| Error::Read {
        path: archive.to_path_buf(),
        source,
    })? {
        let entry = entry.map_err(|source| Error::Read {
            path: archive.to_path_buf(),
            source,
        })?;
        if is_pax_metadata(&entry) {
            continue;
        }
        let path = entry.path().map_err(|source| Error::Read {
            path: archive.to_path_buf(),
            source,
        })?;
        let Some(name) = path.to_str() else { return Ok(false) };
        members.push((name.to_string(), entry.header().entry_type() == tar::EntryType::Regular));
    }
    Ok(gem_format::is_member_set(members.iter().map(|(n, r)| (n.as_str(), *r))))
}

static GEM_SEQ: AtomicU64 = AtomicU64::new(0);

// The payload is the source tree; the checksums and signatures cover the original data.tar.gz, which the gem probe rebuilds.
fn unpack_gem(file: &fs::File, archive: &Path, dest: &Path, limit: u64) -> Result<(), Error> {
    let seq = GEM_SEQ.fetch_add(1, Ordering::Relaxed);
    let members = dest.join(format!(".unpack-gem-{}-{seq}", std::process::id()));
    fs::create_dir(&members).map_err(|source| Error::Read { path: members.clone(), source })?;
    let result = (|| {
        unpack_tar(file, archive, &members, false)?;
        let data = members.join(gem_format::DATA);
        let data_file = fs::File::open(&data).map_err(|source| Error::Read {
            path: data.clone(),
            source,
        })?;
        let spooled = decompress_to_spool(ArchiveFormat::TarGzip, data_file, &data, dest, limit)?;
        let spec = dest.join(gem_format::SPEC);
        if fs::symlink_metadata(&spec).is_ok() {
            return Err(Error::UnpackDecompress {
                path: archive.to_path_buf(),
                message: format!("{} already exists before the gem's own spec lands", spec.display()),
            });
        }
        unpack_tar(&spooled, &data, dest, false)?;
        if fs::symlink_metadata(&spec).is_ok() {
            return Err(Error::UnpackDecompress {
                path: archive.to_path_buf(),
                message: "the gem's data.tar.gz ships its own top-level metadata.gz".into(),
            });
        }
        fs::rename(members.join(gem_format::SPEC), &spec).map_err(|source| Error::Read { path: spec.clone(), source })
    })();
    let cleanup = fs::remove_dir_all(&members).map_err(|source| Error::Read { path: members.clone(), source });
    result.and(cleanup)
}

static SPOOL_SEQ: AtomicU64 = AtomicU64::new(0);

// Unlinked at once: the decompressed tar lives on dest's (disk) filesystem, not in RAM or /tmp, and nothing is left behind.
fn open_spool(dest: &Path) -> Result<fs::File, Error> {
    let seq = SPOOL_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = dest.join(format!(".unpack-spool-{}-{seq}", std::process::id()));
    let io_err = |source| Error::Read { path: path.clone(), source };
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(io_err)?;
    fs::remove_file(&path).map_err(io_err)?;
    Ok(file)
}

/// A high compression ratio is the signature of a decompression bomb:
/// real source tarballs rarely exceed ~10x, so a 100x ceiling passes
/// every legitimate upstream. The floor keeps small archives from being
/// clipped; the absolute ceiling bounds the on-disk spool for a huge one.
const MAX_DECOMPRESS_RATIO: u64 = 100;
const MIN_DECOMPRESS_CEILING: u64 = 256 * 1024 * 1024;
const MAX_DECOMPRESS_CEILING: u64 = 32 * 1024 * 1024 * 1024;

/// `min(max(floor, ratio * compressed), ceiling)`.
fn decompress_limit(archive: &Path) -> Result<u64, Error> {
    let compressed = fs::metadata(archive)
        .map_err(|source| Error::Read { path: archive.to_path_buf(), source })?
        .len();
    Ok(limit_for(compressed))
}

fn limit_for(compressed: u64) -> u64 {
    compressed
        .saturating_mul(MAX_DECOMPRESS_RATIO)
        .clamp(MIN_DECOMPRESS_CEILING, MAX_DECOMPRESS_CEILING)
}

/// A `Write` adapter that refuses to pass more than `limit` bytes to
/// `inner`. The over-limit write returns an io error; callers check
/// [`exceeded`] to distinguish the cap from a real decode/IO error.
struct CappedWriter<W> {
    inner: W,
    written: u64,
    limit: u64,
    exceeded: bool,
}

impl<W: Write> CappedWriter<W> {
    fn new(inner: W, limit: u64) -> Self {
        CappedWriter { inner, written: 0, limit, exceeded: false }
    }
    fn exceeded(&self) -> bool {
        self.exceeded
    }
    fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for CappedWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.written + data.len() as u64 > self.limit {
            self.exceeded = true;
            return Err(io::Error::other("decompressed size cap exceeded"));
        }
        let n = self.inner.write(data)?;
        self.written += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn spool<R: Read, W: Write>(
    mut reader: R,
    out: &mut CappedWriter<W>,
    archive: &Path,
) -> Result<(), Error> {
    match io::copy(&mut reader, out) {
        Ok(_) => Ok(()),
        Err(_) if out.exceeded() => {
            Err(Error::UnpackTooLarge { path: archive.to_path_buf(), limit: out.limit })
        }
        Err(source) => Err(Error::Read { path: archive.to_path_buf(), source }),
    }
}

fn rewound<'a>(
    spooled: &'a fs::File,
    archive: &Path,
) -> Result<tar::Archive<io::BufReader<&'a fs::File>>, Error> {
    let mut f = spooled;
    f.seek(SeekFrom::Start(0)).map_err(|source| Error::Read {
        path: archive.to_path_buf(),
        source,
    })?;
    Ok(tar::Archive::new(io::BufReader::new(spooled)))
}

fn unpack_tar(
    spooled: &fs::File,
    archive: &Path,
    dest: &Path,
    may_strip: bool,
) -> Result<Option<String>, Error> {
    let (strip, prefix) =
        if may_strip { detect_strip_components(spooled, archive)? } else { (0, None) };
    let mut ar = rewound(spooled, archive)?;
    // Hard links carry an archive-root-relative target; they must be
    // stripped and rebased onto `dest` exactly like the entry path,
    // and they may reference a member that extracts later in the
    // stream, so create them in a second pass once every regular file
    // is on disk. (target-under-dest, link-source-under-dest)
    let mut hardlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
    let canon_dest = fs::canonicalize(dest).map_err(|source| Error::Read {
        path: dest.to_path_buf(),
        source,
    })?;
    let confined = |p: &Path, entry: &Path| -> Result<(), Error> {
        if resolves_inside(p, &canon_dest) {
            Ok(())
        } else {
            Err(Error::UnpackUnsafePath {
                archive: archive.to_path_buf(),
                entry: entry.to_path_buf(),
            })
        }
    };
    for entry in ar.entries().map_err(|source| Error::Read {
        path: archive.to_path_buf(),
        source,
    })? {
        let mut entry = entry.map_err(|source| Error::Read {
            path: archive.to_path_buf(),
            source,
        })?;
        if is_pax_metadata(&entry) {
            continue;
        }
        let entry_path = entry
            .path()
            .map_err(|source| Error::Read {
                path: archive.to_path_buf(),
                source,
            })?
            .into_owned();
        check_safe_relative(&entry_path).map_err(|_| Error::UnpackUnsafePath {
            archive: archive.to_path_buf(),
            entry: entry_path.clone(),
        })?;
        let Some(rel) = strip_path(&entry_path, strip) else {
            continue;
        };
        // `./` names dest itself, whose parent lies outside dest.
        if !rel.components().any(|c| matches!(c, Component::Normal(_))) {
            continue;
        }
        let target = dest.join(&rel);
        if let Some(parent) = target.parent() {
            confined(parent, &entry_path)?;
            fs::create_dir_all(parent).map_err(|source| Error::Read {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        if entry.header().entry_type() == tar::EntryType::Link {
            let Some(link_src) = rebase_link_target(&entry, strip, archive)? else {
                continue;
            };
            hardlinks.push((target, dest.join(link_src)));
            continue;
        }
        entry.unpack(&target).map_err(|source| Error::Read {
            path: archive.to_path_buf(),
            source,
        })?;
    }
    for (target, link_src) in hardlinks {
        for p in [&target, &link_src] {
            if let Some(parent) = p.parent() {
                confined(parent, p)?;
            }
        }
        let _ = fs::remove_file(&target);
        fs::hard_link(&link_src, &target).map_err(|source| Error::Read {
            path: target.clone(),
            source,
        })?;
    }
    Ok(prefix)
}

// The deepest existing ancestor decides where create_dir_all and the write land; an archive-planted symlink can point it outside dest.
fn resolves_inside(p: &Path, canon_dest: &Path) -> bool {
    let mut cur = p;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(_) => break,
            Err(_) => match cur.parent() {
                Some(up) => cur = up,
                None => return false,
            },
        }
    }
    fs::canonicalize(cur).is_ok_and(|c| c.starts_with(canon_dest))
}

/// True for pax extended-header pseudo-entries (the per-file `x`
/// records and the archive-wide `g` global header). The tar crate
/// consumes most of these internally, but a `pax_global_header` is
/// surfaced as a visible entry named `pax_global_header`; letting it
/// through poisons top-level-strip detection (it reads as a second,
/// differing top component) and would extract a junk file at the root.
fn is_pax_metadata<R: Read>(entry: &tar::Entry<'_, R>) -> bool {
    let et = entry.header().entry_type();
    et.is_pax_global_extensions() || et.is_pax_local_extensions()
}

/// Resolve a hard-link entry's target into a `dest`-relative path,
/// applying the same `strip` the entry path got. Returns `None` for a
/// link whose target strips away to nothing (the stripped top-level
/// component itself); rejects absolute / `..`-bearing targets the same
/// way entry paths are rejected.
fn rebase_link_target<R: Read>(
    entry: &tar::Entry<'_, R>,
    strip: usize,
    archive: &Path,
) -> Result<Option<PathBuf>, Error> {
    let link = entry
        .link_name()
        .map_err(|source| Error::Read {
            path: archive.to_path_buf(),
            source,
        })?
        .ok_or_else(|| Error::Read {
            path: archive.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidData, "hard link without target"),
        })?
        .into_owned();
    check_safe_relative(&link).map_err(|_| Error::UnpackUnsafePath {
        archive: archive.to_path_buf(),
        entry: link.clone(),
    })?;
    match strip_path(&link, strip) {
        Some(rel) if !rel.as_os_str().is_empty() => Ok(Some(rel)),
        _ => Ok(None),
    }
}

/// Determine whether all entries share a single top-level directory
/// component (the rpmbuild `%setup` / `tar --strip-components=1`
/// convention). Returns 1 when stripping is safe, 0 otherwise.
///
/// Requires both that the common top component matches across every
/// entry and that at least one entry has children below it. A
/// tarball whose only entry IS the top component (e.g. a single
/// file `foo`) is left alone -- stripping would extract nothing.
fn detect_strip_components(
    spooled: &fs::File,
    archive: &Path,
) -> Result<(usize, Option<String>), Error> {
    let mut ar = rewound(spooled, archive)?;
    let mut top: Option<OsString> = None;
    let mut has_nested = false;
    for entry in ar.entries_with_seek().map_err(|source| Error::Read {
        path: archive.to_path_buf(),
        source,
    })? {
        let entry = entry.map_err(|source| Error::Read {
            path: archive.to_path_buf(),
            source,
        })?;
        if is_pax_metadata(&entry) {
            continue;
        }
        let p = entry.path().map_err(|source| Error::Read {
            path: archive.to_path_buf(),
            source,
        })?;
        check_safe_relative(&p).map_err(|_| Error::UnpackUnsafePath {
            archive: archive.to_path_buf(),
            entry: p.to_path_buf(),
        })?;
        let mut normals = p.components().filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        });
        let Some(first) = normals.next() else { continue };
        let has_more = normals.next().is_some();
        match &top {
            None => top = Some(first),
            Some(existing) if *existing == first => {}
            Some(_) => return Ok((0, None)),
        }
        if has_more {
            has_nested = true;
        }
    }
    if has_nested {
        let name = top.and_then(|s| s.into_string().ok());
        Ok((1, name))
    } else {
        Ok((0, None))
    }
}

fn strip_path(p: &Path, n: usize) -> Option<PathBuf> {
    if n == 0 {
        return Some(p.to_path_buf());
    }
    let mut comps = p
        .components()
        .filter(|c| matches!(c, Component::Normal(_)));
    for _ in 0..n {
        comps.next()?;
    }
    let mut out = PathBuf::new();
    for c in comps {
        out.push(c.as_os_str());
    }
    Some(out)
}

fn unpack_zip(archive: &Path, dest: &Path, limit: u64) -> Result<(), Error> {
    let file = fs::File::open(archive).map_err(|source| Error::Read {
        path: archive.to_path_buf(),
        source,
    })?;
    let mut zip = zip::ZipArchive::new(file).map_err(|e| Error::UnpackDecompress {
        path: archive.to_path_buf(),
        message: e.to_string(),
    })?;
    let canon_dest = fs::canonicalize(dest).map_err(|source| Error::Read {
        path: dest.to_path_buf(),
        source,
    })?;
    let mut remaining = limit;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|e| Error::UnpackDecompress {
            path: archive.to_path_buf(),
            message: e.to_string(),
        })?;
        let raw_name = PathBuf::from(entry.name());
        let unsafe_path = || Error::UnpackUnsafePath {
            archive: archive.to_path_buf(),
            entry: raw_name.clone(),
        };
        let safe_name = entry.enclosed_name().ok_or_else(unsafe_path)?;
        let out_path = dest.join(&safe_name);
        if entry.is_dir() {
            if !resolves_inside(&out_path, &canon_dest) {
                return Err(unsafe_path());
            }
            fs::create_dir_all(&out_path).map_err(|source| Error::Read {
                path: out_path.clone(),
                source,
            })?;
            continue;
        }
        if let Some(parent) = out_path.parent() {
            if !resolves_inside(parent, &canon_dest) {
                return Err(unsafe_path());
            }
            fs::create_dir_all(parent).map_err(|source| Error::Read {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        if fs::symlink_metadata(&out_path).is_ok_and(|m| m.file_type().is_symlink()) {
            fs::remove_file(&out_path).map_err(|source| Error::Read {
                path: out_path.clone(),
                source,
            })?;
        }
        #[cfg(unix)]
        if entry.is_symlink() {
            let mut target = String::new();
            (&mut entry)
                .take(4096)
                .read_to_string(&mut target)
                .map_err(|source| Error::Read {
                    path: out_path.clone(),
                    source,
                })?;
            let _ = fs::remove_file(&out_path);
            std::os::unix::fs::symlink(&target, &out_path).map_err(|source| Error::Read {
                path: out_path.clone(),
                source,
            })?;
            continue;
        }
        let mut out = fs::File::create(&out_path).map_err(|source| Error::Read {
            path: out_path.clone(),
            source,
        })?;
        let n = io::copy(&mut (&mut entry).take(remaining.saturating_add(1)), &mut out)
            .map_err(|source| Error::Read {
                path: out_path.clone(),
                source,
            })?;
        if n > remaining {
            drop(out);
            let _ = fs::remove_file(&out_path);
            return Err(Error::UnpackTooLarge { path: archive.to_path_buf(), limit });
        }
        remaining -= n;
        out.flush().map_err(|source| Error::Read {
            path: out_path.clone(),
            source,
        })?;
        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(mode & 0o777));
        }
    }
    Ok(())
}

fn check_safe_relative(p: &Path) -> Result<(), ()> {
    if p.is_absolute() {
        return Err(());
    }
    for comp in p.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            _ => return Err(()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write(path: &Path, data: &[u8]) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::File::create(path).unwrap().write_all(data).unwrap();
    }

    fn read(path: &Path) -> Vec<u8> {
        fs::read(path).unwrap()
    }

    // -- magic-byte detection --

    #[test]
    fn detect_gzip() {
        assert_eq!(
            detect_format_bytes(&[0x1f, 0x8b, 0x08, 0x00]),
            Some(ArchiveFormat::TarGzip)
        );
    }

    #[test]
    fn detect_xz() {
        assert_eq!(
            detect_format_bytes(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x04]),
            Some(ArchiveFormat::TarXz)
        );
    }

    #[test]
    fn detect_bzip2() {
        assert_eq!(
            detect_format_bytes(&[0x42, 0x5a, 0x68, 0x39]),
            Some(ArchiveFormat::TarBzip2)
        );
    }

    #[test]
    fn detect_zstd() {
        assert_eq!(
            detect_format_bytes(&[0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x58]),
            Some(ArchiveFormat::TarZstd)
        );
    }

    #[test]
    fn detect_zip_pk_034() {
        assert_eq!(
            detect_format_bytes(&[0x50, 0x4b, 0x03, 0x04, 0x14]),
            Some(ArchiveFormat::Zip)
        );
    }

    #[test]
    fn detect_zip_pk_056() {
        // Empty zip header (no entries).
        assert_eq!(
            detect_format_bytes(&[0x50, 0x4b, 0x05, 0x06]),
            Some(ArchiveFormat::Zip)
        );
    }

    #[test]
    fn detect_zip_pk_078() {
        // Spanned zip data descriptor signature.
        assert_eq!(
            detect_format_bytes(&[0x50, 0x4b, 0x07, 0x08]),
            Some(ArchiveFormat::Zip)
        );
    }

    #[test]
    fn detect_plain_tar_by_ustar_magic() {
        let tar = build_tar(&[("metadata.gz", b"x")]);
        assert_eq!(detect_format_bytes(&tar), Some(ArchiveFormat::Tar));
        let mut posix = vec![0u8; TAR_MAGIC_END + 1];
        posix[TAR_MAGIC_AT..].copy_from_slice(b"ustar\0");
        assert_eq!(detect_format_bytes(&posix), Some(ArchiveFormat::Tar));
    }

    #[test]
    fn a_compression_magic_outranks_a_stray_ustar() {
        let mut gz = vec![0u8; TAR_MAGIC_END];
        gz[..2].copy_from_slice(&[0x1f, 0x8b]);
        gz[TAR_MAGIC_AT..].copy_from_slice(TAR_MAGIC);
        assert_eq!(detect_format_bytes(&gz), Some(ArchiveFormat::TarGzip));
    }

    #[test]
    fn detect_magic_short_of_the_tar_offset_is_unknown() {
        assert_eq!(detect_format_bytes(&vec![0u8; TAR_MAGIC_END - 1]), None);
        assert_eq!(detect_format_bytes(&vec![0u8; 512]), None);
    }

    #[test]
    fn detect_unknown() {
        assert_eq!(detect_format_bytes(&[0xff, 0xff, 0xff]), None);
        assert_eq!(detect_format_bytes(&[]), None);
    }

    #[test]
    fn detect_format_from_file() {
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("a.gz");
        write(&p, &[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(detect_format(&p).unwrap(), ArchiveFormat::TarGzip);
    }

    #[test]
    fn detect_format_unknown_errors() {
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("blob");
        write(&p, b"not an archive");
        match detect_format(&p) {
            Err(Error::UnpackUnknownFormat { path }) => assert_eq!(path, p),
            other => panic!("expected UnpackUnknownFormat, got {other:?}"),
        }
    }

    // -- safety --

    #[test]
    fn safe_relative_accepts_ordinary_path() {
        assert!(check_safe_relative(Path::new("foo/bar/baz")).is_ok());
        assert!(check_safe_relative(Path::new("./foo/bar")).is_ok());
        assert!(check_safe_relative(Path::new("foo")).is_ok());
    }

    #[test]
    fn safe_relative_rejects_absolute() {
        assert!(check_safe_relative(Path::new("/etc/passwd")).is_err());
    }

    #[test]
    fn safe_relative_rejects_parent_dir() {
        assert!(check_safe_relative(Path::new("../escape")).is_err());
        assert!(check_safe_relative(Path::new("a/../../escape")).is_err());
    }

    // -- archive helpers (generate small archives in-memory) --

    fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());
        for (name, body) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            ar.append_data(&mut header, name, *body).unwrap();
        }
        ar.into_inner().unwrap()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut e =
            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    fn zstd_compress(bytes: &[u8]) -> Vec<u8> {
        zstd::encode_all(bytes, 0).unwrap()
    }

    fn bzip2_compress(bytes: &[u8]) -> Vec<u8> {
        let mut e =
            bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    // -- tar.gz round-trip --

    #[test]
    fn unpack_tar_gz_round_trips() {
        let tmp = tempdir().unwrap();
        let tarball = build_tar(&[("hello.txt", b"hi\n"), ("dir/file", b"abc")]);
        let archive = tmp.path().join("test.tar.gz");
        write(&archive, &gzip(&tarball));

        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("hello.txt")), b"hi\n");
        assert_eq!(read(&dest.join("dir").join("file")), b"abc");
    }

    #[test]
    fn unpack_plain_tar_in_place_without_a_common_top() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("t.tar");
        write(&archive, &build_tar(&[("a", b"a"), ("b/c", b"c"), ("d", b"d")]));
        let dest = tmp.path().join("out");
        assert_eq!(unpack(&archive, &dest).unwrap(), None);
        assert_eq!(read(&dest.join("b").join("c")), b"c");
        let mut names: Vec<_> = fs::read_dir(&dest).unwrap().map(|e| e.unwrap().file_name()).collect();
        names.sort();
        assert_eq!(names, ["a", "b", "d"], "no spool left behind");
    }

    fn gem(payload: &[(&str, &[u8])], extra: &[(&str, &[u8])]) -> Vec<u8> {
        let data = gzip(&build_tar(payload));
        let mut members: Vec<(&str, &[u8])> = vec![("metadata.gz", b"spec"), ("data.tar.gz", &data)];
        members.extend_from_slice(extra);
        build_tar(&members)
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut n: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        n.sort();
        n
    }

    #[test]
    fn a_gem_unpacks_to_its_payload_beside_the_spec() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("rake-13.3.1.gem");
        write(
            &archive,
            &gem(
                &[("LICENSE", b"MIT"), ("lib/rake.rb", b"module Rake; end"), ("bin/rake", b"#!")],
                &[("checksums.yaml.gz", b"c"), ("data.tar.gz.sig", b"s"), ("metadata.gz.sig", b"s")],
            ),
        );
        let dest = tmp.path().join("out");
        assert_eq!(unpack(&archive, &dest).unwrap(), None);
        assert_eq!(names(&dest), ["LICENSE", "bin", "lib", "metadata.gz"]);
        assert_eq!(read(&dest.join("metadata.gz")), b"spec");
        assert_eq!(read(&dest.join("lib").join("rake.rb")), b"module Rake; end");
    }

    /// A payload that is all one directory is still the gem's layout, not a tarball top.
    #[test]
    fn a_gem_payload_is_never_stripped() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("x.gem");
        write(&archive, &gem(&[("lib/x.rb", b"x"), ("lib/x/y.rb", b"y")], &[]));
        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("lib").join("x").join("y.rb")), b"y");
    }

    #[test]
    fn a_gem_payload_shipping_its_own_spec_is_refused_and_cleaned_up() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("x.gem");
        write(&archive, &gem(&[("metadata.gz", b"evil"), ("lib/x.rb", b"x")], &[]));
        let dest = tmp.path().join("out");
        match unpack(&archive, &dest) {
            Err(Error::UnpackDecompress { message, .. }) => assert!(message.contains("own top-level metadata.gz"), "{message}"),
            other => panic!("expected UnpackDecompress, got {other:?}"),
        }
        assert!(!names(&dest).iter().any(|n| n.starts_with(".unpack-")), "{:?}", names(&dest));
    }

    #[test]
    fn a_gem_payload_is_held_to_the_decompress_cap() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("x.gem");
        write(&archive, &gem(&[("big", &[7u8; 8192])], &[]));
        let dest = tmp.path().join("out");
        assert!(matches!(
            unpack_with_limit(&archive, &dest, 4096),
            Err(Error::UnpackTooLarge { limit: 4096, .. })
        ));
        assert!(names(&dest).is_empty(), "{:?}", names(&dest));
    }

    #[test]
    fn a_gem_with_a_garbage_payload_fails_and_is_cleaned_up() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("x.gem");
        write(&archive, &build_tar(&[("metadata.gz", b"spec"), ("data.tar.gz", b"\x1f\x8bnot gzip")]));
        let dest = tmp.path().join("out");
        assert!(unpack(&archive, &dest).is_err());
        assert!(names(&dest).is_empty(), "{:?}", names(&dest));
    }

    #[test]
    fn a_pax_header_before_the_members_still_reads_as_a_gem() {
        let tmp = tempdir().unwrap();
        let data = gzip(&build_tar(&[("lib/x.rb", b"x")]));
        let mut ar = tar::Builder::new(Vec::new());
        let pax = b"52 comment=0123456789012345678901234567890123456789\n";
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(tar::EntryType::XGlobalHeader);
        h.set_size(pax.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        ar.append_data(&mut h, "pax_global_header", &pax[..]).unwrap();
        for (name, body) in [("metadata.gz", &b"spec"[..]), ("data.tar.gz", &data[..])] {
            let mut h = tar::Header::new_ustar();
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            ar.append_data(&mut h, name, body).unwrap();
        }
        let archive = tmp.path().join("x.gem");
        write(&archive, &ar.into_inner().unwrap());
        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(names(&dest), ["lib", "metadata.gz"]);
    }

    #[test]
    fn a_symlinked_data_member_is_not_a_gem() {
        let tmp = tempdir().unwrap();
        let mut ar = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(1);
        h.set_mode(0o644);
        h.set_cksum();
        ar.append_data(&mut h, "metadata.gz", &b"m"[..]).unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        h.set_mode(0o777);
        ar.append_link(&mut h, "data.tar.gz", "metadata.gz").unwrap();
        let archive = tmp.path().join("t.tar");
        write(&archive, &ar.into_inner().unwrap());
        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(fs::read_link(dest.join("data.tar.gz")).unwrap(), Path::new("metadata.gz"));
    }

    #[test]
    fn a_non_utf8_member_name_is_not_a_gem() {
        use std::os::unix::ffi::OsStrExt;
        let tmp = tempdir().unwrap();
        let odd = std::ffi::OsStr::from_bytes(b"caf\xe9");
        let mut ar = tar::Builder::new(Vec::new());
        for (name, body) in [
            (std::ffi::OsStr::new("metadata.gz"), &b"m"[..]),
            (std::ffi::OsStr::new("data.tar.gz"), &b"d"[..]),
            (odd, &b"o"[..]),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            ar.append_data(&mut h, name, body).unwrap();
        }
        let archive = tmp.path().join("t.tar");
        write(&archive, &ar.into_inner().unwrap());
        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("data.tar.gz")), b"d");
        assert_eq!(read(&dest.join(odd)), b"o");
    }

    #[test]
    fn a_gem_into_a_dest_that_already_has_a_spec_is_refused() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("x.gem");
        write(&archive, &gem(&[("lib/x.rb", b"x")], &[]));
        let dest = tmp.path().join("out");
        write(&dest.join("metadata.gz"), b"other source");
        assert!(matches!(unpack(&archive, &dest), Err(Error::UnpackDecompress { .. })));
        assert_eq!(read(&dest.join("metadata.gz")), b"other source");
    }

    /// Anything beyond the member set is an ordinary tar that happens to hold the names.
    #[test]
    fn near_gem_shapes_unpack_as_plain_tars() {
        let shapes: &[&[(&str, &[u8])]] = &[
            &[("metadata.gz", b"m")],
            &[("data.tar.gz", b"d")],
            &[("metadata.gz", b"m"), ("data.tar.gz", b"d"), ("README", b"r")],
            &[("metadata.gz", b"m"), ("data.tar.gz", b"d"), ("sub/a.sig", b"s")],
        ];
        for shape in shapes {
            let tmp = tempdir().unwrap();
            let archive = tmp.path().join("t.tar");
            write(&archive, &build_tar(shape));
            let dest = tmp.path().join("out");
            unpack(&archive, &dest).unwrap();
            for (name, body) in *shape {
                assert_eq!(read(&dest.join(name)), *body, "{shape:?}");
            }
        }
    }

    #[test]
    fn a_member_set_with_a_directory_entry_is_not_a_gem() {
        let tmp = tempdir().unwrap();
        let mut ar = tar::Builder::new(Vec::new());
        for (name, body) in [("metadata.gz", &b"m"[..]), ("data.tar.gz", &b"d"[..])] {
            let mut h = tar::Header::new_gnu();
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            ar.append_data(&mut h, name, body).unwrap();
        }
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Directory);
        h.set_size(0);
        h.set_mode(0o755);
        h.set_cksum();
        ar.append_data(&mut h, "checksums.yaml.gz", &[][..]).unwrap();
        let archive = tmp.path().join("t.tar");
        write(&archive, &ar.into_inner().unwrap());
        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("data.tar.gz")), b"d");
    }

    #[test]
    fn unpack_plain_tar_strips_a_common_top_directory() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("foo-1.0.tar");
        write(&archive, &build_tar(&[("foo-1.0/a", b"a"), ("foo-1.0/b/c", b"c")]));
        let dest = tmp.path().join("out");
        assert_eq!(unpack(&archive, &dest).unwrap().as_deref(), Some("foo-1.0"));
        assert_eq!(read(&dest.join("b").join("c")), b"c");
    }

    #[test]
    fn unpack_plain_tar_is_not_held_to_the_decompress_cap() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("t.tar");
        write(&archive, &build_tar(&[("big", &[7u8; 4096])]));
        let dest = tmp.path().join("out");
        unpack_with_limit(&archive, &dest, 1).unwrap();
        assert_eq!(read(&dest.join("big")).len(), 4096);
    }

    // -- decompressed-size cap (compression-bomb guard) --

    fn capped(limit: u64) -> CappedWriter<Vec<u8>> {
        CappedWriter::new(Vec::new(), limit)
    }

    fn spool_to_vec<R: Read>(r: R, archive: &Path, limit: u64) -> Result<Vec<u8>, Error> {
        let mut out = capped(limit);
        spool(r, &mut out, archive)?;
        Ok(out.into_inner())
    }

    #[test]
    fn capped_writer_refuses_to_grow_past_limit() {
        let mut c = capped(4);
        assert!(!c.exceeded(), "a fresh sink has not exceeded");
        assert_eq!(c.write(b"abc").unwrap(), 3);
        assert!(!c.exceeded(), "under the limit is not exceeded");
        assert!(c.write(b"de").is_err(), "3 + 2 > 4 must be refused");
        assert!(c.exceeded());
        assert_eq!(c.into_inner(), b"abc");
    }

    #[test]
    fn capped_writer_accepts_exactly_the_limit() {
        let mut c = capped(4);
        assert_eq!(c.write(b"abcd").unwrap(), 4);
        assert!(!c.exceeded());
        assert_eq!(c.into_inner(), b"abcd");
    }

    #[test]
    fn capped_writer_flush_reaches_the_inner_writer() {
        let mut c = CappedWriter::new(io::BufWriter::new(Vec::new()), 4);
        c.write_all(b"ab").unwrap();
        assert!(c.inner.get_ref().is_empty());
        c.flush().unwrap();
        assert_eq!(c.inner.get_ref(), b"ab");
    }

    #[test]
    fn spool_reports_a_plain_io_error_as_read_not_too_large() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "boom"))
            }
        }
        let err = spool_to_vec(Failing, Path::new("/x.tar.gz"), 1024).unwrap_err();
        assert!(matches!(err, Error::Read { .. }), "{err:?}");
    }

    #[test]
    fn spool_rejects_a_reader_larger_than_the_limit() {
        let big = vec![0u8; 1000];
        let err = spool_to_vec(&big[..], Path::new("/x.tar.gz"), 100).unwrap_err();
        assert!(matches!(err, Error::UnpackTooLarge { limit: 100, .. }), "{err:?}");
    }

    #[test]
    fn spool_passes_a_reader_within_the_limit() {
        let data = b"hello world";
        let out = spool_to_vec(&data[..], Path::new("/x"), 1024).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn unpack_rejects_a_gzip_bomb_via_the_cap() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("bomb.tar.gz");
        let inflated = vec![0u8; 64 * 1024];
        write(&archive, &gzip(&inflated));
        let file = std::fs::File::open(&archive).unwrap();
        let err = spool_to_vec(flate2::read::GzDecoder::new(file), &archive, 1024).unwrap_err();
        assert!(matches!(err, Error::UnpackTooLarge { limit: 1024, .. }), "{err:?}");
    }

    fn dir_names(p: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn the_spool_is_never_left_behind() {
        let tarball = build_tar(&[("top/a", b"A"), ("top/sub/b", b"BB")]);
        for (name, bytes) in [("t.tar.gz", gzip(&tarball)), ("t.tar.xz", xz(&tarball))] {
            let tmp = tempdir().unwrap();
            let archive = tmp.path().join(name);
            write(&archive, &bytes);
            let dest = tmp.path().join("work");
            assert_eq!(unpack(&archive, &dest).unwrap().as_deref(), Some("top"));
            assert_eq!(dir_names(&dest), ["a", "sub"], "{name}");
            assert_eq!(dir_names(tmp.path()), [name, "work"], "{name}");
            let bomb = tmp.path().join("bomb");
            assert!(matches!(
                unpack_with_limit(&archive, &bomb, 16),
                Err(Error::UnpackTooLarge { limit: 16, .. })
            ));
            assert!(dir_names(&bomb).is_empty(), "{name}: {:?}", dir_names(&bomb));
        }
    }

    #[test]
    fn open_spool_is_unlinked_and_names_never_collide() {
        let tmp = tempdir().unwrap();
        let mut a = open_spool(tmp.path()).unwrap();
        let mut b = open_spool(tmp.path()).unwrap();
        a.write_all(b"one").unwrap();
        b.write_all(b"two").unwrap();
        assert!(dir_names(tmp.path()).is_empty());
        let mut s = String::new();
        a.seek(SeekFrom::Start(0)).unwrap();
        a.read_to_string(&mut s).unwrap();
        assert_eq!(s, "one");
    }

    #[test]
    fn open_spool_in_a_missing_dir_is_a_read_error() {
        let tmp = tempdir().unwrap();
        let err = open_spool(&tmp.path().join("nope")).unwrap_err();
        assert!(matches!(err, Error::Read { .. }), "{err:?}");
    }

    fn xz(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        lzma_rs::xz_compress(&mut io::BufReader::new(bytes), &mut out).unwrap();
        out
    }

    #[test]
    fn every_tar_codec_honours_the_cap() {
        let tarball = build_tar(&[("top/zeros", &[0u8; 64 * 1024][..])]);
        let encoded: [(&str, Vec<u8>); 4] = [
            ("t.tar.gz", gzip(&tarball)),
            ("t.tar.xz", xz(&tarball)),
            ("t.tar.zst", zstd_compress(&tarball)),
            ("t.tar.bz2", bzip2_compress(&tarball)),
        ];
        for (name, bytes) in encoded {
            let tmp = tempdir().unwrap();
            let archive = tmp.path().join(name);
            write(&archive, &bytes);
            match unpack_with_limit(&archive, &tmp.path().join("out"), 4096) {
                Err(Error::UnpackTooLarge { limit: 4096, .. }) => {}
                other => panic!("{name}: expected UnpackTooLarge, got {other:?}"),
            }
            unpack_with_limit(&archive, &tmp.path().join("ok"), 1 << 20).unwrap();
        }
    }

    #[test]
    fn corrupt_streams_after_a_valid_magic_are_errors_not_panics() {
        let tarball = build_tar(&[("top/f", b"hello")]);
        let mut xz_bad = xz(&tarball);
        let mid = xz_bad.len() / 2;
        xz_bad[mid..].iter_mut().for_each(|b| *b ^= 0xff);
        let mut zst_bad = zstd_compress(&tarball);
        zst_bad.truncate(zst_bad.len() / 2);
        let mut bz_bad = bzip2_compress(&tarball);
        let mid = bz_bad.len() / 2;
        bz_bad[mid..].iter_mut().for_each(|b| *b ^= 0xff);
        for (name, bytes) in [("x.tar.xz", xz_bad), ("x.tar.zst", zst_bad), ("x.tar.bz2", bz_bad)] {
            let tmp = tempdir().unwrap();
            let archive = tmp.path().join(name);
            write(&archive, &bytes);
            match unpack(&archive, &tmp.path().join("out")) {
                Err(Error::UnpackDecompress { .. }) | Err(Error::Read { .. }) => {}
                other => panic!("{name}: expected a decode error, got {other:?}"),
            }
        }
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("x.tar.xz");
        write(&archive, &[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 1, 2, 3]);
        match unpack(&archive, &tmp.path().join("out")) {
            Err(Error::UnpackDecompress { .. }) => {}
            other => panic!("expected UnpackDecompress, got {other:?}"),
        }
    }

    #[test]
    fn decompress_limit_floor_then_ratio() {
        let tmp = tempdir().unwrap();
        let small = tmp.path().join("small");
        write(&small, &[0u8; 16]);
        assert_eq!(decompress_limit(&small).unwrap(), MIN_DECOMPRESS_CEILING);
        // Pin the floor to its literal value so a mutation of the
        // 256 * 1024 * 1024 product cannot move test and code together.
        assert_eq!(decompress_limit(&small).unwrap(), 268_435_456);

        let big = tmp.path().join("big");
        let big_size = (MIN_DECOMPRESS_CEILING / MAX_DECOMPRESS_RATIO) + 1024;
        write(&big, &vec![0u8; big_size as usize]);
        assert_eq!(decompress_limit(&big).unwrap(), big_size * MAX_DECOMPRESS_RATIO);
    }

    #[test]
    fn decompress_limit_clamps_to_the_absolute_ceiling() {
        assert_eq!(MAX_DECOMPRESS_CEILING, 34_359_738_368);
        let at = MAX_DECOMPRESS_CEILING / MAX_DECOMPRESS_RATIO;
        assert_eq!(limit_for(at), at * MAX_DECOMPRESS_RATIO);
        assert!(at * MAX_DECOMPRESS_RATIO < MAX_DECOMPRESS_CEILING);
        assert_eq!(limit_for(at + 1), MAX_DECOMPRESS_CEILING);
        assert_eq!(limit_for(u64::MAX), MAX_DECOMPRESS_CEILING);
        assert_eq!(limit_for(0), MIN_DECOMPRESS_CEILING);

        let tmp = tempdir().unwrap();
        let sparse = tmp.path().join("sparse");
        fs::File::create(&sparse).unwrap().set_len(1 << 30).unwrap();
        assert_eq!(decompress_limit(&sparse).unwrap(), MAX_DECOMPRESS_CEILING);
    }

    // -- tar.zst round-trip --

    #[test]
    fn unpack_tar_zst_round_trips() {
        let tmp = tempdir().unwrap();
        let tarball = build_tar(&[("x", b"X"), ("y", b"YY")]);
        let archive = tmp.path().join("test.tar.zst");
        write(&archive, &zstd_compress(&tarball));

        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("x")), b"X");
        assert_eq!(read(&dest.join("y")), b"YY");
    }

    // -- tar.bz2 round-trip via embedded fixture --
    //
    // A tiny pre-compressed single-block fixture; the multi-block
    // path is covered by unpack_tar_bz2_multiblock below.
    //
    // Fixture content (when decompressed): a tarball of one entry
    // named "hello" with body b"hi\n". Generated locally with
    // `tar cf - -C /tmp/a hello | bzip2 -1`.

    const FIXTURE_TAR_BZ2: &[u8] = include_bytes!("../tests/fixtures/hello.tar.bz2");

    #[test]
    fn unpack_tar_bz2_round_trips() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("hello.tar.bz2");
        write(&archive, FIXTURE_TAR_BZ2);

        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("hello")), b"hi\n");
    }

    // Regression: bzip2-rs 0.1 failed multi-block streams with
    // "huffman bitstream truncated" on otherwise-valid archives
    // (real-world trigger: elfutils-0.190.tar.bz2). A >900 KB payload
    // forces the encoder past a single 900k block.
    #[test]
    fn unpack_tar_bz2_multiblock() {
        let mut payload = Vec::with_capacity(2_000_000);
        let mut x: u32 = 0x1234_5678;
        for _ in 0..2_000_000 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            payload.push((x >> 24) as u8);
        }
        let tarball = build_tar(&[("big.bin", &payload)]);
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("big.tar.bz2");
        write(&archive, &bzip2_compress(&tarball));

        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("big.bin")), payload);
    }

    // -- tar.xz round-trip via embedded fixture --

    const FIXTURE_TAR_XZ: &[u8] = include_bytes!("../tests/fixtures/hello.tar.xz");

    #[test]
    fn unpack_tar_xz_round_trips() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("hello.tar.xz");
        write(&archive, FIXTURE_TAR_XZ);

        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("hello")), b"hi\n");
    }

    // -- zip round-trip --

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let buf = io::Cursor::new(Vec::new());
        let mut w = zip::ZipWriter::new(buf);
        let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, body) in entries {
            w.start_file(*name, opts).unwrap();
            w.write_all(body).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn unpack_zip_caps_the_total_decompressed_size() {
        let tmp = tempdir().unwrap();
        let big = vec![0u8; 4096];
        let archive = tmp.path().join("bomb.zip");
        write(&archive, &build_zip(&[("a", &big[..2048]), ("b", &big)]));
        let dest = tmp.path().join("out");
        fs::create_dir(&dest).unwrap();
        match unpack_zip(&archive, &dest, 4096) {
            Err(Error::UnpackTooLarge { limit: 4096, .. }) => {}
            other => panic!("expected UnpackTooLarge, got {other:?}"),
        }
        assert!(!dest.join("b").exists(), "over-cap entry is removed");
        unpack_zip(&archive, &dest, 6144).unwrap();
    }

    #[test]
    fn unpack_zip_materialises_symlinks_and_masks_special_mode_bits() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempdir().unwrap();
        let mut w = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default().unix_permissions(0o4755);
        w.start_file("tool", opts).unwrap();
        w.write_all(b"#!/bin/sh\n").unwrap();
        w.add_symlink("alias", "tool", zip::write::SimpleFileOptions::default()).unwrap();
        let archive = tmp.path().join("s.zip");
        write(&archive, &w.finish().unwrap().into_inner());
        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(fs::read_link(dest.join("alias")).unwrap(), Path::new("tool"));
        let mode = fs::metadata(dest.join("tool")).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o755);
    }

    #[test]
    fn unpack_zip_refuses_a_write_through_an_escaping_symlink() {
        let tmp = tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let mut w = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        w.add_symlink("a", outside.to_str().unwrap(), opts).unwrap();
        w.start_file("a/evil", opts).unwrap();
        w.write_all(b"pwn").unwrap();
        let archive = tmp.path().join("evil.zip");
        write(&archive, &w.finish().unwrap().into_inner());
        match unpack(&archive, &tmp.path().join("out")) {
            Err(Error::UnpackUnsafePath { .. }) => {}
            other => panic!("expected UnpackUnsafePath, got {other:?}"),
        }
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[test]
    fn unpack_zip_rejects_absolute_names_and_truncated_archives() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("abs.zip");
        write(&archive, &build_zip(&[("/etc/evil", b"x")]));
        match unpack(&archive, &tmp.path().join("out")) {
            Err(Error::UnpackUnsafePath { .. }) => {}
            other => panic!("expected UnpackUnsafePath, got {other:?}"),
        }
        let mut bytes = build_zip(&[("a.txt", b"alpha")]);
        bytes.truncate(bytes.len() - 10);
        let archive = tmp.path().join("trunc.zip");
        write(&archive, &bytes);
        match unpack(&archive, &tmp.path().join("out2")) {
            Err(Error::UnpackDecompress { .. }) => {}
            other => panic!("expected UnpackDecompress, got {other:?}"),
        }
    }

    #[test]
    fn unpack_zip_creates_directory_entries() {
        let tmp = tempdir().unwrap();
        let mut w = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        w.add_directory("empty/", opts).unwrap();
        w.start_file("d/f", opts).unwrap();
        w.write_all(b"f").unwrap();
        let archive = tmp.path().join("dirs.zip");
        write(&archive, &w.finish().unwrap().into_inner());
        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert!(dest.join("empty").is_dir());
        assert_eq!(read(&dest.join("d/f")), b"f");
    }

    #[test]
    fn unpack_tar_with_a_device_node_does_not_panic_or_create_it() {
        let tmp = tempdir().unwrap();
        let mut ar = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Char);
        h.set_size(0);
        h.set_mode(0o666);
        h.set_device_major(1).unwrap();
        h.set_device_minor(3).unwrap();
        h.set_cksum();
        ar.append_data(&mut h, "top/null", &[][..]).unwrap();
        append_file(&mut ar, "top/f", b"x");
        let archive = tmp.path().join("dev.tar.gz");
        write(&archive, &gzip(&ar.into_inner().unwrap()));
        let dest = tmp.path().join("out");
        let res = unpack(&archive, &dest);
        let md = fs::symlink_metadata(dest.join("null"));
        assert!(
            res.is_err() || md.is_err() || !std::os::unix::fs::FileTypeExt::is_char_device(&md.unwrap().file_type()),
            "an unprivileged unpack must not materialise a device node"
        );
    }

    #[test]
    fn unpack_zip_round_trips() {
        let tmp = tempdir().unwrap();
        let bytes = build_zip(&[("a.txt", b"alpha"), ("nested/b.txt", b"beta")]);
        let archive = tmp.path().join("test.zip");
        write(&archive, &bytes);

        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("a.txt")), b"alpha");
        assert_eq!(read(&dest.join("nested").join("b.txt")), b"beta");
    }

    // -- path-traversal safety on real archives --

    /// Hand-rolled tarball with two malicious entries: one absolute
    /// (`/etc/escape`) and one with a `..` segment (`../escape`).
    /// The `tar` crate's safe Builder refuses to emit either, so we
    /// can't construct this in-line -- the fixture is committed as
    /// raw 3 KiB of tar header bytes and gzipped at test time so it
    /// flows through the same magic-byte detection path as a real
    /// archive.
    const FIXTURE_EVIL_TAR: &[u8] = include_bytes!("../tests/fixtures/evil.tar");

    #[test]
    fn unpack_tar_rejects_unsafe_entry_paths() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("evil.tar.gz");
        write(&archive, &gzip(FIXTURE_EVIL_TAR));

        let dest = tmp.path().join("out");
        match unpack(&archive, &dest) {
            Err(Error::UnpackUnsafePath { archive: a, entry }) => {
                assert_eq!(a, archive);
                // The fixture lists the absolute entry first, so
                // that's the one the extractor surfaces.
                assert_eq!(entry, Path::new("/etc/escape"));
            }
            other => panic!("expected UnpackUnsafePath, got {other:?}"),
        }
        // Defense-in-depth: nothing leaked outside dest.
        assert!(!Path::new("/etc/escape").exists());
    }

    #[test]
    fn unpack_tar_rejects_hardlink_with_unsafe_target() {
        // The doc claims hard-link targets are explicitly checked at
        // this layer (rebase_link_target -> check_safe_relative). Pin
        // it: a hard link whose target escapes via `..` is rejected.
        let tmp = tempdir().unwrap();
        let mut ar = tar::Builder::new(Vec::new());
        let body = b"hi\n";
        let mut h = tar::Header::new_gnu();
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        ar.append_data(&mut h, "pkg/real", &body[..]).unwrap();

        let mut lh = tar::Header::new_gnu();
        lh.set_entry_type(tar::EntryType::Link);
        lh.set_size(0);
        lh.set_mode(0o644);
        ar.append_link(&mut lh, "pkg/evil", "../../escape").unwrap();
        let tarball = ar.into_inner().unwrap();

        let archive = tmp.path().join("hardlink.tar.gz");
        write(&archive, &gzip(&tarball));
        let dest = tmp.path().join("out");
        match unpack(&archive, &dest) {
            Err(Error::UnpackUnsafePath { entry, .. }) => {
                assert_eq!(entry, Path::new("../../escape"));
            }
            other => panic!("expected UnpackUnsafePath for hard-link target, got {other:?}"),
        }
    }

    #[test]
    fn unpack_skips_hardlink_whose_target_is_the_strip_prefix() {
        // After strip=1, a hard link pointing at the stripped top
        // directory rebases to an empty target; rebase_link_target
        // returns None so the link is skipped rather than linked onto
        // dest itself (which would error).
        let tmp = tempdir().unwrap();
        let mut ar = tar::Builder::new(Vec::new());
        let body = b"hi\n";
        let mut h = tar::Header::new_gnu();
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        ar.append_data(&mut h, "pkg/real", &body[..]).unwrap();

        let mut lh = tar::Header::new_gnu();
        lh.set_entry_type(tar::EntryType::Link);
        lh.set_size(0);
        lh.set_mode(0o644);
        ar.append_link(&mut lh, "pkg/link", "pkg").unwrap();
        let tarball = ar.into_inner().unwrap();

        let archive = tmp.path().join("hl.tar.gz");
        write(&archive, &gzip(&tarball));
        let dest = tmp.path().join("out");
        let strip = unpack(&archive, &dest).unwrap();
        assert_eq!(strip.as_deref(), Some("pkg"));
        assert!(dest.join("real").is_file());
        assert!(!dest.join("link").exists(), "empty-target hard link is skipped");
    }

    fn append_link(ar: &mut tar::Builder<Vec<u8>>, kind: tar::EntryType, name: &str, target: &Path) {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_size(0);
        h.set_mode(0o777);
        ar.append_link(&mut h, name, target).unwrap();
    }

    fn append_file(ar: &mut tar::Builder<Vec<u8>>, name: &str, body: &[u8]) {
        let mut h = tar::Header::new_gnu();
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        ar.append_data(&mut h, name, body).unwrap();
    }

    #[test]
    fn unpack_tar_takes_a_dot_entry_for_dest_itself() {
        let tmp = tempdir().unwrap();
        let mut ar = tar::Builder::new(Vec::new());
        for dir in ["./", "./man1/", "./man5/"] {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Directory);
            h.set_size(0);
            h.set_mode(0o755);
            h.set_cksum();
            ar.append_data(&mut h, dir, &[][..]).unwrap();
        }
        append_file(&mut ar, "./man1/git.1", b"one");
        append_file(&mut ar, "./man5/gitignore.5", b"five");
        let archive = tmp.path().join("manpages.tar.gz");
        write(&archive, &gzip(&ar.into_inner().unwrap()));
        let dest = tmp.path().join("out");
        assert_eq!(unpack(&archive, &dest).unwrap(), None);
        assert_eq!(read(&dest.join("man1/git.1")), b"one");
        assert_eq!(read(&dest.join("man5/gitignore.5")), b"five");
    }

    #[test]
    fn unpack_refuses_a_write_through_an_escaping_symlink() {
        let tmp = tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let mut ar = tar::Builder::new(Vec::new());
        append_link(&mut ar, tar::EntryType::Symlink, "top/a", &outside);
        append_file(&mut ar, "top/a/evil", b"pwn");
        let archive = tmp.path().join("evil.tar.gz");
        write(&archive, &gzip(&ar.into_inner().unwrap()));
        match unpack(&archive, &tmp.path().join("out")) {
            Err(Error::UnpackUnsafePath { .. }) => {}
            other => panic!("expected UnpackUnsafePath, got {other:?}"),
        }
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[test]
    fn unpack_refuses_a_hard_link_through_an_escaping_symlink() {
        let tmp = tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), b"s").unwrap();
        let mut ar = tar::Builder::new(Vec::new());
        append_link(&mut ar, tar::EntryType::Symlink, "top/a", &outside);
        append_file(&mut ar, "top/f", b"x");
        append_link(&mut ar, tar::EntryType::Link, "top/stolen", Path::new("top/a/secret"));
        let archive = tmp.path().join("evil.tar.gz");
        write(&archive, &gzip(&ar.into_inner().unwrap()));
        let dest = tmp.path().join("out");
        match unpack(&archive, &dest) {
            Err(Error::UnpackUnsafePath { .. }) => {}
            other => panic!("expected UnpackUnsafePath, got {other:?}"),
        }
        assert!(!dest.join("stolen").exists());
    }

    #[test]
    fn unpack_keeps_symlinks_that_stay_inside_dest() {
        let tmp = tempdir().unwrap();
        let mut ar = tar::Builder::new(Vec::new());
        append_file(&mut ar, "top/real/x.c", b"x");
        append_link(&mut ar, tar::EntryType::Symlink, "top/alias", Path::new("real"));
        append_file(&mut ar, "top/alias/y.c", b"y");
        append_link(&mut ar, tar::EntryType::Symlink, "top/up", Path::new("../../elsewhere"));
        let archive = tmp.path().join("ok.tar.gz");
        write(&archive, &gzip(&ar.into_inner().unwrap()));
        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("real/y.c")), b"y");
        assert!(fs::symlink_metadata(dest.join("up")).unwrap().file_type().is_symlink());
    }

    #[test]
    fn unpack_zip_rejects_parent_traversal() {
        let tmp = tempdir().unwrap();
        let bytes = build_zip(&[("../escape", b"x")]);
        let archive = tmp.path().join("evil.zip");
        write(&archive, &bytes);

        let dest = tmp.path().join("out");
        match unpack(&archive, &dest) {
            Err(Error::UnpackUnsafePath { .. }) => {}
            other => panic!("expected UnpackUnsafePath, got {other:?}"),
        }
    }

    // -- strip-components (rpmbuild %setup convention) --

    #[test]
    fn unpack_strips_common_top_level_directory() {
        let tmp = tempdir().unwrap();
        let tarball = build_tar(&[
            ("foo-1.0/configure", b"#!/bin/sh\n"),
            ("foo-1.0/Makefile.in", b"all:\n"),
            ("foo-1.0/src/main.c", b"int main(){return 0;}\n"),
        ]);
        let archive = tmp.path().join("foo-1.0.tar.gz");
        write(&archive, &gzip(&tarball));

        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("configure")), b"#!/bin/sh\n");
        assert_eq!(read(&dest.join("Makefile.in")), b"all:\n");
        assert_eq!(read(&dest.join("src").join("main.c")), b"int main(){return 0;}\n");
        assert!(!dest.join("foo-1.0").exists(), "top-level prefix must be stripped");
    }

    #[test]
    fn unpack_skips_strip_when_top_levels_differ() {
        let tmp = tempdir().unwrap();
        let tarball = build_tar(&[
            ("foo-1.0/configure", b"x"),
            ("README", b"top-level file"),
        ]);
        let archive = tmp.path().join("mixed.tar.gz");
        write(&archive, &gzip(&tarball));

        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("foo-1.0").join("configure")), b"x");
        assert_eq!(read(&dest.join("README")), b"top-level file");
    }

    #[test]
    fn unpack_skips_strip_when_single_top_level_file() {
        // A tarball whose only entry is a single file (not a
        // directory): stripping would extract nothing. Leave it.
        let tmp = tempdir().unwrap();
        let tarball = build_tar(&[("solo", b"alone\n")]);
        let archive = tmp.path().join("solo.tar.gz");
        write(&archive, &gzip(&tarball));

        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("solo")), b"alone\n");
    }

    #[test]
    fn strip_path_drops_n_leading_normal_components() {
        assert_eq!(strip_path(Path::new("a/b/c"), 0).unwrap(), Path::new("a/b/c"));
        assert_eq!(strip_path(Path::new("a/b/c"), 1).unwrap(), Path::new("b/c"));
        assert_eq!(strip_path(Path::new("a/b/c"), 2).unwrap(), Path::new("c"));
        // Stripping every component leaves an empty path; caller
        // skips empty-target entries (the directory header itself).
        assert!(strip_path(Path::new("a"), 1).unwrap().as_os_str().is_empty());
        // Stripping more components than the path has: None.
        assert!(strip_path(Path::new("a"), 2).is_none());
    }

    // -- pax extended headers (real-world GNU release tarballs) --

    // Regression: a `pax_global_header` member (git-archive / GNU
    // `make dist` carry one with the commit sha) is surfaced by the
    // tar crate as a visible entry. It used to poison top-level-strip
    // detection -- read as a second, differing top component, it forced
    // strip=0, so nothing was stripped and the probe found no
    // `configure` at the root (real trigger: e2fsprogs-1.47.0, which
    // routed to a novel_failure). The header must be skipped, the
    // single top-level dir stripped, and no junk file left behind.
    const FIXTURE_PAX_GLOBAL: &[u8] =
        include_bytes!("../tests/fixtures/pax-global-header.tar.gz");

    #[test]
    fn unpack_skips_pax_global_header_and_strips_prefix() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("foo-1.0.tar.gz");
        write(&archive, FIXTURE_PAX_GLOBAL);

        let dest = tmp.path().join("out");
        let prefix = unpack(&archive, &dest).unwrap();
        assert_eq!(prefix.as_deref(), Some("foo-1.0"));
        assert_eq!(read(&dest.join("configure")), b"#!/bin/sh\n");
        assert_eq!(read(&dest.join("src").join("main.c")), b"int main(){return 0;}\n");
        assert!(!dest.join("foo-1.0").exists(), "top-level prefix must be stripped");
        assert!(
            !dest.join("pax_global_header").exists(),
            "pax global header must not extract as a file"
        );
    }

    // Regression: a hard-link entry carries an archive-root-relative
    // target. When the top-level dir is stripped and entries are
    // rebased under `dest`, the link target must get the same strip;
    // handing the raw target to tar's `entry.unpack` made it hard-link
    // to a non-existent CWD-relative path and fail NotFound (real
    // trigger: shadow's `tests/su/09/...` >100-byte hard links).
    const FIXTURE_HARDLINK_STRIPPED: &[u8] =
        include_bytes!("../tests/fixtures/hardlink-stripped.tar.gz");

    #[test]
    fn unpack_rebases_hardlink_target_through_strip() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("pkg.tar.gz");
        write(&archive, FIXTURE_HARDLINK_STRIPPED);

        let dest = tmp.path().join("out");
        let prefix = unpack(&archive, &dest).unwrap();
        assert_eq!(prefix.as_deref(), Some("shadow-4.14"));

        let real = dest
            .join("tests/su/09/hardlink_to_the_above_also_long_enough_name_xxxxxxxxxxxxxxxxxxxxxxxxxxxx");
        let link = dest
            .join("tests/su/09/expected_output_long_filename_to_exceed_one_hundred_bytes_total_xxxxxxx");
        assert_eq!(read(&real), b"data\n");
        assert_eq!(read(&link), b"data\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                fs::metadata(&real).unwrap().ino(),
                fs::metadata(&link).unwrap().ino(),
                "hard link must share an inode with its target"
            );
        }
    }

    // -- unknown format --

    #[test]
    fn unpack_unknown_format_errors() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("blob");
        write(&archive, b"random bytes that match no magic");

        let dest = tmp.path().join("out");
        match unpack(&archive, &dest) {
            Err(Error::UnpackUnknownFormat { .. }) => {}
            other => panic!("expected UnpackUnknownFormat, got {other:?}"),
        }
    }
}
