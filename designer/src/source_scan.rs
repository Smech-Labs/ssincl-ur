//! Enumerate a verified source artifact's entries in memory for the license and malware scans.
//! Nothing the archive says touches the filesystem; see "Source enumeration" in docs/components/designer.md.

use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};

use autobuilder_malware::{EntryKind, EntryMeta};

use crate::error::Error;

/// Per-file byte cap, mirroring license-mcp's MAX_FILE_BYTES. A
/// larger file contributes its head only.
pub const MAX_SCAN_FILE_BYTES: usize = 1 << 20; // 1 MiB

/// The malware walk's read limit for build files, far above any real
/// `configure`; a file past it is reported by the malware ruleset.
pub const MALWARE_BUILD_FILE_BYTES: usize = 64 << 20;

/// Ceiling on an xz archive's decompressed tar, the same as
/// autobuilder-core's unpack ceiling. Past it the scan fails closed.
pub const XZ_DECOMPRESS_CEILING: u64 = 32 << 30;

/// Ceiling on the entries one archive may hold before the walk gives up.
pub const MAX_ARCHIVE_ENTRIES: usize = 2_000_000;

#[derive(Debug, Clone, Copy)]
pub(crate) struct WalkLimits {
    pub(crate) xz_bytes: u64,
    pub(crate) entries: usize,
}

const LIMITS: WalkLimits = WalkLimits {
    xz_bytes: XZ_DECOMPRESS_CEILING,
    entries: MAX_ARCHIVE_ENTRIES,
};

fn too_many_entries(limit: usize) -> Error {
    Error::LicenseScan(format!("archive holds more than {limit} entries"))
}

/// Refuses any write that would take the total past `limit`.
struct CappedWriter<W> {
    inner: W,
    written: u64,
    limit: u64,
    exceeded: bool,
}

impl<W: Write> Write for CappedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.written.saturating_add(buf.len() as u64) > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::other("decompression ceiling exceeded"));
        }
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Bytes to read of the file at `label`; `label` names the entry.
pub type ReadCap<'a> = &'a dyn Fn(&str) -> usize;

/// The malware walk's per-file limit: build files whole up to
/// [`MALWARE_BUILD_FILE_BYTES`], everything else to [`MAX_SCAN_FILE_BYTES`].
pub fn malware_read_cap(label: &str) -> usize {
    if autobuilder_malware::detect::text::is_build_file(label) {
        MALWARE_BUILD_FILE_BYTES
    } else {
        MAX_SCAN_FILE_BYTES
    }
}

fn license_read_cap(_: &str) -> usize {
    MAX_SCAN_FILE_BYTES
}

/// How the scanners obtain a `url =` source.
#[derive(Debug, Clone, Copy)]
pub struct SourceFetch<'a> {
    /// Content-addressed tarball cache consulted before downloading.
    pub cache_root: Option<&'a Path>,
    /// Stage repo roots whose `sources/` store is consulted after the cache:
    /// every published build's tarball is there, upstream long gone or not.
    pub repo_roots: &'a [PathBuf],
    /// Download ceiling; see [`crate::config::Config::source_fetch_max_bytes`].
    pub max_bytes: u64,
}

impl Default for SourceFetch<'_> {
    fn default() -> Self {
        Self {
            cache_root: None,
            repo_roots: &[],
            max_bytes: crate::config::DEFAULT_SOURCE_FETCH_MAX_BYTES,
        }
    }
}

/// A source tarball verified against its pinned sha256: a copy already held
/// locally, or a fresh download that is deleted on drop.
#[derive(Debug)]
pub enum Tarball {
    Held(PathBuf),
    Fetched(PathBuf),
}

impl Tarball {
    pub fn path(&self) -> &Path {
        match self {
            Tarball::Held(p) | Tarball::Fetched(p) => p,
        }
    }
}

impl Drop for Tarball {
    fn drop(&mut self) {
        if let Tarball::Fetched(p) = self {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// The tarball `sha256` pins, from the cache, then each repo's `sources/`
/// store, then `url`. A held copy is hashed before use and skipped when it
/// does not match or cannot be read, so trust comes from the digest, never
/// from where the bytes sat.
pub fn obtain_verified(
    url: &str,
    sha256: &str,
    work_dir: &Path,
    fetch: &SourceFetch<'_>,
) -> Result<Tarball, String> {
    let sha = sha256.to_ascii_lowercase();
    let cached = fetch
        .cache_root
        .filter(|_| sha.len() == 64 && sha.is_ascii())
        .map(|r| r.join(&sha[..2]).join(&sha[2..4]).join(&sha));
    let stored = fetch
        .repo_roots
        .iter()
        .filter_map(|r| repo_layout::sources_path(r, &sha).ok());
    // A held copy whose bytes contradict its name is never read, but it is
    // not quiet either: it is logged, and named if nothing else serves.
    let mut refused: Vec<String> = Vec::new();
    for held in cached.into_iter().chain(stored).filter(|p| p.is_file()) {
        let note = match sha256_file(&held) {
            Ok(actual) if actual == sha => return Ok(Tarball::Held(held)),
            Ok(actual) => format!("held source {} hashes to {actual}, recipe pins {sha}", held.display()),
            Err(e) => e,
        };
        eprintln!("designer: {note}; not reading it");
        refused.push(note);
    }
    fetch_verified(url, sha256, work_dir, fetch.max_bytes)
        .map(Tarball::Fetched)
        .map_err(|e| refused.into_iter().chain([e]).collect::<Vec<_>>().join("; "))
}

fn sha256_file(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut f, &mut hasher).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Resolve a `path =` source to its real path, refusing anything (an absolute
/// path, a `..` component, a symlink) that lands outside the recipe dir.
pub fn confined_source_path(recipe_dir: &Path, rel: &str) -> Result<PathBuf, String> {
    let outside = || {
        format!("source path {rel:?} must be relative and stay inside {}", recipe_dir.display())
    };
    let p = Path::new(rel);
    if p.components().any(|c| !matches!(c, Component::Normal(_) | Component::CurDir)) {
        return Err(outside());
    }
    let root = recipe_dir
        .canonicalize()
        .map_err(|e| format!("recipe dir {}: {e}", recipe_dir.display()))?;
    let real = recipe_dir.join(p).canonicalize().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => {
            format!("source path {rel:?} does not exist under {}", recipe_dir.display())
        }
        _ => format!("source path {rel:?} under {}: {e}", recipe_dir.display()),
    })?;
    if !real.starts_with(&root) {
        return Err(outside());
    }
    Ok(real)
}

/// Download `url` to a fresh file under `work_dir`, verified against
/// `sha256` and capped at `max_bytes`. The caller deletes the returned
/// file; on error nothing is left behind.
pub fn fetch_verified(
    url: &str,
    sha256: &str,
    work_dir: &Path,
    max_bytes: u64,
) -> Result<PathBuf, String> {
    std::fs::create_dir_all(work_dir)
        .map_err(|e| format!("create work dir {}: {e}", work_dir.display()))?;
    let tmp = work_dir.join(format!("{}.src", ulid::Ulid::new()));
    match pkg_fetch::fetch(&pkg_fetch::FetchRequest {
        url,
        verification: pkg_fetch::Verification::KnownSha256 { sha256 },
        destination: &tmp,
        max_bytes: Some(max_bytes),
        allowed_hosts: None,
    }) {
        Ok(_) => Ok(tmp),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(format!("fetch {url}: {e}"))
        }
    }
}

/// Compression container detected from magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Container {
    Gzip,
    Xz,
    Bzip2,
    Zstd,
    Zip,
    PlainTar,
}

pub(crate) fn detect_container(path: &Path) -> Result<Container, Error> {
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
    } else if head.starts_with(&[0x50, 0x4b, 0x03, 0x04])
        || head.starts_with(&[0x50, 0x4b, 0x05, 0x06])
        || head.starts_with(&[0x50, 0x4b, 0x07, 0x08])
    {
        // PK local file header, empty central directory, spanned
        // marker -- the three shapes a zip can start with.
        Ok(Container::Zip)
    } else {
        // No compression magic: accept it as a plain tar and let
        // the tar reader's own header validation reject garbage.
        Ok(Container::PlainTar)
    }
}

/// Regular files only, as `(label, bytes)`; returns the number visited.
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

/// Every entry as `(label, meta, bytes)`, non-regular ones with empty bytes; `work_dir` is used only
/// for xz. Pax and GNU long-name records describe the next entry, so they are not reported.
pub fn for_each_archive_entry(
    path: &Path,
    work_dir: &Path,
    sink: &mut dyn FnMut(String, EntryMeta, Vec<u8>) -> Result<(), Error>,
) -> Result<usize, Error> {
    for_each_archive_entry_capped(path, work_dir, &license_read_cap, sink)
}

/// [`for_each_archive_entry`] with a per-file read limit chosen by `cap`.
pub fn for_each_archive_entry_capped(
    path: &Path,
    work_dir: &Path,
    cap: ReadCap<'_>,
    sink: &mut dyn FnMut(String, EntryMeta, Vec<u8>) -> Result<(), Error>,
) -> Result<usize, Error> {
    walk_archive(path, work_dir, cap, LIMITS, sink)
}

pub(crate) fn walk_archive(
    path: &Path,
    work_dir: &Path,
    cap: ReadCap<'_>,
    limits: WalkLimits,
    sink: &mut dyn FnMut(String, EntryMeta, Vec<u8>) -> Result<(), Error>,
) -> Result<usize, Error> {
    match detect_container(path)? {
        Container::Gzip => {
            let r = flate2::read::GzDecoder::new(BufReader::new(File::open(path)?));
            walk_tar(r, cap, limits.entries, sink)
        }
        Container::Bzip2 => {
            let r = bzip2::read::BzDecoder::new(BufReader::new(File::open(path)?));
            walk_tar(r, cap, limits.entries, sink)
        }
        Container::Zstd => {
            let r = zstd::stream::read::Decoder::new(File::open(path)?)?;
            walk_tar(r, cap, limits.entries, sink)
        }
        Container::Xz => {
            std::fs::create_dir_all(work_dir)?;
            let tmp = work_dir.join(format!("{}.tar", ulid::Ulid::new()));
            let result = (|| {
                let mut input = BufReader::new(File::open(path)?);
                let mut out = CappedWriter {
                    inner: File::create(&tmp)?,
                    written: 0,
                    limit: limits.xz_bytes,
                    exceeded: false,
                };
                let decoded = lzma_rs::xz_decompress(&mut input, &mut out);
                if out.exceeded {
                    return Err(Error::LicenseScan(format!(
                        "xz decompress {}: output exceeds {} bytes",
                        path.display(),
                        limits.xz_bytes
                    )));
                }
                decoded.map_err(|e| {
                    Error::LicenseScan(format!("xz decompress {}: {e:?}", path.display()))
                })?;
                drop(out);
                walk_tar(BufReader::new(File::open(&tmp)?), cap, limits.entries, sink)
            })();
            let _ = std::fs::remove_file(&tmp);
            result
        }
        Container::Zip => walk_zip(path, cap, limits.entries, sink),
        Container::PlainTar if is_gem(path, limits.entries)? => walk_gem(path, cap, limits.entries, sink),
        Container::PlainTar => {
            walk_tar(BufReader::new(File::open(path)?), cap, limits.entries, sink)
        }
    }
}

// gem-format is the rule autobuilder-core unpacks by too, so a scan reads the tree the build sees.
// Streamed, so a plain tar stops at its first non-member instead of being read through twice.
fn is_gem(path: &Path, max_entries: usize) -> Result<bool, Error> {
    let mut archive = tar::Archive::new(BufReader::new(File::open(path)?));
    let (mut spec, mut data, mut seen) = (false, false, 0usize);
    for entry in archive.entries()? {
        let entry = entry?;
        if entry_kind(entry.header().entry_type()).is_none() {
            continue;
        }
        seen += 1;
        if seen > max_entries {
            return Ok(false);
        }
        let regular = entry.header().entry_type() == tar::EntryType::Regular;
        let path = entry.path()?;
        let Some(name) = path.to_str() else { return Ok(false) };
        // One member plus the two required ones is a gem exactly when that member may be in one.
        let set = [(name, regular), (gem_format::SPEC, true), (gem_format::DATA, true)];
        if !gem_format::is_member_set(set) {
            return Ok(false);
        }
        spec |= name == gem_format::SPEC;
        data |= name == gem_format::DATA;
    }
    Ok(spec && data)
}

/// A .gem's files, walked from its data.tar.gz in that member's place; the other members are
/// reported as they are. The entry ceiling covers both levels together.
fn walk_gem(
    path: &Path,
    cap: ReadCap<'_>,
    max_entries: usize,
    sink: &mut dyn FnMut(String, EntryMeta, Vec<u8>) -> Result<(), Error>,
) -> Result<usize, Error> {
    let mut archive = tar::Archive::new(BufReader::new(File::open(path)?));
    let mut count = 0usize;
    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry_kind(entry.header().entry_type()).is_none() {
            continue;
        }
        let label = entry.path()?.to_string_lossy().into_owned();
        if label == gem_format::DATA {
            let data = flate2::read::GzDecoder::new(&mut entry);
            count += walk_tar_after(data, cap, max_entries, count, sink)?;
            continue;
        }
        if count >= max_entries {
            return Err(too_many_entries(max_entries));
        }
        let parsed_mode = entry.header().mode();
        let size = entry.size();
        let mut bytes = Vec::new();
        entry.by_ref().take(cap(&label) as u64).read_to_end(&mut bytes)?;
        let meta = EntryMeta {
            mode: parsed_mode.as_ref().map_or(0, |m| *m),
            mode_unparseable: parsed_mode.is_err(),
            kind: EntryKind::Regular,
            link_target: None,
            size,
        };
        sink(label, meta, bytes)?;
        count += 1;
    }
    Ok(count)
}

/// Sparse and contiguous files are regular: the tar reader hands back their logical contents.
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
    cap: ReadCap<'_>,
    max_entries: usize,
    sink: &mut dyn FnMut(String, EntryMeta, Vec<u8>) -> Result<(), Error>,
) -> Result<usize, Error> {
    walk_tar_after(reader, cap, max_entries, 0, sink)
}

/// [`walk_tar`] for a tar nested in an archive whose walk has already seen `before` entries.
fn walk_tar_after(
    reader: impl Read,
    cap: ReadCap<'_>,
    max_entries: usize,
    before: usize,
    sink: &mut dyn FnMut(String, EntryMeta, Vec<u8>) -> Result<(), Error>,
) -> Result<usize, Error> {
    let mut archive = tar::Archive::new(reader);
    let mut count = 0usize;
    for (seen, entry) in archive.entries()?.enumerate() {
        if before + seen >= max_entries {
            return Err(too_many_entries(max_entries));
        }
        let mut entry = entry?;
        let Some(kind) = entry_kind(entry.header().entry_type()) else {
            continue;
        };
        // Read every header fact before touching the entry mutably.
        // size() honours a pax size override; the raw header caps at 8 GiB.
        let parsed_mode = entry.header().mode();
        let size = entry.size();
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
                .take(cap(&label) as u64)
                .read_to_end(&mut bytes)?;
        }
        sink(
            label,
            EntryMeta {
                mode: parsed_mode.as_ref().map_or(0, |m| *m),
                mode_unparseable: parsed_mode.is_err(),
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

/// Zip has no entry-type field: the unix mode's file-type bits are the only record, so a zip without
/// them reports mode 0. A symlink's content is its target and goes to `link_target`, as in walk_tar.
fn walk_zip(
    path: &Path,
    cap: ReadCap<'_>,
    max_entries: usize,
    sink: &mut dyn FnMut(String, EntryMeta, Vec<u8>) -> Result<(), Error>,
) -> Result<usize, Error> {
    let mut archive = zip::ZipArchive::new(File::open(path)?)
        .map_err(|e| Error::LicenseScan(format!("zip open {}: {e}", path.display())))?;
    if archive.len() > max_entries {
        return Err(too_many_entries(max_entries));
    }
    let mut count = 0usize;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| {
            Error::LicenseScan(format!("zip entry {i} of {}: {e}", path.display()))
        })?;
        let label = {
            let s = entry.name();
            s.strip_prefix("./").unwrap_or(s).to_string()
        };
        if label.is_empty() {
            continue;
        }
        let mode = entry.unix_mode().unwrap_or(0);
        let size = entry.size();
        let kind = if entry.is_dir() {
            EntryKind::Directory
        } else {
            match mode & 0o170000 {
                0o120000 => EntryKind::Symlink,
                0o020000 | 0o060000 => EntryKind::Device,
                0o010000 => EntryKind::Fifo,
                _ => EntryKind::Regular,
            }
        };
        let mut bytes = Vec::new();
        if matches!(kind, EntryKind::Regular | EntryKind::Symlink) {
            entry
                .by_ref()
                .take(cap(&label) as u64)
                .read_to_end(&mut bytes)?;
        }
        let (link_target, bytes) = match kind {
            EntryKind::Symlink => (
                Some(String::from_utf8_lossy(&bytes).into_owned()),
                Vec::new(),
            ),
            _ => (None, bytes),
        };
        sink(
            label,
            EntryMeta {
                mode: mode & 0o7777,
                mode_unparseable: false,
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

/// Regular files under `dir` as `(label, bytes)`, labels relative to `dir`; symlinks are skipped.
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

/// Everything under `dir`, symlinks with their target and files with their real mode: an in-tree
/// setuid bit or escaping link is as interesting as one in an upstream tarball.
pub fn for_each_dir_entry(
    dir: &Path,
    sink: &mut dyn FnMut(String, EntryMeta, Vec<u8>) -> Result<(), Error>,
) -> Result<usize, Error> {
    for_each_dir_entry_capped(dir, &license_read_cap, sink)
}

/// [`for_each_dir_entry`] with a per-file read limit chosen by `cap`.
pub fn for_each_dir_entry_capped(
    dir: &Path,
    cap: ReadCap<'_>,
    sink: &mut dyn FnMut(String, EntryMeta, Vec<u8>) -> Result<(), Error>,
) -> Result<usize, Error> {
    fn walk(
        root: &Path,
        dir: &Path,
        cap: ReadCap<'_>,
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
                walk(root, &path, cap, sink, count)?;
            } else if ft.is_symlink() {
                // Never followed: the link itself is what the anomaly rule judges.
                let target = std::fs::read_link(&path)
                    .ok()
                    .map(|t| t.to_string_lossy().into_owned());
                sink(
                    label(),
                    EntryMeta {
                        mode: 0o777,
                        mode_unparseable: false,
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
                let label = label();
                File::open(&path)?
                    .take(cap(&label) as u64)
                    .read_to_end(&mut bytes)?;
                sink(
                    label,
                    EntryMeta {
                        mode: md.permissions().mode() & 0o7777,
                        mode_unparseable: false,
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
    walk(dir, dir, cap, sink, &mut count)?;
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

    fn zip_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, bytes) in files {
            w.start_file(*name, opts).unwrap();
            w.write_all(bytes).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    /// zip's writer masks `unix_permissions` to the low nine bits, so
    /// a symlink or a setuid entry cannot be built through its API.
    /// Patch the mode into the central directory's external-attributes
    /// field, which is where a reader looks for it.
    fn zip_with_mode(name: &str, body: &[u8], mode: u32) -> Vec<u8> {
        let mut bytes = zip_bytes(&[(name, body)]);
        let cd = bytes
            .windows(4)
            .position(|w| w == [0x50, 0x4b, 0x01, 0x02])
            .expect("central directory header");
        bytes[cd + 38..cd + 42].copy_from_slice(&(mode << 16).to_le_bytes());
        bytes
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
    fn zip_enumerates_regular_files() {
        // An .xpi is a zip. Before this was handled, the tar reader
        // met "PK\x03\x04" and the gate blocked the target with a
        // tar checksum error.
        let tmp = tempfile::tempdir().unwrap();
        let xpi = tmp.path().join("addon.xpi");
        std::fs::write(
            &xpi,
            zip_bytes(&[
                ("manifest.json", b"{\"manifest_version\":2}"),
                ("LICENSE", b"GPL-3.0-or-later"),
            ]),
        )
        .unwrap();
        let files = collect(&xpi, tmp.path());
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].0, "manifest.json");
        assert_eq!(files[1].0, "LICENSE");
        assert_eq!(files[1].1, b"GPL-3.0-or-later");
    }

    #[test]
    fn zip_directory_entries_are_not_files() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = tmp.path().join("src.zip");
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        w.add_directory("_metadata/", opts).unwrap();
        w.start_file("_metadata/verified_contents.json", opts).unwrap();
        w.write_all(b"{}").unwrap();
        std::fs::write(&archive, w.finish().unwrap().into_inner()).unwrap();

        let files = collect(&archive, tmp.path());
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, "_metadata/verified_contents.json");

        let mut kinds = Vec::new();
        for_each_archive_entry(&archive, tmp.path(), &mut |label, meta, _| {
            kinds.push((label, meta.kind));
            Ok(())
        })
        .unwrap();
        assert_eq!(kinds[0].1, EntryKind::Directory);
    }

    #[test]
    fn zip_symlink_reports_its_target_not_its_bytes() {
        // A zip stores a symlink's target as the entry's content,
        // with S_IFLNK in the external attributes. The malware
        // gate's archive.anomaly rule reads link_target, so the
        // target has to arrive there and not as file bytes.
        let tmp = tempfile::tempdir().unwrap();
        let archive = tmp.path().join("link.zip");
        std::fs::write(
            &archive,
            zip_with_mode("etc-passwd", b"/etc/passwd", 0o120777),
        )
        .unwrap();

        let mut seen = Vec::new();
        for_each_archive_entry(&archive, tmp.path(), &mut |label, meta, bytes| {
            seen.push((label, meta, bytes));
            Ok(())
        })
        .unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1.kind, EntryKind::Symlink);
        assert_eq!(seen[0].1.link_target.as_deref(), Some("/etc/passwd"));
        assert!(seen[0].2.is_empty());
        // The license path drops it: no text, nothing to detect.
        assert_eq!(collect(&archive, tmp.path()).len(), 0);
    }

    #[test]
    fn zip_setuid_bit_survives_to_the_sink() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = tmp.path().join("suid.zip");
        std::fs::write(
            &archive,
            zip_with_mode("bin/helper", b"\x7fELF", 0o104755),
        )
        .unwrap();

        let mut modes = Vec::new();
        for_each_archive_entry(&archive, tmp.path(), &mut |_, meta, _| {
            modes.push(meta.mode);
            Ok(())
        })
        .unwrap();
        assert_eq!(modes, vec![0o4755]);
    }

    #[test]
    fn zip_oversize_entry_contributes_its_head_only() {
        let tmp = tempfile::tempdir().unwrap();
        let big = vec![b'x'; MAX_SCAN_FILE_BYTES + 4096];
        let archive = tmp.path().join("big.zip");
        std::fs::write(
            &archive,
            zip_bytes(&[("blob.bin", big.as_slice()), ("after.c", b"int y;")]),
        )
        .unwrap();
        let files = collect(&archive, tmp.path());
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].1.len(), MAX_SCAN_FILE_BYTES);
        assert_eq!(files[1].0, "after.c");
        assert_eq!(files[1].1, b"int y;");
    }

    /// The malware walk reads a build file past the license limit, a
    /// non-build file only to it, and the license walk stays at 1 MiB.
    #[test]
    fn the_malware_cap_reads_build_files_whole_in_tar_zip_and_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let big = vec![b'x'; MAX_SCAN_FILE_BYTES + 4096];
        let files: &[(&str, &[u8])] = &[("p/configure", big.as_slice()), ("p/blob.bin", big.as_slice())];
        let tarball = tmp.path().join("src.tar");
        std::fs::write(&tarball, tar_bytes(files)).unwrap();
        let zip = tmp.path().join("src.zip");
        std::fs::write(&zip, zip_bytes(files)).unwrap();
        let dir = tmp.path().join("tree");
        std::fs::create_dir_all(dir.join("p")).unwrap();
        for (name, bytes) in files {
            std::fs::write(dir.join(name), bytes).unwrap();
        }

        type Sink<'a> = dyn FnMut(String, EntryMeta, Vec<u8>) -> Result<(), Error> + 'a;
        let lens = |walk: &dyn Fn(&mut Sink<'_>)| {
            let mut out = Vec::new();
            walk(&mut |label, _, bytes| {
                out.push((label, bytes.len()));
                Ok(())
            });
            out
        };
        let want = vec![("p/blob.bin".to_string(), MAX_SCAN_FILE_BYTES), ("p/configure".to_string(), big.len())];
        let mut got = lens(&|s| {
            for_each_archive_entry_capped(&tarball, tmp.path(), &malware_read_cap, s).unwrap();
        });
        got.sort();
        assert_eq!(got, want, "tar");
        let mut got = lens(&|s| {
            for_each_archive_entry_capped(&zip, tmp.path(), &malware_read_cap, s).unwrap();
        });
        got.sort();
        assert_eq!(got, want, "zip");
        let got = lens(&|s| {
            for_each_dir_entry_capped(&dir, &malware_read_cap, s).unwrap();
        });
        assert_eq!(got, want, "dir");
        let got = lens(&|s| {
            for_each_dir_entry(&dir, s).unwrap();
        });
        assert!(got.iter().all(|(_, n)| *n == MAX_SCAN_FILE_BYTES), "license dir walk: {got:?}");
    }

    #[test]
    fn container_detection_covers_every_magic() {
        let tmp = tempfile::tempdir().unwrap();
        let cases: &[(&str, &[u8], Container)] = &[
            ("a.gz", &[0x1f, 0x8b, 0x08, 0x00], Container::Gzip),
            ("a.xz", &[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], Container::Xz),
            ("a.bz2", b"BZh9", Container::Bzip2),
            ("a.zst", &[0x28, 0xb5, 0x2f, 0xfd], Container::Zstd),
            ("a.zip", &[0x50, 0x4b, 0x03, 0x04], Container::Zip),
            ("empty.zip", &[0x50, 0x4b, 0x05, 0x06], Container::Zip),
            ("spanned.zip", &[0x50, 0x4b, 0x07, 0x08], Container::Zip),
            ("a.tar", b"ustar ", Container::PlainTar),
        ];
        for (name, magic, want) in cases {
            let p = tmp.path().join(name);
            std::fs::write(&p, magic).unwrap();
            assert_eq!(detect_container(&p).unwrap(), *want, "{name}");
        }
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
        assert_eq!(out[1].1.mode, 0o4755, "permission bits only, as tar and zip report");
    }

    #[test]
    fn zip_device_and_fifo_modes_report_their_kind() {
        let tmp = tempfile::tempdir().unwrap();
        for (mode, kind) in [
            (0o020644, EntryKind::Device),
            (0o060644, EntryKind::Device),
            (0o010644, EntryKind::Fifo),
        ] {
            let archive = tmp.path().join("node.zip");
            std::fs::write(&archive, zip_with_mode("dev/node", b"junk", mode)).unwrap();
            let mut seen = Vec::new();
            for_each_archive_entry(&archive, tmp.path(), &mut |_, meta, bytes| {
                seen.push((meta, bytes));
                Ok(())
            })
            .unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].0.kind, kind, "mode {mode:o}");
            assert!(seen[0].1.is_empty(), "a node has no content to scan");
        }
    }

    #[test]
    fn an_unparseable_tar_mode_is_passed_through_not_zeroed() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut bad = tar::Header::new_gnu();
        bad.set_size(2);
        bad.as_old_mut().mode = *b"zzzzzzz\0";
        bad.set_cksum();
        builder.append_data(&mut bad, "pkg/odd", &b"hi"[..]).unwrap();
        let mut good = tar::Header::new_gnu();
        good.set_size(2);
        good.set_mode(0o644);
        good.set_cksum();
        builder.append_data(&mut good, "pkg/ok", &b"hi"[..]).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let tarball = tmp.path().join("odd.tar");
        std::fs::write(&tarball, builder.into_inner().unwrap()).unwrap();
        let entries = collect_entries(&tarball, tmp.path());
        assert_eq!(entries.len(), 2);
        assert!(entries[0].1.mode_unparseable);
        assert_eq!(entries[0].1.mode, 0);
        assert!(!entries[1].1.mode_unparseable);
        assert_eq!(entries[1].1.mode & 0o7777, 0o644);
    }

    #[test]
    fn tar_entry_size_honours_a_pax_size_override() {
        let mut builder = tar::Builder::new(Vec::new());
        builder.append_pax_extensions([("size", &b"5"[..])]).unwrap();
        let mut header = tar::Header::new_ustar();
        header.set_path("big").unwrap();
        header.set_size(0);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &b"hello"[..]).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let tarball = tmp.path().join("pax.tar");
        std::fs::write(&tarball, builder.into_inner().unwrap()).unwrap();
        let mut seen = Vec::new();
        for_each_archive_entry(&tarball, tmp.path(), &mut |label, meta, bytes| {
            seen.push((label, meta, bytes));
            Ok(())
        })
        .unwrap();
        let big = seen.iter().find(|e| e.0 == "big").expect("entry");
        assert_eq!(big.1.size, 5);
        assert_eq!(big.2, b"hello");
    }

    #[test]
    fn corrupt_archives_fail_without_panicking() {
        let tmp = tempfile::tempdir().unwrap();
        let run = |name: &str, bytes: &[u8]| {
            let path = tmp.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            for_each_archive_entry(&path, tmp.path(), &mut |_, _, _| Ok(()))
        };
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&tar_bytes(&[("a", &[7u8; 4096][..])])).unwrap();
        let gz = gz.finish().unwrap();
        assert!(run("cut.tar.gz", &gz[..gz.len() / 2]).is_err(), "truncated tar.gz");
        assert_eq!(run("empty", b"").unwrap(), 0, "a zero-length file has no entries");
        let mut zip = zip_bytes(&[("a", b"x")]);
        let cd = zip.windows(4).position(|w| w == [0x50, 0x4b, 0x01, 0x02]).unwrap();
        zip[cd + 28..cd + 30].copy_from_slice(&0xffffu16.to_le_bytes());
        assert!(run("bad-cd.zip", &zip).is_err(), "zip with a corrupt central directory");
    }

    #[test]
    fn an_xz_stream_past_the_ceiling_fails_closed_and_leaves_no_temp_file() {
        let tmp = tempfile::tempdir().unwrap();
        let tar = tar_bytes(&[("a/zeros", &[0u8; 64 * 1024][..])]);
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut &tar[..], &mut xz).unwrap();
        let src = tmp.path().join("src.tar.xz");
        std::fs::write(&src, &xz).unwrap();
        let work = tmp.path().join("w");
        let limits = WalkLimits { xz_bytes: 4096, ..LIMITS };
        let err = walk_archive(&src, &work, &license_read_cap, limits, &mut |_, _, _| Ok(()))
            .unwrap_err();
        assert!(matches!(err, Error::LicenseScan(_)), "{err:?}");
        assert!(err.to_string().contains("exceeds 4096 bytes"), "{err}");
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);

        let limits = WalkLimits { xz_bytes: tar.len() as u64, ..LIMITS };
        let n = walk_archive(&src, &work, &license_read_cap, limits, &mut |_, _, _| Ok(()))
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
    }

    fn gem_bytes(payload: &[(&str, &[u8])], extra: &[(&str, &[u8])]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&tar_bytes(payload)).unwrap();
        let data = enc.finish().unwrap();
        let mut members: Vec<(&str, &[u8])> = vec![("metadata.gz", b"spec"), ("data.tar.gz", &data)];
        members.extend_from_slice(extra);
        tar_bytes(&members)
    }

    /// The scans read the tree autobuilder-core unpacks: the payload in data.tar.gz's place.
    #[test]
    fn a_gem_is_walked_into_its_payload() {
        let tmp = tempfile::tempdir().unwrap();
        let gem = tmp.path().join("asciidoctor-2.0.26.gem");
        std::fs::write(
            &gem,
            gem_bytes(
                &[("LICENSE", b"MIT License"), ("lib/asciidoctor.rb", b"module Asciidoctor; end")],
                &[("checksums.yaml.gz", b"sums")],
            ),
        )
        .unwrap();
        let files = collect(&gem, tmp.path());
        let labels: Vec<&str> = files.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(labels, ["metadata.gz", "LICENSE", "lib/asciidoctor.rb", "checksums.yaml.gz"]);
        assert_eq!(files[1].1, b"MIT License");
        assert_eq!(files[0].1, b"spec");
    }

    #[test]
    fn a_gem_payload_keeps_its_entry_metadata_and_the_read_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let gem = tmp.path().join("x.gem");
        let big = vec![b'x'; 64];
        std::fs::write(&gem, gem_bytes(&[("bin/x", &big)], &[])).unwrap();
        let mut seen = Vec::new();
        walk_archive(&gem, tmp.path(), &|_| 8, LIMITS, &mut |label, meta, bytes| {
            seen.push((label, meta.kind, meta.size, bytes.len()));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            seen,
            [("metadata.gz".to_string(), EntryKind::Regular, 4, 4), ("bin/x".to_string(), EntryKind::Regular, 64, 8)]
        );
    }

    #[test]
    fn a_gem_payload_counts_against_the_entry_ceiling() {
        let tmp = tempfile::tempdir().unwrap();
        let gem = tmp.path().join("x.gem");
        std::fs::write(&gem, gem_bytes(&[("a", b"1"), ("b", b"2"), ("c", b"3")], &[])).unwrap();
        let limits = WalkLimits { entries: 3, ..LIMITS };
        let err = walk_archive(&gem, tmp.path(), &license_read_cap, limits, &mut |_, _, _| Ok(())).unwrap_err();
        assert!(err.to_string().contains("more than 3 entries"), "{err}");
        let limits = WalkLimits { entries: 4, ..LIMITS };
        let n = walk_archive(&gem, tmp.path(), &license_read_cap, limits, &mut |_, _, _| Ok(())).unwrap();
        assert_eq!(n, 4);
    }

    /// A tar with its end-of-archive marker swapped for a header that fails its checksum.
    fn tar_then_garbage(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut t = tar_bytes(files);
        t.truncate(t.len() - 1024);
        t.extend_from_slice(&[0xffu8; 512]);
        t
    }

    #[test]
    fn gem_detection_stops_at_the_first_non_member() {
        let tmp = tempfile::tempdir().unwrap();
        let tarball = tmp.path().join("t.tar");
        std::fs::write(&tarball, tar_then_garbage(&[("README", b"r")])).unwrap();
        assert!(!is_gem(&tarball, LIMITS.entries).unwrap());
    }

    #[test]
    fn gem_detection_stops_at_the_entry_ceiling() {
        let tmp = tempfile::tempdir().unwrap();
        let tarball = tmp.path().join("t.tar");
        let names: Vec<String> = (0..10).map(|i| format!("{i}.sig")).collect();
        let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"s"[..])).collect();
        std::fs::write(&tarball, tar_then_garbage(&files)).unwrap();
        assert!(!is_gem(&tarball, 2).unwrap());
        assert!(is_gem(&tarball, 20).is_err(), "past the ceiling the garbage header is read");
    }

    /// A plain tar that only resembles a gem keeps its data.tar.gz as a file.
    #[test]
    fn a_near_gem_tar_is_walked_as_it_is() {
        let tmp = tempfile::tempdir().unwrap();
        let tarball = tmp.path().join("t.tar");
        std::fs::write(
            &tarball,
            tar_bytes(&[("metadata.gz", b"m"), ("data.tar.gz", b"d"), ("README", b"r")]),
        )
        .unwrap();
        let labels: Vec<String> = collect(&tarball, tmp.path()).into_iter().map(|(l, _)| l).collect();
        assert_eq!(labels, ["metadata.gz", "data.tar.gz", "README"]);
    }

    #[test]
    fn a_gem_with_a_corrupt_payload_fails_without_panicking() {
        let tmp = tempfile::tempdir().unwrap();
        let gem = tmp.path().join("x.gem");
        std::fs::write(&gem, tar_bytes(&[("metadata.gz", b"m"), ("data.tar.gz", b"not gzip")])).unwrap();
        assert!(for_each_archive_file(&gem, tmp.path(), &mut |_, _| Ok(())).is_err());
    }

    #[test]
    fn an_archive_past_the_entry_ceiling_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let files: &[(&str, &[u8])] = &[("a", b"1"), ("b", b"2"), ("c", b"3"), ("d", b"4")];
        let tarball = tmp.path().join("src.tar");
        std::fs::write(&tarball, tar_bytes(files)).unwrap();
        let zip = tmp.path().join("src.zip");
        std::fs::write(&zip, zip_bytes(files)).unwrap();
        for path in [&tarball, &zip] {
            let limits = WalkLimits { entries: 3, ..LIMITS };
            let mut seen = 0usize;
            let err = walk_archive(path, tmp.path(), &license_read_cap, limits, &mut |_, _, _| {
                seen += 1;
                Ok(())
            })
            .unwrap_err();
            assert!(matches!(err, Error::LicenseScan(_)), "{err:?}");
            assert!(err.to_string().contains("more than 3 entries"), "{err}");
            assert!(seen <= 3, "{}: {seen}", path.display());
            let limits = WalkLimits { entries: 4, ..LIMITS };
            let n = walk_archive(path, tmp.path(), &license_read_cap, limits, &mut |_, _, _| Ok(()))
                .unwrap();
            assert_eq!(n, 4, "{}", path.display());
        }
    }

    #[test]
    fn the_ceilings_match_the_review_decision() {
        assert_eq!(XZ_DECOMPRESS_CEILING, 34_359_738_368);
        assert_eq!(MAX_ARCHIVE_ENTRIES, 2_000_000);
    }

    #[test]
    fn confined_source_path_refuses_absolute_and_parent_components() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::write(root.join("payload"), b"x").unwrap();
        for bad in ["/etc", "..", "../x", "a/../../x", "a/.."] {
            let e = confined_source_path(&root, bad).unwrap_err();
            assert!(e.contains("stay inside"), "{bad}: {e}");
        }
        assert_eq!(confined_source_path(&root, "payload").unwrap(), root.join("payload"));
        assert_eq!(confined_source_path(&root, "./a/b").unwrap(), root.join("a/b"));
        assert!(confined_source_path(&root, "missing").is_err());
    }

    #[test]
    fn confined_source_path_refuses_a_symlink_that_leaves_the_recipe_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let recipe = tmp.path().join("recipe");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(recipe.join("inner")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, recipe.join("escape")).unwrap();
        std::os::unix::fs::symlink("inner", recipe.join("alias")).unwrap();
        let e = confined_source_path(&recipe, "escape").unwrap_err();
        assert!(e.contains("stay inside"), "{e}");
        assert_eq!(
            confined_source_path(&recipe, "alias").unwrap(),
            recipe.canonicalize().unwrap().join("inner"),
        );
    }

    #[test]
    fn fetch_verified_honours_the_ceiling_and_returns_the_file_under_it() {
        use sha2::{Digest, Sha256};
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src.tar");
        std::fs::write(&src, b"0123456789").unwrap();
        let url = format!("file://{}", src.display());
        let sha = format!("{:x}", Sha256::digest(b"0123456789"));
        let work = tmp.path().join("w");
        let e = fetch_verified(&url, &sha, &work, 9).unwrap_err();
        assert!(e.starts_with(&format!("fetch {url}: ")) && e.contains("max_bytes=9"), "{e}");
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
        let got = fetch_verified(&url, &sha, &work, 10).unwrap();
        assert!(got.starts_with(&work));
        assert_eq!(std::fs::read(&got).unwrap(), b"0123456789");
    }

    fn put_source(repo_root: &Path, bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let sha = format!("{:x}", Sha256::digest(bytes));
        let p = repo_layout::sources_path(repo_root, &sha).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, bytes).unwrap();
        sha
    }

    #[test]
    fn a_repo_sources_store_serves_a_tarball_whose_upstream_is_gone() {
        let tmp = tempfile::tempdir().unwrap();
        let (empty, repo) = (tmp.path().join("empty"), tmp.path().join("repo"));
        let sha = put_source(&repo, b"tarball");
        let roots = [empty, repo.clone()];
        let fetch = SourceFetch { repo_roots: &roots, ..Default::default() };
        let gone = format!("file://{}/missing.tar", tmp.path().display());
        let got = obtain_verified(&gone, &sha.to_uppercase(), &tmp.path().join("w"), &fetch).unwrap();
        assert!(matches!(got, Tarball::Held(_)));
        assert_eq!(got.path(), repo_layout::sources_path(&repo, &sha).unwrap());
    }

    #[test]
    fn a_held_copy_that_fails_its_hash_is_skipped_for_the_download() {
        use sha2::{Digest, Sha256};
        let tmp = tempfile::tempdir().unwrap();
        let sha = format!("{:x}", Sha256::digest(b"good"));
        let repo = tmp.path().join("repo");
        let held = repo_layout::sources_path(&repo, &sha).unwrap();
        std::fs::create_dir_all(held.parent().unwrap()).unwrap();
        std::fs::write(&held, b"tampered").unwrap();
        let upstream = tmp.path().join("up.tar");
        std::fs::write(&upstream, b"good").unwrap();
        let roots = [repo];
        let fetch = SourceFetch { repo_roots: &roots, ..Default::default() };
        let work = tmp.path().join("w");
        let got = obtain_verified(&format!("file://{}", upstream.display()), &sha, &work, &fetch).unwrap();
        let fetched = got.path().to_path_buf();
        assert!(matches!(got, Tarball::Fetched(_)) && fetched.starts_with(&work));
        assert_eq!(std::fs::read(&fetched).unwrap(), b"good");
        drop(got);
        assert!(!fetched.exists(), "a download is removed on drop");
        assert!(held.exists(), "a held copy is never removed");
    }

    /// F1 (review 2026-10-27): an unreadable held copy is skipped like a
    /// mismatched one, for the next held copy and then the download.
    #[test]
    fn an_unreadable_held_copy_is_skipped_for_the_next_source() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let (cache, repo) = (tmp.path().join("cache"), tmp.path().join("repo"));
        let sha = put_source(&repo, b"bytes");
        let cached = cache.join(&sha[..2]).join(&sha[2..4]).join(&sha);
        std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
        std::fs::write(&cached, b"bytes").unwrap();
        std::fs::set_permissions(&cached, std::fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&cached).is_ok() {
            return; // root reads it anyway
        }
        let roots = [repo.clone()];
        let fetch = SourceFetch { cache_root: Some(&cache), repo_roots: &roots, ..Default::default() };
        let gone = format!("file://{}/missing.tar", tmp.path().display());
        let got = obtain_verified(&gone, &sha, &tmp.path().join("w"), &fetch).unwrap();
        assert_eq!(got.path(), repo_layout::sources_path(&repo, &sha).unwrap());

        let upstream = tmp.path().join("up.tar");
        std::fs::write(&upstream, b"bytes").unwrap();
        let fetch = SourceFetch { cache_root: Some(&cache), ..Default::default() };
        let got = obtain_verified(&format!("file://{}", upstream.display()), &sha, &tmp.path().join("w"), &fetch);
        assert!(matches!(got, Ok(Tarball::Fetched(_))));
    }

    #[test]
    fn the_cache_is_read_before_the_repo_stores_and_nothing_held_means_a_fetch() {
        let tmp = tempfile::tempdir().unwrap();
        let (cache, repo) = (tmp.path().join("cache"), tmp.path().join("repo"));
        let sha = put_source(&repo, b"bytes");
        let cached = cache.join(&sha[..2]).join(&sha[2..4]).join(&sha);
        std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
        std::fs::write(&cached, b"bytes").unwrap();
        let roots = [repo];
        let fetch = SourceFetch { cache_root: Some(&cache), repo_roots: &roots, ..Default::default() };
        let gone = format!("file://{}/missing.tar", tmp.path().display());
        assert_eq!(obtain_verified(&gone, &sha, &tmp.path().join("w"), &fetch).unwrap().path(), cached);
        let unheld = "0".repeat(64);
        let e = obtain_verified(&gone, &unheld, &tmp.path().join("w"), &fetch).unwrap_err();
        assert!(e.starts_with(&format!("fetch {gone}: ")), "{e}");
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
