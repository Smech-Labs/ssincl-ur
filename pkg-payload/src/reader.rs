use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use pkg_format::{FileEntry, Manifest};
use sha2::{Digest, Sha256};
use tar::EntryType;

use crate::Error;
use crate::error::io_at;
use crate::outer::OuterHasher;
use crate::path::{
    backup_sibling, build_dest_path, create_dir_all_beneath, manifest_to_relative,
    normalize_tar_path, tmp_sibling,
};

/// Whether to `fsync` each extracted regular file. `Skip` is for scratch
/// trees (a build sysroot) or a caller that syncs the whole tree once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fsync {
    Each,
    Skip,
}

/// A symlink whose path is already a real directory (a non-merged floor's
/// `/usr/lib64` meeting `/usr/lib64 -> lib`). `extract_to` uses `Fail`;
/// `KeepDir` drops the symlink, for a build sysroot where the directory
/// already makes the files reachable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymlinkDirConflict {
    Fail,
    KeepDir,
}

pub struct PayloadReader<'m, R: Read> {
    reader: Option<R>,
    manifest: &'m Manifest,
}

pub fn open<'m, R: Read>(reader: R, manifest: &'m Manifest) -> PayloadReader<'m, R> {
    PayloadReader { reader: Some(reader), manifest }
}

impl<'m, R: Read> PayloadReader<'m, R> {
    pub fn extract_to(&mut self, dest: &Path) -> Result<(), Error> {
        self.extract_to_with(dest, Fsync::Each)
    }

    /// [`extract_to`] with durability left to the caller: `Fsync::Skip`
    /// is for one that makes the whole tree durable at once afterwards.
    pub fn extract_to_with(&mut self, dest: &Path, fsync: Fsync) -> Result<(), Error> {
        // Strict: a symlink must never silently lose to an existing dir.
        let pending = self.extract_to_deferred_dir_chmod(dest, fsync, SymlinkDirConflict::Fail)?;
        apply_pending_dir_chmods(&pending)
    }

    /// [`extract_to`] minus the directory chmods, which are returned for
    /// [`apply_pending_dir_chmods`] once every package sharing `dest` is in.
    pub fn extract_to_deferred_dir_chmod(
        &mut self,
        dest: &Path,
        fsync: Fsync,
        conflict: SymlinkDirConflict,
    ) -> Result<Vec<(PathBuf, u32)>, Error> {
        let reader = self.take_reader()?;
        std::fs::create_dir_all(dest).map_err(io_at("create", dest))?;
        process(reader, self.manifest, Some(dest), fsync, conflict)
    }

    fn take_reader(&mut self) -> Result<R, Error> {
        self.reader
            .take()
            .ok_or_else(|| Error::Io(std::io::Error::other("PayloadReader already consumed")))
    }

    pub fn verify_only(&mut self) -> Result<(), Error> {
        let reader = self.take_reader()?;
        // No dest -> nothing written, so fsync and conflict policy are moot.
        process(reader, self.manifest, None, Fsync::Skip, SymlinkDirConflict::Fail)?;
        Ok(())
    }
}

/// Apply pending directory chmods deepest-first, so a restrictive parent
/// cannot block a child's chmod. For callers of
/// [`PayloadReader::extract_to_deferred_dir_chmod`]; `extract_to` uses it
/// too.
pub fn apply_pending_dir_chmods(dirs: &[(PathBuf, u32)]) -> Result<(), Error> {
    let mut indices: Vec<usize> = (0..dirs.len()).collect();
    indices.sort_by(|&a, &b| {
        dirs[b].0.components().count().cmp(&dirs[a].0.components().count())
    });
    for i in indices {
        let (path, mode) = &dirs[i];
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(*mode))
            .map_err(io_at("chmod", path))?;
    }
    Ok(())
}

struct StagedRename {
    tmp: PathBuf,
    final_path: PathBuf,
    on_dir_conflict: SymlinkDirConflict,
}

/// A staged rename `commit_all` has already put into place, and what
/// it takes to undo it. `backup` is `Some` when a pre-existing
/// destination was moved aside to make room for this entry.
struct CommittedRename {
    final_path: PathBuf,
    backup: Option<PathBuf>,
}

struct CleanupGuard {
    staged: Vec<StagedRename>,
    armed: bool,
    dest: PathBuf,
}

impl CleanupGuard {
    fn arm(dest: Option<&Path>) -> Self {
        Self {
            staged: Vec::new(),
            armed: true,
            // Only ever empty in verify_only mode, which stages nothing
            // and so can never reach a commit error that reports it.
            dest: dest.map(Path::to_path_buf).unwrap_or_default(),
        }
    }
    fn stage(&mut self, tmp: PathBuf, final_path: PathBuf) {
        self.stage_with(tmp, final_path, SymlinkDirConflict::Fail);
    }
    fn stage_with(&mut self, tmp: PathBuf, final_path: PathBuf, on_dir_conflict: SymlinkDirConflict) {
        self.staged.push(StagedRename { tmp, final_path, on_dir_conflict });
    }

    /// Commit every staged rename, or unwind them and leave `dest` as it
    /// was: no pkg-state transaction is open yet to track a partial commit.
    fn commit_all(mut self) -> Result<(), Error> {
        let mut done: Vec<CommittedRename> = Vec::with_capacity(self.staged.len());
        for i in 0..self.staged.len() {
            if let Err(e) = commit_one(&self.staged[i], &mut done) {
                let path = self.staged[i].final_path.clone();
                let dest = std::mem::take(&mut self.dest);
                // Entry `i` and later still have live tmps for Drop to sweep.
                self.staged.drain(..i);
                return Err(rollback_error(path, dest, e, unwind(done)));
            }
        }
        self.staged.clear();
        // A failed unlink leaves a stray .bak, not a wrong extraction.
        for c in done {
            if let Some(b) = c.backup {
                let _ = std::fs::remove_file(b);
            }
        }
        self.armed = false;
        Ok(())
    }
}

/// Put one staged tmp onto its destination, moving any pre-existing
/// file aside first so the commit can be undone.
fn commit_one(s: &StagedRename, done: &mut Vec<CommittedRename>) -> Result<(), std::io::Error> {
    // A directory is never moved aside, so the rename below still fails
    // IsADirectory, which the KeepDir carve-out keys on.
    let backup = match std::fs::symlink_metadata(&s.final_path) {
        Ok(md) if !md.is_dir() => {
            let b = backup_sibling(&s.tmp);
            std::fs::rename(&s.final_path, &b)?;
            Some(b)
        }
        _ => None,
    };

    match backup {
        // Record the undo first: a failed rename leaves exactly the
        // parked-original state unwind restores from.
        Some(b) => {
            done.push(CommittedRename { final_path: s.final_path.clone(), backup: Some(b) });
            std::fs::rename(&s.tmp, &s.final_path)
        }
        // A failed rename here changed nothing, so it must not be recorded.
        None => match std::fs::rename(&s.tmp, &s.final_path) {
            Ok(()) => {
                done.push(CommittedRename { final_path: s.final_path.clone(), backup: None });
                Ok(())
            }
            Err(e)
                if s.on_dir_conflict == SymlinkDirConflict::KeepDir
                    && e.kind() == std::io::ErrorKind::IsADirectory =>
            {
                let _ = std::fs::remove_file(&s.tmp);
                Ok(())
            }
            Err(e) => Err(e),
        },
    }
}

/// Undo committed renames in reverse; returns how many destinations
/// could not be put back.
fn unwind(done: Vec<CommittedRename>) -> usize {
    let mut unrestored = 0usize;
    for c in done.into_iter().rev() {
        // Absent is fine: that is the entry whose own rename just failed.
        let vacated = match std::fs::remove_file(&c.final_path) {
            Ok(()) => true,
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        };
        match (c.backup, vacated) {
            (Some(b), true) => {
                if std::fs::rename(&b, &c.final_path).is_err() {
                    unrestored += 1;
                }
            }
            (Some(_), false) => unrestored += 1,
            (None, true) => {}
            (None, false) => unrestored += 1,
        }
    }
    unrestored
}

fn rollback_error(path: PathBuf, dest: PathBuf, source: std::io::Error, unrestored: usize) -> Error {
    if unrestored == 0 {
        Error::CommitRolledBack { path, dest, source }
    } else {
        Error::CommitRollbackIncomplete { path, dest, source, unrestored }
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if !self.armed { return; }
        for s in self.staged.drain(..) {
            let _ = std::fs::remove_file(&s.tmp);
        }
    }
}

fn process<R: Read>(
    reader: R,
    manifest: &Manifest,
    dest: Option<&Path>,
    fsync: Fsync,
    conflict: SymlinkDirConflict,
) -> Result<Vec<(PathBuf, u32)>, Error> {
    // Fail fast on non-canonical manifest paths, before the decoder.
    for fe in &manifest.files {
        if manifest_to_relative(fe.path())?.is_empty() && !matches!(fe, FileEntry::Directory(_)) {
            return Err(Error::InvalidManifestPath(fe.path().to_string()));
        }
    }

    // One byte past the declared size is enough to know it was exceeded.
    let outer = OuterHasher::new(reader).take(manifest.payload.size.saturating_add(1));
    let mut decoder = zstd::stream::read::Decoder::new(outer)?;

    let mut seen: HashSet<&str> = HashSet::with_capacity(manifest.files.len());
    // Regulars whose content verified, with their staged tmp if any;
    // a tar Link may only point at one of these.
    let mut streamed: HashMap<String, Option<PathBuf>> = HashMap::new();
    let mut guard = CleanupGuard::arm(dest);
    let mut counter: u64 = 0;
    let tmp_tag = hex::encode(&decode_sha256(&manifest.payload.sha256)?[..6]);
    let ctx = ExtractCtx {
        by_path: manifest.files.iter().map(|fe| (fe.path(), fe)).collect(),
        dest,
        tmp_tag: &tmp_tag,
        fsync,
        conflict,
    };

    // Errors are held: a size cap shows up in the walk only as a cut-off or
    // failing stream, and must be reported ahead of that io::Error.
    let budget = decoded_budget(manifest);
    let mut budgeted = BudgetReader { inner: &mut decoder, remaining: budget, exceeded: false };
    let iter_result: Result<(), Error> = (|| {
        let mut tar = tar::Archive::new(&mut budgeted);
        let mut ext = PendingExtensions::default();
        // Raw: tar would read extension bodies with an unbounded read_to_end.
        for entry in tar.entries()?.raw(true) {
            let mut entry = entry?;
            if ext.absorb(&mut entry)? {
                continue;
            }
            let names = ext.resolve(&entry)?;
            counter += 1;
            process_entry(&mut entry, &names, &ctx, &mut seen, &mut streamed, &mut guard, counter)?;
        }
        if !ext.is_empty() {
            return Err(Error::MalformedTarMetadata("extension header with no member after it"));
        }
        // "/" has no tar member: dest itself materializes it.
        if let Some(fe) = manifest.files.iter().find(|fe| fe.path() != "/" && !seen.contains(fe.path())) {
            return Err(Error::MissingTarEntry(fe.path().to_string()));
        }
        Ok(())
    })();
    let over_budget = budgeted.exceeded;

    let bufreader = decoder.finish();
    let mut outer = bufreader.into_inner();

    // Drain past the zstd frame so trailing bytes are covered by payload.sha256.
    let drain_result = std::io::copy(&mut outer, &mut std::io::sink());
    let (digest, count) = outer.into_inner().finalize();

    if count > manifest.payload.size {
        return Err(Error::OuterSizeExceeded {
            declared: manifest.payload.size,
            observed: count,
        });
    }

    // A complete drain means the digest covers every byte, so a payload
    // that is not the signed one says so before whatever it broke in the walk.
    if drain_result.is_ok() {
        if count != manifest.payload.size {
            return Err(Error::OuterSizeMismatch {
                expected: manifest.payload.size,
                actual: count,
            });
        }
        let actual_hex = hex::encode(digest);
        if actual_hex != manifest.payload.sha256 {
            return Err(Error::OuterSha256Mismatch {
                expected: manifest.payload.sha256.clone(),
                actual: actual_hex,
            });
        }
    }
    if over_budget {
        return Err(Error::DecompressedSizeExceeded { max: budget });
    }
    iter_result?;
    drain_result?;

    guard.commit_all()?;

    let pending = if let Some(dest) = dest {
        collect_directory_modes(manifest, dest)?
    } else {
        Vec::new()
    };

    Ok(pending)
}

/// Declared directory modes to apply later. "/" is skipped: dest's own
/// mode is the caller's, and pkg-sysroot shares one dest across packages.
fn collect_directory_modes(
    manifest: &Manifest,
    dest: &Path,
) -> Result<Vec<(PathBuf, u32)>, Error> {
    let mut dirs: Vec<(PathBuf, u32)> = Vec::new();
    for fe in &manifest.files {
        if let FileEntry::Directory(d) = fe {
            let rel = crate::path::manifest_to_relative(&d.path)?;
            if rel.is_empty() {
                continue;
            }
            dirs.push((dest.join(rel), d.mode));
        }
    }
    Ok(dirs)
}

/// What every member of one extraction shares.
struct ExtractCtx<'a> {
    by_path: HashMap<&'a str, &'a FileEntry>,
    dest: Option<&'a Path>,
    tmp_tag: &'a str,
    fsync: Fsync,
    conflict: SymlinkDirConflict,
}

fn process_entry<'m, R: Read>(
    entry: &mut tar::Entry<'_, R>,
    names: &TarNames,
    ctx: &ExtractCtx<'m>,
    seen: &mut HashSet<&'m str>,
    streamed: &mut HashMap<String, Option<PathBuf>>,
    guard: &mut CleanupGuard,
    counter: u64,
) -> Result<(), Error> {
    let key = normalize_tar_path(&names.path)?;

    let manifest_key = format!("/{}", key);
    let Some((&path, &fe)) = ctx.by_path.get_key_value(manifest_key.as_str()) else {
        return Err(Error::ExtraTarEntry(manifest_key));
    };
    if !seen.insert(path) {
        return Err(Error::DuplicateTarEntry(manifest_key));
    }

    let tar_type = entry.header().entry_type();
    match fe {
        FileEntry::Regular(r) => {
            // The manifest has no hardlink type: a Link is a later name
            // for an inode tar already wrote as Regular.
            if tar_type == EntryType::Link {
                extract_hardlink(names, r, ctx, streamed, guard, counter)
            } else {
                extract_regular(entry, r, ctx, streamed, guard, counter, tar_type)
            }
        }
        FileEntry::Symlink(s) => extract_symlink(names, s, ctx, guard, counter, tar_type),
        FileEntry::Directory(d) => extract_directory(d, ctx.dest, tar_type),
    }
}

/// PATH_MAX, NUL included: the longest name a GNU long-name or
/// long-link body can usefully carry.
const MAX_LONG_NAME: u64 = 4096;
/// A PAX body holding a long path and a long link target plus a few
/// timestamp records.
const MAX_PAX_BODY: u64 = 16 * 1024;

/// Decoded bytes one member may spend outside its body: its own header
/// and at most one long-name, long-link and PAX member, padded.
const MEMBER_FRAMING: u64 = 4 * 512 + 2 * MAX_LONG_NAME + MAX_PAX_BODY;

/// Upper bound on the decoded tar a payload for `manifest` can need.
/// Without it a member that declares a huge body the reader never uses
/// (a directory, a symlink) has tar decompress and discard it unbounded.
fn decoded_budget(manifest: &Manifest) -> u64 {
    let bodies = manifest.files.iter().fold(0u64, |acc, fe| match fe {
        FileEntry::Regular(r) => acc.saturating_add(r.size.saturating_add(511) & !511),
        _ => acc,
    });
    let members = manifest.files.len() as u64;
    bodies
        .saturating_add(members.saturating_mul(MEMBER_FRAMING))
        .saturating_add(1024 + 64 * 1024)
}

struct BudgetReader<R> {
    inner: R,
    remaining: u64,
    exceeded: bool,
}

impl<R: Read> Read for BudgetReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let window = usize::try_from(self.remaining.saturating_add(1)).unwrap_or(usize::MAX);
        let limit = buf.len().min(window);
        let n = self.inner.read(&mut buf[..limit])?;
        if n as u64 > self.remaining {
            self.exceeded = true;
            return Err(std::io::Error::other("decoded payload over budget"));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// The name and link target a member takes after its extension headers.
struct TarNames {
    path: PathBuf,
    link: Option<PathBuf>,
}

/// GNU long-name/long-link and PAX bodies read ahead of the member they
/// describe, each one capped before any of it is read.
#[derive(Default)]
struct PendingExtensions {
    long_name: Option<Vec<u8>>,
    long_link: Option<Vec<u8>>,
    pax: Option<Vec<u8>>,
}

impl PendingExtensions {
    /// Take `entry` in if it is an extension header; false for a real member.
    fn absorb<R: Read>(&mut self, entry: &mut tar::Entry<'_, R>) -> Result<bool, Error> {
        let t = entry.header().entry_type();
        let (slot, kind, max) = if t.is_gnu_longname() {
            (&mut self.long_name, "GNU long-name", MAX_LONG_NAME)
        } else if t.is_gnu_longlink() {
            (&mut self.long_link, "GNU long-link", MAX_LONG_NAME)
        } else if t.is_pax_local_extensions() {
            (&mut self.pax, "PAX", MAX_PAX_BODY)
        } else if t.is_pax_global_extensions() {
            return Err(Error::MalformedTarMetadata("PAX global header"));
        } else {
            return Ok(false);
        };
        if slot.is_some() {
            return Err(Error::MalformedTarMetadata("two extension headers of one kind for a member"));
        }
        let size = entry.size();
        if size > max {
            return Err(Error::OversizedTarMetadata { kind, size, max });
        }
        let mut body = Vec::with_capacity(size as usize);
        entry.read_to_end(&mut body)?;
        *slot = Some(body);
        Ok(true)
    }

    fn is_empty(&self) -> bool {
        self.long_name.is_none() && self.long_link.is_none() && self.pax.is_none()
    }

    /// Same precedence as tar's own resolution: GNU body, then PAX
    /// record, then the header. Clears the pending bodies.
    fn resolve<R: Read>(&mut self, entry: &tar::Entry<'_, R>) -> Result<TarNames, Error> {
        let (mut pax_path, mut pax_link) = (None, None);
        if let Some(pax) = self.pax.take() {
            for ext in tar::PaxExtensions::new(&pax) {
                let ext = ext?;
                match ext.key_bytes() {
                    b"path" => pax_path = Some(ext.value_bytes().to_vec()),
                    b"linkpath" => pax_link = Some(ext.value_bytes().to_vec()),
                    // Raw iteration leaves the header size in force; a
                    // PAX size that disagrees would make the two views of
                    // the member differ.
                    b"size" => {
                        let declared = ext
                            .value()
                            .ok()
                            .and_then(|v| v.parse::<u64>().ok())
                            .ok_or(Error::MalformedTarMetadata("unparseable PAX size"))?;
                        if declared != entry.size() {
                            return Err(Error::MalformedTarMetadata(
                                "PAX size disagrees with the header size",
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
        let path = self
            .long_name
            .take()
            .map(strip_nul)
            .or(pax_path)
            .unwrap_or_else(|| entry.path_bytes().into_owned());
        let link = self
            .long_link
            .take()
            .map(strip_nul)
            .or(pax_link)
            .or_else(|| entry.link_name_bytes().map(|b| b.into_owned()));
        Ok(TarNames { path: bytes_to_path(path), link: link.map(bytes_to_path) })
    }
}

fn strip_nul(mut b: Vec<u8>) -> Vec<u8> {
    if b.last() == Some(&0) {
        b.pop();
    }
    b
}

fn bytes_to_path(b: Vec<u8>) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    PathBuf::from(std::ffi::OsString::from_vec(b))
}

fn type_name(t: EntryType) -> &'static str {
    match t {
        EntryType::Regular => "regular",
        EntryType::Symlink => "symlink",
        EntryType::Directory => "directory",
        EntryType::Link => "hardlink",
        EntryType::Char => "char-device",
        EntryType::Block => "block-device",
        EntryType::Fifo => "fifo",
        _ => "other",
    }
}

fn extract_regular<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    r: &pkg_format::RegularFile,
    ctx: &ExtractCtx<'_>,
    streamed: &mut HashMap<String, Option<PathBuf>>,
    guard: &mut CleanupGuard,
    counter: u64,
    tar_type: EntryType,
) -> Result<(), Error> {
    if !matches!(tar_type, EntryType::Regular | EntryType::Continuous) {
        return Err(Error::TypeMismatch {
            path: r.path.clone(),
            expected: "regular",
            actual: type_name(tar_type),
        });
    }
    let header_size = entry.header().size()?;
    if header_size != r.size {
        return Err(Error::SizeMismatch {
            path: r.path.clone(),
            expected: r.size,
            actual: header_size,
        });
    }

    let expected_digest = decode_sha256(&r.sha256)?;
    let mut hasher = Sha256::new();
    let mut copied: u64 = 0;

    let mut tmp_state: Option<(PathBuf, PathBuf, std::fs::File)> = None;
    if let Some(dest) = ctx.dest {
        let final_path = build_dest_path(dest, &r.path)?;
        if let Some(parent) = final_path.parent() {
            create_dir_all_beneath(dest, parent)?;
        }
        let tmp = tmp_sibling(&final_path, ctx.tmp_tag, counter);
        // Owner-only until verified: under a permissive umask another
        // local user could hold a write fd across the check and chmod.
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| translate_stale_tmp(&tmp, e))?;
        tmp_state = Some((tmp, final_path, f));
    }

    let result = (|| -> Result<(), Error> {
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 { break; }
            let chunk = &buf[..n];
            copied = copied.checked_add(n as u64).ok_or(Error::OversizedFile {
                path: r.path.clone(),
                declared: r.size,
            })?;
            if copied > r.size {
                return Err(Error::OversizedFile {
                    path: r.path.clone(),
                    declared: r.size,
                });
            }
            hasher.update(chunk);
            if let Some((tmp, _, f)) = tmp_state.as_mut() {
                staged_io::write(f, chunk).map_err(io_at("write", tmp))?;
            }
        }
        if copied != r.size {
            return Err(Error::ShortFile {
                path: r.path.clone(),
                declared: r.size,
                actual: copied,
            });
        }
        let actual = hasher.finalize();
        if actual.as_slice() != expected_digest.as_slice() {
            return Err(Error::Sha256Mismatch {
                path: r.path.clone(),
                expected: r.sha256.clone(),
                actual: hex::encode(actual),
            });
        }
        Ok(())
    })();

    match result {
        Ok(()) => {
            let staged = match tmp_state {
                Some((tmp, final_path, f)) => {
                    if ctx.fsync == Fsync::Each {
                        staged_io::sync(&f).map_err(io_at("fsync", &tmp))?;
                    }
                    drop(f);
                    let mode = owned_mode(&tmp, r.uid, r.gid, r.mode);
                    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
                        .map_err(io_at("chmod", &tmp))?;
                    guard.stage(tmp.clone(), final_path);
                    Some(tmp)
                }
                None => None,
            };
            streamed.insert(r.path.clone(), staged);
            Ok(())
        }
        Err(e) => {
            if let Some((tmp, _, f)) = tmp_state {
                drop(f);
                let _ = std::fs::remove_file(&tmp);
            }
            Err(e)
        }
    }
}

/// Give `path` the manifest's owner, returning the mode to apply after it:
/// chown clears the set-id bits, so it has to come first. A non-root owner
/// that cannot be applied (an unprivileged extract) loses its set-id bits
/// rather than keep them on whoever ran the extract -- a setgid-tty binary
/// must never end up setgid root.
fn owned_mode(path: &std::path::Path, uid: u32, gid: u32, mode: u32) -> u32 {
    if uid == 0 && gid == 0 {
        return mode;
    }
    match std::os::unix::fs::chown(path, Some(uid), Some(gid)) {
        Ok(()) => mode,
        Err(_) => mode & !0o6000,
    }
}

/// A tar `Link` whose manifest entry is a regular file: a second name
/// for an inode whose content already streamed and verified earlier in
/// this tar. Its manifest record must match the target's in sha256, size
/// and mode, since both names share one inode. No workspace producer
/// emits these today (write_payload writes none; convert-rpm.sh passes
/// --hard-dereference).
fn extract_hardlink(
    names: &TarNames,
    r: &pkg_format::RegularFile,
    ctx: &ExtractCtx<'_>,
    streamed: &HashMap<String, Option<PathBuf>>,
    guard: &mut CleanupGuard,
    counter: u64,
) -> Result<(), Error> {
    let link = names
        .link
        .as_deref()
        .ok_or_else(|| Error::MissingHardlinkTarget(r.path.clone()))?;
    let link_key = normalize_tar_path(link)?;
    let target_manifest_key = format!("/{}", link_key);
    let target_fe = ctx
        .by_path
        .get(target_manifest_key.as_str())
        .copied()
        .ok_or_else(|| Error::HardlinkTargetUnknown {
            path: r.path.clone(),
            target: target_manifest_key.clone(),
        })?;
    let target_regular = match target_fe {
        FileEntry::Regular(t) => t,
        _ => {
            return Err(Error::HardlinkTargetNotRegular {
                path: r.path.clone(),
                target: target_manifest_key,
            });
        }
    };
    if target_regular.sha256 != r.sha256
        || target_regular.size != r.size
        || target_regular.mode != r.mode
    {
        return Err(Error::HardlinkInconsistent {
            path: r.path.clone(),
            target: target_manifest_key,
        });
    }
    let target_tmp = streamed.get(&target_regular.path).ok_or_else(|| {
        Error::HardlinkOutOfOrder {
            path: r.path.clone(),
            target: target_manifest_key,
        }
    })?;
    if let (Some(dest), Some(target_tmp)) = (ctx.dest, target_tmp) {
        let final_path = build_dest_path(dest, &r.path)?;
        if let Some(parent) = final_path.parent() {
            create_dir_all_beneath(dest, parent)?;
        }
        let tmp = tmp_sibling(&final_path, ctx.tmp_tag, counter);
        // No pre-unlink: a stale tmp must surface as StalePayloadTmp. The
        // shared inode already carries the target's verified mode.
        std::fs::hard_link(target_tmp, &tmp)
            .map_err(|e| translate_stale_tmp(&tmp, e))?;
        guard.stage(tmp, final_path);
    }
    Ok(())
}

/// Equal up to no-op `.` and `//` segments, which the tar crate collapses
/// when it writes a link name; `..` and absolute-vs-relative still count.
fn symlink_targets_equivalent(a: &str, b: &str) -> bool {
    fn segs(p: &str) -> (bool, Vec<&str>) {
        (
            p.starts_with('/'),
            p.split('/').filter(|c| !c.is_empty() && *c != ".").collect(),
        )
    }
    segs(a) == segs(b)
}

fn extract_symlink(
    names: &TarNames,
    s: &pkg_format::SymlinkEntry,
    ctx: &ExtractCtx<'_>,
    guard: &mut CleanupGuard,
    counter: u64,
    tar_type: EntryType,
) -> Result<(), Error> {
    if tar_type != EntryType::Symlink {
        return Err(Error::TypeMismatch {
            path: s.path.clone(),
            expected: "symlink",
            actual: type_name(tar_type),
        });
    }
    let tar_target = names
        .link
        .as_deref()
        .ok_or_else(|| Error::MissingSymlinkTarget(s.path.clone()))?;
    let tar_target_str = tar_target
        .to_str()
        .ok_or_else(|| Error::SymlinkTargetMismatch {
            path: s.path.clone(),
            expected: s.target.clone(),
            actual: tar_target.display().to_string(),
        })?;
    if !symlink_targets_equivalent(tar_target_str, &s.target) {
        return Err(Error::SymlinkTargetMismatch {
            path: s.path.clone(),
            expected: s.target.clone(),
            actual: tar_target_str.to_string(),
        });
    }
    if let Some(dest) = ctx.dest {
        let final_path = build_dest_path(dest, &s.path)?;
        if let Some(parent) = final_path.parent() {
            create_dir_all_beneath(dest, parent)?;
        }
        let tmp = tmp_sibling(&final_path, ctx.tmp_tag, counter);
        std::os::unix::fs::symlink(&s.target, &tmp)
            .map_err(|e| translate_stale_tmp(&tmp, e))?;
        guard.stage_with(tmp, final_path, ctx.conflict);
    }
    Ok(())
}

fn extract_directory(
    d: &pkg_format::DirectoryEntry,
    dest: Option<&Path>,
    tar_type: EntryType,
) -> Result<(), Error> {
    if tar_type != EntryType::Directory {
        return Err(Error::TypeMismatch {
            path: d.path.clone(),
            expected: "directory",
            actual: type_name(tar_type),
        });
    }
    if let Some(dest) = dest {
        let final_path = build_dest_path(dest, &d.path)?;
        // Declared mode waits for apply_pending_dir_chmods: a 0550 /root
        // here would block every later entry beneath it.
        create_dir_all_beneath(dest, &final_path)?;
    }
    Ok(())
}

/// Staging-file writes and syncs, counted per thread under test: neither
/// the chunking nor an fsync is otherwise observable.
mod staged_io {
    use std::io::Write;

    #[cfg(test)]
    thread_local! {
        pub static COUNTS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    }

    pub fn write(f: &mut std::fs::File, chunk: &[u8]) -> std::io::Result<()> {
        #[cfg(test)]
        COUNTS.with(|c| c.set((c.get().0 + 1, c.get().1)));
        f.write_all(chunk)
    }

    pub fn sync(f: &std::fs::File) -> std::io::Result<()> {
        #[cfg(test)]
        COUNTS.with(|c| c.set((c.get().0, c.get().1 + 1)));
        f.sync_all()
    }
}

/// A staging tmp that already exists is a crashed extraction's leftover.
fn translate_stale_tmp(tmp: &Path, e: std::io::Error) -> Error {
    if e.kind() == std::io::ErrorKind::AlreadyExists {
        Error::StalePayloadTmp {
            path: tmp.to_path_buf(),
        }
    } else {
        io_at("stage", tmp)(e)
    }
}

fn decode_sha256(hex_str: &str) -> Result<[u8; 32], Error> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut out).map_err(|_| Error::BadSha256Hex(hex_str.to_string()))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{
        BudgetReader, CommittedRename, Error, decode_sha256, decoded_budget, rollback_error,
        symlink_targets_equivalent, unwind,
    };
    use std::io::Read;
    use std::path::Path;

    fn committed(dir: &Path, name: &str, backup: Option<&str>) -> CommittedRename {
        CommittedRename { final_path: dir.join(name), backup: backup.map(|b| dir.join(b)) }
    }

    #[test]
    fn unwind_restores_a_parked_original() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("f"), b"new").unwrap();
        std::fs::write(d.path().join("f.bak"), b"old").unwrap();
        // The failing entry's own destination is already vacated.
        std::fs::write(d.path().join("g.bak"), b"old g").unwrap();
        let done = vec![committed(d.path(), "f", Some("f.bak")), committed(d.path(), "g", Some("g.bak"))];
        assert_eq!(unwind(done), 0);
        assert_eq!(std::fs::read(d.path().join("f")).unwrap(), b"old");
        assert_eq!(std::fs::read(d.path().join("g")).unwrap(), b"old g");
    }

    #[test]
    fn unwind_drops_a_fresh_file_with_nothing_to_restore() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("f"), b"new").unwrap();
        assert_eq!(unwind(vec![committed(d.path(), "f", None)]), 0);
        assert!(!d.path().join("f").exists());
    }

    #[test]
    fn unwind_counts_every_destination_it_cannot_restore() {
        let d = tempfile::tempdir().unwrap();
        // Restore rename fails: dest is removed, original is gone.
        std::fs::write(d.path().join("a"), b"new").unwrap();
        // Not vacated, backup parked: a directory sits at the path.
        std::fs::create_dir_all(d.path().join("b/sub")).unwrap();
        std::fs::write(d.path().join("b.bak"), b"old").unwrap();
        // Not vacated, nothing parked.
        std::fs::create_dir_all(d.path().join("c/sub")).unwrap();
        let done = vec![
            committed(d.path(), "a", Some("a.bak")),
            committed(d.path(), "b", Some("b.bak")),
            committed(d.path(), "c", None),
        ];
        assert_eq!(unwind(done), 3);
        assert!(!d.path().join("a").exists(), "the abandoned file is still dropped");
        assert!(d.path().join("b.bak").exists(), "the original stays parked");
    }

    #[test]
    fn rollback_error_says_whether_dest_is_unchanged() {
        let e = || std::io::Error::other("x");
        let clean = rollback_error("/d/f".into(), "/d".into(), e(), 0);
        assert!(matches!(clean, Error::CommitRolledBack { .. }), "{clean:?}");
        let partial = rollback_error("/d/f".into(), "/d".into(), e(), 2);
        assert!(matches!(partial, Error::CommitRollbackIncomplete { unrestored: 2, .. }), "{partial:?}");
    }

    #[test]
    fn decoded_budget_is_padded_bodies_plus_framing_and_slack() {
        let file = |path: &str, size| {
            pkg_format::FileEntry::Regular(pkg_format::RegularFile {
                path: path.into(),
                mode: 0o644,
                sha256: String::new(),
                size,
                uid: 0,
                gid: 0,
                build_id: None,
            })
        };
        let link = pkg_format::FileEntry::Symlink(pkg_format::SymlinkEntry {
            path: "/l".into(),
            target: "a".into(),
            uid: 0,
            gid: 0,
        });
        let mut m =
            pkg_format::parse(include_bytes!("../../test-corpus/manifests/happy/01-minimal.toml")).unwrap();
        m.files = vec![file("/a", 1), file("/b", 512), link];
        // 512 + 512 bodies; per member 4 headers + two 4096 names + 16 KiB PAX.
        let framing = 4 * 512 + 2 * 4096 + 16 * 1024;
        assert_eq!(decoded_budget(&m), 1024 + 3 * framing + 1024 + 64 * 1024);
    }

    #[test]
    fn budget_reader_allows_exactly_its_budget() {
        let data: Vec<u8> = (0..10).collect();
        let mut head = [0u8; 4];
        BudgetReader { inner: &data[..], remaining: 10, exceeded: false }
            .read_exact(&mut head)
            .unwrap();
        assert_eq!(head, [0, 1, 2, 3]);

        let mut exact = BudgetReader { inner: &data[..], remaining: 10, exceeded: false };
        let mut out = Vec::new();
        exact.read_to_end(&mut out).unwrap();
        assert_eq!(out.len(), 10);
        assert!(!exact.exceeded);

        let mut short = BudgetReader { inner: &data[..], remaining: 9, exceeded: false };
        assert!(short.read_to_end(&mut Vec::new()).is_err());
        assert!(short.exceeded);
    }

    fn staged_io_for(fsync: super::Fsync) -> (usize, usize) {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let big: Vec<u8> = (0..1 << 20)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        let staging = tempfile::tempdir().unwrap();
        std::fs::write(staging.path().join("big"), &big).unwrap();
        std::fs::write(staging.path().join("small"), b"x").unwrap();
        let entry = |path: &str, content: &[u8]| {
            use sha2::Digest;
            pkg_format::FileEntry::Regular(pkg_format::RegularFile {
                path: path.into(),
                mode: 0o644,
                sha256: hex::encode(sha2::Sha256::digest(content)),
                size: content.len() as u64,
                uid: 0,
                gid: 0,
                build_id: None,
            })
        };
        let mut m =
            pkg_format::parse(include_bytes!("../../test-corpus/manifests/happy/01-minimal.toml")).unwrap();
        m.files = vec![entry("/big", &big), entry("/small", b"x")];
        let mut buf = Vec::new();
        crate::write_payload(staging.path(), &m, &mut buf).unwrap();
        m.payload.size = buf.len() as u64;
        m.payload.sha256 = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&buf))
        };
        let dest = tempfile::tempdir().unwrap();
        super::staged_io::COUNTS.with(|c| c.set((0, 0)));
        super::open(&buf[..], &m).extract_to_with(dest.path(), fsync).unwrap();
        super::staged_io::COUNTS.with(|c| c.get())
    }

    #[test]
    fn staging_writes_go_in_large_chunks() {
        // 1 MiB in 64 KiB chunks is 16 writes; allow short reads at zstd
        // block edges, but not the ~1000 a 1 KiB buffer would make.
        let (writes, _) = staged_io_for(super::Fsync::Skip);
        assert!((17..=40).contains(&writes), "{writes} writes");
    }

    #[test]
    fn fsync_policy_decides_whether_staged_files_sync() {
        assert_eq!(staged_io_for(super::Fsync::Each).1, 2);
        assert_eq!(staged_io_for(super::Fsync::Skip).1, 0);
    }

    #[test]
    fn decode_sha256_wants_exactly_32_hex_bytes() {
        assert_eq!(decode_sha256(&"ab".repeat(32)).unwrap(), [0xab; 32]);
        for bad in ["ab".repeat(31), "ab".repeat(33), "zz".repeat(32), "abc".into()] {
            assert!(matches!(decode_sha256(&bad), Err(Error::BadSha256Hex(_))), "{bad}");
        }
    }

    #[test]
    fn dot_components_are_equivalent() {
        // The real case: the kernel's powerpc selftest symlink. The
        // manifest holds the raw readlink with a no-op `./`; the tar
        // crate collapses it on write. Both have six `..` and the same
        // tail, so they are equivalent.
        let manifest = "../.././../../../../arch/powerpc/include/asm/asm-compat.h";
        let tar = "../../../../../../arch/powerpc/include/asm/asm-compat.h";
        assert!(symlink_targets_equivalent(manifest, tar));
        assert!(symlink_targets_equivalent(tar, manifest));
    }

    #[test]
    fn trailing_and_double_slash_collapse() {
        assert!(symlink_targets_equivalent("a/./b", "a/b"));
        assert!(symlink_targets_equivalent("a//b", "a/b"));
        assert!(symlink_targets_equivalent("./a/b", "a/b"));
    }

    #[test]
    fn identical_targets_match() {
        assert!(symlink_targets_equivalent("../../lib/libc.so", "../../lib/libc.so"));
    }

    #[test]
    fn differing_dotdot_count_still_fails() {
        // `.` collapses, but `..` is order-significant and must not:
        // five `..` is a different target than six.
        assert!(!symlink_targets_equivalent(
            "../.././../../../arch/x",
            "../../../../../../arch/x"
        ));
    }

    #[test]
    fn differing_normal_component_fails() {
        assert!(!symlink_targets_equivalent("../lib/libc.so", "../lib/libm.so"));
    }

    #[test]
    fn absolute_vs_relative_differ() {
        // `/a/b` and `a/b` resolve differently; dropping the empty
        // leading segment must not equate them.
        assert!(!symlink_targets_equivalent("/a/b", "a/b"));
    }
}
