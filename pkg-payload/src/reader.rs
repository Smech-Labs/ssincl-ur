use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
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

/// Whether to `fsync` each extracted regular file. Durability is only
/// needed when files land on a real system (compose installs). A build
/// sysroot is ephemeral scratch -- bind-mounted into the sandbox on the
/// same running kernel and discarded after the build, with the build
/// re-run on any crash -- so per-file fsync there only buys a journal
/// flush per file (hundreds of thousands of them on a wholesale floor),
/// which dominated sysroot-assembly wall time on XFS. `Skip` lets the
/// page cache serve the sandbox's reads without that cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fsync {
    Each,
    Skip,
}

/// What to do when a symlink's destination path is already occupied by
/// a real directory. The case is usrmerge model skew: a build sysroot
/// seeded from a non-merged floor (the Fedora stage0 seed ships
/// `/usr/lib64` as a real directory) meets our `filesystem` package,
/// which declares `/usr/lib64 -> lib`. Renaming the staged symlink onto
/// the directory fails with `EISDIR`.
///
/// A durable install (`extract_to`) must never silently drop a manifest
/// symlink -- strict tar/manifest correspondence -- so it uses `Fail`.
/// A build sysroot is an ephemeral merge of many packages where the
/// directory already makes the files reachable; the compat symlink is
/// redundant there, so `KeepDir` keeps the directory and drops the
/// symlink.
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
        let reader = self.reader.take().ok_or_else(|| {
            Error::Io(std::io::Error::other("PayloadReader already consumed"))
        })?;
        std::fs::create_dir_all(dest).map_err(io_at("create", dest))?;
        // Strict: a symlink must never silently lose to an existing dir.
        let pending = process(
            reader,
            self.manifest,
            Some(dest),
            fsync,
            SymlinkDirConflict::Fail,
        )?;
        apply_directory_modes(&pending)
    }

    /// Like [`extract_to`] but does NOT apply the manifest-declared
    /// directory modes; the deferred chmod list is returned to the
    /// caller for application later.
    ///
    /// Intended for callers that extract multiple packages into one
    /// shared destination (notably `pkg-sysroot::assemble`): if
    /// each per-package extract chmod'd dirs eagerly, a later
    /// package's writes into a sibling-restricted dir would fail
    /// (Permission denied). The caller accumulates pending chmods
    /// across every extraction and applies them in one pass at
    /// the end via [`apply_pending_dir_chmods`], in reverse
    /// path-depth order.
    pub fn extract_to_deferred_dir_chmod(
        &mut self,
        dest: &Path,
        fsync: Fsync,
        conflict: SymlinkDirConflict,
    ) -> Result<Vec<(PathBuf, u32)>, Error> {
        let reader = self.reader.take().ok_or_else(|| {
            Error::Io(std::io::Error::other("PayloadReader already consumed"))
        })?;
        std::fs::create_dir_all(dest).map_err(io_at("create", dest))?;
        process(reader, self.manifest, Some(dest), fsync, conflict)
    }

    pub fn verify_only(&mut self) -> Result<(), Error> {
        let reader = self.reader.take().ok_or_else(|| {
            Error::Io(std::io::Error::other("PayloadReader already consumed"))
        })?;
        // No dest -> nothing written, so fsync and conflict policy are moot.
        process(reader, self.manifest, None, Fsync::Skip, SymlinkDirConflict::Fail)?;
        Ok(())
    }
}

/// Apply a pile of pending directory chmods in reverse path-depth
/// order. Intended for [`PayloadReader::extract_to_deferred_dir_chmod`]
/// callers; the per-package extract path uses this internally too.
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

fn apply_directory_modes(pending: &[(PathBuf, u32)]) -> Result<(), Error> {
    apply_pending_dir_chmods(pending)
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

#[derive(Default)]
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

    /// Commit every staged rename, or leave `dest` as it was.
    ///
    /// Staging has already written, hashed and verified every byte, so
    /// this phase is pure metadata; what is left to fail is the
    /// destination turning out to be a directory, a parent vanishing,
    /// or the filesystem going read-only underneath us. Any of those
    /// used to strand the renames that had already landed: the caller
    /// has no state transaction open yet at this point, so those files
    /// are invisible to pkg-state and survive as untracked residue.
    /// Each commit therefore records its undo, and a failure unwinds
    /// them in reverse before the error surfaces.
    fn commit_all(mut self) -> Result<(), Error> {
        let mut done: Vec<CommittedRename> = Vec::with_capacity(self.staged.len());
        for i in 0..self.staged.len() {
            if let Err(e) = commit_one(&self.staged[i], &mut done) {
                let path = self.staged[i].final_path.clone();
                let dest = std::mem::take(&mut self.dest);
                // Entries before `i` are spent: committed, or skipped
                // with their tmp already gone. Entry `i`'s rename
                // failed, so its tmp is still live -- leave it and
                // everything after it for `Drop` to sweep.
                self.staged.drain(..i);
                return Err(rollback_error(path, dest, e, unwind(done)));
            }
        }
        self.staged.clear();
        // Every destination is in place, so the moved-aside originals
        // are garbage. A failed unlink here leaves a `.bak` sibling
        // behind but does not make the extraction wrong.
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
    // A destination that is a live directory is never moved aside:
    // replacing a directory with a file is not a call an extraction
    // gets to make. Leaving it also means the rename below still
    // produces the kernel's own IsADirectory, which is what the
    // KeepDir carve-out keys on.
    let backup = match std::fs::symlink_metadata(&s.final_path) {
        Ok(md) if !md.is_dir() => {
            let b = backup_sibling(&s.tmp);
            // Nothing is recorded yet, so a failure here leaves the
            // destination untouched and needs no undo.
            std::fs::rename(&s.final_path, &b)?;
            Some(b)
        }
        _ => None,
    };

    match backup {
        // An original was displaced, so record the undo *before* the
        // rename that needs undoing: if it fails, the destination is
        // empty and the original is parked at its sibling name, which
        // is exactly the state `unwind` restores from.
        Some(b) => {
            done.push(CommittedRename { final_path: s.final_path.clone(), backup: Some(b) });
            std::fs::rename(&s.tmp, &s.final_path)
        }
        // Nothing was displaced. A failed rename here has therefore
        // changed nothing at the destination and must not be recorded
        // -- recording it would make `unwind` try to unlink whatever
        // was already there and count the refusal as damage.
        None => match std::fs::rename(&s.tmp, &s.final_path) {
            Ok(()) => {
                done.push(CommittedRename { final_path: s.final_path.clone(), backup: None });
                Ok(())
            }
            // A symlink staged with KeepDir whose path is already a
            // real directory (non-merged floor's /usr/lib64): the
            // directory already makes the files reachable, so drop the
            // redundant compat symlink rather than fail EISDIR. Only
            // reachable here -- a directory destination is never
            // displaced, so it never takes the `Some` arm.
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

/// Undo committed renames in reverse, returning how many destinations
/// could not be put back. Best-effort by construction: whatever broke
/// the commit will usually break the undo too, and the only honest
/// thing to do with that is count it and say so in the error.
fn unwind(done: Vec<CommittedRename>) -> usize {
    let mut unrestored = 0usize;
    for c in done.into_iter().rev() {
        // The file sitting there is this extraction's, and this
        // extraction is being abandoned -- drop it. Already-absent is
        // success: that is the entry whose own rename just failed.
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
    // Validate every manifest path upfront before opening the
    // decoder. Pre-fix, a manifest entry with a Component::CurDir
    // (e.g. `/foo/./bar`) would survive the by_path build because
    // by_path uses raw fe.path() as keys; the tar-side normalizer
    // strips CurDir, so the lookup would miss and surface as
    // ExtraTarEntry / MissingTarEntry instead of the correct
    // InvalidManifestPath. Front-loading the check means
    // non-canonical manifest paths always surface as the right
    // error and at the earliest possible point, without ever
    // allocating the OuterHasher or zstd decoder.
    for fe in &manifest.files {
        if manifest_to_relative(fe.path())?.is_empty() && !matches!(fe, FileEntry::Directory(_)) {
            return Err(Error::InvalidManifestPath(fe.path().to_string()));
        }
    }

    let outer = OuterHasher::new(reader, manifest.payload.size);
    let mut decoder = zstd::stream::read::Decoder::new(outer)?;

    let mut by_path: HashMap<&str, &FileEntry> = HashMap::with_capacity(manifest.files.len());
    for fe in &manifest.files {
        by_path.insert(fe.path(), fe);
    }
    let mut seen: HashSet<String> = HashSet::with_capacity(manifest.files.len());
    // The root-directory entry ("/" -> rel == "") is implicit in
    // the destination tree; the writer skips it, so pre-mark it as
    // seen to keep strict tar/manifest correspondence happy. See
    // path.rs::manifest_to_relative for the rationale.
    for fe in &manifest.files {
        if fe.path() == "/" {
            seen.insert(String::new());
        }
    }
    // Regular files whose content has streamed and verified, keyed by
    // manifest path, with their staged tmp (None in verify_only mode).
    // A tar Link may only point at one of these.
    let mut streamed: HashMap<String, Option<PathBuf>> = HashMap::new();
    let mut guard = CleanupGuard::arm(dest);
    let mut counter: u64 = 0;
    // Per-payload staging-tmp discriminator (see path::tmp_sibling).
    // Decoding the declared payload sha up front also fail-fasts a
    // manifest whose payload.sha256 isn't hex, before any disk write
    // -- mirroring the upfront manifest-path validation above.
    let tmp_tag = hex::encode(&decode_sha256(&manifest.payload.sha256)?[..6]);

    // Run the iteration as a closure so we can capture any error and
    // post-process before propagating. OuterHasher refuses to count
    // past manifest.payload.size; that refusal can surface as io::Error
    // at EITHER stage (the iteration's buffered reads, or the explicit
    // post-frame drain below) depending on how the BufReader fills
    // line up with the frame end. OuterHasher records the trip in one
    // typed flag, which we read into OuterSizeExceeded after both
    // stages have run.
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
            process_entry(
                &mut entry,
                &names,
                &by_path,
                &mut seen,
                &mut streamed,
                &mut guard,
                dest,
                &tmp_tag,
                counter,
                fsync,
                conflict,
            )?;
        }
        if !ext.is_empty() {
            return Err(Error::MalformedTarMetadata("extension header with no member after it"));
        }
        for fe in &manifest.files {
            let key = manifest_to_relative(fe.path())?;
            if !seen.contains(key) {
                return Err(Error::MissingTarEntry(fe.path().to_string()));
            }
        }
        Ok(())
    })();
    let over_budget = budgeted.exceeded;

    let bufreader = decoder.finish();
    let mut outer = bufreader.into_inner();

    // Drain any bytes past the zstd frame end so trailing bytes flow
    // through OuterHasher's count + digest. Pre-fix, the outer hash
    // covered only the prefix the decoder consumed: the tar reader
    // stops at its trailing zero blocks and the zstd decoder stops at
    // its frame-end marker, neither of which drained R to EOF. A
    // producer (or attacker) emitting `zstd(tar) || trailer` could
    // substitute arbitrary trailing bytes without payload.sha256 ever
    // seeing them. The trailer now feeds OuterHasher and the
    // size/digest checks below catch it.
    let drain_result = std::io::copy(&mut outer, &mut std::io::sink());
    let (digest, count, overflow) = outer.finalize();

    // OuterHasher refused to count past the declared cap at either
    // stage (the iteration's buffered reads or the post-frame drain).
    // It records the byte count seen at the moment it tripped; report
    // that truthful lower bound rather than the under-read mismatch
    // below (whose `actual` is a measured full count).
    if let Some(observed) = overflow {
        return Err(Error::OuterSizeExceeded {
            declared: manifest.payload.size,
            observed,
        });
    }

    if over_budget {
        return Err(Error::DecompressedSizeExceeded { max: budget });
    }
    iter_result?;
    if let Err(e) = drain_result {
        return Err(Error::Io(e));
    }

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

    guard.commit_all()?;

    // Collect (don't apply) the manifest's directory modes. The
    // caller decides when to apply -- extract_to applies right
    // away to preserve single-extract semantics;
    // extract_to_deferred_dir_chmod returns the list for callers
    // that batch many extractions before doing one final chmod
    // pass (pkg-sysroot::assemble).
    let pending = if let Some(dest) = dest {
        collect_directory_modes(manifest, dest)?
    } else {
        Vec::new()
    };

    Ok(pending)
}

/// Walk the manifest's Directory entries and produce a list of
/// `(path, mode)` pairs to be chmod'd later. Skips the "/" entry
/// (the dest itself is the caller's responsibility, never
/// pkg-payload's). See [`apply_pending_dir_chmods`] for the
/// ordering rationale.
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

fn process_entry<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    names: &TarNames,
    by_path: &HashMap<&str, &FileEntry>,
    seen: &mut HashSet<String>,
    streamed: &mut HashMap<String, Option<PathBuf>>,
    guard: &mut CleanupGuard,
    dest: Option<&Path>,
    tmp_tag: &str,
    counter: u64,
    fsync: Fsync,
    conflict: SymlinkDirConflict,
) -> Result<(), Error> {
    let key = normalize_tar_path(&names.path)?;

    let manifest_key = format!("/{}", key);
    let fe = match by_path.get(manifest_key.as_str()) {
        Some(fe) => *fe,
        None => return Err(Error::ExtraTarEntry(manifest_key)),
    };
    if !seen.insert(key.clone()) {
        return Err(Error::DuplicateTarEntry(manifest_key));
    }

    let tar_type = entry.header().entry_type();
    match fe {
        FileEntry::Regular(r) => {
            // A tar Link entry where the manifest says regular is a
            // hardlink to an earlier-processed regular entry, not
            // a type mismatch. tar (with --sort=name) emits the
            // first occurrence of the shared inode as Regular and
            // every later occurrence as Link; honoring that here
            // keeps the wire format compact without burdening the
            // manifest with a Hardlink variant.
            if tar_type == EntryType::Link {
                extract_hardlink(names, r, by_path, streamed, dest, guard, tmp_tag, counter)
            } else {
                extract_regular(
                    entry, r, streamed, dest, guard, tmp_tag, counter, tar_type, fsync,
                )
            }
        }
        FileEntry::Symlink(s) => {
            extract_symlink(names, s, dest, guard, tmp_tag, counter, tar_type, conflict)
        }
        FileEntry::Directory(d) => extract_directory(d, dest, tar_type),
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
    streamed: &mut HashMap<String, Option<PathBuf>>,
    dest: Option<&Path>,
    guard: &mut CleanupGuard,
    tmp_tag: &str,
    counter: u64,
    tar_type: EntryType,
    fsync: Fsync,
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
    if let Some(dest) = dest {
        let final_path = build_dest_path(dest, &r.path)?;
        if let Some(parent) = final_path.parent() {
            create_dir_all_beneath(dest, parent)?;
        }
        let tmp = tmp_sibling(&final_path, tmp_tag, counter);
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
                f.write_all(chunk).map_err(io_at("write", tmp))?;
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
                    if fsync == Fsync::Each {
                        f.sync_all().map_err(io_at("fsync", &tmp))?;
                    }
                    drop(f);
                    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(r.mode))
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

/// A tar `Link` whose manifest entry is a regular file: a second name
/// for an inode whose content already streamed and verified earlier in
/// this tar. Its manifest record must match the target's in sha256, size
/// and mode, since both names share one inode. No workspace producer
/// emits these today (write_payload writes none; convert-rpm.sh passes
/// --hard-dereference).
fn extract_hardlink(
    names: &TarNames,
    r: &pkg_format::RegularFile,
    by_path: &HashMap<&str, &FileEntry>,
    streamed: &HashMap<String, Option<PathBuf>>,
    dest: Option<&Path>,
    guard: &mut CleanupGuard,
    tmp_tag: &str,
    counter: u64,
) -> Result<(), Error> {
    let link = names
        .link
        .as_deref()
        .ok_or_else(|| Error::MissingHardlinkTarget(r.path.clone()))?;
    let link_key = normalize_tar_path(link)?;
    let target_manifest_key = format!("/{}", link_key);
    let target_fe = by_path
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
    if let (Some(dest), Some(target_tmp)) = (dest, target_tmp) {
        let final_path = build_dest_path(dest, &r.path)?;
        if let Some(parent) = final_path.parent() {
            create_dir_all_beneath(dest, parent)?;
        }
        let tmp = tmp_sibling(&final_path, tmp_tag, counter);
        // No pre-unlink: a stale tmp from a crashed prior extract
        // must surface as StalePayloadTmp rather than be silently
        // overwritten. Pre-fix, this path used
        // `let _ = remove_file(&tmp)` while extract_regular used
        // create_new(true), so retries behaved differently per
        // file type. Unified to create_new semantics across all
        // three extract_X paths.
        // The shared inode already carries the target's verified mode.
        std::fs::hard_link(target_tmp, &tmp)
            .map_err(|e| translate_stale_tmp(&tmp, e))?;
        guard.stage(tmp, final_path);
    }
    Ok(())
}

/// Two symlink targets are equivalent when they differ only by no-op
/// `.` (or empty `//`) path components. The `tar` crate collapses these
/// when it serialises a link name, so a target the manifest records
/// verbatim from `readlink` -- e.g. the kernel's powerpc selftest
/// symlinks, `../.././../../../../arch/...` -- round-trips through the
/// payload tar in canonical form (`../../../../../../arch/...`). `..` is
/// order-significant through symlinks and is never collapsed; absolute
/// vs relative is preserved. A genuine target difference (different
/// `..` count or Normal components) still fails.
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
    dest: Option<&Path>,
    guard: &mut CleanupGuard,
    tmp_tag: &str,
    counter: u64,
    tar_type: EntryType,
    conflict: SymlinkDirConflict,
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
    if let Some(dest) = dest {
        let final_path = build_dest_path(dest, &s.path)?;
        if let Some(parent) = final_path.parent() {
            create_dir_all_beneath(dest, parent)?;
        }
        let tmp = tmp_sibling(&final_path, tmp_tag, counter);
        // No pre-unlink: see the matching comment in extract_hardlink.
        std::os::unix::fs::symlink(&s.target, &tmp)
            .map_err(|e| translate_stale_tmp(&tmp, e))?;
        guard.stage_with(tmp, final_path, conflict);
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
        // Create with default umask; the declared mode is applied
        // in a deferred post-pass (`apply_directory_modes` after
        // `guard.commit_all`). Applying restrictive modes here
        // would break any later tar entry that needs to write
        // inside this dir -- a real hazard for packages like
        // Fedora's `filesystem` rpm with `/root` at 0550, `/afs`
        // / `/boot` at 0555, etc. The two-pass approach keeps
        // dirs permissive until the whole extraction has settled.
        create_dir_all_beneath(dest, &final_path)?;
    }
    Ok(())
}

// Walk the manifest's Directory entries and apply their declared
// modes via `set_permissions`. Runs after the tar iteration AND
// after `guard.commit_all`, when no more writes into the dest tree
// are pending. Two ordering rules matter:
//
// 1. Deepest-first. A restrictive parent (`/var 0500`) would block
//    a later chmod inside it (`/var/spool/mail`) if we did parents
//    first; chmodding leaves first means parents stay permissive
//    until their last child has settled.
// 2. Skip the dest itself (manifest "/" -> empty rel). The dest
//    mode is the caller's responsibility, not pkg-payload's --
//    pkg-sysroot extracts many packages into one sysroot and we
//    must not lock down the sysroot from package #1 before #2
//    extracts. If a downstream consumer (compose-fhs) wants the
//    manifest's root mode applied at materialization time, it
//    reads the FileEntry and does the chmod itself.
//
// (See `collect_directory_modes` for the walk that builds the
// pending list; see `apply_pending_dir_chmods` for the public
// applier that callers like pkg-sysroot use to apply all
// pending chmods across many extractions in one final pass.)

/// Map an `AlreadyExists` io::Error from the staging step to the
/// typed `StalePayloadTmp` variant. Every extract_X path stages
/// through a sibling `*.pkg-payload-tmp.<tag>.<n>` and would otherwise
/// hand the operator a generic `Error::Io(AlreadyExists)` with no
/// guidance. Other io::Errors carry the tmp path.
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
    let bytes = hex::decode(hex_str).map_err(|_| Error::BadSha256Hex(hex_str.to_string()))?;
    if bytes.len() != 32 {
        return Err(Error::BadSha256Hex(hex_str.to_string()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{CommittedRename, Error, rollback_error, symlink_targets_equivalent, unwind};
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
