use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use pkg_format::Manifest;

use crate::bundle::{Closure, Sha256, TufSnapshot};
use crate::common::{check_payload, manifest_key, sha256_of, validate_snapshot};
use crate::error::Error;

/// Default per-entry cap (8 GiB): room for a whole-distro snapshot blob.
pub const MAX_ENTRY_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Default cap on the summed entry sizes (64 GiB): 2x a full distribution snapshot.
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Default cap on the number of tar entries (~70x a full distribution snapshot).
pub const MAX_ENTRIES: u64 = 1_048_576;

/// Default zstd window-log cap (27 = 128 MiB), the largest `--long` standard tooling emits.
pub const MAX_ZSTD_WINDOW_LOG: u32 = 27;

/// Bounds on a bundle read, checked before the bytes they cover are
/// allocated. Entries are buffered in memory, so the defaults do not keep
/// a whole-distro bundle out of a small host's RAM; tighten them there.
#[derive(Debug, Clone, Copy)]
pub struct ReadOptions {
    /// Maximum declared bytes for any single tar entry.
    pub max_entry_bytes: u64,
    /// Maximum sum of declared bytes across all tar entries.
    pub max_total_bytes: u64,
    /// Maximum number of tar entries.
    pub max_entries: u64,
    /// Maximum zstd back-reference window log
    /// (window memory = 2 ^ this).
    pub zstd_window_log_max: u32,
}

impl ReadOptions {
    /// `const` constructor used by `Default::default` and callable
    /// from other `const` contexts.
    pub const fn defaults() -> Self {
        Self {
            max_entry_bytes: MAX_ENTRY_BYTES,
            max_total_bytes: MAX_TOTAL_BYTES,
            max_entries: MAX_ENTRIES,
            zstd_window_log_max: MAX_ZSTD_WINDOW_LOG,
        }
    }
}

impl Default for ReadOptions {
    fn default() -> Self {
        Self::defaults()
    }
}

/// Read and structurally verify a `.pkgtar` under the default
/// [`ReadOptions`]. Manifest signatures and the TUF chain are not checked:
/// the trust root does not travel in the bundle, so that is the caller's job.
pub fn read_bundle<R: Read>(reader: R) -> Result<BundleReader, Error> {
    read_bundle_with(reader, &ReadOptions::default())
}

/// [`read_bundle`] with caller-chosen caps.
pub fn read_bundle_with<R: Read>(reader: R, options: &ReadOptions) -> Result<BundleReader, Error> {
    let mut decoder = zstd::stream::read::Decoder::new(reader)?;
    decoder.window_log_max(options.zstd_window_log_max)?;
    let budget = stream_budget(options);
    let mut archive = tar::Archive::new(BudgetReader {
        inner: decoder,
        remaining: budget,
        exceeded: false,
    });

    let mut manifest_bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut blob_bytes: HashMap<Sha256, Vec<u8>> = HashMap::new();
    let mut targets: Option<Vec<u8>> = None;
    let mut snapshot: Option<Vec<u8>> = None;
    let mut timestamp: Option<Vec<u8>> = None;

    let mut entry_count: u64 = 0;
    let mut total_declared: u64 = 0;

    let walked = (|| {
        for entry in archive.entries()? {
            let mut entry = entry?;

            entry_count = entry_count.saturating_add(1);
            if entry_count > options.max_entries {
                return Err(Error::TooManyEntries {
                    max: options.max_entries,
                });
            }

            let path_len = entry.path_bytes().len();
            if path_len > MAX_PATH_BYTES {
                return Err(Error::PathTooLong {
                    len: path_len,
                    max: MAX_PATH_BYTES,
                });
            }
            let path = entry.path()?.to_string_lossy().into_owned();
            let declared = entry.size();

            if declared > options.max_entry_bytes {
                return Err(Error::EntryTooLarge {
                    path,
                    declared,
                    max: options.max_entry_bytes,
                });
            }

            let next_total = total_declared.saturating_add(declared);
            if next_total > options.max_total_bytes {
                return Err(Error::TotalBytesExceeded {
                    path,
                    max: options.max_total_bytes,
                });
            }
            total_declared = next_total;

            // entry.size() is the PAX/sparse-resolved length the tar reader
            // stops at, so the caps above bound this read exactly.
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;

            categorize_entry(
                path,
                bytes,
                &mut manifest_bytes,
                &mut blob_bytes,
                &mut targets,
                &mut snapshot,
                &mut timestamp,
            )?;
        }
        Ok(())
    })();
    if archive.into_inner().exceeded {
        return Err(Error::StreamTooLarge { max: budget });
    }
    walked?;

    let tuf_snapshot = TufSnapshot {
        targets: targets.ok_or(Error::MissingMetadataFile {
            name: "targets.json",
        })?,
        snapshot: snapshot.ok_or(Error::MissingMetadataFile {
            name: "snapshot.json",
        })?,
        timestamp: timestamp.ok_or(Error::MissingMetadataFile {
            name: "timestamp.json",
        })?,
    };
    validate_snapshot(&tuf_snapshot)?;

    let mut manifests: Vec<Manifest> = Vec::with_capacity(manifest_bytes.len());
    for (path, bytes) in manifest_bytes {
        let m = pkg_format::parse(&bytes).map_err(|e| Error::ManifestParse {
            path: path.clone(),
            source: e,
        })?;
        let expected = manifest_key(&m)?;
        if expected != path {
            return Err(Error::ManifestPathMismatch { path, expected });
        }
        manifests.push(m);
    }

    let mut referenced: HashSet<Sha256> = HashSet::with_capacity(manifests.len());
    for m in &manifests {
        let key = payload_key_from_validated_manifest(&m.payload.sha256);
        check_payload(m, &key, &blob_bytes)?;
        referenced.insert(key);
    }
    // min() rather than first-found so the reported orphan does not
    // depend on HashMap order.
    if let Some(orphan) = blob_bytes.keys().filter(|k| !referenced.contains(*k)).min() {
        return Err(Error::OrphanBlob {
            sha256_hex: hex::encode(orphan),
        });
    }

    Ok(BundleReader {
        manifests,
        blobs: blob_bytes,
        tuf_snapshot,
    })
}

// Longest tar path accepted. Real keys are under 300 bytes; the bound
// also caps what an error variant can carry in its Display.
const MAX_PATH_BYTES: usize = 4096;

// Decoded bytes one entry may spend outside its body: its own header, up
// to three extension headers, a long-name body, and block padding.
const ENTRY_FRAMING_BYTES: u64 = 5 * 512 + MAX_PATH_BYTES as u64;

// tar reads long-name and PAX bodies itself, unbounded, before we see the
// entry; only a budget on the decoded stream keeps them inside the caps.
fn stream_budget(options: &ReadOptions) -> u64 {
    options.max_total_bytes.saturating_add(
        options
            .max_entries
            .saturating_add(1)
            .saturating_mul(ENTRY_FRAMING_BYTES),
    )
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
            return Err(std::io::Error::other("decoded bundle stream over budget"));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn categorize_entry(
    path: String,
    bytes: Vec<u8>,
    manifest_bytes: &mut BTreeMap<String, Vec<u8>>,
    blob_bytes: &mut HashMap<Sha256, Vec<u8>>,
    targets: &mut Option<Vec<u8>>,
    snapshot: &mut Option<Vec<u8>>,
    timestamp: &mut Option<Vec<u8>>,
) -> Result<(), Error> {
    if let Some(rest) = path.strip_prefix("pkgs/") {
        if !rest.ends_with("/pkg-meta") {
            return Err(Error::UnknownTarEntry { path });
        }
        if manifest_bytes.contains_key(&path) {
            return Err(Error::DuplicateTarEntry { path });
        }
        manifest_bytes.insert(path, bytes);
        return Ok(());
    }
    if let Some(rest) = path.strip_prefix("data/") {
        let key = parse_blob_path(rest).ok_or_else(|| Error::BadBlobPath { path: path.clone() })?;
        let actual = sha256_of(&bytes);
        if actual != key {
            return Err(Error::BlobPathHashMismatch {
                path,
                actual_hex: hex::encode(actual),
            });
        }
        if blob_bytes.contains_key(&key) {
            return Err(Error::DuplicateTarEntry { path });
        }
        blob_bytes.insert(key, bytes);
        return Ok(());
    }
    let slot = match path.as_str() {
        "metadata/targets.json" => targets,
        "metadata/snapshot.json" => snapshot,
        "metadata/timestamp.json" => timestamp,
        _ => return Err(Error::UnknownTarEntry { path }),
    };
    if slot.is_some() {
        return Err(Error::DuplicateTarEntry { path });
    }
    *slot = Some(bytes);
    Ok(())
}

fn parse_blob_path(rest: &str) -> Option<Sha256> {
    let full = rest.rsplit('/').next()?;
    if repo_layout::data_target_key(full).ok()? != format!("data/{rest}") {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(full, &mut out).ok()?;
    Some(out)
}

// pkg_format::parse already enforces 64 lowercase hex on payload.sha256.
fn payload_key_from_validated_manifest(hex_str: &str) -> Sha256 {
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut out)
        .expect("pkg_format validates manifest payload.sha256 hex shape at parse time");
    out
}

/// A `.pkgtar` that passed every structural check in [`read_bundle`].
#[derive(Debug)]
pub struct BundleReader {
    manifests: Vec<Manifest>,
    blobs: HashMap<Sha256, Vec<u8>>,
    tuf_snapshot: TufSnapshot,
}

impl BundleReader {
    /// The bundle's manifests, sorted by canonical repo path.
    pub fn manifests(&self) -> &[Manifest] {
        &self.manifests
    }

    /// Write the bundle into `dest` as a published-repo tree. Files are
    /// renamed into place only after every write succeeds, but a failed
    /// rename ([`Error::ExtractCommitFailed`]) cannot undo earlier ones.
    pub fn extract_to_repo(&self, dest: &Path) -> Result<(), Error> {
        create_dir_all(dest)?;
        let mut guard = CleanupGuard::arm();
        let mut counter: u64 = 0;

        for m in &self.manifests {
            let rel = manifest_key(m)?;
            let bytes = pkg_format::canonical_bytes(m);
            stage_file(dest, &rel, &bytes, &mut counter, &mut guard)?;
        }
        // Sorted so a failed commit lands the same subset every time.
        let mut blobs: Vec<_> = self.blobs.iter().collect();
        blobs.sort_unstable_by_key(|(key, _)| *key);
        for (key, bytes) in blobs {
            let rel = repo_layout::data_target_key_for(key);
            stage_file(dest, &rel, bytes, &mut counter, &mut guard)?;
        }
        for (rel, bytes) in self.tuf_snapshot.entries() {
            stage_file(dest, rel, bytes, &mut counter, &mut guard)?;
        }

        guard.commit_all()?;
        Ok(())
    }

    /// A deep copy of the verified closure; prefer [`Self::into_closure`].
    pub fn closure(&self) -> Closure {
        Closure {
            manifests: self.manifests.clone(),
            data_blobs: self.blobs.clone(),
        }
    }

    /// The verified closure, moved out of the reader without a copy.
    pub fn into_closure(self) -> Closure {
        Closure {
            manifests: self.manifests,
            data_blobs: self.blobs,
        }
    }

    /// Borrow the frozen TUF snapshot carried by the bundle.
    pub fn tuf_snapshot(&self) -> &TufSnapshot {
        &self.tuf_snapshot
    }
}

fn stage_file(
    dest: &Path,
    rel: &str,
    bytes: &[u8],
    counter: &mut u64,
    guard: &mut CleanupGuard,
) -> Result<(), Error> {
    reject_unsafe_rel(rel)?;
    let final_path = dest.join(rel);
    if let Some(parent) = final_path.parent() {
        create_dir_all(parent)?;
    }
    let tmp = tmp_sibling(&final_path, *counter);
    *counter += 1;
    std::fs::write(&tmp, bytes).map_err(|source| Error::IoAt {
        op: "write",
        path: tmp.clone(),
        source,
    })?;
    guard.stage(tmp, final_path);
    Ok(())
}

fn create_dir_all(path: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(path).map_err(|source| Error::IoAt {
        op: "create_dir_all",
        path: path.to_path_buf(),
        source,
    })
}

// rel is built from manifest fields pkg-format does not constrain (a name
// of ".." parses), so anything but plain components could escape dest.
fn reject_unsafe_rel(rel: &str) -> Result<(), Error> {
    use std::path::Component;
    let unsafe_path = rel.as_bytes().contains(&0)
        || Path::new(rel)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)));
    if unsafe_path {
        return Err(Error::UnsafeExtractPath {
            rel: rel.to_string(),
        });
    }
    Ok(())
}

fn tmp_sibling(final_path: &Path, counter: u64) -> PathBuf {
    let mut s = std::ffi::OsString::from(final_path.as_os_str());
    s.push(format!(".pkgtar-tmp.{}", counter));
    PathBuf::from(s)
}

struct StagedRename {
    tmp: PathBuf,
    final_path: PathBuf,
}

struct CleanupGuard {
    staged: Vec<StagedRename>,
}

impl CleanupGuard {
    fn arm() -> Self {
        Self { staged: Vec::new() }
    }
    fn stage(&mut self, tmp: PathBuf, final_path: PathBuf) {
        self.staged.push(StagedRename { tmp, final_path });
    }
    fn commit_all(mut self) -> Result<(), Error> {
        let mut committed_count: usize = 0;
        let mut rest = std::mem::take(&mut self.staged).into_iter();
        while let Some(s) = rest.next() {
            if let Err(source) = std::fs::rename(&s.tmp, &s.final_path) {
                // A failed rename(2) leaves its source in place; the
                // untried entries go back to self.staged for Drop.
                let _ = std::fs::remove_file(&s.tmp);
                self.staged = rest.collect();
                return Err(Error::ExtractCommitFailed {
                    target: s.final_path,
                    committed_count,
                    source,
                });
            }
            committed_count += 1;
        }
        Ok(())
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        for s in self.staged.drain(..) {
            let _ = std::fs::remove_file(&s.tmp);
        }
    }
}

#[cfg(test)]
mod cleanup_guard_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn drop_without_commit_unlinks_staged_tmps() {
        let tmp_dir = TempDir::new().unwrap();
        let tmp_a = tmp_dir.path().join("a.pkgtar-tmp.0");
        let tmp_b = tmp_dir.path().join("b.pkgtar-tmp.1");
        std::fs::write(&tmp_a, b"a").unwrap();
        std::fs::write(&tmp_b, b"b").unwrap();
        {
            let mut guard = CleanupGuard::arm();
            guard.stage(tmp_a.clone(), tmp_dir.path().join("a"));
            guard.stage(tmp_b.clone(), tmp_dir.path().join("b"));
            // guard goes out of scope without commit_all -- Drop runs.
        }
        assert!(!tmp_a.exists(), "tmp a should have been unlinked");
        assert!(!tmp_b.exists(), "tmp b should have been unlinked");
    }

    #[test]
    fn stage_file_advances_the_tmp_counter_per_call() {
        // A frozen counter would give two same-path stages one tmp name.
        let tmp_dir = TempDir::new().unwrap();
        let mut counter: u64 = 0;
        let mut guard = CleanupGuard::arm();
        stage_file(tmp_dir.path(), "a", b"a", &mut counter, &mut guard).unwrap();
        stage_file(tmp_dir.path(), "a", b"a", &mut counter, &mut guard).unwrap();
        assert_eq!(counter, 2, "counter must advance once per stage_file");
        assert_ne!(
            guard.staged[0].tmp, guard.staged[1].tmp,
            "same-destination stages must get distinct tmp siblings"
        );
        guard.commit_all().unwrap();
    }

    #[test]
    fn commit_all_leaves_nothing_for_drop() {
        let tmp_dir = TempDir::new().unwrap();
        let tmp_a = tmp_dir.path().join("a.pkgtar-tmp.0");
        let final_a = tmp_dir.path().join("a");
        std::fs::write(&tmp_a, b"a").unwrap();

        let mut guard = CleanupGuard::arm();
        guard.stage(tmp_a, final_a.clone());
        guard.commit_all().unwrap();

        assert!(final_a.exists());
        assert!(std::fs::read(&final_a).unwrap() == b"a");
    }

    #[test]
    fn commit_all_mid_failure_surfaces_extract_commit_failed_with_count() {
        // The second rename fails (missing parent): the first stays, both tmps go.
        let tmp_dir = TempDir::new().unwrap();

        let tmp_a = tmp_dir.path().join("a.pkgtar-tmp.0");
        let final_a = tmp_dir.path().join("a");
        std::fs::write(&tmp_a, b"a").unwrap();

        let tmp_b = tmp_dir.path().join("b.pkgtar-tmp.1");
        // Target a path whose parent does not exist; rename(2)
        // returns ENOENT mid-loop. The tmp itself exists.
        let final_b = tmp_dir.path().join("nonexistent-parent/b");
        std::fs::write(&tmp_b, b"b").unwrap();

        let tmp_c = tmp_dir.path().join("c.pkgtar-tmp.2");
        let final_c = tmp_dir.path().join("c");
        std::fs::write(&tmp_c, b"c").unwrap();

        let mut guard = CleanupGuard::arm();
        guard.stage(tmp_a.clone(), final_a.clone());
        guard.stage(tmp_b.clone(), final_b.clone());
        guard.stage(tmp_c.clone(), final_c.clone());

        let err = guard.commit_all().unwrap_err();
        match err {
            Error::ExtractCommitFailed {
                target,
                committed_count,
                ..
            } => {
                assert_eq!(target, final_b, "must name the failing target");
                assert_eq!(
                    committed_count, 1,
                    "must report exactly one rename succeeded before the failure"
                );
            }
            other => panic!("expected ExtractCommitFailed, got {other:?}"),
        }

        // First entry stays committed -- can't roll back rename(2).
        assert!(final_a.exists(), "the pre-failure commit must remain");
        // The unstarted third entry's tmp is unlinked by guard Drop.
        assert!(!tmp_c.exists(), "remaining tmps must be cleaned");
        assert!(!tmp_b.exists(), "the failed rename's tmp must be cleaned");
    }
}

#[cfg(test)]
mod unsafe_rel_tests {
    use super::*;

    #[test]
    fn only_plain_relative_components_are_staged() {
        reject_unsafe_rel("pkgs/foo/bin/1.0/1/x86_64/pkg-meta").unwrap();
        for bad in ["..", "pkgs/../../etc", "/etc/passwd", "./pkg-meta", "a\0b"] {
            let r = reject_unsafe_rel(bad);
            assert!(matches!(r, Err(Error::UnsafeExtractPath { .. })), "{bad:?}: {r:?}");
        }
    }
}
