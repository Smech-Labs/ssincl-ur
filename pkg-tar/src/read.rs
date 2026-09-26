use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use pkg_format::Manifest;

use crate::bundle::{Closure, Sha256, TufSnapshot};
use crate::common::{manifest_key, sha256_of, validate_snapshot};
use crate::error::Error;

/// Default per-entry size cap on a `.pkgtar` (8 GiB).
///
/// Sized to comfortably hold any realistic single blob in a bundle.
/// The largest content-addressed objects the Ur Project currently produces
/// are kernel images at ~100 MiB and complete LLVM toolchains at
/// ~2 GiB; 8 GiB leaves room for whole-distro snapshot blobs (an
/// `everything.tar` shipped as one entry) while still refusing the
/// obvious "I claimed 1 TiB" attack shape.
pub const MAX_ENTRY_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Default total-decoded-size cap across every entry in one bundle
/// (64 GiB).
///
/// Sized for the largest plausible legitimate bundle: a complete
/// The Ur Project distribution snapshot (every package, every payload,
/// every signature) currently sits well under 32 GiB; 64 GiB is 2x
/// headroom plus growth budget. Bundles past this cap should be
/// split or use a streaming-install path (not yet built) -- they
/// are not the case the offline-bundle format is sized for.
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Default cap on the number of tar entries in one bundle (1 048 576).
///
/// A typical closure has ~3 entries per package (the pkg-meta, the
/// payload blob, plus shared TUF metadata once); a 5 000-package
/// distro snapshot is therefore on the order of 10 000-15 000
/// entries. 1 048 576 is ~70x that, generous enough that no
/// legitimate bundle will ever trip it and tight enough to refuse
/// the "billion 1-byte entries" attack.
pub const MAX_ENTRIES: u64 = 1_048_576;

/// Default cap on the zstd back-reference window log (27 = 128 MiB
/// window).
///
/// Matches zstd's `--long=27` -- the largest window size standard
/// tooling produces. Larger windows can be valid but require
/// proportionally more decode-time memory, which is the lever a
/// hostile bundle uses to force the receiver to allocate before any
/// content is verified. Callers serving an untrusted feed can lower
/// this to 23 (8 MiB) for a tighter budget.
pub const MAX_ZSTD_WINDOW_LOG: u32 = 27;

/// Tunable bounds applied to `read_bundle` so a hostile or
/// malformed `.pkgtar` cannot OOM the receiver before any byte gets
/// verified.
///
/// The defaults (`ReadOptions::default()`) are sized for the
/// largest realistic bundles the Ur Project produces -- whole-distro
/// snapshots inclusive -- while refusing the obvious DoS shapes
/// (single entry of preposterous size, million-entry tar, zstd
/// frame with a pathological window log). Callers with a tighter
/// memory budget (a small mirror VM, an embedded gateway) can
/// shrink the caps; callers receiving from a trusted producer (the
/// BDFL's signing farm) can raise them with the trust-decision
/// visible at the call site.
///
/// The defaults are exposed as module-level constants
/// ([`MAX_ENTRY_BYTES`], [`MAX_TOTAL_BYTES`], [`MAX_ENTRIES`],
/// [`MAX_ZSTD_WINDOW_LOG`]) so CLI tools (e.g. `pkg-cli bundle
/// extract --help`) can surface the active limits in their usage
/// output without re-stating the numbers.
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

/// Open a `.pkgtar` byte stream and parse it into a verified
/// [`BundleReader`].
///
/// `read_bundle` walks the entire zstd-decoded tar once, categorizing
/// entries into pkg-meta manifests, content-addressed data blobs, and
/// the three required `metadata/*.json` role envelopes. Every layer
/// that has ground-truth checks runs here, so the resulting
/// `BundleReader` is verified-on-construction:
///
///  - outer tar.zst frame integrity (zstd decode + tar walk)
///  - tar entry paths match a known prefix
///    (`pkgs/.../pkg-meta`, `data/<XX>/<XX>/<sha>`,
///    `metadata/{targets,snapshot,timestamp}.json`); no duplicates
///  - each `pkg-meta` parses as a pkg-format `Manifest` and sits at
///    the tar path derived from that manifest's NVRA
///  - each TUF role envelope parses as the expected `Signed<T>`
///  - each blob's SHA-256 matches the hash claimed by its tar path
///  - each manifest's `[payload].sha256` resolves to a blob carried in
///    the bundle, and that blob's length matches `[payload].size`
///
/// All entry bytes are buffered in memory; bundles are sized for offline
/// transport, not streaming. [`BundleReader::extract_to_repo`] replays
/// from memory without re-reading the input stream.
///
/// Manifest signing chains against the TUF snapshot (targets.json
/// target-file binding, root.json trust anchor) are deliberately *not*
/// checked here -- `root.json` does not travel inside the bundle, so
/// chain verification requires an out-of-band trust root and belongs in
/// pkg-install at install time, not in pkg-tar at unpack time.
pub fn read_bundle<R: Read>(reader: R) -> Result<BundleReader<R>, Error> {
    read_bundle_with(reader, &ReadOptions::default())
}

/// Same as [`read_bundle`] but with caller-controlled
/// [`ReadOptions`]. Use this when you need to tighten the caps for
/// untrusted inputs or loosen them for a trusted producer of
/// whole-distro snapshots.
pub fn read_bundle_with<R: Read>(
    reader: R,
    options: &ReadOptions,
) -> Result<BundleReader<R>, Error> {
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

            // Refuse over-quota entry counts before reading anything
            // from this entry. An attacker who ships a billion 1-byte
            // entries gets bounced at `options.max_entries + 1` without
            // having allocated a billion `Vec<u8>`s.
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

            // Pre-flight the per-entry cap: a header claiming a TiB-
            // sized blob is rejected before `read_to_end` allocates a
            // single byte for that entry.
            if declared > options.max_entry_bytes {
                return Err(Error::EntryTooLarge {
                    path,
                    declared,
                    max: options.max_entry_bytes,
                });
            }

            // Pre-flight the cumulative cap: even individually-OK
            // entries cannot sum to an OOM. saturating_add pins a
            // wraparound attempt at u64::MAX, which is above any
            // max_total_bytes and so rejects rather than wrapping.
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
        let expected = manifest_key(&m);
        if expected != path {
            return Err(Error::ManifestPathMismatch { path, expected });
        }
        manifests.push(m);
    }

    let mut referenced: HashSet<Sha256> = HashSet::with_capacity(manifests.len());
    for m in &manifests {
        let key = payload_key_from_validated_manifest(&m.payload.sha256);
        let blob = blob_bytes.get(&key).ok_or_else(|| Error::MissingBlob {
            sha256_hex: m.payload.sha256.clone(),
        })?;
        let actual_len = blob.len() as u64;
        if actual_len != m.payload.size {
            return Err(Error::BlobSizeMismatch {
                sha256_hex: m.payload.sha256.clone(),
                expected: m.payload.size,
                actual: actual_len,
            });
        }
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
        _reader: PhantomData,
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

// tar reads GNU long-name/long-link and PAX bodies internally, unbounded,
// before pkg-tar sees the entry; only a budget on the decoded stream
// keeps those inside the caps.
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
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 3 {
        return None;
    }
    let (a, b, full) = (parts[0], parts[1], parts[2]);
    if a.len() != 2 || b.len() != 2 || full.len() != 64 {
        return None;
    }
    if !full.starts_with(a) || !full[2..].starts_with(b) {
        return None;
    }
    if !full
        .bytes()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return None;
    }
    let decoded = hex::decode(full).ok()?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Some(out)
}

// pkg_format::parse already enforces 64 lowercase hex chars on
// PayloadRef::sha256 (Error::InvalidSha256). Once a Manifest exists,
// the hex shape is a static guarantee, so the reader takes the trust
// rather than re-running a redundant check that callers cannot trip.
fn payload_key_from_validated_manifest(hex_str: &str) -> Sha256 {
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut out)
        .expect("pkg_format validates manifest payload.sha256 hex shape at parse time");
    out
}

/// A parsed-and-verified `.pkgtar`.
///
/// Construction goes through [`read_bundle`]; the type cannot be built
/// outside the crate, so holding a `BundleReader<R>` is proof that
/// every layer of bundle-internal verification succeeded.
///
/// `R` is preserved on the type as a marker only -- the input stream is
/// fully consumed by `read_bundle` and the verified bytes live in
/// memory inside the reader.
#[derive(Debug)]
pub struct BundleReader<R: Read> {
    _reader: PhantomData<R>,
    manifests: Vec<Manifest>,
    blobs: HashMap<Sha256, Vec<u8>>,
    tuf_snapshot: TufSnapshot,
}

impl<R: Read> BundleReader<R> {
    /// The manifests carried by this bundle, sorted by their canonical
    /// repo path. Order is deterministic across reads of the same
    /// bundle.
    pub fn manifests(&self) -> &[Manifest] {
        &self.manifests
    }

    /// Extract the full bundle into `dest`, producing the canonical
    /// published-repo layout (`pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`
    /// plus `data/<sha[:2]>/<sha[2:4]>/<sha>` plus
    /// `metadata/{targets,snapshot,timestamp}.json`).
    ///
    /// All bytes are already verified by [`read_bundle`], so this
    /// method is pure I/O. Each file is staged through a sibling
    /// `<name>.pkgtar-tmp.<n>` and renamed onto its final path only
    /// after every staged write has succeeded.
    ///
    /// # Atomicity
    ///
    /// The atomicity story has two regimes:
    ///
    /// - **Pre-commit failure** (write to tmp, write to next tmp, ...,
    ///   one of those write_all calls fails): no `rename(2)` has been
    ///   issued yet. The `CleanupGuard`'s `Drop` impl unlinks every
    ///   staged tmp and `dest` retains only files that were already
    ///   there before the call.
    /// - **Mid-commit failure** (every tmp wrote cleanly, but rename N
    ///   of M failed): renames 0..N-1 are already in `dest` and
    ///   cannot be rolled back -- `rename(2)` is a one-way operation
    ///   without a recorded backup, and we deliberately don't keep
    ///   pre-existing files around for that purpose. The remaining
    ///   tmps are unlinked by the guard, but the files that already
    ///   committed remain visible. This is the same multi-rename
    ///   torn-window pkg-state's commit and pkg-install's promote
    ///   step carry; resolving it in full requires OS-specific
    ///   mechanisms (overlayfs / btrfs subvolume swap) that don't
    ///   belong in a bundle extractor.
    ///
    /// The mid-commit case surfaces as [`Error::ExtractCommitFailed`]
    /// which names the path whose rename failed and reports how many
    /// committed before it; the operator can list `dest` to see
    /// exactly what landed. The pre-commit case surfaces as a generic
    /// [`Error::Io`] from the staged-write phase. Callers that need
    /// stronger guarantees should extract into a fresh subdirectory
    /// they own.
    pub fn extract_to_repo(&mut self, dest: &Path) -> Result<(), Error> {
        std::fs::create_dir_all(dest)?;
        let mut guard = CleanupGuard::arm();
        let mut counter: u64 = 0;

        for m in &self.manifests {
            let rel = manifest_key(m);
            let bytes = pkg_format::canonical_bytes(m);
            stage_file(dest, &rel, &bytes, &mut counter, &mut guard)?;
        }
        for (key, bytes) in &self.blobs {
            let rel = repo_layout::data_target_key_for(key);
            stage_file(dest, &rel, bytes, &mut counter, &mut guard)?;
        }
        for (rel, bytes) in [
            ("metadata/targets.json", &self.tuf_snapshot.targets),
            ("metadata/snapshot.json", &self.tuf_snapshot.snapshot),
            ("metadata/timestamp.json", &self.tuf_snapshot.timestamp),
        ] {
            stage_file(dest, rel, bytes, &mut counter, &mut guard)?;
        }

        guard.commit_all()?;
        Ok(())
    }

    /// The parsed-and-verified closure as [`crate::Closure`]-shaped
    /// data.
    ///
    /// This clones: both the manifests and every payload blob are
    /// copied, so the call costs O(bundle size) in time and memory and
    /// the reader keeps its own copy alive alongside the result. On a
    /// bundle sized anywhere near [`MAX_TOTAL_BYTES`] that is the
    /// dominant cost of holding both.
    pub fn closure(&self) -> Closure {
        Closure {
            manifests: self.manifests.clone(),
            data_blobs: self.blobs.clone(),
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
        std::fs::create_dir_all(parent)?;
    }
    let tmp = tmp_sibling(&final_path, *counter);
    *counter += 1;
    std::fs::write(&tmp, bytes)?;
    guard.stage(tmp, final_path);
    Ok(())
}

// extract_to_repo rebuilds dest-relative paths from parsed manifest
// fields (via manifest_key) and from blob hashes; only Component::Normal
// segments can stay under dest. Anything else -- `..`, a leading `.`, an
// absolute root, a NUL byte -- would let dest.join(rel) escape, so reject
// before any directory is created or byte staged.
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
    armed: bool,
}

impl CleanupGuard {
    fn arm() -> Self {
        Self {
            staged: Vec::new(),
            armed: true,
        }
    }
    fn stage(&mut self, tmp: PathBuf, final_path: PathBuf) {
        self.staged.push(StagedRename { tmp, final_path });
    }
    fn commit_all(mut self) -> Result<(), Error> {
        let mut committed_count: usize = 0;
        let mut rest = std::mem::take(&mut self.staged).into_iter();
        while let Some(s) = rest.next() {
            if let Err(source) = std::fs::rename(&s.tmp, &s.final_path) {
                // The untried entries go back into self.staged so the
                // still-armed Drop unlinks their tmps. The failing
                // entry is not among them: its tmp may or may not
                // survive, depending on what rename(2) is reporting.
                self.staged = rest.collect();
                return Err(Error::ExtractCommitFailed {
                    target: s.final_path,
                    committed_count,
                    source,
                });
            }
            committed_count += 1;
        }
        self.armed = false;
        Ok(())
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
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
        // The counter disambiguates staged tmp siblings; it must advance
        // on every stage_file call. A mutant that froze it (e.g. `*= 1`,
        // leaving it at 0) would hand identical tmp suffixes to two files
        // staged at the same destination. Drive two calls and pin both the
        // counter and that the two staged tmps differ.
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
        // Disarm so Drop does not race the TempDir teardown.
        guard.commit_all().unwrap();
    }

    #[test]
    fn commit_all_disarms_drop() {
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
        // Regression: pre-fix, commit_all returned a generic
        // Error::Io and the caller had no way to know how far through
        // the rename loop the failure occurred -- which matters
        // because the already-renamed files are still in dest with
        // no rollback. Doc-claim was "all-or-nothing"; reality was
        // "some-renamed, some-tmp, surprise."
        //
        // Now the typed Error::ExtractCommitFailed names the failing
        // target and reports committed_count. Drive a mid-loop
        // failure by staging three renames where the SECOND one has
        // a non-existent parent so rename(2) fails with ENOENT,
        // then assert: committed_count == 1, target points to the
        // failing entry, the remaining staged tmps get unlinked by
        // the guard's drop, and the first file is committed (and
        // stays in dest -- mid-commit failures don't roll back).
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
        // The failed entry's tmp may or may not be present depending
        // on rename(2) semantics; we don't assert either way.
        let _ = tmp_b;
    }
}
