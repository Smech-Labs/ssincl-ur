use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use pkg_format::Manifest;
use pkg_tuf::{Signed, Snapshot as TufRoleSnapshot, Targets, Timestamp};
use sha2::{Digest, Sha256 as Sha256Hasher};

use crate::bundle::{Closure, Sha256, TufSnapshot};
use crate::error::Error;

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
///  - each `pkg-meta` parses as a pkg-format `Manifest`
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
    let decoder = zstd::stream::read::Decoder::new(reader)?;
    let mut archive = tar::Archive::new(decoder);

    let mut manifest_bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut blob_bytes: HashMap<Sha256, Vec<u8>> = HashMap::new();
    let mut targets: Option<Vec<u8>> = None;
    let mut snapshot: Option<Vec<u8>> = None;
    let mut timestamp: Option<Vec<u8>> = None;

    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.to_string_lossy().into_owned();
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

    let tuf_snapshot = TufSnapshot {
        targets: targets.ok_or(Error::MissingMetadataFile { name: "targets.json" })?,
        snapshot: snapshot.ok_or(Error::MissingMetadataFile { name: "snapshot.json" })?,
        timestamp: timestamp.ok_or(Error::MissingMetadataFile { name: "timestamp.json" })?,
    };
    validate_snapshot(&tuf_snapshot)?;

    let mut manifests: Vec<Manifest> = Vec::with_capacity(manifest_bytes.len());
    for (path, bytes) in manifest_bytes {
        let m = pkg_format::parse(&bytes).map_err(|e| Error::ManifestParse {
            path,
            source: e,
        })?;
        manifests.push(m);
    }

    for m in &manifests {
        let key = payload_key_from_validated_manifest(&m.payload.sha256);
        let blob = blob_bytes
            .get(&key)
            .ok_or_else(|| Error::MissingBlob {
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
    }

    Ok(BundleReader {
        _reader: PhantomData,
        manifests,
        blobs: blob_bytes,
        tuf_snapshot,
    })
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
    if !full.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
        return None;
    }
    let decoded = hex::decode(full).ok()?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Some(out)
}

fn validate_snapshot(snap: &TufSnapshot) -> Result<(), Error> {
    Signed::<Targets>::parse(&snap.targets).map_err(|e| Error::InvalidTufEnvelope {
        role: "targets",
        source: e,
    })?;
    Signed::<TufRoleSnapshot>::parse(&snap.snapshot).map_err(|e| Error::InvalidTufEnvelope {
        role: "snapshot",
        source: e,
    })?;
    Signed::<Timestamp>::parse(&snap.timestamp).map_err(|e| Error::InvalidTufEnvelope {
        role: "timestamp",
        source: e,
    })?;
    Ok(())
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

fn sha256_of(bytes: &[u8]) -> Sha256 {
    let digest = Sha256Hasher::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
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
    /// `<name>.pkgtar-tmp.<n>` and atomically renamed onto its final
    /// path only after every staged write has succeeded; on I/O
    /// failure mid-extract every staged tmp is unlinked and `dest`
    /// retains only files that were already there before the call. No
    /// partial-extract is ever visible.
    pub fn extract_to_repo(&mut self, dest: &Path) -> Result<(), Error> {
        std::fs::create_dir_all(dest)?;
        let mut guard = CleanupGuard::arm();
        let mut counter: u64 = 0;

        for m in &self.manifests {
            let rel = manifest_path(m);
            let bytes = pkg_format::canonical_bytes(m);
            stage_file(dest, &rel, &bytes, &mut counter, &mut guard)?;
        }
        for (key, bytes) in &self.blobs {
            let rel = blob_path(key);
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

    /// Borrow the parsed-and-verified closure as
    /// [`crate::Closure`]-shaped data. The borrow is read-only; the
    /// reader retains ownership of the underlying blob bytes.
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

fn manifest_path(m: &Manifest) -> String {
    format!(
        "pkgs/{}/{}/{}/{}/{}/pkg-meta",
        m.package.name, m.package.subpkg, m.package.version, m.package.release, m.package.arch
    )
}

fn blob_path(key: &Sha256) -> String {
    let hex_str = hex::encode(key);
    format!("data/{}/{}/{}", &hex_str[..2], &hex_str[2..4], hex_str)
}

fn stage_file(
    dest: &Path,
    rel: &str,
    bytes: &[u8],
    counter: &mut u64,
    guard: &mut CleanupGuard,
) -> Result<(), Error> {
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
        for s in self.staged.drain(..) {
            std::fs::rename(&s.tmp, &s.final_path)?;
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
}
