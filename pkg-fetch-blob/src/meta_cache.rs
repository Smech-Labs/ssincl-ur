//! On-disk cache of verified TUF metadata targets, so a client can ask "did
//! anything change?" without re-fetching the chain.
//!
//! The whole cache turns on one property of TUF: `timestamp.json` pins
//! `snapshot.json` by hash, `snapshot.json` pins `targets.json` by hash, and
//! `targets.json` pins every target by hash. So if a freshly-verified
//! timestamp names the same snapshot hash as the one recorded when an entry
//! was written, every byte downstream of it is unchanged too -- and
//! `timestamp.json` is 475 bytes in practice.
//!
//! That makes the fast path one small signed GET. The recorded hash only
//! guards against a torn write: it lives in the same unsigned directory as
//! the bytes, so anyone who can write here can make the pair agree. A hit is
//! trusted only once the caller finds the same hash in a verified
//! `targets.json` ([`crate::TufClient::fetch_target_cached`] does).
//!
//! Storing the timestamp version also gives rollback resistance somewhere to
//! live: an entry remembers the version it was written under and the keys that
//! signed it, so a server that later serves an older timestamp under the same
//! keys is refused rather than believed.
//!
//! The cache is an optimization and never a failure mode. Every read path
//! degrades to `None` -- missing, truncated, corrupt, wrong schema, or bytes
//! that no longer hash to what the entry claims all mean "fetch it again".

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::Error;

/// Bumped when the on-disk shape changes. An entry written by a different
/// schema is ignored rather than migrated -- it is a cache.
pub const CACHE_SCHEMA: u64 = 2;

/// One cached metadata target, plus what is needed to decide whether it is
/// still current without fetching anything but `timestamp.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedTarget {
    pub base_url: String,
    pub target_key: String,
    /// `timestamp.json`'s version when this was written. Monotonic per repo;
    /// a later fetch that goes backwards is a rollback attempt.
    pub timestamp_version: u64,
    /// The timestamp role's threshold and keyids that version was signed
    /// under. The version is a floor only against the same signers: a
    /// rotation that replaced them, or a repo recreated at the same URL,
    /// starts a new count.
    pub timestamp_signers: String,
    /// The sha256 that timestamp pinned `snapshot.json` at. Unchanged here
    /// means unchanged all the way down to `bytes`.
    pub snapshot_sha256: String,
    /// The sha256 `targets.json` pinned this target at. Re-checked on load.
    pub target_sha256: String,
    pub bytes: Vec<u8>,
}

/// Where a set of cached entries lives. One directory, flat, two files per
/// entry -- the metadata as JSON and the payload beside it, so a large target
/// never has to be base64'd through the JSON.
#[derive(Debug, Clone)]
pub struct MetadataCache {
    root: PathBuf,
}

impl MetadataCache {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Entries are keyed on (repo, target), hashed so a base URL can contain
    /// anything a URL can and still name one file.
    fn slug(base_url: &str, target_key: &str) -> String {
        let mut h = Sha256::new();
        h.update(base_url.as_bytes());
        h.update([0u8]);
        h.update(target_key.as_bytes());
        hex::encode(h.finalize())[..32].to_string()
    }

    fn paths(&self, base_url: &str, target_key: &str) -> (PathBuf, PathBuf) {
        let slug = Self::slug(base_url, target_key);
        (
            self.root.join(format!("{slug}.json")),
            self.root.join(format!("{slug}.bin")),
        )
    }

    /// The cached entry, or `None` for any reason at all. Callers treat a
    /// `None` as "not cached" and go to the network; nothing here is fatal.
    pub fn load(&self, base_url: &str, target_key: &str) -> Option<CachedTarget> {
        let (meta_path, bin_path) = self.paths(base_url, target_key);
        let meta: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&meta_path).ok()?).ok()?;
        if meta.get("schema")?.as_u64()? != CACHE_SCHEMA {
            return None;
        }
        // The slug is a hash, so a collision would silently serve one repo's
        // bytes for another's. Both fields are stored plainly and compared.
        if meta.get("base_url")?.as_str()? != base_url
            || meta.get("target_key")?.as_str()? != target_key
        {
            return None;
        }
        let entry = CachedTarget {
            base_url: base_url.to_string(),
            target_key: target_key.to_string(),
            timestamp_version: meta.get("timestamp_version")?.as_u64()?,
            timestamp_signers: meta.get("timestamp_signers")?.as_str()?.to_string(),
            snapshot_sha256: meta.get("snapshot_sha256")?.as_str()?.to_string(),
            target_sha256: meta.get("target_sha256")?.as_str()?.to_string(),
            bytes: std::fs::read(bin_path).ok()?,
        };
        // Self-integrity: the payload file could have been truncated by a full
        // disk or torn by a crash between the two writes. Re-hash rather than
        // trust the pairing.
        if hex::encode(Sha256::digest(&entry.bytes)) != entry.target_sha256 {
            return None;
        }
        // A hit is what keeps an entry alive against the sweep, which expires
        // on mtime. Unconditional, unlike the target cache's halfway rule: a
        // command loads a couple of entries per repo, not 19,000 manifests,
        // so there is no write storm to avoid. Best-effort -- a read-only
        // cache is still a usable one.
        let now = std::time::SystemTime::now();
        if let Ok(f) = std::fs::File::options().write(true).open(&meta_path) {
            let _ = f.set_times(std::fs::FileTimes::new().set_modified(now));
        }
        Some(entry)
    }

    /// Write an entry. The payload lands first so a crash between the two
    /// writes leaves a stale-or-absent `.json` pointing at bytes that are at
    /// worst unreferenced -- never a `.json` promising bytes that are not
    /// there yet.
    pub fn store(&self, entry: &CachedTarget) -> Result<(), Error> {
        let (meta_path, bin_path) = self.paths(&entry.base_url, &entry.target_key);
        let io = |path: &Path, source: std::io::Error| Error::Io {
            url: path.display().to_string(),
            source,
        };
        repo_layout::atomic_write(&bin_path, &entry.bytes)
            .map_err(|e| io(&bin_path, e))?;
        let meta = serde_json::json!({
            "schema": CACHE_SCHEMA,
            "base_url": entry.base_url,
            "target_key": entry.target_key,
            "timestamp_version": entry.timestamp_version,
            "timestamp_signers": entry.timestamp_signers,
            "snapshot_sha256": entry.snapshot_sha256,
            "target_sha256": entry.target_sha256,
        });
        let bytes = serde_json::to_vec_pretty(&meta).map_err(|e| {
            io(&meta_path, std::io::Error::other(e))
        })?;
        repo_layout::atomic_write(&meta_path, &bytes).map_err(|e| io(&meta_path, e))
    }

    /// Where `<version>.root.json` of the repo at `base_url` is kept. A
    /// `.json` name, so the metadata sweep expires an unused one like any
    /// other entry.
    fn root_path(&self, base_url: &str, version: u64) -> PathBuf {
        let slug = Self::slug(base_url, "");
        self.root.join(format!("{slug}.{version}.root.json"))
    }

    /// A root file kept by [`store_root`](Self::store_root). Unverified: the
    /// root chain walk checks it against its predecessor as it would a
    /// download, and drops it with [`forget_root`](Self::forget_root) if it
    /// fails.
    pub fn load_root(&self, base_url: &str, version: u64) -> Option<Vec<u8>> {
        let path = self.root_path(base_url, version);
        let bytes = std::fs::read(&path).ok()?;
        if let Ok(f) = std::fs::File::options().write(true).open(&path) {
            let _ = f.set_times(std::fs::FileTimes::new().set_modified(std::time::SystemTime::now()));
        }
        Some(bytes)
    }

    /// Keep a root file a walk verified. A published root never changes, so
    /// there is nothing to invalidate; best-effort, like every write here.
    pub fn store_root(&self, base_url: &str, version: u64, bytes: &[u8]) {
        let _ = repo_layout::atomic_write(&self.root_path(base_url, version), bytes);
    }

    pub fn forget_root(&self, base_url: &str, version: u64) {
        let _ = std::fs::remove_file(self.root_path(base_url, version));
    }

    /// Drop every root kept for the repo at `base_url`.
    pub fn forget_roots(&self, base_url: &str) {
        let prefix = format!("{}.", Self::slug(base_url, ""));
        let Ok(dir) = std::fs::read_dir(&self.root) else { return };
        for entry in dir.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(&prefix) && name.ends_with(".root.json") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    /// Drop an entry. Used when a repo stops publishing a target, so its
    /// stale bytes cannot be served back indefinitely.
    pub fn forget(&self, base_url: &str, target_key: &str) {
        let (meta_path, bin_path) = self.paths(base_url, target_key);
        let _ = std::fs::remove_file(meta_path);
        let _ = std::fs::remove_file(bin_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(bytes: &[u8]) -> CachedTarget {
        CachedTarget {
            base_url: "http://example/Base".into(),
            target_key: "metadata/provisional_pins.json".into(),
            timestamp_version: 7,
            timestamp_signers: "1:k".into(),
            snapshot_sha256: "ab".repeat(32),
            target_sha256: hex::encode(Sha256::digest(bytes)),
            bytes: bytes.to_vec(),
        }
    }

    #[test]
    fn a_hit_refreshes_the_entry_against_the_sweep() {
        // The metadata sweep expires on mtime, so a repo that is cache-hit
        // every day must not age out from under an operator who never stopped
        // using it.
        let dir = tempfile::tempdir().unwrap();
        let c = MetadataCache::new(dir.path());
        let e = entry(b"hello");
        c.store(&e).unwrap();
        let slug = MetadataCache::slug(&e.base_url, &e.target_key);
        let meta_path = dir.path().join(format!("{slug}.json"));
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(60 * 3600);
        std::fs::File::options()
            .write(true)
            .open(&meta_path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();
        assert!(c.load(&e.base_url, &e.target_key).is_some());
        let after = meta_path.metadata().unwrap().modified().unwrap();
        assert!(after > old, "a hit must move the sidecar's mtime forward");
    }

    #[test]
    fn round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let c = MetadataCache::new(dir.path());
        let e = entry(b"{\"pins\":{}}");
        c.store(&e).unwrap();
        assert_eq!(c.load(&e.base_url, &e.target_key), Some(e));
    }

    #[test]
    fn missing_is_none_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let c = MetadataCache::new(dir.path());
        assert!(c.load("http://example/Base", "metadata/x.json").is_none());
    }

    // A torn or truncated payload must not be served: the bytes no longer
    // hash to what the entry recorded.
    #[test]
    fn corrupt_payload_is_a_miss() {
        let dir = tempfile::tempdir().unwrap();
        let c = MetadataCache::new(dir.path());
        let e = entry(b"original");
        c.store(&e).unwrap();
        let (_, bin) = c.paths(&e.base_url, &e.target_key);
        std::fs::write(&bin, b"tampered").unwrap();
        assert!(c.load(&e.base_url, &e.target_key).is_none());
    }

    #[test]
    fn wrong_schema_is_a_miss() {
        let dir = tempfile::tempdir().unwrap();
        let c = MetadataCache::new(dir.path());
        let e = entry(b"payload");
        c.store(&e).unwrap();
        let (meta, _) = c.paths(&e.base_url, &e.target_key);
        let mut doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&meta).unwrap()).unwrap();
        doc["schema"] = serde_json::json!(CACHE_SCHEMA + 1);
        std::fs::write(&meta, serde_json::to_vec(&doc).unwrap()).unwrap();
        assert!(c.load(&e.base_url, &e.target_key).is_none());
    }

    // The slug is a hash of both fields; a load that disagrees on either must
    // not be answered from the other's bytes.
    #[test]
    fn entries_do_not_cross_repos_or_keys() {
        let dir = tempfile::tempdir().unwrap();
        let c = MetadataCache::new(dir.path());
        let e = entry(b"base bytes");
        c.store(&e).unwrap();
        assert!(c.load("http://example/Common", &e.target_key).is_none());
        assert!(c.load(&e.base_url, "metadata/sets.json").is_none());
    }

    #[test]
    fn forget_drops_both_files() {
        let dir = tempfile::tempdir().unwrap();
        let c = MetadataCache::new(dir.path());
        let e = entry(b"payload");
        c.store(&e).unwrap();
        c.forget(&e.base_url, &e.target_key);
        assert!(c.load(&e.base_url, &e.target_key).is_none());
        let (meta, bin) = c.paths(&e.base_url, &e.target_key);
        assert!(!meta.exists() && !bin.exists());
    }

    #[test]
    fn store_overwrites_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let c = MetadataCache::new(dir.path());
        let first = entry(b"v1");
        c.store(&first).unwrap();
        let mut second = entry(b"v2");
        second.timestamp_version = 9;
        c.store(&second).unwrap();
        let got = c.load(&second.base_url, &second.target_key).unwrap();
        assert_eq!(got.bytes, b"v2");
        assert_eq!(got.timestamp_version, 9);
    }

    // The slug is a truncated hash. A sidecar naming a different repo or
    // target under it is a collision and must never be served, even when only
    // one of the two fields differs.
    #[test]
    fn a_sidecar_for_another_repo_or_target_is_a_miss() {
        let dir = tempfile::tempdir().unwrap();
        let c = MetadataCache::new(dir.path());
        let e = entry(b"hello");
        for (field, other) in [("base_url", "http://example/Other"), ("target_key", "metadata/x")] {
            c.store(&e).unwrap();
            let (meta_path, _) = c.paths(&e.base_url, &e.target_key);
            let mut meta: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
            meta[field] = serde_json::Value::from(other);
            std::fs::write(&meta_path, serde_json::to_vec(&meta).unwrap()).unwrap();
            assert!(c.load(&e.base_url, &e.target_key).is_none(), "{field}");
        }
    }
}
