//! Payload stores: where `apply` pulls blob bytes from.
//!
//! [`FilesystemStore`] and [`MultiHttpStore`] are pass-through: bytes stream
//! straight into extraction and are never retained. Two layers keep bytes:
//! [`StagedStore`] reads a cache only `pkg stage-update` writes, so an
//! install keeps nothing unless an operator asked for it; [`WriteThroughStore`]
//! keeps what `pkg build` fetched over a network, so the next build's
//! buildroot does not cross it again (pkg-build(1), "THE DOWNLOAD CACHE").
//!
//! The staged cache has no disk budget; `stage-update --prune` bounds it
//! (pkg-stage-update(1), "BOUNDING THE CACHE"). The build cache is trimmed to
//! `--cache-size` after each build.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha2::{Digest, Sha256};

use pkg_install::PayloadStore;

use crate::common::{progress, verbose};

/// Every blob the apply pulls, at `-vvv`. This is the only place the CLI sees
/// payload traffic -- pkg-install does the extracting -- so it is where the
/// per-blob half of the waterfall has to live.
fn blob(sha256: &str, from: &str) {
    verbose::log(3, format!("blob {} <- {from}", &sha256[..sha256.len().min(12)]));
}

/// A staged cache in front of a borrowed store, for the length of one apply.
///
/// PayloadStore reading from a local directory in either of the
/// layouts pkg-cli supports.
///
/// - **Canonical** (per `docs/design/repo.md`): blobs live at
///   `<dir>/data/<sha[:2]>/<sha[2:4]>/<sha>` with no suffix. This
///   is what dispatcher's `FilesystemPublisher` writes.
///
/// - **Flat dev layout**: blobs live at `<dir>/<sha>.pkg-data`.
///   Used by existing pkg-cli tests and ad-hoc local fixtures.
///
/// `open(sha)` tries the canonical path first, then the flat
/// fallback. The error reported when neither exists names the
/// canonical path -- that is the documented layout an operator
/// should be pointing at.
pub struct FilesystemStore {
    pub dir: PathBuf,
}

impl FilesystemStore {
    fn canonical_path(&self, sha256: &str) -> std::io::Result<PathBuf> {
        repo_layout::data_path(&self.dir, sha256)
            .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, e.to_string()))
    }

    fn flat_path(&self, sha256: &str) -> PathBuf {
        self.dir.join(format!("{}.pkg-data", sha256))
    }
}

/// A [`FilesystemStore`] over the staged-blob cache, falling through to an
/// inner store on a miss.
///
/// This is the "caching wrapper one layer up" the crate's transport layer
/// deliberately does not provide: `pkg_fetch_blob::HttpStore` streams and
/// retains nothing, which is right for it. Staging is a separate decision an
/// operator opts into with `pkg stage-update`, so the cache is consulted only
/// because something deliberately populated it.
///
/// A hit still gets hashed: `pkg-payload` verifies every blob against the
/// manifest digest during extraction regardless of which store produced it, so
/// a corrupt staged file fails the transaction rather than installing.
///
/// The fallback is owned (`Box`) for a store built once for a command, or
/// borrowed for an apply that prefetches into the cache for one transaction.
pub struct StagedStore<F = Box<dyn PayloadStore + Sync>> {
    pub staged: FilesystemStore,
    pub fallback: F,
}

impl PayloadStore for StagedStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        staged_first(&self.staged, &*self.fallback, sha256)
    }
}

impl PayloadStore for StagedStore<&(dyn PayloadStore + Sync)> {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        staged_first(&self.staged, self.fallback, sha256)
    }
}

fn staged_first<'s>(
    staged: &'s FilesystemStore,
    fallback: &'s (dyn PayloadStore + Sync),
    sha256: &str,
) -> std::io::Result<Box<dyn Read + 's>> {
    // find, not open: one `blob` line per payload, which a progress reader
    // counting packages depends on.
    match staged.find(sha256) {
        Ok((f, _)) => {
            blob(sha256, "staged");
            Ok(Box::new(f))
        }
        // Any staged-side failure falls through: the bytes are an
        // optimization, and a torn or unreadable staged file must not be
        // the reason an upgrade fails when the repo still has them.
        Err(_) => fallback.open(sha256),
    }
}

/// Local blobs across several repo directories.
///
/// A closure composed from a repo chain spans every repo in it -- Base carries
/// bash, Common carries the kernel -- so a single-directory store finds only
/// the first repo's payloads and fails the rest with NotFound. The HTTP side
/// already had `MultiHttpStore` for exactly this; the local side did not, so a
/// multi-repo local chain could resolve a closure it then could not fetch.
pub struct MultiFsStore {
    pub stores: Vec<FilesystemStore>,
}

impl PayloadStore for MultiFsStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        // A dir that could not be read says more than the dirs that lack it.
        let mut first_error = None;
        for (i, store) in self.stores.iter().enumerate() {
            match store.open(sha256) {
                Ok(r) => {
                    blob(sha256, &format!("repo-dir #{i}"));
                    return Ok(r);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    first_error.get_or_insert_with(|| {
                        std::io::Error::new(e.kind(), format!("repo dir #{i}: {e}"))
                    });
                }
            }
        }
        Err(first_error.unwrap_or_else(|| {
            std::io::Error::new(
                ErrorKind::NotFound,
                format!("blob {sha256} not found in any of {} repo dir(s)", self.stores.len()),
            )
        }))
    }
}

/// The blobs a `.pkgtar` carries, served straight out of memory.
///
/// `pkg offline upgrade` applies a bundle without extracting it anywhere: the
/// manifests become an index and the blobs become this. Nothing lands on disk,
/// so an air-gapped system never accumulates superseded N-V-Rs and never drifts
/// into a pointerless repo holding several builds of one name.
///
/// There is deliberately no fallback to the local repo. A bundle is built to
/// carry every blob its own manifests reference (`pkg_tar::write_bundle`
/// refuses otherwise), so a miss here is a bundle-construction bug, and quietly
/// serving different bytes from elsewhere is exactly how such a bug would stop
/// being visible.
pub struct BundleStore {
    pub blobs: std::collections::HashMap<[u8; 32], Vec<u8>>,
}

impl PayloadStore for BundleStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let key = hex::decode(sha256)
            .ok()
            .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
            .ok_or_else(|| {
                std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("not a payload digest: {sha256}"),
                )
            })?;
        match self.blobs.get(&key) {
            Some(bytes) => {
                blob(sha256, "bundle");
                Ok(Box::new(std::io::Cursor::new(&bytes[..])))
            }
            None => Err(std::io::Error::new(
                ErrorKind::NotFound,
                format!("bundle carries no payload {sha256}"),
            )),
        }
    }
}

/// Payload digest -> the URL of the repo whose manifest named it.
///
/// A blob lives in the repo that published its manifest, and every apply reads
/// that manifest (`FullManifests::full`) before it fetches the blob. Without
/// this, a chain probed in order paid one 404 from Base -- half a second of
/// TLS round trip -- for every blob that lives in Common.
static ORIGINS: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

/// Record that `url`'s manifest names payload `sha256`.
pub fn note_origin(sha256: &str, url: &str) {
    if let Ok(mut m) = ORIGINS.lock() {
        m.insert(sha256.to_string(), url.trim_end_matches('/').to_string());
    }
}

fn origin(sha256: &str) -> Option<String> {
    ORIGINS.lock().ok()?.get(sha256).cloned()
}

/// One HTTP store per remote repo, each beside the URL it was built from.
/// `open` tries the blob's origin repo first, then the rest; the last error
/// surfaces only when every repo fails.
pub struct MultiHttpStore {
    pub stores: Vec<(String, pkg_fetch_blob::HttpStore)>,
}

impl MultiHttpStore {
    /// The origin repo first, then the rest in chain order. The origin is a
    /// hint, not a filter: a blob it does not serve still falls through.
    fn probe_order(&self, origin: Option<&str>) -> Vec<usize> {
        let first = origin.and_then(|o| {
            self.stores
                .iter()
                .position(|(url, _)| url.trim_end_matches('/') == o)
        });
        first
            .into_iter()
            .chain((0..self.stores.len()).filter(|i| Some(*i) != first))
            .collect()
    }
}

impl PayloadStore for MultiHttpStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let mut last_err = None;
        for i in self.probe_order(origin(sha256).as_deref()) {
            let store = &self.stores[i].1;
            match store.open(sha256) {
                Ok(r) => {
                    blob(sha256, &format!("repo-url #{i}"));
                    // Only here, and deliberately: this is the one store whose
                    // bytes cross a network. A staged or local-directory hit is
                    // a file read, and reporting "download progress" for one
                    // would be a lie an operator has to learn to ignore.
                    return Ok(progress::reader(sha256, r));
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(
                ErrorKind::NotFound,
                format!("payload {} not found: no repo-url configured", sha256),
            )
        }))
    }
}

/// A chain mixing local `path` repos with remote ones -- the shape a
/// contributor's `pkg build` output repo takes once chained above the distro
/// repos. Choosing HTTP whenever any repo had a URL left every local repo's
/// blobs unreachable, so a closure resolved through the local repo could not
/// be fetched. Local dirs go first: the blob is content-addressed, so order
/// only decides cost, and a stat is cheaper than a request.
pub struct MixedStore {
    pub local: MultiFsStore,
    pub remote: Box<dyn PayloadStore + Sync>,
}

impl PayloadStore for MixedStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let local = match self.local.open(sha256) {
            Ok(r) => return Ok(r),
            Err(e) => e,
        };
        self.remote.open(sha256).map_err(|e| {
            if local.kind() == ErrorKind::NotFound {
                e
            } else {
                std::io::Error::new(e.kind(), format!("{e}; locally: {local}"))
            }
        })
    }
}

/// A content-addressed cache in front of `inner`, filled from it as a miss
/// streams past.
///
/// A miss is copied into a unique temp file beside its entry while the caller
/// reads, hashed on the way, and renamed into place only once the body ended
/// and hashed to the digest it was opened by: a torn, short or wrong body
/// never becomes a hit, and concurrent builds never write the same file. A
/// failure on the cache side only ever stops the copy; the caller's stream
/// carries on.
///
/// A hit is hashed before it is served, because a stale wrong entry cannot be
/// fallen through from once extraction has begun reading it: one that does
/// not match is removed and fetched again. That costs one local read, and the
/// stores worth caching are the ones where the alternative is a download.
pub struct WriteThroughStore<S> {
    pub cache: FilesystemStore,
    pub inner: S,
}

impl<S: PayloadStore> PayloadStore for WriteThroughStore<S> {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let Ok(entry) = self.cache.canonical_path(sha256) else {
            return self.inner.open(sha256);
        };
        if let Some(f) = cached(&entry, sha256) {
            blob(sha256, "build-cache");
            return Ok(Box::new(f));
        }
        let r = self.inner.open(sha256)?;
        Ok(match temp_beside(&entry) {
            Some((tmp, file)) => Box::new(Tee {
                inner: r,
                copy: Some(Pending { file, tmp, entry, sha256: sha256.to_string(), hasher: Sha256::new() }),
            }),
            None => r,
        })
    }
}

/// A verified cache hit, rewound and marked used; `None` for anything that
/// should be fetched instead.
///
/// Only a regular file at the entry itself counts: a symlink is never
/// followed, and a FIFO or device is never read, since either could block or
/// never end before a hash said no. The fetch that follows renames a real
/// entry over whatever was there. This hash only saves a refetch; the bytes
/// served are verified again by extraction against the signed manifest.
fn cached(entry: &Path, sha256: &str) -> Option<std::fs::File> {
    use std::io::Seek;
    let mut f = crate::common::cache::open_entry(entry)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h).ok()?;
    if hex::encode(h.finalize()) != sha256 {
        let _ = std::fs::remove_file(entry);
        return None;
    }
    f.rewind().ok()?;
    crate::common::cache::mark_used(&f);
    Some(f)
}

/// How much of a body the caller left unread a drop will still pull through
/// to complete an entry. Extraction can stop at the end of the archive with
/// the transport's end-of-body still unseen; more than that is an abandoned
/// read, not worth a download.
const DRAIN_ON_DROP: u64 = 1 << 20;

struct Tee<'a> {
    inner: Box<dyn Read + 'a>,
    copy: Option<Pending>,
}

struct Pending {
    file: std::fs::File,
    tmp: PathBuf,
    entry: PathBuf,
    sha256: String,
    hasher: Sha256,
}

/// A temp file beside `entry` that no other writer, in this process or any
/// other, can be holding.
fn temp_beside(entry: &Path) -> Option<(PathBuf, std::fs::File)> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let shard = entry.parent()?;
    std::fs::create_dir_all(shard).ok()?;
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = shard.join(format!(
        "{}.{}.{seq}.partial",
        entry.file_name()?.to_str()?,
        std::process::id()
    ));
    let file = std::fs::File::options().write(true).create_new(true).open(&tmp).ok()?;
    Some((tmp, file))
}

impl Tee<'_> {
    fn abandon(&mut self) {
        if let Some(c) = self.copy.take() {
            let _ = std::fs::remove_file(&c.tmp);
        }
    }

    fn finish(&mut self) {
        let Some(c) = self.copy.take() else { return };
        let ok = hex::encode(c.hasher.finalize()) == c.sha256;
        drop(c.file);
        if !ok || std::fs::rename(&c.tmp, &c.entry).is_err() {
            let _ = std::fs::remove_file(&c.tmp);
        }
    }
}

impl Read for Tee<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = match self.inner.read(buf) {
            Ok(n) => n,
            Err(e) => {
                if e.kind() != ErrorKind::Interrupted {
                    self.abandon();
                }
                return Err(e);
            }
        };
        if n == 0 {
            self.finish();
        } else if let Some(c) = &mut self.copy {
            c.hasher.update(&buf[..n]);
            if c.file.write_all(&buf[..n]).is_err() {
                self.abandon();
            }
        }
        Ok(n)
    }
}

impl Drop for Tee<'_> {
    fn drop(&mut self) {
        if self.copy.is_none() {
            return;
        }
        let mut rest = Vec::new();
        let drained = (&mut self.inner)
            .take(DRAIN_ON_DROP + 1)
            .read_to_end(&mut rest)
            .is_ok_and(|n| n as u64 <= DRAIN_ON_DROP);
        if let (true, Some(c)) = (drained, &mut self.copy) {
            c.hasher.update(&rest);
            if c.file.write_all(&rest).is_ok() {
                self.finish();
            }
        }
        self.abandon();
    }
}

impl FilesystemStore {
    /// The payload and the layout it was found in, with no `blob` line: a
    /// wrapper that names the source itself must not log the open twice.
    fn find(&self, sha256: &str) -> std::io::Result<(std::fs::File, &'static str)> {
        let canonical = self.canonical_path(sha256)?;
        match std::fs::File::open(&canonical) {
            Ok(f) => Ok((f, "canonical")),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let flat = self.flat_path(sha256);
                match std::fs::File::open(&flat) {
                    Ok(f) => Ok((f, "flat")),
                    Err(e2) if e2.kind() == ErrorKind::NotFound => Err(std::io::Error::new(
                        ErrorKind::NotFound,
                        format!("payload {} not found at {}", sha256, canonical.display()),
                    )),
                    Err(other) => Err(other),
                }
            }
            Err(other) => Err(other),
        }
    }
}

impl PayloadStore for FilesystemStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let (f, layout) = self.find(sha256)?;
        blob(sha256, layout);
        Ok(Box::new(f))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "1122334455667788990011223344556677889900112233445566778899001122";

    fn write_canonical(dir: &std::path::Path, sha: &str, bytes: &[u8]) {
        let p = repo_layout::data_path(dir, sha).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    fn read_all(mut r: Box<dyn Read + '_>) -> Vec<u8> {
        let mut v = Vec::new();
        r.read_to_end(&mut v).unwrap();
        v
    }

    fn digest(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn through(cache: &Path, repo: &Path) -> WriteThroughStore<FilesystemStore> {
        WriteThroughStore {
            cache: FilesystemStore { dir: cache.to_path_buf() },
            inner: FilesystemStore { dir: repo.to_path_buf() },
        }
    }

    /// Every file under `dir`, so a test can say "nothing but the entry".
    fn files(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                if e.file_type().unwrap().is_dir() {
                    stack.push(e.path());
                } else {
                    out.push(e.path());
                }
            }
        }
        out
    }

    #[test]
    fn a_miss_read_to_the_end_becomes_the_next_hit() {
        let (cache, repo) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let sha = digest(b"payload");
        write_canonical(repo.path(), &sha, b"payload");
        let s = through(cache.path(), repo.path());
        assert_eq!(read_all(s.open(&sha).unwrap()), b"payload");
        let entry = repo_layout::data_path(cache.path(), &sha).unwrap();
        assert_eq!(files(cache.path()), vec![entry.clone()]);
        std::fs::remove_file(repo_layout::data_path(repo.path(), &sha).unwrap()).unwrap();
        assert_eq!(read_all(s.open(&sha).unwrap()), b"payload");
    }

    #[test]
    fn a_body_that_does_not_hash_to_its_digest_is_never_kept() {
        let (cache, repo) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        write_canonical(repo.path(), SHA, b"not those bytes");
        let s = through(cache.path(), repo.path());
        assert_eq!(read_all(s.open(SHA).unwrap()), b"not those bytes");
        assert!(files(cache.path()).is_empty());
    }

    // Extraction may stop at the archive's end before the transport reports
    // end-of-body; a small unread tail is pulled through on drop.
    #[test]
    fn a_reader_dropped_short_of_a_small_tail_still_completes_the_entry() {
        let (cache, repo) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let body = vec![7u8; 4096];
        let sha = digest(&body);
        write_canonical(repo.path(), &sha, &body);
        let s = through(cache.path(), repo.path());
        let mut r = s.open(&sha).unwrap();
        let mut head = [0u8; 100];
        r.read_exact(&mut head).unwrap();
        drop(r);
        let entry = repo_layout::data_path(cache.path(), &sha).unwrap();
        assert_eq!(std::fs::read(&entry).unwrap(), body);
    }

    #[test]
    fn an_abandoned_read_leaves_nothing_behind() {
        let (cache, repo) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let body = vec![1u8; (DRAIN_ON_DROP as usize) * 2];
        let sha = digest(&body);
        write_canonical(repo.path(), &sha, &body);
        let s = through(cache.path(), repo.path());
        let mut r = s.open(&sha).unwrap();
        let mut head = [0u8; 10];
        r.read_exact(&mut head).unwrap();
        drop(r);
        assert!(files(cache.path()).is_empty());
    }

    #[test]
    fn a_corrupt_entry_is_dropped_and_fetched_again() {
        let (cache, repo) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let sha = digest(b"good");
        write_canonical(repo.path(), &sha, b"good");
        write_canonical(cache.path(), &sha, b"rotten");
        let s = through(cache.path(), repo.path());
        assert_eq!(read_all(s.open(&sha).unwrap()), b"good");
        let entry = repo_layout::data_path(cache.path(), &sha).unwrap();
        assert_eq!(std::fs::read(entry).unwrap(), b"good");
    }

    struct FailsMidway;

    impl Read for FailsMidway {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            Err(std::io::Error::new(ErrorKind::ConnectionReset, "reset"))
        }
    }

    struct Flaky;

    impl PayloadStore for Flaky {
        fn open(&self, _: &str) -> std::io::Result<Box<dyn Read + '_>> {
            Ok(Box::new(std::io::Cursor::new(b"half".to_vec()).chain(FailsMidway)))
        }
    }

    #[test]
    fn a_transport_error_is_the_callers_and_leaves_no_temp_file() {
        let cache = tempfile::tempdir().unwrap();
        let s = WriteThroughStore {
            cache: FilesystemStore { dir: cache.path().to_path_buf() },
            inner: Flaky,
        };
        let mut v = Vec::new();
        let err = s.open(SHA).unwrap().read_to_end(&mut v).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConnectionReset);
        assert!(files(cache.path()).is_empty());
    }

    #[test]
    fn an_unwritable_cache_still_serves_the_payload() {
        let (parent, repo) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let not_a_dir = parent.path().join("blobs");
        std::fs::write(&not_a_dir, b"a file").unwrap();
        let sha = digest(b"payload");
        write_canonical(repo.path(), &sha, b"payload");
        let s = through(&not_a_dir, repo.path());
        assert_eq!(read_all(s.open(&sha).unwrap()), b"payload");
    }

    /// `open` on its own thread, so a cache entry that blocks fails the test
    /// instead of hanging it.
    fn open_within_a_second(cache: &Path, repo: &Path, sha: &str) -> Vec<u8> {
        let (cache, repo, sha) = (cache.to_path_buf(), repo.to_path_buf(), sha.to_string());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let s = through(&cache, &repo);
            let _ = tx.send(read_all(s.open(&sha).unwrap()));
        });
        rx.recv_timeout(std::time::Duration::from_secs(1))
            .expect("a cache entry that is not a regular file must not block the open")
    }

    #[test]
    fn a_fifo_in_the_cache_is_a_miss_not_a_hang() {
        let (cache, repo) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let sha = digest(b"payload");
        write_canonical(repo.path(), &sha, b"payload");
        let entry = repo_layout::data_path(cache.path(), &sha).unwrap();
        std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
        rustix::fs::mkfifoat(rustix::fs::CWD, &entry, rustix::fs::Mode::from_raw_mode(0o600))
            .unwrap();
        assert_eq!(open_within_a_second(cache.path(), repo.path(), &sha), b"payload");
    }

    #[test]
    fn a_symlinked_entry_is_never_followed() {
        let (cache, repo, elsewhere) = (
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
        );
        let sha = digest(b"payload");
        write_canonical(repo.path(), &sha, b"payload");
        let target = elsewhere.path().join("matching-bytes");
        std::fs::write(&target, b"payload").unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(86400);
        std::fs::File::options()
            .write(true)
            .open(&target)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();
        let entry = repo_layout::data_path(cache.path(), &sha).unwrap();
        std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, &entry).unwrap();
        let s = through(cache.path(), repo.path());
        let mut r = s.open(&sha).unwrap();
        let mut got = Vec::new();
        r.read_to_end(&mut got).unwrap();
        drop(r);
        assert_eq!(got, b"payload");
        assert_eq!(std::fs::metadata(&target).unwrap().modified().unwrap(), old);
        let meta = std::fs::symlink_metadata(&entry).unwrap();
        assert!(meta.is_file(), "the link is replaced by a real entry");
    }

    #[test]
    fn a_link_to_an_endless_device_is_a_miss_not_a_hang() {
        let (cache, repo) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let sha = digest(b"payload");
        write_canonical(repo.path(), &sha, b"payload");
        let entry = repo_layout::data_path(cache.path(), &sha).unwrap();
        std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("/dev/zero", &entry).unwrap();
        assert_eq!(open_within_a_second(cache.path(), repo.path(), &sha), b"payload");
    }

    #[test]
    fn a_hit_is_marked_used() {
        let (cache, repo) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let sha = digest(b"payload");
        write_canonical(cache.path(), &sha, b"payload");
        let entry = repo_layout::data_path(cache.path(), &sha).unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(86400);
        std::fs::File::options()
            .write(true)
            .open(&entry)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();
        let s = through(cache.path(), repo.path());
        assert_eq!(read_all(s.open(&sha).unwrap()), b"payload");
        assert!(std::fs::metadata(&entry).unwrap().modified().unwrap() > old);
    }

    #[test]
    fn staged_store_prefers_the_staged_copy() {
        let staged = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        write_canonical(staged.path(), SHA, b"staged");
        write_canonical(repo.path(), SHA, b"from-repo");
        let s: StagedStore = StagedStore {
            staged: FilesystemStore { dir: staged.path().to_path_buf() },
            fallback: Box::new(FilesystemStore { dir: repo.path().to_path_buf() }),
        };
        assert_eq!(read_all(s.open(SHA).unwrap()), b"staged");
    }

    #[test]
    fn staged_store_falls_through_on_a_miss() {
        let staged = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        write_canonical(repo.path(), SHA, b"from-repo");
        let s: StagedStore = StagedStore {
            staged: FilesystemStore { dir: staged.path().to_path_buf() },
            fallback: Box::new(FilesystemStore { dir: repo.path().to_path_buf() }),
        };
        assert_eq!(read_all(s.open(SHA).unwrap()), b"from-repo");
    }

    #[test]
    fn a_borrowed_fallback_serves_the_same_rule() {
        let staged = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        write_canonical(repo.path(), SHA, b"from-repo");
        let inner = FilesystemStore { dir: repo.path().to_path_buf() };
        let s = StagedStore {
            staged: FilesystemStore { dir: staged.path().to_path_buf() },
            fallback: &inner as &(dyn PayloadStore + Sync),
        };
        assert_eq!(read_all(s.open(SHA).unwrap()), b"from-repo");
        write_canonical(staged.path(), SHA, b"staged");
        assert_eq!(read_all(s.open(SHA).unwrap()), b"staged");
    }

    // Staged bytes are an optimization, so a staged side that errors for a
    // reason other than "not there" must still fall through rather than fail
    // an upgrade the repo could have served. Here the cache root is a regular
    // file, so every lookup under it fails with ENOTDIR -- deterministic, and
    // independent of the uid the tests run as.
    #[test]
    fn a_broken_staged_side_falls_through_rather_than_failing() {
        let staged = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        let not_a_dir = staged.path().join("blobs");
        std::fs::write(&not_a_dir, b"this is a file").unwrap();
        write_canonical(repo.path(), SHA, b"from-repo");
        let s: StagedStore = StagedStore {
            staged: FilesystemStore { dir: not_a_dir },
            fallback: Box::new(FilesystemStore { dir: repo.path().to_path_buf() }),
        };
        assert_eq!(read_all(s.open(SHA).unwrap()), b"from-repo");
    }

    #[test]
    fn staged_store_surfaces_the_fallback_error_when_neither_has_it() {
        let staged = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        let s: StagedStore = StagedStore {
            staged: FilesystemStore { dir: staged.path().to_path_buf() },
            fallback: Box::new(FilesystemStore { dir: repo.path().to_path_buf() }),
        };
        let err = match s.open(SHA) {
            Ok(_) => panic!("neither store has the blob"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    // Port 9 (discard) is closed on any test host, so the remote side fails
    // fast; it stands in for a distro repo that does not carry the blob.
    //
    // Retries off, or "fast" stops being true: a refused connect is
    // transient to the fetcher, so the default budget would spend its whole
    // backoff schedule here re-proving what these tests already arranged.
    fn unreachable_remote() -> MultiHttpStore {
        MultiHttpStore {
            stores: vec![(
                "http://127.0.0.1:9/".to_string(),
                pkg_fetch_blob::HttpStore::new("http://127.0.0.1:9/".to_string())
                    .unwrap()
                    .with_retries(0),
            )],
        }
    }

    fn two_repos() -> MultiHttpStore {
        let store = |url: &str| {
            (
                url.to_string(),
                pkg_fetch_blob::HttpStore::new(url.to_string()).unwrap(),
            )
        };
        MultiHttpStore {
            stores: vec![store("http://repo.invalid/Base"), store("http://repo.invalid/Common/")],
        }
    }

    #[test]
    fn a_blob_is_asked_of_its_origin_repo_first() {
        let s = two_repos();
        assert_eq!(s.probe_order(Some("http://repo.invalid/Common")), vec![1, 0]);
    }

    #[test]
    fn an_unknown_origin_keeps_chain_order() {
        let s = two_repos();
        assert_eq!(s.probe_order(None), vec![0, 1]);
        assert_eq!(s.probe_order(Some("http://elsewhere.invalid")), vec![0, 1]);
    }

    /// A one-status HTTP server on loopback, counting the requests it answers.
    fn serve(status: &'static str, body: &'static [u8]) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut conn) = conn else { return };
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) {
                    if line == "\r\n" {
                        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let head = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        let _ = conn.write_all(head.as_bytes());
                        let _ = conn.write_all(body);
                    }
                    line.clear();
                }
            }
        });
        (url, hits)
    }

    /// The failure this pins: every Common blob cost a 404 from Base first,
    /// because the chain was probed in order and nothing said where it lived.
    #[test]
    fn a_blob_with_a_noted_origin_never_asks_the_other_repo() {
        let (base, base_hits) = serve("404 Not Found", b"");
        let (common, common_hits) = serve("200 OK", b"payload");
        let store = |url: &str| (url.to_string(), pkg_fetch_blob::HttpStore::new(url.to_string()).unwrap().with_retries(0));
        let s = MultiHttpStore { stores: vec![store(&base), store(&common)] };
        let sha = "cd".repeat(32);
        note_origin(&sha, &common);
        // Opened, not read: the body is not the digest's bytes, so reading it
        // would fail verification, and the request counts are the point.
        assert!(s.open(&sha).is_ok());
        assert_eq!(base_hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(common_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn a_noted_origin_is_read_back_without_its_trailing_slash() {
        let sha = "ab".repeat(32);
        note_origin(&sha, "http://repo.invalid/Common/");
        assert_eq!(origin(&sha).as_deref(), Some("http://repo.invalid/Common"));
    }

    #[test]
    fn mixed_store_serves_a_local_repo_blob_without_the_network() {
        let local = tempfile::tempdir().unwrap();
        write_canonical(local.path(), SHA, b"built here");
        let s = MixedStore {
            local: MultiFsStore {
                stores: vec![FilesystemStore {
                    dir: local.path().to_path_buf(),
                }],
            },
            remote: Box::new(unreachable_remote()),
        };
        assert_eq!(read_all(s.open(SHA).unwrap()), b"built here");
    }

    #[test]
    fn mixed_store_falls_through_to_the_remote_on_a_local_miss() {
        let local = tempfile::tempdir().unwrap();
        let s = MixedStore {
            local: MultiFsStore {
                stores: vec![FilesystemStore {
                    dir: local.path().to_path_buf(),
                }],
            },
            remote: Box::new(unreachable_remote()),
        };
        let err = s.open(SHA).err().expect("neither side has the blob");
        // The remote answered, not the local miss.
        assert!(!err.to_string().contains("repo dir(s)"), "{err}");
    }

    fn is_root() -> bool {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").unwrap().uid() == 0
    }

    fn unreadable_blob_in_second_of_two() -> (tempfile::TempDir, tempfile::TempDir, MultiFsStore) {
        use std::os::unix::fs::PermissionsExt;
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        write_canonical(b.path(), SHA, b"locked");
        let p = repo_layout::data_path(b.path(), SHA).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        let store = |d: &tempfile::TempDir| FilesystemStore { dir: d.path().to_path_buf() };
        let s = MultiFsStore { stores: vec![store(&a), store(&b)] };
        (a, b, s)
    }

    #[test]
    fn multi_fs_store_reports_an_unreadable_blob_not_a_missing_one() {
        if is_root() {
            return;
        }
        let (_a, _b, s) = unreadable_blob_in_second_of_two();
        let err = s.open(SHA).err().expect("unreadable");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err}");
        assert!(err.to_string().contains("repo dir #1"), "{err}");
    }

    #[test]
    fn mixed_store_names_the_local_error_when_the_remote_fails_too() {
        if is_root() {
            return;
        }
        let (_a, _b, local) = unreadable_blob_in_second_of_two();
        let s = MixedStore { local, remote: Box::new(unreachable_remote()) };
        let err = s.open(SHA).err().expect("neither side serves it");
        assert!(err.to_string().contains("locally: repo dir #1"), "{err}");
    }

    #[test]
    fn bundle_store_serves_carried_blobs_and_refuses_the_rest() {
        let mut blobs = std::collections::HashMap::new();
        let key = <[u8; 32]>::try_from(hex::decode(SHA).unwrap().as_slice()).unwrap();
        blobs.insert(key, b"in the bundle".to_vec());
        let store = BundleStore { blobs };
        assert_eq!(read_all(store.open(SHA).unwrap()), b"in the bundle");

        // A blob the bundle does not carry is a construction bug and must be
        // named, never papered over with bytes from somewhere else.
        let absent = "ff".repeat(32);
        let err = store.open(&absent).err().expect("absent blob must error");
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(err.to_string().contains(&absent), "{err}");
    }

    #[test]
    fn bundle_store_rejects_a_non_digest_lookup() {
        let store = BundleStore { blobs: std::collections::HashMap::new() };
        let err = store.open("not-a-digest").err().expect("must reject");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn opens_canonical_layout_first() {
        let tmp = tempfile::tempdir().unwrap();
        let canonical = tmp
            .path()
            .join("data")
            .join(&SHA[..2])
            .join(&SHA[2..4]);
        std::fs::create_dir_all(&canonical).unwrap();
        std::fs::write(canonical.join(SHA), b"canonical-bytes").unwrap();

        let store = FilesystemStore { dir: tmp.path().to_path_buf() };
        let mut r = store.open(SHA).unwrap();
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"canonical-bytes");
    }

    #[test]
    fn falls_back_to_flat_layout_when_canonical_missing() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join(format!("{}.pkg-data", SHA)),
            b"flat-bytes",
        )
        .unwrap();

        let store = FilesystemStore { dir: tmp.path().to_path_buf() };
        let mut r = store.open(SHA).unwrap();
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"flat-bytes");
    }

    #[test]
    fn canonical_wins_when_both_present() {
        let tmp = tempfile::tempdir().unwrap();
        let canonical = tmp
            .path()
            .join("data")
            .join(&SHA[..2])
            .join(&SHA[2..4]);
        std::fs::create_dir_all(&canonical).unwrap();
        std::fs::write(canonical.join(SHA), b"canonical").unwrap();
        std::fs::write(
            tmp.path().join(format!("{}.pkg-data", SHA)),
            b"flat",
        )
        .unwrap();

        let store = FilesystemStore { dir: tmp.path().to_path_buf() };
        let mut r = store.open(SHA).unwrap();
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"canonical");
    }

    #[test]
    fn missing_blob_reports_canonical_path_in_error() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FilesystemStore { dir: tmp.path().to_path_buf() };
        let err = match store.open(SHA) {
            Ok(_) => panic!("expected NotFound, got Ok"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), ErrorKind::NotFound);
        let msg = err.to_string();
        assert!(msg.contains("data/11/22"), "msg: {}", msg);
        assert!(msg.contains(SHA), "msg: {}", msg);
    }

    #[test]
    fn non_notfound_error_on_canonical_open_is_not_masked_by_flat_fallback() {
        // The flat fallback only fires on a genuine NotFound at the
        // canonical path. A different IO error there (here ENOTDIR,
        // because data/11/22 is a file, not a directory) must propagate
        // -- otherwise a real storage fault is silently papered over by a
        // present flat blob. Pin that open() errors rather than returning
        // the flat bytes.
        let tmp = tempfile::tempdir().unwrap();
        let data_11 = tmp.path().join("data").join(&SHA[..2]);
        std::fs::create_dir_all(&data_11).unwrap();
        std::fs::write(data_11.join(&SHA[2..4]), b"i am a file, not a dir").unwrap();
        std::fs::write(tmp.path().join(format!("{}.pkg-data", SHA)), b"flat").unwrap();

        let store = FilesystemStore { dir: tmp.path().to_path_buf() };
        let err = store
            .open(SHA)
            .err()
            .expect("non-NotFound canonical error must propagate");
        assert_ne!(err.kind(), ErrorKind::NotFound, "{err}");
    }

    #[test]
    fn non_notfound_error_on_flat_open_is_not_reported_as_notfound() {
        use std::os::unix::fs::PermissionsExt;
        // Canonical absent (NotFound) + flat present but unreadable: open()
        // must surface the real error (permission denied), not the
        // synthetic "not found". A widened guard would relabel it NotFound.
        let tmp = tempfile::tempdir().unwrap();
        let flat = tmp.path().join(format!("{}.pkg-data", SHA));
        std::fs::write(&flat, b"secret").unwrap();
        std::fs::set_permissions(&flat, std::fs::Permissions::from_mode(0o000)).unwrap();

        // Root ignores the 0 mode; skip rather than assert a guarantee the
        // filesystem won't enforce.
        if std::fs::File::open(&flat).is_ok() {
            return;
        }

        let store = FilesystemStore { dir: tmp.path().to_path_buf() };
        let err = store
            .open(SHA)
            .err()
            .expect("non-NotFound flat error must propagate");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err}");
    }
}
