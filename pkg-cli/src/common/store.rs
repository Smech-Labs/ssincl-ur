//! Payload stores: where `apply` pulls blob bytes from.
//!
//! [`FilesystemStore`] and [`MultiHttpStore`] are pass-through: bytes stream
//! straight into extraction and are never retained. [`StagedStore`] layers a
//! local content-addressed cache in front, populated only by
//! `pkg stage-update` (see `cmd::stage_update`) -- so nothing is
//! kept unless an operator asked for it.
//!
//! ### What's not in here (yet): an eviction policy
//!
//! The staged cache is bounded only by `stage-update --prune`, which an
//! operator has to run. There is no disk budget and no automatic eviction,
//! because both need a number nobody has picked: how much of a machine's
//! disk may staged bytes occupy before something is dropped, and which
//! blobs go first when the answer is "too much". A wrong guess here is
//! worse than the explicit flag -- silently evicting what an operator staged
//! for an offline upgrade defeats the point of staging it.
//!
//! Until then the failure mode is bounded and visible: staged bytes for a
//! plan that was never applied sit there until pruned.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read};
use std::path::PathBuf;
use std::sync::Mutex;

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
/// [`StagedStore`] owns its fallback, which suits a store built once for a
/// command. An apply that prefetches has a `&dyn PayloadStore` it did not
/// build and wants the cache consulted only for this transaction, so this
/// borrows instead. Same rule: staged bytes win, anything missing falls
/// through, and a staged entry that does not verify is the fallback's problem
/// exactly as it would have been without the cache.
pub struct PrefetchedStore<'a> {
    pub staged: FilesystemStore,
    pub fallback: &'a (dyn PayloadStore + Sync),
}

impl PayloadStore for PrefetchedStore<'_> {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        match self.staged.open(sha256) {
            Ok(r) => Ok(r),
            Err(_) => self.fallback.open(sha256),
        }
    }
}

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
pub struct StagedStore {
    pub staged: FilesystemStore,
    pub fallback: Box<dyn PayloadStore + Sync>,
}

impl PayloadStore for StagedStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        match self.staged.open(sha256) {
            Ok(r) => {
                blob(sha256, "staged");
                Ok(r)
            }
            // Any staged-side failure falls through: the bytes are an
            // optimization, and a torn or unreadable staged file must not be
            // the reason an upgrade fails when the repo still has them.
            Err(_) => self.fallback.open(sha256),
        }
    }
}

/// PayloadStore fanning a blob fetch across several remote repos.
///
/// One [`pkg_fetch_blob::HttpStore`] per configured `--repo-url`; `open`
/// tries each in turn and returns the first success. A blob lives in
/// exactly one of the composed stage repos, so a `NotFound` (or any other
/// error) from one repo just advances to the next; the last error is
/// surfaced only when every repo fails.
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
    pub remote: MultiHttpStore,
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

impl PayloadStore for FilesystemStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let canonical = self.canonical_path(sha256)?;
        match std::fs::File::open(&canonical) {
            Ok(f) => {
                blob(sha256, "canonical");
                Ok(Box::new(f))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let flat = self.flat_path(sha256);
                match std::fs::File::open(&flat) {
                    Ok(f) => {
                        blob(sha256, "flat");
                        Ok(Box::new(f))
                    }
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

    #[test]
    fn staged_store_prefers_the_staged_copy() {
        let staged = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        write_canonical(staged.path(), SHA, b"staged");
        write_canonical(repo.path(), SHA, b"from-repo");
        let s = StagedStore {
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
        let s = StagedStore {
            staged: FilesystemStore { dir: staged.path().to_path_buf() },
            fallback: Box::new(FilesystemStore { dir: repo.path().to_path_buf() }),
        };
        assert_eq!(read_all(s.open(SHA).unwrap()), b"from-repo");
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
        let s = StagedStore {
            staged: FilesystemStore { dir: not_a_dir },
            fallback: Box::new(FilesystemStore { dir: repo.path().to_path_buf() }),
        };
        assert_eq!(read_all(s.open(SHA).unwrap()), b"from-repo");
    }

    #[test]
    fn staged_store_surfaces_the_fallback_error_when_neither_has_it() {
        let staged = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        let s = StagedStore {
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
            remote: unreachable_remote(),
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
            remote: unreachable_remote(),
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
        let s = MixedStore { local, remote: unreachable_remote() };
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
