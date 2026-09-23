//! The content-addressed cache of verified `pkg-meta` targets.
//!
//! A remote current-set index is one GET per manifest, so the cache is worth
//! having; the reason it is *allowed* is that a hit re-hashes the bytes
//! against the sha256 `targets.json` pins them at. These tests hold both ends
//! of that: the second index build issues no manifest GETs, and a cache entry
//! whose bytes no longer match is refused rather than believed.

mod support;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::thread;

use pkg_cli::cmd::Ctx;
use pkg_cli::common::repo_index_for;
use repo_server::{Nvr, PinSet, PublishItem, Repo};
use sha2::{Digest, Sha256};
use tiny_http::{Method, Response, Server, StatusCode};

use support::manifest_with_one_file;

/// `cache::targets_dir()` reads XDG_CACHE_HOME, which is process-global, and
/// these tests run in one process. Every test holds this while its cache dir
/// is installed.
fn env_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn set_cache_home(dir: &Path) {
    unsafe { std::env::set_var("XDG_CACHE_HOME", dir) };
}

fn build_item(name: &str, abs_path: &str, content: &[u8]) -> PublishItem {
    let staging = tempfile::tempdir().unwrap();
    let staged = staging.path().join(abs_path.trim_start_matches('/'));
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();

    let mut manifest = manifest_with_one_file(name, "1.0.0", abs_path, content);
    let mut payload_bytes: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut payload_bytes).unwrap();
    manifest.payload.size = payload_bytes.len() as u64;
    manifest.payload.sha256 = hex::encode(Sha256::digest(&payload_bytes));

    let manifest_bytes = pkg_format::canonical_bytes(&manifest);
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let payload_path = support::scratch().join(format!("targetcache-{seq}-{name}.pkg-data"));
    std::fs::write(&payload_path, &payload_bytes).unwrap();
    PublishItem {
        name: manifest.package.name.clone(),
        subpkg: manifest.package.subpkg.clone(),
        version: manifest.package.version.clone(),
        release: manifest.package.release as u64,
        arch: manifest.package.arch.clone(),
        claimed_sha256: manifest.payload.sha256.clone(),
        manifest_bytes,
        payload_path,
    }
}

/// Publish `new_items`, then pin `pinned` as the whole current set. The pin
/// set replaces rather than merges, so every still-current package has to be
/// named again -- which is exactly how a real republish behaves.
fn publish_current(
    repo_root: &Path,
    new_items: &[PublishItem],
    pinned: &[PublishItem],
    signer: &pkg_tuf::Signer,
) {
    let repo = Repo::open(repo_root).unwrap();
    repo.publish_layer(new_items, None, Some(signer)).unwrap();
    let current = pinned
        .iter()
        .map(|i| {
            (
                i.name.clone(),
                Nvr {
                    version: i.version.clone(),
                    release: i.release,
                },
            )
        })
        .collect();
    repo.publish_layer(
        &[],
        Some(&PinSet {
            current,
            ..Default::default()
        }),
        Some(signer),
    )
    .unwrap();
}

/// Static-file server that records every path it served, so a test can say
/// what the client actually asked the network for.
struct CountingServer {
    base_url: String,
    hits: Arc<Mutex<Vec<String>>>,
    _shutdown: mpsc::Sender<()>,
}

impl CountingServer {
    fn new(root: PathBuf) -> Self {
        let server = Server::http("127.0.0.1:0").expect("bind");
        let addr = server.server_addr().to_ip().expect("ip addr");
        let base_url = format!("http://{}:{}", addr.ip(), addr.port());
        let (tx, rx) = mpsc::channel::<()>();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&hits);
        thread::spawn(move || loop {
            if rx.try_recv().is_ok() {
                break;
            }
            match server.recv_timeout(std::time::Duration::from_millis(50)) {
                Ok(Some(req)) => {
                    if req.method() != &Method::Get {
                        let _ = req.respond(Response::empty(StatusCode(405)));
                        continue;
                    }
                    let rel = req.url().trim_start_matches('/').to_string();
                    seen.lock().unwrap().push(rel.clone());
                    match std::fs::read(root.join(&rel)) {
                        Ok(bytes) => {
                            let _ = req.respond(Response::from_data(bytes));
                        }
                        Err(_) => {
                            let _ = req.respond(Response::empty(404));
                        }
                    }
                }
                Ok(None) => continue,
                Err(_) => break,
            }
        });
        Self {
            base_url,
            hits,
            _shutdown: tx,
        }
    }

    fn take_hits(&self) -> Vec<String> {
        std::mem::take(&mut *self.hits.lock().unwrap())
    }
}

fn ctx_with(repo_dir: PathBuf, state_root: PathBuf, url: String, root: PathBuf) -> Ctx {
    Ctx {
        state_root,
        repo_dir: repo_dir.clone(),
        payload_dir: repo_dir,
        repo_url: vec![url],
        tuf_root: vec![root],
        repos_dir: PathBuf::new(),
        configured: Vec::new(),
        include_subpkgs: Vec::new(),
        confirm: Default::default(),
        license: Default::default(),
        assume_yes: true,
        collapse: None,
        json: false,
    }
}

/// A published repo with three packages, served over counting HTTP.
struct Fixture {
    _tmp: tempfile::TempDir,
    repo_root: PathBuf,
    state_root: PathBuf,
    server: CountingServer,
    signer: pkg_tuf::Signer,
    items: Vec<PublishItem>,
}

fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&repo_root).unwrap();
    std::fs::create_dir_all(&state_root).unwrap();
    let (_, priv_key) = pkg_sign::generate();
    let signer = pkg_tuf::Signer::new(priv_key).expect("tuf signer");
    let items: Vec<PublishItem> = ["alpha", "beta", "gamma"]
        .iter()
        .map(|n| build_item(n, &format!("/usr/bin/{n}"), n.as_bytes()))
        .collect();
    publish_current(&repo_root, &items, &items, &signer);
    let server = CountingServer::new(repo_root.clone());
    Fixture {
        _tmp: tmp,
        repo_root,
        state_root,
        server,
        signer,
        items,
    }
}

impl Fixture {
    fn ctx(&self) -> Ctx {
        ctx_with(
            self.repo_root.clone(),
            self.state_root.clone(),
            self.server.base_url.clone(),
            self.repo_root.join("metadata/1.root.json"),
        )
    }
}

fn pkg_meta_gets(hits: &[String]) -> Vec<&String> {
    hits.iter().filter(|h| h.ends_with("/pkg-meta")).collect()
}

/// The cached entries that are manifests.
///
/// The target cache also holds `current.json`, a single hash-pinned target
/// fetched once per roll. It is a correctly cached target, not a manifest, so
/// a test counting manifests or picking one to tamper with has to exclude it
/// -- otherwise the count drifts with unrelated changes and `entries[0]` is
/// whichever sha sorted first.
fn cached_manifests(cache_home: &Path) -> Vec<PathBuf> {
    cached_entries(cache_home)
        .into_iter()
        .filter(|p| {
            std::fs::read(p)
                .ok()
                .and_then(|b| pkg_format::parse(&b).ok())
                .is_some()
        })
        .collect()
}

fn cached_entries(cache_home: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![cache_home.join("pkg/targets/data")];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

#[test]
fn the_second_index_build_fetches_no_manifests() {
    let _g = env_lock();
    let f = fixture();
    let cache_home = f._tmp.path().join("cache");
    set_cache_home(&cache_home);

    let first = repo_index_for(&f.ctx(), pkg_cli::common::repo::Facet::Full).expect("first index");
    assert_eq!(first.manifests().count(), 3);
    let cold = f.server.take_hits();
    assert_eq!(
        pkg_meta_gets(&cold).len(),
        3,
        "cold run fetches every manifest: {cold:?}"
    );
    assert_eq!(
        cached_manifests(&cache_home).len(),
        3,
        "each verified manifest is cached"
    );

    // A second invocation: a client is one snapshot for the length of a
    // command, so the process has to drop it to play another one.
    pkg_cli::common::forget_tuf_clients();
    let second =
        repo_index_for(&f.ctx(), pkg_cli::common::repo::Facet::Full).expect("second index");
    assert_eq!(second.manifests().count(), 3);
    let warm = f.server.take_hits();
    assert!(
        pkg_meta_gets(&warm).is_empty(),
        "a warm run must not re-fetch a single manifest: {warm:?}"
    );
    // It still walks the signed metadata chain -- the cache short-circuits
    // the manifests, never the verification that names them.
    assert!(
        warm.iter().any(|h| h.contains("timestamp.json")),
        "freshness is still checked every run: {warm:?}"
    );
}

#[test]
fn publishing_one_package_does_not_invalidate_the_others() {
    // The whole reason entries are addressed by target hash rather than by
    // snapshot: a pkg-meta is immutable, so a snapshot roll leaves every
    // unchanged manifest still valid.
    let _g = env_lock();
    let f = fixture();
    let cache_home = f._tmp.path().join("cache");
    set_cache_home(&cache_home);

    repo_index_for(&f.ctx(), pkg_cli::common::repo::Facet::Full).expect("first index");
    f.server.take_hits();

    let delta = build_item("delta", "/usr/bin/delta", b"delta");
    let mut pinned = f.items.clone();
    pinned.push(delta.clone());
    publish_current(
        &f.repo_root,
        std::slice::from_ref(&delta),
        &pinned,
        &f.signer,
    );

    pkg_cli::common::forget_tuf_clients();
    let idx =
        repo_index_for(&f.ctx(), pkg_cli::common::repo::Facet::Full).expect("index after publish");
    assert_eq!(idx.manifests().count(), 4);
    let hits = f.server.take_hits();
    let fetched = pkg_meta_gets(&hits);
    assert_eq!(
        fetched.len(),
        1,
        "only the new manifest is fetched: {hits:?}"
    );
    assert!(fetched[0].contains("delta"), "{fetched:?}");
}

#[test]
fn a_tampered_cache_entry_is_refused_and_dropped() {
    let _g = env_lock();
    let f = fixture();
    let cache_home = f._tmp.path().join("cache");
    set_cache_home(&cache_home);

    repo_index_for(&f.ctx(), pkg_cli::common::repo::Facet::Full).expect("first index");
    f.server.take_hits();

    // Rewrite one entry with a manifest that is well-formed but not the one
    // targets.json pins -- the interesting attack, since a parse error would
    // be caught anyway.
    let entries = cached_manifests(&cache_home);
    assert_eq!(entries.len(), 3);
    let forged = manifest_with_one_file("alpha", "9.9.9", "/usr/bin/pwned", b"pwned");
    std::fs::write(&entries[0], pkg_format::canonical_bytes(&forged)).unwrap();

    let idx = repo_index_for(&f.ctx(), pkg_cli::common::repo::Facet::Full)
        .expect("index with a tampered entry");
    assert!(
        !idx.manifests().any(|m| m.package.version == "9.9.9"),
        "bytes that do not match the hash targets.json pins must never reach the index"
    );
    assert_eq!(
        idx.manifests().count(),
        2,
        "the bad entry is dropped, the rest still load"
    );
    assert!(
        !entries[0].exists(),
        "a mismatching entry is deleted, not left to fail again"
    );

    // And the next run repairs itself from the network.
    let idx =
        repo_index_for(&f.ctx(), pkg_cli::common::repo::Facet::Full).expect("index after repair");
    assert_eq!(idx.manifests().count(), 3);
}
