//! Consuming `metadata/resolve-index`: one GET where there were 19,329.
//!
//! The artifact is a hash-pinned target inside the signed `targets.json`, so
//! using it saves round trips and not verification. What these hold is that
//! it is actually used, that it produces the same index the manifests would,
//! and that every way it can be wrong falls back to reading them.

mod support;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::thread;

use pkg_cli::cmd::Ctx;
use pkg_cli::common::repo::Facet;
use pkg_cli::common::repo_index_for;
use repo_server::{Nvr, PinSet, PublishItem, Repo, RESOLVE_INDEX_FILE};
use sha2::{Digest, Sha256};
use tiny_http::{Method, Response, Server, StatusCode};

use support::manifest_with_one_file;

/// XDG_CACHE_HOME is process-global and these tests run in one process.
fn env_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn set_cache_home(dir: &Path) {
    unsafe { std::env::set_var("XDG_CACHE_HOME", dir) };
}

fn build_item(name: &str) -> PublishItem {
    let abs_path = format!("/usr/bin/{name}");
    let content = name.as_bytes();
    let staging = tempfile::tempdir().unwrap();
    let staged = staging.path().join(abs_path.trim_start_matches('/'));
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();

    let mut manifest = manifest_with_one_file(name, "1.0.0", &abs_path, content);
    let mut payload_bytes: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut payload_bytes).unwrap();
    manifest.payload.size = payload_bytes.len() as u64;
    manifest.payload.sha256 = hex::encode(Sha256::digest(&payload_bytes));

    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let payload_path = support::scratch().join(format!("resolveidx-{seq}-{name}.pkg-data"));
    std::fs::write(&payload_path, &payload_bytes).unwrap();
    PublishItem {
        name: manifest.package.name.clone(),
        subpkg: manifest.package.subpkg.clone(),
        version: manifest.package.version.clone(),
        release: manifest.package.release as u64,
        arch: manifest.package.arch.clone(),
        claimed_sha256: manifest.payload.sha256.clone(),
        manifest_bytes: pkg_format::canonical_bytes(&manifest),
        payload_path,
    }
}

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

struct Fixture {
    tmp: tempfile::TempDir,
    repo_root: PathBuf,
    server: CountingServer,
    signer: pkg_tuf::Signer,
    names: Vec<String>,
}

fn fixture() -> Fixture {
    fixture_named(
        ["alpha", "beta", "gamma"]
            .iter()
            .map(|n| n.to_string())
            .collect(),
    )
}

/// Comfortably over `index_cache::MIN_MANIFESTS`, so the fixture is in the
/// regime the on-disk index cache exists for.
fn big_fixture() -> Fixture {
    fixture_named(
        (0..pkg_cli::common::index_cache::MIN_MANIFESTS + 8)
            .map(|i| format!("pkg{i:04}"))
            .collect(),
    )
}

fn fixture_named(names: Vec<String>) -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    std::fs::create_dir_all(tmp.path().join("state")).unwrap();
    let (_, priv_key) = pkg_sign::generate();
    let signer = pkg_tuf::Signer::new(priv_key).expect("tuf signer");
    let items: Vec<PublishItem> = names.iter().map(|n| build_item(n)).collect();
    let repo = Repo::open(&repo_root).unwrap();
    repo.publish_layer(&items, None, Some(&signer)).unwrap();
    let current = items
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
        Some(&signer),
    )
    .unwrap();
    let server = CountingServer::new(repo_root.clone());
    Fixture {
        tmp,
        repo_root,
        server,
        signer,
        names,
    }
}

impl Fixture {
    fn ctx(&self) -> Ctx {
        Ctx {
            state_root: self.tmp.path().join("state"),
            repo_dir: self.repo_root.clone(),
            payload_dir: self.repo_root.clone(),
            repo_url: vec![self.server.base_url.clone()],
            tuf_root: vec![self.repo_root.join("metadata/1.root.json")],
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

    /// A cache home nothing has written, so each call is a genuinely cold
    /// client rather than one reading its own previous run.
    fn cold_cache(&self, tag: &str) {
        let dir = self.tmp.path().join(format!("cache-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        set_cache_home(&dir);
    }

    /// A new `pkg` invocation. A client is one snapshot for the length of a
    /// command, so a process playing several commands has to drop it or it
    /// keeps answering from the first one.
    fn next_command(&self) {
        pkg_cli::common::forget_tuf_clients();
    }

    /// Replace the published index and re-pin it, re-signing targets.json so
    /// the client still verifies it. Used to stage the failure modes.
    fn republish_index(&self, bytes: &[u8]) {
        self.write_target(RESOLVE_INDEX_FILE, bytes);
        self.reseal(|targets| {
            let entry = targets.targets.get_mut(RESOLVE_INDEX_FILE).expect("pinned");
            entry.length = bytes.len() as u64;
            entry
                .hashes
                .insert("sha256".to_string(), hex::encode(Sha256::digest(bytes)));
        });
    }

    /// Publish one more package and re-pin the whole current set, the way a
    /// real roll does.
    fn publish_one_more(&mut self, name: &str) {
        self.names.push(name.to_string());
        self.names.sort();
        let items: Vec<PublishItem> = self.names.iter().map(|n| build_item(n)).collect();
        let new = build_item(name);
        let repo = Repo::open(&self.repo_root).unwrap();
        repo.publish_layer(std::slice::from_ref(&new), None, Some(&self.signer))
            .unwrap();
        let current = items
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
            Some(&self.signer),
        )
        .unwrap();
    }

    /// Drop the index pin entirely, so the client takes the path every repo
    /// took before the index existed: fetch and parse every manifest.
    fn unpin_index(&self) {
        self.reseal(|targets| {
            targets.targets.remove(RESOLVE_INDEX_FILE).expect("pinned");
        });
    }

    /// Rewrite one published target's bytes and re-pin them, so the client
    /// accepts the fetch and then has to deal with the content.
    ///
    /// A pkg-meta is pinned by current.json, not targets.json, so its entry is
    /// edited there and targets.json re-pins current.json in turn.
    fn republish_target(&self, key: &str, bytes: &[u8]) {
        self.write_target(key, bytes);
        if key.starts_with("pkgs/") {
            self.edit_current(|map| {
                let entry = map.get_mut(key).expect("pinned");
                entry.length = bytes.len() as u64;
                entry
                    .hashes
                    .insert("sha256".to_string(), hex::encode(Sha256::digest(bytes)));
            });
            self.reseal(|_| {});
            return;
        }
        self.reseal(|targets| {
            let entry = targets.targets.get_mut(key).expect("pinned");
            entry.length = bytes.len() as u64;
            entry
                .hashes
                .insert("sha256".to_string(), hex::encode(Sha256::digest(bytes)));
        });
    }

    /// Apply `edit` to current.json's target map and write it back. The
    /// following `reseal` re-pins it.
    fn edit_current(&self, edit: impl FnOnce(&mut std::collections::BTreeMap<String, pkg_tuf::TargetFile>)) {
        let path = self.repo_root.join(pkg_fetch_blob::CURRENT_TARGET_KEY);
        let mut map = pkg_tuf::parse_target_map(&std::fs::read(&path).unwrap()).unwrap();
        edit(&mut map);
        let mut targets = serde_json::Map::new();
        for (k, tf) in &map {
            targets.insert(k.clone(), serde_json::to_value(tf).unwrap());
        }
        let mut doc = serde_json::Map::new();
        doc.insert("schema".to_string(), serde_json::Value::from(1u32));
        doc.insert("targets".to_string(), serde_json::Value::Object(targets));
        let bytes = serde_json::to_vec(&serde_json::Value::Object(doc)).unwrap();
        self.write_target(pkg_fetch_blob::CURRENT_TARGET_KEY, &bytes);
    }

    /// Write a target's bytes under its key and, for a `metadata/` target, under
    /// the hash-named copy a consistent-snapshot client reads.
    fn write_target(&self, key: &str, bytes: &[u8]) {
        repo_layout::atomic_write(&self.repo_root.join(key), bytes).unwrap();
        if let Some(base) = key.strip_prefix("metadata/") {
            let sha = hex::encode(Sha256::digest(bytes));
            let hashed = self.repo_root.join(format!("metadata/{sha}.{base}"));
            repo_layout::atomic_write(&hashed, bytes).unwrap();
        }
    }

    /// Take the published index away, under every name it is served at.
    fn remove_index(&self) {
        let meta = self.repo_root.join("metadata");
        for e in std::fs::read_dir(&meta).unwrap() {
            let name = e.unwrap().file_name().into_string().unwrap();
            if name == "resolve-index" || name.ends_with(".resolve-index") {
                std::fs::remove_file(meta.join(name)).unwrap();
            }
        }
    }

    /// Re-pin `metadata/current.json` at whatever is on disk.
    ///
    /// It does NOT rebuild the set from `targets.json`: current.json owns the
    /// current set now and targets.json carries no pkg-meta to derive one
    /// from, so deriving would publish an empty repo. Use [`Self::edit_current`]
    /// to change the set itself.
    fn sync_current(&self, targets: &mut pkg_tuf::Targets) {
        let key = pkg_fetch_blob::CURRENT_TARGET_KEY;
        if !targets.targets.contains_key(key) {
            return;
        }
        let bytes = std::fs::read(self.repo_root.join(key)).unwrap();
        let entry = targets.targets.get_mut(key).expect("pinned");
        entry.length = bytes.len() as u64;
        entry
            .hashes
            .insert("sha256".to_string(), hex::encode(Sha256::digest(&bytes)));
    }

    /// Apply `edit` to `targets.json` and re-sign the whole chain above it.
    fn reseal(&self, edit: impl FnOnce(&mut pkg_tuf::Targets)) {
        let meta = self.repo_root.join("metadata");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(meta.join("targets.json")).unwrap()).unwrap();
        let mut targets: pkg_tuf::Targets = serde_json::from_value(doc["signed"].clone()).unwrap();
        edit(&mut targets);
        targets.version += 1;
        // What repo-server's sync_current_index does on every roll: current.json
        // is DERIVED from the pkgs/ entries in targets.json, so the two cannot
        // disagree. A fixture that re-signs targets.json without redoing this
        // publishes a pair no producer can emit, and the client rightly refuses
        // the bytes as a hash mismatch.
        self.sync_current(&mut targets);

        let signed = self.signer.sign_role(targets).unwrap();
        let targets_bytes = signed.to_json_bytes().unwrap();
        repo_layout::atomic_write(&meta.join("targets.json"), &targets_bytes).unwrap();
        let v = signed.signed.version;
        repo_layout::atomic_write(&meta.join(format!("{v}.targets.json")), &targets_bytes).unwrap();

        // The snapshot has to cover the targets we just re-signed, or the
        // client refuses the whole view and we would be testing the wrong
        // rejection.
        let snap_doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(meta.join("snapshot.json")).unwrap()).unwrap();
        let mut snapshot: pkg_tuf::Snapshot =
            serde_json::from_value(snap_doc["signed"].clone()).unwrap();
        snapshot.version += 1;
        let m = snapshot
            .meta
            .get_mut("targets.json")
            .expect("targets in snapshot");
        m.version = signed.signed.version;
        m.length = Some(targets_bytes.len() as u64);
        if let Some(h) = m.hashes.as_mut() {
            h.insert(
                "sha256".to_string(),
                hex::encode(Sha256::digest(&targets_bytes)),
            );
        }
        let signed_snap = self.signer.sign_role(snapshot).unwrap();
        let snap_bytes = signed_snap.to_json_bytes().unwrap();
        repo_layout::atomic_write(&meta.join("snapshot.json"), &snap_bytes).unwrap();
        let v = signed_snap.signed.version;
        repo_layout::atomic_write(&meta.join(format!("{v}.snapshot.json")), &snap_bytes).unwrap();

        let ts_doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(meta.join("timestamp.json")).unwrap()).unwrap();
        let mut timestamp: pkg_tuf::Timestamp =
            serde_json::from_value(ts_doc["signed"].clone()).unwrap();
        timestamp.version += 1;
        let m = timestamp
            .meta
            .get_mut("snapshot.json")
            .expect("snapshot in timestamp");
        m.version = signed_snap.signed.version;
        m.length = Some(snap_bytes.len() as u64);
        if let Some(h) = m.hashes.as_mut() {
            h.insert(
                "sha256".to_string(),
                hex::encode(Sha256::digest(&snap_bytes)),
            );
        }
        let signed_ts = self.signer.sign_role(timestamp).unwrap();
        repo_layout::atomic_write(
            &meta.join("timestamp.json"),
            &signed_ts.to_json_bytes().unwrap(),
        )
        .unwrap();
    }
}

/// `metadata/targets.json`, or the `<V>.targets.json` a consistent-snapshot
/// client reads.
fn is_targets_fetch(hit: &str) -> bool {
    hit.starts_with("metadata/") && hit.ends_with("targets.json")
}

fn pkg_meta_gets(hits: &[String]) -> Vec<&String> {
    hits.iter().filter(|h| h.ends_with("/pkg-meta")).collect()
}

fn names_of(idx: &pkg_resolve::RepoIndex) -> Vec<String> {
    let mut v: Vec<String> = idx.manifests().map(|m| m.package.name.clone()).collect();
    v.sort();
    v
}

/// The whole point: a cold client builds its index from one target and asks
/// the network for no manifests at all.
#[test]
fn a_cold_client_fetches_the_index_and_no_manifests() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("a");
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("index");
    assert_eq!(names_of(&idx), f.names);

    let hits = f.server.take_hits();
    assert!(
        pkg_meta_gets(&hits).is_empty(),
        "a published index means no manifest GETs: {hits:?}"
    );
    assert!(
        hits.iter().any(|h| h.ends_with("resolve-index")),
        "the index itself was not fetched: {hits:?}"
    );
}

/// It has to be the same index, not merely a fast one: same packages, same
/// deps, same payload refs, same order.
#[test]
fn the_index_agrees_with_reading_the_manifests() {
    let _g = env_lock();
    let f = fixture();

    f.cold_cache("from-index");
    let from_index = repo_index_for(&f.ctx(), Facet::Resolve).expect("index");

    // Take the artifact away so the same facet has to read manifests.
    f.cold_cache("from-manifests");
    f.remove_index();
    let from_manifests = repo_index_for(&f.ctx(), Facet::Resolve).expect("manifest walk");

    let a: Vec<_> = from_index.manifests().collect();
    let b: Vec<_> = from_manifests.manifests().collect();
    assert_eq!(
        a, b,
        "the published index differs from the manifests it summarizes"
    );
}

/// A repo that advertises an index it cannot serve is a repo problem, not a
/// reason to fail a command the manifests can answer.
#[test]
fn an_unservable_index_falls_back_to_manifests() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("unservable");
    f.remove_index();
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("falls back");
    assert_eq!(names_of(&idx), f.names);
    assert_eq!(
        pkg_meta_gets(&f.server.take_hits()).len(),
        3,
        "read every manifest instead"
    );
}

/// Bytes that do not decode are a miss, not a partial index.
#[test]
fn an_undecodable_index_falls_back_to_manifests() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("undecodable");
    f.republish_index(b"this is not a resolution index");
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("falls back");
    assert_eq!(names_of(&idx), f.names);
    assert_eq!(pkg_meta_gets(&f.server.take_hits()).len(), 3);
}

/// An index that decodes but describes a different set than the pointer does
/// is a producer/consumer disagreement. The manifests are the source of
/// truth, so it loses.
#[test]
fn an_index_that_does_not_cover_the_pointer_falls_back() {
    let _g = env_lock();
    let f = fixture();

    // A valid index over two of the three current packages.
    f.cold_cache("short-a");
    let full = repo_index_for(&f.ctx(), Facet::Resolve).expect("index");
    let mut short: Vec<pkg_format::Manifest> = full.manifests().take(2).cloned().collect();
    pkg_format::index::canonical_order(&mut short);
    f.republish_index(&pkg_format::index::encode(&short));

    f.cold_cache("short-b");
    f.next_command();
    f.server.take_hits();
    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("falls back");
    assert_eq!(
        names_of(&idx),
        f.names,
        "the short index must not be believed"
    );
    assert_eq!(pkg_meta_gets(&f.server.take_hits()).len(), 3);
}

/// The index carries no file lists beyond what resolution reads, so a request
/// for whole manifests must never be answered from it.
#[test]
fn a_full_facet_request_ignores_the_index() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("full");
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Full).expect("index");
    assert_eq!(
        pkg_meta_gets(&f.server.take_hits()).len(),
        3,
        "Full must read manifests"
    );
    for m in idx.manifests() {
        assert!(!m.files.is_empty(), "a Full index must carry file lists");
    }
}

/// Every target the client caches is re-hashed against the pin `targets.json`
/// carries, and the index is a target like any other. Without that check a
/// cache entry is an unsigned side channel into resolution -- the fetch is
/// verified once and then trusted forever off disk.
#[test]
fn a_tampered_cached_index_is_refused_and_dropped() {
    let _g = env_lock();
    let f = fixture();
    let cache_home = f.tmp.path().join("cache-tamper");
    let _ = std::fs::remove_dir_all(&cache_home);
    set_cache_home(&cache_home);

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("index");
    assert_eq!(names_of(&idx), f.names);
    let entries = cached_targets(&cache_home);
    // The resolve index and current.json, and nothing else. Both are single
    // hash-pinned targets that change only when the repo rolls, so both are
    // cached; no per-manifest target is, because the index answered.
    assert_eq!(
        entries.len(),
        2,
        "only the index and current.json should have been cached: {entries:?}"
    );

    // Well-formed and decodable, but not the bytes the pin names. A parse
    // failure would be caught by the decode path anyway; this is the case
    // that needs the hash.
    let forged = pkg_format::index::encode(std::slice::from_ref(&manifest_with_one_file(
        "pwned",
        "9.9.9",
        "/usr/bin/pwned",
        b"pwned",
    )));
    assert!(
        pkg_format::index::decode(&forged).is_some(),
        "the forgery must be readable"
    );
    std::fs::write(&entries[0], &forged).unwrap();

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("index after tampering");
    assert_eq!(
        names_of(&idx),
        f.names,
        "bytes that do not match the pin must never reach resolution"
    );
    // Dropped and re-fetched, not left to fail again. The path is derived
    // from the pinned hash, so the repaired entry lands back at it.
    assert_ne!(
        std::fs::read(&entries[0]).expect("entry repaired"),
        forged,
        "the forgery was left in the cache to be re-read next run"
    );
}

fn cached_targets(cache_home: &Path) -> Vec<PathBuf> {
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

/// Files under the on-disk index cache, which is where a whole built index
/// lands so the next run does not rebuild it.
fn cached_indexes(cache_home: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(cache_home.join("pkg/index")) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        // One entry is two files; the .idx is the entry.
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("idx"))
        .collect();
    out.sort();
    out
}

/// The walk a Full request takes, since the index carries no file lists:
/// fetch and parse the manifests, but only the ones that moved. A roll
/// re-pins every manifest, so "what moved" has to come from the
/// per-manifest hashes, not from the pointer.
#[test]
fn a_roll_over_the_manifest_path_reads_only_the_new_manifest() {
    let _g = env_lock();
    let mut f = big_fixture();
    f.unpin_index();
    f.cold_cache("reuse");
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Full).expect("cold index");
    assert_eq!(names_of(&idx), f.names);
    assert_eq!(
        pkg_meta_gets(&f.server.take_hits()).len(),
        f.names.len(),
        "a cold client reads every manifest"
    );

    f.publish_one_more("zzz");
    f.unpin_index();
    f.next_command();
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Full).expect("index after the roll");
    assert!(
        names_of(&idx).contains(&"zzz".to_string()),
        "the package published by the roll is missing from the index"
    );
    assert_eq!(names_of(&idx), f.names);
    let hits = f.server.take_hits();
    let fetched = pkg_meta_gets(&hits);
    assert_eq!(
        fetched.len(),
        1,
        "only the new manifest should be read: {fetched:?}"
    );
    assert!(fetched[0].contains("zzz"), "{fetched:?}");
}

/// A manifest the client cannot read is part of the answer, not a reason to
/// throw the answer away. The entry records which keys were skipped and a hit
/// reports them again -- so the operator keeps being told, and a repo with one
/// permanently broken manifest still gets a warm index.
///
/// Refusing to cache instead is what the old rule did, and it meant every
/// history build against a repo like Common re-parsed everything forever:
/// archive.json is append-only, so a manifest that does not parse never
/// parses and never goes away.
#[test]
fn an_index_with_a_skipped_manifest_is_cached_with_the_skip_recorded() {
    let _g = env_lock();
    let f = big_fixture();
    f.unpin_index();

    // Pinned to bytes the client will accept and then fail to parse, so it
    // skips exactly one manifest instead of refusing the repo.
    let cache_home = f.tmp.path().join("cache-gap");
    let _ = std::fs::remove_dir_all(&cache_home);
    set_cache_home(&cache_home);
    repo_index_for(&f.ctx(), Facet::Full).expect("index");
    let key = f
        .server
        .take_hits()
        .into_iter()
        .find(|h| h.ends_with("/pkg-meta") && h.contains("pkg0000"))
        .expect("a manifest was fetched");
    f.republish_target(&key, b"this is not a manifest\n");

    let cache_home = f.tmp.path().join("cache-gap2");
    let _ = std::fs::remove_dir_all(&cache_home);
    set_cache_home(&cache_home);
    f.next_command();

    let idx = repo_index_for(&f.ctx(), Facet::Full).expect("index with a gap");
    assert_eq!(
        idx.manifests().count(),
        f.names.len() - 1,
        "one manifest should be skipped"
    );
    assert_eq!(
        cached_indexes(&cache_home).len(),
        1,
        "an index missing a manifest is still worth keeping"
    );

    // And the hit is the same index, without re-reading anything.
    f.next_command();
    f.server.take_hits();
    let again = repo_index_for(&f.ctx(), Facet::Full).expect("index from the cache");
    assert_eq!(names_of(&again), names_of(&idx));
    assert!(
        pkg_meta_gets(&f.server.take_hits()).is_empty(),
        "the incomplete index was rebuilt rather than read back"
    );
}

/// An unreadable manifest leaves its name incomplete in the chain, fresh and
/// from the cache, so upgrade cannot read its absence as a dropped subpkg.
#[test]
fn a_skipped_manifest_marks_its_name_incomplete_in_the_chain() {
    let _g = env_lock();
    let f = big_fixture();
    f.unpin_index();
    f.cold_cache("incomplete-seed");
    repo_index_for(&f.ctx(), Facet::Full).expect("index");
    let key = f
        .server
        .take_hits()
        .into_iter()
        .find(|h| h.ends_with("/pkg-meta") && h.contains("pkg0000"))
        .expect("a manifest was fetched");
    f.republish_target(&key, b"this is not a manifest\n");

    f.cold_cache("incomplete");
    for run in ["fresh", "cached"] {
        f.next_command();
        let chain = pkg_cli::common::build_chain(&f.ctx(), false, Facet::Full).expect("chain");
        assert!(chain.incomplete("pkg0000"), "{run}: skipped name not marked");
        assert!(!chain.incomplete("pkg0001"), "{run}: a readable name marked");
    }
}

/// Planning reads heads; applying reads whole manifests, through the same
/// target cache. That second read is what a `pkg install` lays files down
/// from, so it re-hashes against the pin exactly like the first one -- and a
/// forged entry has to be refused there too.
#[test]
fn a_tampered_cached_manifest_is_refused_when_the_engine_asks_for_it() {
    use pkg_install::ManifestSource;

    let _g = env_lock();
    let f = fixture();
    let cache_home = f.tmp.path().join("cache-full");
    let _ = std::fs::remove_dir_all(&cache_home);
    set_cache_home(&cache_home);

    let ctx = f.ctx();
    // A Full build puts every current manifest in the target cache, which is
    // where the engine's read is meant to land.
    repo_index_for(&ctx, Facet::Full).expect("full index");
    let idx = repo_index_for(&ctx, Facet::Resolve).expect("index");
    let head = idx
        .manifests()
        .find(|m| m.package.name == "alpha")
        .expect("alpha");
    let selected = pkg_resolve::Selected::from_manifest(head);

    let source = pkg_cli::common::full_manifests::FullManifests::new(&ctx, &idx).expect("source");
    let whole = source.full(&selected).expect("whole manifest").into_owned();
    assert!(
        !whole.files.is_empty(),
        "a whole manifest carries its file list"
    );
    drop(source);

    let entry = cached_targets(&cache_home)
        .into_iter()
        .find(|p| {
            std::fs::read(p)
                .ok()
                .and_then(|b| pkg_format::parse(&b).ok())
                .is_some_and(|m| m.package.name == "alpha")
        })
        .expect("the manifest the engine asked for was cached");

    let mut forged = whole.clone();
    forged.package.version = "9.9.9".into();
    std::fs::write(&entry, pkg_format::canonical_bytes(&forged)).unwrap();

    let source = pkg_cli::common::full_manifests::FullManifests::new(&ctx, &idx).expect("source");
    let again = source
        .full(&selected)
        .expect("whole manifest after tampering")
        .into_owned();
    assert_eq!(
        again, whole,
        "a cache entry that is not what it claims must be refused"
    );
}

/// Planning off the index caches no manifests, so the first apply fetches each
/// one it lays down. The second must not: an install of the same closure
/// twice was fetching every manifest twice, because the engine's read had its
/// own copy of the cache lookup and none of the store.
#[test]
fn the_manifest_the_engine_fetches_is_cached_for_the_next_run() {
    use pkg_install::ManifestSource;

    let _g = env_lock();
    let f = fixture();
    f.cold_cache("engine-store");

    let ctx = f.ctx();
    let idx = repo_index_for(&ctx, Facet::Resolve).expect("index");
    let head = idx
        .manifests()
        .find(|m| m.package.name == "alpha")
        .expect("alpha");
    let selected = pkg_resolve::Selected::from_manifest(head);

    f.server.take_hits();
    let source = pkg_cli::common::full_manifests::FullManifests::new(&ctx, &idx).expect("source");
    let first = source.full(&selected).expect("whole manifest").into_owned();
    drop(source);
    let hits = f.server.take_hits();
    assert_eq!(
        pkg_meta_gets(&hits).len(),
        1,
        "the first apply reads the manifest over the network: {hits:?}"
    );

    let source = pkg_cli::common::full_manifests::FullManifests::new(&ctx, &idx).expect("source");
    let second = source.full(&selected).expect("whole manifest").into_owned();
    let hits = f.server.take_hits();
    assert_eq!(second, first, "the cached read must be the same manifest");
    assert!(
        pkg_meta_gets(&hits).is_empty(),
        "the second apply re-fetched a manifest it already had: {hits:?}"
    );
}

/// The last per-command cost that grew with the repo. `targets.json` is 4.0
/// MiB against Common and was re-downloaded by every command, even though the
/// timestamp -- 475 bytes, signed, fetched first -- already says whether it
/// can have moved.
#[test]
fn an_unrolled_repo_does_not_re_fetch_the_target_list() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("roles");

    f.server.take_hits();
    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("cold index");
    assert_eq!(names_of(&idx), f.names);
    let cold = f.server.take_hits();
    assert!(
        cold.iter().any(|h| is_targets_fetch(h)),
        "a cold client has to read the target list: {cold:?}"
    );

    // A second command, same repo, nothing published in between.
    f.next_command();
    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("warm index");
    assert_eq!(
        names_of(&idx),
        f.names,
        "the cached chain must build the same index"
    );
    let warm = f.server.take_hits();
    assert!(
        !warm.iter().any(|h| is_targets_fetch(h)),
        "an unrolled repo re-fetched the target list: {warm:?}"
    );
    assert!(
        warm.iter().any(|h| h == "metadata/timestamp.json"),
        "freshness still has to be checked every command: {warm:?}"
    );
}

/// And a roll has to be seen. The timestamp pins a new snapshot, so the
/// cached chain is stale and must not be served back.
#[test]
fn a_roll_is_picked_up_through_the_cached_chain() {
    let _g = env_lock();
    let mut f = fixture();
    f.cold_cache("roles-roll");
    repo_index_for(&f.ctx(), Facet::Resolve).expect("cold index");

    f.publish_one_more("delta");
    f.next_command();
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("index after the roll");
    assert!(
        names_of(&idx).contains(&"delta".to_string()),
        "the roll was invisible behind the cached chain: {:?}",
        names_of(&idx)
    );
    let hits = f.server.take_hits();
    assert!(
        hits.iter().any(|h| is_targets_fetch(h)),
        "a rolled repo has to read the new target list: {hits:?}"
    );
}

fn all_names(f: &Fixture) -> std::collections::BTreeSet<String> {
    f.names.iter().cloned().collect()
}

/// What `name=N-V-R` resolves against: the archived builds of the named
/// packages, through the same target cache the current set uses.
#[test]
fn a_history_build_reuses_the_target_cache() {
    let _g = env_lock();
    let mut f = fixture();
    f.cold_cache("history");

    // A superseded build, so archive.json says more than targets.json does.
    f.publish_one_more("alpha2");
    f.next_command();
    f.server.take_hits();

    let hist = pkg_cli::common::repo_index_for_history(&f.ctx(), Facet::Resolve, &all_names(&f))
        .map(|cr| cr.index)
        .expect("history");
    let cold = pkg_meta_gets(&f.server.take_hits()).len();
    assert!(cold > 0, "a cold history build has to read manifests");
    assert!(
        hist.manifests().count() >= f.names.len(),
        "history covers at least the current set"
    );

    f.next_command();
    let again = pkg_cli::common::repo_index_for_history(&f.ctx(), Facet::Resolve, &all_names(&f))
        .map(|cr| cr.index)
        .expect("history again");
    let warm = f.server.take_hits();
    assert!(
        pkg_meta_gets(&warm).is_empty(),
        "a second history build re-fetched manifests it already had: {warm:?}"
    );
    assert_eq!(
        names_of(&again),
        names_of(&hist),
        "the cached history build must be the same index"
    );
}

/// archive.json is append-only, so a build whose pkg-meta the repo no longer
/// serves stays listed. Base named an openssl build it 404ed, and every
/// explicit-version install failed on it. A 404 skips that one manifest; a
/// body that fails its pin still refuses the repo.
#[test]
fn a_history_build_survives_a_listed_manifest_the_repo_no_longer_serves() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("history-gap");
    pkg_cli::common::repo_index_for_history(&f.ctx(), Facet::Resolve, &all_names(&f))
        .map(|cr| cr.index)
        .expect("history");
    let hits = f.server.take_hits();
    let gone = pkg_meta_gets(&hits)
        .into_iter()
        .find(|h| h.contains("beta"))
        .expect("beta's manifest was fetched")
        .clone();
    let tampered = pkg_meta_gets(&hits)
        .into_iter()
        .find(|h| h.contains("gamma"))
        .expect("gamma's manifest was fetched")
        .clone();
    std::fs::remove_file(f.repo_root.join(&gone)).unwrap();

    f.cold_cache("history-gap2");
    f.next_command();
    // beta is still current, so the published index answers for it; only
    // its archived copy is gone.
    let hist = pkg_cli::common::repo_index_for_history(&f.ctx(), Facet::Resolve, &all_names(&f))
        .map(|cr| cr.index)
        .expect("a 404 on one archived manifest must not fail the build");
    assert!(names_of(&hist).contains(&"gamma".to_string()));

    std::fs::write(f.repo_root.join(&tampered), b"not what the archive pins\n").unwrap();
    f.cold_cache("history-gap3");
    f.next_command();
    assert!(
        pkg_cli::common::repo_index_for_history(&f.ctx(), Facet::Resolve, &all_names(&f))
        .map(|cr| cr.index)
            .is_err(),
        "a manifest that fails its pin was skipped like a 404"
    );
}

/// An explicit version reads the archive for the names it pins and nothing
/// else. Folding all of history in was one GET per archived pkg-meta --
/// 38,293 against Common -- to answer for one package.
#[test]
fn a_history_build_fetches_only_the_named_packages() {
    let _g = env_lock();
    let f = big_fixture();
    f.cold_cache("history-scoped");
    f.next_command();
    f.server.take_hits();

    let names: std::collections::BTreeSet<String> = ["pkg0003".to_string()].into();
    let hist = pkg_cli::common::repo_index_for_history(&f.ctx(), Facet::Resolve, &names)
        .map(|cr| cr.index)
        .expect("history");
    assert_eq!(names_of(&hist), f.names, "the current set is still all there");

    let hits = f.server.take_hits();
    let metas = pkg_meta_gets(&hits);
    assert_eq!(metas.len(), 1, "one named package, one archived manifest: {hits:?}");
    assert!(metas[0].contains("pkg0003"), "fetched the wrong manifest: {hits:?}");
}

/// The current set reaches the index through `current.json` when the repo pins
/// one, and through the `pkgs/` entries in `targets.json` when it does not.
/// Both must produce the same index: during the transition the producer writes
/// the entries to both files, and a repo whose producer predates the split has
/// only the second.
#[test]
fn the_index_is_the_same_whether_current_json_is_pinned_or_not() {
    let _g = env_lock();
    let f = big_fixture();
    // Full, because a Resolve request would take the published one-target
    // index and the enumeration would never decide anything.
    f.unpin_index();

    let cache_home = f.tmp.path().join("cache-with-current");
    let _ = std::fs::remove_dir_all(&cache_home);
    set_cache_home(&cache_home);
    let with = repo_index_for(&f.ctx(), Facet::Full).expect("index via current.json");
    assert_eq!(names_of(&with), f.names);

    // Turn it into a pre-split repo: the entries go back into targets.json and
    // current.json goes away. That shape is the only one the fallback exists
    // for -- a repo the new producer rolled has no duplicate to fall back to.
    let map = pkg_tuf::parse_target_map(
        &std::fs::read(f.repo_root.join(pkg_fetch_blob::CURRENT_TARGET_KEY)).unwrap(),
    )
    .unwrap();
    f.reseal(|targets| {
        for (k, tf) in map {
            targets.targets.insert(k, tf);
        }
        targets.targets.remove(pkg_fetch_blob::CURRENT_TARGET_KEY);
    });
    f.next_command();

    let cache_home = f.tmp.path().join("cache-without-current");
    let _ = std::fs::remove_dir_all(&cache_home);
    set_cache_home(&cache_home);
    let without = repo_index_for(&f.ctx(), Facet::Full).expect("index via targets.json");
    assert_eq!(
        names_of(&without),
        names_of(&with),
        "the fallback must reach the same current set"
    );
}

/// Through repos.d rather than `--repo-url`: `bundle create` resolves against
/// the configured chain or a local dir, never the flag pair.
fn run_pkg(f: &Fixture, args: &[&str]) {
    use clap::Parser;
    let state = f.tmp.path().join("state");
    let repos_d = f.tmp.path().join("repos.d");
    std::fs::create_dir_all(&repos_d).unwrap();
    std::fs::write(
        repos_d.join("test.toml"),
        format!(
            "name = \"test\"\nurl = \"{}\"\ntuf_root = \"{}\"\n",
            f.server.base_url,
            f.repo_root.join("metadata/1.root.json").display()
        ),
    )
    .unwrap();
    let mut argv: Vec<String> = [
        "pkg",
        "--state-root",
        state.to_str().unwrap(),
        "--repos-dir",
        repos_d.to_str().unwrap(),
        "--config",
        f.tmp.path().join("no-pkg.toml").to_str().unwrap(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    argv.extend(args.iter().map(|s| s.to_string()));
    let cli = pkg_cli::cli::Cli::try_parse_from(argv).expect("argv parses");
    pkg_cli::cmd::dispatch(cli).expect("command succeeds");
}

/// A bundle carries whole manifests, but only its own: resolution reads the
/// published index, and the one packed package is the one pkg-meta fetched.
#[test]
fn bundle_create_fetches_only_the_manifests_it_packs() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("bundle");
    f.next_command();
    let key = f.tmp.path().join("build.key");
    std::fs::write(&key, [7u8; 32]).unwrap();
    let out = f.tmp.path().join("alpha.bundle");
    f.server.take_hits();

    run_pkg(
        &f,
        &[
            "bundle",
            "create",
            "--output",
            out.to_str().unwrap(),
            "--closure",
            "alpha",
            "--sign-key",
            key.to_str().unwrap(),
        ],
    );

    let hits = f.server.take_hits();
    let metas = pkg_meta_gets(&hits);
    assert_eq!(metas.len(), 1, "one packed package, one manifest: {hits:?}");
    assert!(metas[0].contains("alpha"), "fetched the wrong manifest: {hits:?}");
    assert!(out.exists(), "no bundle written");
}

/// Planning an upgrade reads heads; a system with nothing to upgrade needs
/// no whole manifest at all.
#[test]
fn stage_update_on_an_empty_system_fetches_no_manifests() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("stage");
    f.next_command();
    f.server.take_hits();

    run_pkg(&f, &["stage-update", "--dry-run"]);

    let hits = f.server.take_hits();
    assert!(
        pkg_meta_gets(&hits).is_empty(),
        "nothing installed, nothing to plan, yet manifests were fetched: {hits:?}"
    );
}

/// A cold client facing a repo whose index cannot answer is refused, naming
/// the repo and why, rather than walking every manifest one GET at a time.
#[test]
fn a_broken_index_on_a_big_repo_is_refused_rather_than_walked() {
    let _g = env_lock();
    type Breaker = fn(&Fixture);
    let breaks: [(&str, Breaker); 2] = [
        ("unpinned", |f| f.unpin_index()),
        ("undecodable", |f| f.republish_index(b"not an index")),
    ];
    for (tag, break_it) in breaks {
        let f = big_fixture();
        break_it(&f);
        f.cold_cache(&format!("refuse-{tag}"));
        f.next_command();
        f.server.take_hits();

        let e = repo_index_for(&f.ctx(), Facet::Resolve)
            .expect_err(&format!("{tag}: a whole-repo walk was taken"))
            .to_string();
        assert!(e.contains(&f.server.base_url), "{tag}: repo not named: {e}");
        assert!(e.contains("refused"), "{tag}: {e}");
        assert!(
            pkg_meta_gets(&f.server.take_hits()).is_empty(),
            "{tag}: manifests were fetched before refusing"
        );
    }
}

/// The bound is on GETs, not on the set: a client whose target cache already
/// holds the manifests answers from it when the index breaks.
#[test]
fn a_warm_target_cache_rides_out_a_broken_index() {
    let _g = env_lock();
    let f = big_fixture();
    f.cold_cache("warm-broken");
    repo_index_for(&f.ctx(), Facet::Full).expect("warm the target cache");

    f.republish_index(b"not an index");
    f.next_command();
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("answered from the cache");
    assert_eq!(names_of(&idx), f.names);
    assert!(
        pkg_meta_gets(&f.server.take_hits()).is_empty(),
        "a warm cache still went to the network"
    );
}
