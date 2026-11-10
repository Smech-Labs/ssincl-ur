//! Integration tests for `pkg_fetch_blob::TufClient`. Drives the
//! HTTP-TUF read path end-to-end:
//!
//! 1. Write a signed canonical repo to a tempdir via
//!    `repo_server::Repo::publish_layer`.
//! 2. Read `1.root.json` to use as the operator-supplied trust
//!    anchor.
//! 3. Serve the tempdir over HTTP via uds_http_testserver::TestServer.
//! 4. Construct `TufClient::with_root_bytes(...)`, refresh, and
//!    fetch targets. Assert every cross-check (target presence,
//!    body content, mismatch surface).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

use pkg_fetch_blob::{Error, TufClient};
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use repo_server::{PublishItem, Repo};
use sha2::{Digest, Sha256};
use uds_http_testserver::{TestResponse, TestServer};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn fixture_manifest(name: &str, payload_sha: &str, size: u64) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: "1.0.0".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: payload_sha.into(),
            size,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License { spdx: "MIT".into(), files: Vec::new() },
        files: vec![FileEntry::Regular(RegularFile {
            path: format!("/usr/share/{name}/marker"),
            mode: 0o644,
            sha256: "11".repeat(32),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn build_item(name: &str, payload: &[u8]) -> (PublishItem, Vec<u8>) {
    let sha = sha256_hex(payload);
    let m = fixture_manifest(name, &sha, payload.len() as u64);
    let manifest_bytes = pkg_format::canonical_bytes(&m);
    (
        PublishItem {
            name: m.package.name.clone(),
            subpkg: m.package.subpkg.clone(),
            version: m.package.version.clone(),
            release: m.package.release as u64,
            arch: m.package.arch.clone(),
            claimed_sha256: sha,
            manifest_bytes: manifest_bytes.clone(),
            payload_path: write_temp_payload(payload),
        },
        manifest_bytes,
    )
}

fn write_temp_payload(payload: &[u8]) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "ur-fetchblob-tuf-{}-{n}.pkg-data",
        std::process::id()
    ));
    std::fs::write(&p, payload).unwrap();
    p
}

/// The current set, as a client resolves it. `targets.json` names no pkg-meta
/// once the repo has rolled under the split, so a test reaching for one has to
/// go through current.json exactly as production does.
fn current_of(client: &TufClient, view: &pkg_fetch_blob::TufView) -> pkg_fetch_blob::TargetMapView {
    client
        .fetch_current(view)
        .expect("fetch current.json")
        .expect("this repo pins current.json")
}

const CUR: &str = pkg_fetch_blob::CURRENT_TARGET_KEY;

fn fresh_signer() -> pkg_tuf::Signer {
    let (_, priv_key) = pkg_sign::generate();
    pkg_tuf::Signer::new(priv_key).expect("tuf signer")
}

/// A client configured the way pkg-cli builds one: roles cached beside the
/// targets, so a cache hit can verify the chain without the network.
fn warm_capable(base_url: &str, root_bytes: &[u8], cache_dir: &Path) -> TufClient {
    TufClient::with_root_bytes(base_url, root_bytes)
        .unwrap()
        .with_metadata_cache(pkg_fetch_blob::MetadataCache::new(cache_dir))
}

/// Static-file server over the tempdir. Each route is the URL
/// path; the handler reads from `root + url` and responds 200
/// with the bytes, or 404 if the file does not exist. An
/// overrides table can short-circuit specific URL paths to a
/// tampered or bespoke body.
struct StaticServer {
    base_url: String,
    overrides: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>>,
    /// Served for the next request to a path only, then dropped: a response
    /// caught mid-roll.
    once: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>>,
    /// Every URL path served, in order. The metadata cache's whole claim is
    /// "one small GET when nothing moved", which is only checkable by
    /// counting what actually crossed the wire.
    hits: Arc<Mutex<Vec<String>>>,
    /// Bare status answers, path -> (code, one-shot).
    statuses: Arc<Mutex<std::collections::HashMap<String, (u16, bool)>>>,
    /// The next request to a path is parked: the server reports its arrival
    /// and answers it only once the test releases it.
    holds: Arc<Mutex<Holds>>,
    _shutdown: mpsc::Sender<()>,
}

type Holds = std::collections::HashMap<String, (mpsc::Sender<()>, mpsc::Receiver<()>)>;

impl StaticServer {
    fn new(root: PathBuf) -> Self {
        let server = TestServer::bind().expect("bind");
        let addr = server.addr();
        let base_url = format!("http://{}:{}", addr.ip(), addr.port());
        let overrides: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(std::collections::HashMap::new()));
        let overrides_thread = overrides.clone();
        let once: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(std::collections::HashMap::new()));
        let once_thread = once.clone();
        let hits: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let hits_thread = hits.clone();
        let statuses: Arc<Mutex<std::collections::HashMap<String, (u16, bool)>>> =
            Arc::new(Mutex::new(std::collections::HashMap::new()));
        let statuses_thread = statuses.clone();
        let holds: Arc<Mutex<Holds>> = Arc::new(Mutex::new(Holds::new()));
        let holds_thread = holds.clone();
        let (tx, rx) = mpsc::channel::<()>();
        thread::spawn(move || loop {
            if !matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                break;
            }
            match server.next_request_timeout(std::time::Duration::from_millis(50)) {
                Ok(Some(req)) => {
                    if !req.method().eq_ignore_ascii_case("GET") {
                        let _ = req.respond(TestResponse::empty(405));
                        continue;
                    }
                    let url = req.url().to_string();
                    hits_thread.lock().unwrap().push(url.clone());
                    if let Some((arrived, release)) = holds_thread.lock().unwrap().remove(&url) {
                        let path = root.join(url.trim_start_matches('/'));
                        thread::spawn(move || {
                            let _ = arrived.send(());
                            let _ = release.recv();
                            let _ = match std::fs::read(&path) {
                                Ok(bytes) => req.respond(TestResponse::ok(bytes)),
                                Err(_) => req.respond(TestResponse::empty(404)),
                            };
                        });
                        continue;
                    }
                    let status = {
                        let mut map = statuses_thread.lock().unwrap();
                        match map.get(&url).copied() {
                            Some((code, true)) => {
                                map.remove(&url);
                                Some(code)
                            }
                            Some((code, false)) => Some(code),
                            None => None,
                        }
                    };
                    if let Some(code) = status {
                        let _ = req.respond(TestResponse::empty(code));
                        continue;
                    }
                    let maybe_override = once_thread
                        .lock()
                        .unwrap()
                        .remove(&url)
                        .or_else(|| overrides_thread.lock().unwrap().get(&url).cloned());
                    if let Some(bytes) = maybe_override {
                        let _ = req.respond(TestResponse::ok(bytes));
                        continue;
                    }
                    let rel = url.trim_start_matches('/');
                    let path = root.join(rel);
                    match std::fs::read(&path) {
                        Ok(bytes) => {
                            let _ = req.respond(TestResponse::ok(bytes));
                        }
                        Err(_) => {
                            let _ = req.respond(TestResponse::empty(404));
                        }
                    }
                }
                Ok(None) => continue,
                Err(_) => break,
            }
        });
        Self {
            base_url,
            overrides,
            once,
            hits,
            statuses,
            holds,
            _shutdown: tx,
        }
    }

    fn override_route(&self, url_path: &str, bytes: Vec<u8>) {
        self.overrides
            .lock()
            .unwrap()
            .insert(url_path.to_string(), bytes);
    }

    fn override_once(&self, url_path: &str, bytes: Vec<u8>) {
        self.once
            .lock()
            .unwrap()
            .insert(url_path.to_string(), bytes);
    }

    fn fail_with(&self, url_path: &str, code: u16, once: bool) {
        self.statuses
            .lock()
            .unwrap()
            .insert(url_path.to_string(), (code, once));
    }

    /// Park the next request to `url_path`: returns the receiver that fires
    /// when it arrives and the sender that lets it be answered.
    fn hold(&self, url_path: &str) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (arrived_tx, arrived_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        self.holds
            .lock()
            .unwrap()
            .insert(url_path.to_string(), (arrived_tx, release_rx));
        (arrived_rx, release_tx)
    }

    fn take_hits(&self) -> Vec<String> {
        std::mem::take(&mut *self.hits.lock().unwrap())
    }

    /// [`Self::take_hits`] for requests that go out together, whose arrival
    /// order is a race.
    fn take_hits_sorted(&self) -> Vec<String> {
        let mut hits = self.take_hits();
        hits.sort();
        hits
    }

    /// Wait for `url_path` to have been asked for, or give up after a while.
    fn saw(&self, url_path: &str) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if self.hits.lock().unwrap().iter().any(|h| h == url_path) {
                return true;
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
        false
    }
}

fn publish_one(root: &Path, signer: &pkg_tuf::Signer, name: &str, payload: &[u8]) -> Vec<u8> {
    let (item, manifest_bytes) = build_item(name, payload);
    let repo = Repo::open(root).unwrap();
    repo.publish_layer(&[item], None, Some(signer)).unwrap();
    // Under the current/archive split, only pinned N-V-Rs land in targets.json.
    // These tests exercise TufClient's fetch of current targets, so pin
    // everything now in the archive to keep every published target current.
    let pins = pin_all_in_archive(root);
    repo.publish_layer(&[], Some(&pins), Some(signer)).unwrap();
    manifest_bytes
}

/// A [`PinSet`] pinning every name in `archive.json` at the N-V-R found for it
/// (these tests publish one version per name).
fn pin_all_in_archive(root: &Path) -> repo_server::PinSet {
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("metadata/archive.json")).unwrap()).unwrap();
    let mut current = std::collections::BTreeMap::new();
    for key in doc["targets"].as_object().unwrap().keys() {
        if let Some(t) = repo_layout::parse_pkgs_target_key(key) {
            if let Ok(release) = t.release.parse::<u64>() {
                current.insert(
                    t.name,
                    repo_server::Nvr {
                        version: t.version,
                        release,
                    },
                );
            }
        }
    }
    repo_server::PinSet { current, ..Default::default() }
}

/// Write `<n>.root.json` rotating the root role from `prev_root` to
/// `next_root`, keeping `roles_signer` on the other three so the repo's
/// existing snapshot/targets/timestamp still verify.
///
/// Dual-signed on purpose: the outgoing key authorizes the rotation, the
/// incoming key self-signs the root it now owns. Either alone is refused.
fn write_rotated_root(
    repo: &Path,
    n: u64,
    prev_root: &pkg_tuf::Signer,
    next_root: &pkg_tuf::Signer,
    roles_signer: &pkg_tuf::Signer,
) {
    write_root(repo, n, "2099-01-01T00:00:00Z", prev_root, next_root, roles_signer);
}

fn write_root(
    repo: &Path,
    n: u64,
    expires: &str,
    prev_root: &pkg_tuf::Signer,
    next_root: &pkg_tuf::Signer,
    roles_signer: &pkg_tuf::Signer,
) {
    let mut body = pkg_tuf::Root::new(n, expires.to_string());
    pkg_tuf::enroll_key(&mut body, pkg_tuf::RoleName::Root, &next_root.key()).unwrap();
    for role in [
        pkg_tuf::RoleName::Targets,
        pkg_tuf::RoleName::Snapshot,
        pkg_tuf::RoleName::Timestamp,
    ] {
        pkg_tuf::enroll(&mut body, role, roles_signer).unwrap();
    }
    let env = prev_root.sign_role(body).unwrap();
    let env = next_root.cosign(env).unwrap();
    std::fs::write(
        repo.join(format!("metadata/{n}.root.json")),
        serde_json::to_vec(&env).unwrap(),
    )
    .unwrap();
}

// A client pinned at v1 must arrive at v2 on its own. Without the walk it
// keeps verifying against a root whose keys the producer has retired, which
// is exactly what retiring them was meant to stop.
#[test]
fn refresh_follows_a_root_rotation_from_the_pinned_anchor() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let next_root = fresh_signer();
    write_rotated_root(tmp.path(), 2, &signer, &next_root, &signer);

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    client.refresh().expect("refresh follows the chain");

    assert_eq!(client.trusted_root().version, 2, "should have walked to v2");
}

// The walk is sequential because only the intermediate carries the signature
// linking one root key to the next. Three hops proves it does not stop at one.
#[test]
fn refresh_walks_a_multi_hop_chain() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let r2 = fresh_signer();
    let r3 = fresh_signer();
    write_rotated_root(tmp.path(), 2, &signer, &r2, &signer);
    write_rotated_root(tmp.path(), 3, &r2, &r3, &signer);

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    client.refresh().expect("refresh");
    assert_eq!(client.trusted_root().version, 3);
}

// What the walk adopted is handed out byte for byte, so a caller can keep it
// and re-verify the same chain later without the network.
#[test]
fn the_walked_roots_are_the_fetched_bytes_oldest_first() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let r2 = fresh_signer();
    let r3 = fresh_signer();
    write_rotated_root(tmp.path(), 2, &signer, &r2, &signer);
    write_rotated_root(tmp.path(), 3, &r2, &r3, &signer);

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    assert!(client.walked_roots().is_empty(), "nothing before a walk");
    client.refresh().expect("refresh");
    let on_disk = |v: u64| std::fs::read(tmp.path().join(format!("metadata/{v}.root.json"))).unwrap();
    assert_eq!(client.walked_roots(), [on_disk(2), on_disk(3)]);
}

// A walk that fails part way hands out nothing, not the hops before the break.
#[test]
fn a_failed_walk_hands_out_no_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let r2 = fresh_signer();
    write_rotated_root(tmp.path(), 2, &signer, &r2, &signer);
    let stranger = fresh_signer();
    write_rotated_root(tmp.path(), 3, &stranger, &stranger, &stranger);

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    assert!(client.refresh().is_err());
    assert!(client.walked_roots().is_empty());
}

// A stranger publishing "root v2" with their own keys must not be followed:
// the hop is present and self-consistent but is not signed by v1's root key.
#[test]
fn refresh_refuses_a_root_not_signed_by_the_previous_one() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    // Signed only by the stranger -- self-consistent, but no link to v1.
    let stranger = fresh_signer();
    write_rotated_root(tmp.path(), 2, &stranger, &stranger, &stranger);

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let err = client.refresh().expect_err("a forged rotation must be refused");
    assert!(
        format!("{err}").contains("does not continue the chain"),
        "{err}"
    );
}

// A present-but-broken hop is an error, never a reason to carry on with the
// older root: silently continuing is how a client keeps trusting revoked keys.
#[test]
fn a_broken_hop_fails_rather_than_falling_back() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    std::fs::write(tmp.path().join("metadata/2.root.json"), b"{not json").unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    assert!(client.refresh().is_err(), "a malformed hop must not be skipped");
}

// The common case: a repo that has never rotated publishes 1.root.json and
// nothing else, and the absent next version is the ordinary end of the walk.
#[test]
fn a_repo_that_never_rotated_still_refreshes() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    client.refresh().expect("refresh");
    assert_eq!(client.trusted_root().version, 1);
}

/// Re-sign one role file with a different `expires`, leaving everything else
/// byte-identical. The signature covers the body, so the role has to be
/// re-signed for the file to stay verifiable -- which is the point: an
/// expired role is a correctly signed one that has simply gone stale.
fn respin_expiry(repo: &Path, role: &str, signer: &pkg_tuf::Signer, expires: &str) {
    let path = repo.join(format!("metadata/{role}.json"));
    let mut doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    doc["signed"]["expires"] = serde_json::Value::from(expires);
    let body = doc["signed"].clone();
    let env = match role {
        "timestamp" => {
            let b: pkg_tuf::Timestamp = serde_json::from_value(body).unwrap();
            serde_json::to_vec(&signer.sign_role(b).unwrap()).unwrap()
        }
        "snapshot" => {
            let b: pkg_tuf::Snapshot = serde_json::from_value(body).unwrap();
            serde_json::to_vec(&signer.sign_role(b).unwrap()).unwrap()
        }
        "targets" => {
            let b: pkg_tuf::Targets = serde_json::from_value(body).unwrap();
            serde_json::to_vec(&signer.sign_role(b).unwrap()).unwrap()
        }
        other => panic!("unsupported role {other}"),
    };
    // The client reads the write-once copy under consistent snapshots, so the
    // re-signed body has to replace that one too.
    let version = doc["signed"]["version"].as_u64().unwrap();
    let versioned = repo.join(format!("metadata/{version}.{role}.json"));
    if role != "timestamp" && versioned.exists() {
        std::fs::write(&versioned, &env).unwrap();
    }
    std::fs::write(&path, env).unwrap();
}

// A signature says the producer meant these bytes; it says nothing about when.
// Without the expiry check a repo that stopped publishing -- or an attacker
// replaying a captured snapshot -- serves its last good metadata forever.
#[test]
fn refresh_refuses_an_expired_timestamp() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    respin_expiry(tmp.path(), "timestamp", &signer, "2020-01-01T00:00:00Z");

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let err = client.refresh().expect_err("expired metadata must be refused");
    assert!(format!("{err}").contains("expired"), "{err}");
}

// Staling one role in isolation is not something an attacker can do: the
// signature covers the body, so changing `expires` forces a re-sign, and the
// re-signed bytes no longer match the hash the role above pins. The two
// checks layer -- the hash binds the set together, expiry bounds how old the
// whole set may be -- and this pins that the inner one fires first.
//
// The attack expiry actually answers is replaying an entire consistent OLD
// set, where every hash agrees and only the clock disputes it.
#[test]
fn a_single_role_cannot_be_staled_without_breaking_the_hash_chain() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    respin_expiry(tmp.path(), "snapshot", &signer, "2020-01-01T00:00:00Z");

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let err = client.refresh().expect_err("a re-signed snapshot breaks the hash");
    assert!(format!("{err}").contains("hash mismatch"), "{err}");
}

// The producer still writes far-future expiries, so a live repo must keep
// refreshing. This is what says the check is not simply refusing everything.
#[test]
fn refresh_accepts_metadata_that_has_not_expired() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    client.refresh().expect("unexpired metadata refreshes");
}

// The replay attack in full: capture a repo's metadata at version N, let the
// repo move on, then serve the captured set back. Every signature checks out
// and every hash agrees, because it was all genuine once. Only a comparison
// against what this client already saw can tell the two apart.
#[test]
fn a_replayed_older_set_is_refused_once_the_client_has_state() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    // Capture the metadata as it stands now.
    let captured = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(captured.path().join("metadata")).unwrap();
    for f in ["1.root.json", "timestamp.json", "snapshot.json", "targets.json"] {
        std::fs::copy(
            tmp.path().join("metadata").join(f),
            captured.path().join("metadata").join(f),
        )
        .unwrap();
    }

    // The repo rolls forward.
    publish_one(tmp.path(), &signer, "libbar", b"bar-payload");

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    client.refresh().expect("current metadata refreshes");
    let seen = client.observed_versions();
    assert!(seen.timestamp > 1, "the repo should have rolled past 1");

    // Now serve the captured older set, to a client that remembers.
    let replay = StaticServer::new(captured.path().to_path_buf());
    let victim = TufClient::with_root_bytes(&replay.base_url, &root_bytes)
        .unwrap()
        .with_trusted_versions(seen);
    let err = victim.refresh().expect_err("a replayed older set must be refused");
    assert!(format!("{err}").contains("went backwards"), "{err}");
}

// Without persisted state the same replay is undetectable -- which is what
// makes persisting it the caller's job and not an optional nicety.
#[test]
fn the_same_replay_is_accepted_by_a_client_with_no_state() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    client.refresh().expect("first contact cannot be a rollback of anything");
}

// A repo that has not rolled since the last run serves the same versions
// again. Refusing that would break every second command.
#[test]
fn an_unchanged_repo_is_not_a_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let first = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    first.refresh().unwrap();
    let seen = first.observed_versions();

    let second = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_trusted_versions(seen);
    second.refresh().expect("equal versions are a no-op, not a rollback");
    assert_eq!(second.observed_versions(), seen);
}

// Moving forward is the ordinary case and must stay allowed.
#[test]
fn a_repo_that_rolled_forward_is_accepted() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let first = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    first.refresh().unwrap();
    let seen = first.observed_versions();

    publish_one(tmp.path(), &signer, "libbar", b"bar-payload");
    let second = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_trusted_versions(seen);
    second.refresh().expect("a forward roll is not a rollback");
    assert!(second.observed_versions().timestamp > seen.timestamp);
}

#[test]
fn refresh_returns_verified_chain_and_lists_published_target() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    let manifest_bytes = publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");

    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view = client.refresh().expect("refresh");

    let cur = current_of(&client, &view);
    let keys: Vec<&String> = cur.pkg_meta_keys().collect();
    assert_eq!(keys.len(), 1);
    assert!(keys[0].contains("libfoo"), "{}", keys[0]);

    let target = cur.target(keys[0]).unwrap();
    assert_eq!(target.length, manifest_bytes.len() as u64);
    assert_eq!(target.hashes.get("sha256").unwrap(), &sha256_hex(&manifest_bytes));
}

#[test]
fn fetch_target_bytes_returns_canonical_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    let manifest_bytes = publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view = client.refresh().unwrap();
    let cur = current_of(&client, &view);
    let key = cur.pkg_meta_keys().next().unwrap().clone();
    let bytes = client.fetch_mapped_bytes(&cur, CUR, &key).unwrap();
    assert_eq!(bytes, manifest_bytes);
}

#[test]
fn tampered_target_body_surfaces_as_sha_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view = client.refresh().unwrap();
    let cur = current_of(&client, &view);
    let key = cur.pkg_meta_keys().next().unwrap().clone();

    // Override the target's URL with bytes that don't hash to the
    // value the metadata pins. Must have the SAME length as the real
    // manifest so the length-equality check passes and we hit the
    // sha-mismatch on EOF.
    let target = cur.target(&key).unwrap();
    let tampered = vec![0u8; target.length as usize];
    let url_path = format!("/{}", key);
    server.override_route(&url_path, tampered);

    let err = client.fetch_mapped_bytes(&cur, CUR, &key).unwrap_err();
    assert!(matches!(err, pkg_fetch_blob::Error::Sha256Mismatch { .. }), "{err:?}");
}

#[test]
fn invalid_root_bytes_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let err = match TufClient::with_root_bytes(&server.base_url, b"not-a-root") {
        Ok(_) => panic!("expected InvalidRoot"),
        Err(e) => e,
    };
    assert!(matches!(err, Error::InvalidRoot(_)), "{err}");
}

#[test]
fn refresh_surfaces_missing_metadata_as_http_error() {
    // Empty tempdir -> server returns 404 for /metadata/*.
    let tmp = tempfile::tempdir().unwrap();
    // Mint a signer + a 1.root.json so the client can be
    // constructed, but DO NOT publish anything (no targets /
    // snapshot / timestamp).
    let signer = fresh_signer();
    // We still need a root.json on disk so we have valid root
    // bytes to pass in. Easiest: run a one-shot publish_layer
    // into a SEPARATE dir, then copy 1.root.json over.
    let scratch = tempfile::tempdir().unwrap();
    publish_one(scratch.path(), &signer, "x", b"x");
    let root_bytes = std::fs::read(scratch.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let err = match client.refresh() {
        Ok(_) => panic!("expected error fetching metadata from empty dir"),
        Err(e) => e,
    };
    // 404 maps to NotFound with empty sha (metadata isn't sha-
    // addressable). Either NotFound or TufChain is acceptable
    // surface depending on which fetch fails first.
    let msg = format!("{err}");
    assert!(
        matches!(err, Error::NotFound { .. }) || matches!(err, Error::Http { .. }),
        "{msg}"
    );
}

#[test]
fn open_target_streams_bytes_with_per_byte_hashing() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    let manifest_bytes = publish_one(tmp.path(), &signer, "libfoo", b"streamable");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view = client.refresh().unwrap();
    let cur = current_of(&client, &view);
    let key = cur.pkg_meta_keys().next().unwrap().clone();

    let mut reader = client.open_mapped_target(&cur, CUR, &key).unwrap();
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).expect("read");
    assert_eq!(buf, manifest_bytes);
}

#[test]
fn target_missing_from_view_surfaces_clearly() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view = client.refresh().unwrap();

    let err = match client.fetch_target_bytes(&view, "pkgs/ghost/bin/1.0.0/1/x86_64/pkg-meta") {
        Ok(_) => panic!("expected TargetMissing"),
        Err(e) => e,
    };
    assert!(matches!(err, Error::TargetMissing { .. }), "{err}");
}

#[test]
fn an_optional_target_is_absent_only_when_the_view_does_not_list_it() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_retries(0)
        .with_retry_backoff(std::time::Duration::ZERO);
    let view = client.refresh().unwrap();

    let ghost = client.fetch_optional_target(&view, "pkgs/ghost/bin/1.0.0/1/x86_64/pkg-meta");
    assert!(matches!(ghost, Ok(None)), "{ghost:?}");
    server.take_hits();
    let listed = client.fetch_optional_target(&view, pkg_fetch_blob::CURRENT_TARGET_KEY).unwrap();
    assert_eq!(listed, Some(client.fetch_target_bytes(&view, pkg_fetch_blob::CURRENT_TARGET_KEY).unwrap()));

    for url in server.take_hits() {
        server.fail_with(&url, 503, false);
    }
    let failed = client.fetch_optional_target(&view, pkg_fetch_blob::CURRENT_TARGET_KEY);
    assert!(failed.is_err(), "a 503 on a listed target is not absence: {failed:?}");
}

#[test]
fn open_target_accepts_a_body_exactly_at_the_size_cap() {
    // cap == target.length must be allowed: the check is `cap >
    // target_max_bytes`, so an off-by-one to `>=`/`==` would reject a
    // body sized exactly at the limit.
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    let manifest_bytes = publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view = client.refresh().unwrap();
    let cur = current_of(&client, &view);
    let key = cur.pkg_meta_keys().next().unwrap().clone();
    let len = cur.target(&key).unwrap().length;

    let capped =
        TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap().with_target_max_bytes(len);
    let view = capped.refresh().unwrap();
    let cur = current_of(&capped, &view);
    let mut reader = capped
        .open_mapped_target(&cur, CUR, &key)
        .expect("a body exactly at the cap must be accepted");
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).expect("read");
    assert_eq!(buf, manifest_bytes);
}

#[test]
fn refresh_accepts_metadata_exactly_at_the_size_cap() {
    // Set metadata_max_bytes to the largest of the three metadata
    // files: that file's running total reaches the cap exactly at EOF,
    // and the check `total > metadata_max_bytes` must still pass.
    // `>=`/`==` mutants would trip BodyTooLarge and fail the refresh.
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let largest = ["timestamp.json", "snapshot.json", "targets.json"]
        .iter()
        .map(|n| std::fs::metadata(tmp.path().join("metadata").join(n)).unwrap().len())
        .max()
        .unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_metadata_max_bytes(largest);
    let view = client.refresh().expect("metadata exactly at the cap must verify");
    assert_eq!(current_of(&client, &view).pkg_meta_keys().count(), 1);
}

#[test]
fn two_publishes_visible_to_a_fresh_client() {
    // Targets get added across publishes; the next command sees both. A client
    // is one snapshot, so it takes a new one -- which is what a new command
    // builds anyway.
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view1 = client.refresh().unwrap();
    assert_eq!(current_of(&client, &view1).pkg_meta_keys().count(), 1);

    // Second publish into the same repo.
    publish_one(tmp.path(), &signer, "libbar", b"bar-payload");
    assert_eq!(
        current_of(&client, &client.refresh().unwrap()).pkg_meta_keys().count(),
        1,
        "the client that already refreshed keeps its snapshot"
    );

    let next = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view2 = next.refresh().unwrap();
    let cur2 = current_of(&client, &view2);
    let keys: Vec<&String> = cur2.pkg_meta_keys().collect();
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().any(|k| k.contains("libfoo")));
    assert!(keys.iter().any(|k| k.contains("libbar")));
}

#[test]
fn archived_non_current_target_is_fetchable_via_archive_json() {
    // Publish libfoo + libbar into the archive; pin ONLY libbar as current.
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    let root = tmp.path();
    let (foo_item, foo_manifest) = build_item("libfoo", b"foo-payload");
    let (bar_item, _) = build_item("libbar", b"bar-payload");
    let repo = Repo::open(root).unwrap();
    repo.publish_layer(&[foo_item, bar_item], None, Some(&signer)).unwrap();
    let mut current = std::collections::BTreeMap::new();
    current.insert(
        "libbar".to_string(),
        repo_server::Nvr { version: "1.0.0".into(), release: 1 },
    );
    repo.publish_layer(&[], Some(&repo_server::PinSet { current, ..Default::default() }), Some(&signer))
        .unwrap();

    let root_bytes = std::fs::read(root.join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(root.to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view = client.refresh().unwrap();

    let foo_key = "pkgs/libfoo/bin/1.0.0/1/x86_64/pkg-meta";
    // libfoo is not current -> absent from targets.json.
    assert!(view.target(foo_key).is_none(), "superseded pkg must not be current");
    assert!(matches!(
        client.open_target(&view, foo_key),
        Err(pkg_fetch_blob::Error::TargetMissing { .. })
    ));

    // ...but resolvable + verifiable via the hash-pinned archive.
    let archive = client.fetch_archive(&view).unwrap();
    assert!(archive.target(foo_key).is_some());
    let bytes = client.fetch_archived_bytes(&archive, foo_key).unwrap();
    assert_eq!(bytes, foo_manifest, "archived body verifies to the published manifest");

    // A key absent from the archive surfaces distinctly.
    assert!(matches!(
        client.fetch_archived_bytes(&archive, "pkgs/nope/bin/9/9/x86_64/pkg-meta"),
        Err(pkg_fetch_blob::Error::MappedTargetMissing { .. })
    ));
}

#[test]
fn current_json_carries_the_current_set_and_is_absent_on_an_older_repo() {
    // Two published, only libbar pinned: current.json must describe exactly
    // what targets.json calls current, not the whole history.
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    let root = tmp.path();
    let (foo_item, _) = build_item("libfoo", b"foo-payload");
    let (bar_item, bar_manifest) = build_item("libbar", b"bar-payload");
    let repo = Repo::open(root).unwrap();
    repo.publish_layer(&[foo_item, bar_item], None, Some(&signer)).unwrap();
    let mut current = std::collections::BTreeMap::new();
    current.insert(
        "libbar".to_string(),
        repo_server::Nvr { version: "1.0.0".into(), release: 1 },
    );
    repo.publish_layer(&[], Some(&repo_server::PinSet { current, ..Default::default() }), Some(&signer))
        .unwrap();

    let root_bytes = std::fs::read(root.join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(root.to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view = client.refresh().unwrap();

    let bar_key = "pkgs/libbar/bin/1.0.0/1/x86_64/pkg-meta";
    let foo_key = "pkgs/libfoo/bin/1.0.0/1/x86_64/pkg-meta";
    let cur = client.fetch_current(&view).unwrap().expect("this repo pins current.json");
    assert!(cur.target(bar_key).is_some(), "the pinned build is current");
    assert!(cur.target(foo_key).is_none(), "the superseded build is history, not current");

    // A body resolved through current.json verifies against that map's entry.
    let bytes = client
        .fetch_mapped_bytes(&cur, pkg_fetch_blob::CURRENT_TARGET_KEY, bar_key)
        .unwrap();
    assert_eq!(bytes, bar_manifest);

    // targets.json names no pkg-meta at all any more -- current.json is the
    // only statement of the current set, which is what shrinks it.
    assert!(view.target(bar_key).is_none());
    assert_eq!(view.pkg_meta_keys().count(), 0);

    // A repo whose producer predates the split pins no current.json. That is
    // the ordinary answer, not an error: the caller falls back to targets.json.
    let mut older = view.clone();
    older
        .verified
        .targets
        .targets
        .remove(pkg_fetch_blob::CURRENT_TARGET_KEY);
    assert!(client.fetch_current(&older).unwrap().is_none());
}

// ---------------------------------------------------------------------------
// Metadata cache. The claim under test is not "the bytes are right" but "the
// second call does not go back to the network", so every test here counts the
// URLs the server actually served.
// ---------------------------------------------------------------------------

const PINS_KEY: &str = "metadata/provisional_pins.json";

#[test]
fn cached_fetch_reuses_bytes_after_one_small_get() {
    // Two clients, because the per-command cost is what this is measuring:
    // each command builds its own, and pays one timestamp GET to learn the
    // repo has not moved.
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());

    let client = warm_capable(&server.base_url, &root_bytes, cache_dir.path());
    let first = client.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();
    assert_eq!(first.source, pkg_fetch_blob::TargetSource::Network);
    let cold = server.take_hits();
    assert!(
        cold.len() >= 4,
        "cold fetch walks the chain plus the target, got {cold:?}"
    );

    // A second read on the SAME client costs nothing at all: it already holds
    // the snapshot, so there is no question left to ask.
    let again = client.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();
    assert_eq!(again.bytes, first.bytes);
    assert!(server.take_hits().is_empty(), "one snapshot per client");

    // The next command builds its own client. Nothing has moved, so it costs
    // two small GETs and returns byte-identical content: the rotation probe,
    // which 404s because the chain ends at 1.root.json, and timestamp.json.
    // The probe is the one fetch that must never be served from cache -- a
    // rotation is how a repo revokes a key, and a client that skipped it would
    // go on trusting the retired one for as long as the cache held.
    let next = warm_capable(&server.base_url, &root_bytes, cache_dir.path());
    let second = next.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();
    assert_eq!(second.source, pkg_fetch_blob::TargetSource::Cache);
    assert_eq!(second.bytes, first.bytes);
    assert_eq!(
        server.take_hits_sorted(),
        vec![
            "/metadata/2.root.json".to_string(),
            "/metadata/timestamp.json".to_string()
        ]
    );
}

#[test]
fn cached_fetch_goes_back_to_the_network_once_the_repo_rolls() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());

    let client = warm_capable(&server.base_url, &root_bytes, cache_dir.path());
    let first = client.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();

    // A second package moves the pin set, which re-rolls snapshot + timestamp.
    publish_one(tmp.path(), &signer, "libbar", b"bar-payload");
    server.take_hits();

    // The roll is picked up by the next client, not by the one already holding
    // a snapshot -- a command sees one consistent view of the repo.
    assert_eq!(
        client.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap().bytes,
        first.bytes,
        "the in-flight client keeps its snapshot"
    );
    server.take_hits();

    let client = warm_capable(&server.base_url, &root_bytes, cache_dir.path());
    let after = client.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();
    assert_eq!(after.source, pkg_fetch_blob::TargetSource::Network);
    assert_ne!(after.bytes, first.bytes, "the pin set gained libbar");
    assert!(after.timestamp_version > first.timestamp_version);

    // And the refreshed bytes are what the next run reuses.
    server.take_hits();
    let client = warm_capable(&server.base_url, &root_bytes, cache_dir.path());
    let third = client.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();
    assert_eq!(third.source, pkg_fetch_blob::TargetSource::Cache);
    assert_eq!(third.bytes, after.bytes);
    assert_eq!(
        server.take_hits_sorted(),
        vec![
            "/metadata/2.root.json".to_string(),
            "/metadata/timestamp.json".to_string()
        ]
    );
}

// A repo that publishes no such target is not an error -- an older repo simply
// has no pin file -- but a previously-cached entry must not be served forever.
#[test]
fn cached_fetch_returns_none_and_forgets_when_the_target_is_gone() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();

    assert!(client.fetch_target_cached(&cache, "metadata/nope.json").unwrap().is_none());
    assert!(cache.load(&server.base_url, "metadata/nope.json").is_none());
}

// The cache is what makes rollback detectable at all: without a remembered
// version there is nothing to compare a replayed timestamp against.
//
// The threat is a repo (or anything in front of it) serving old-but-validly
// signed metadata to a client that has already seen newer -- which in practice
// means ACROSS commands, since each command builds its own client. That is
// what this asserts. The within-one-client case is
// `a_replay_mid_client_is_ignored_rather_than_acted_on`: it cannot succeed
// there either, but it is a no-op rather than an error, because a client that
// has pinned a snapshot never asks the question a second time.
#[test]
fn a_fresh_client_refuses_a_timestamp_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let stale_timestamp = std::fs::read(tmp.path().join("metadata/timestamp.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();

    // Roll forward, cache the newer state, then have the server replay the
    // older signed timestamp. It verifies fine -- it is genuinely signed --
    // and is caught only because the cache remembers a higher version.
    publish_one(tmp.path(), &signer, "libbar", b"bar-payload");
    client.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();
    server.override_route("/metadata/timestamp.json", stale_timestamp);

    let next = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let err = next.fetch_target_cached(&cache, PINS_KEY).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("rollback"), "expected a rollback refusal, got: {msg}");
}

/// A replay that arrives while a client is already holding a snapshot gains
/// the attacker nothing: the client does not re-read the timestamp, so it goes
/// on serving the NEWER metadata it pinned. No error, because there is nothing
/// to refuse -- the rolled-back bytes were never consulted. What must never
/// happen is the client quietly falling back to the older pin set.
#[test]
fn a_replay_mid_client_is_ignored_rather_than_acted_on() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let stale_timestamp = std::fs::read(tmp.path().join("metadata/timestamp.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());

    publish_one(tmp.path(), &signer, "libbar", b"bar-payload");
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let good = client.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();
    assert!(
        String::from_utf8_lossy(&good.bytes).contains("libbar"),
        "precondition: the client pinned the rolled-forward view"
    );

    server.override_route("/metadata/timestamp.json", stale_timestamp);
    let after = client.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();
    assert_eq!(after.bytes, good.bytes, "must not adopt the replayed view");
    assert_eq!(after.timestamp_version, good.timestamp_version);
}

// A cache entry whose payload no longer hashes to what it claims is a miss,
// not a corruption that propagates.
#[test]
fn corrupt_cache_entry_falls_back_to_the_network() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();

    let first = client.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();
    for entry in std::fs::read_dir(cache_dir.path()).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("bin") {
            std::fs::write(&p, b"garbage").unwrap();
        }
    }

    let again = client.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();
    assert_eq!(again.source, pkg_fetch_blob::TargetSource::Network);
    assert_eq!(again.bytes, first.bytes);
}

// The metadata cache and the trusted-version state are scoped differently on
// purpose -- the cache follows $HOME, the state follows the machine -- so they
// routinely disagree. An operator warms their own cache at v1; root refreshes
// and records v2; an attacker then replays v1. The cache hits, so its own
// rollback check compares v1 against v1 and sees nothing wrong. Only the state
// the client was handed knows the repo has moved past that.
#[test]
fn cached_fetch_refuses_a_replay_the_warm_cache_cannot_see() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let captured = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(captured.path().join("metadata")).unwrap();
    for f in ["timestamp.json", "snapshot.json", "targets.json"] {
        std::fs::copy(
            tmp.path().join("metadata").join(f),
            captured.path().join("metadata").join(f),
        )
        .unwrap();
    }

    let server = StaticServer::new(tmp.path().to_path_buf());
    let user_cache_dir = tempfile::tempdir().unwrap();
    let user_cache = pkg_fetch_blob::MetadataCache::new(user_cache_dir.path());
    TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .fetch_target_cached(&user_cache, PINS_KEY)
        .unwrap()
        .unwrap();

    publish_one(tmp.path(), &signer, "libbar", b"bar-payload");
    let root_run = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    root_run.refresh().expect("the rolled repo refreshes");
    let seen = root_run.observed_versions();
    assert!(seen.timestamp > 1, "the repo should have rolled past 1");

    // The replay: the same URL, serving the metadata captured before the roll.
    for f in ["timestamp.json", "snapshot.json", "targets.json"] {
        std::fs::copy(
            captured.path().join("metadata").join(f),
            tmp.path().join("metadata").join(f),
        )
        .unwrap();
    }

    let unaware = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    assert_eq!(
        unaware
            .fetch_target_cached(&user_cache, PINS_KEY)
            .unwrap()
            .unwrap()
            .source,
        pkg_fetch_blob::TargetSource::Cache,
        "the warm cache serves the replay without complaint"
    );

    let victim = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_trusted_versions(seen);
    let err = victim
        .fetch_target_cached(&user_cache, PINS_KEY)
        .expect_err("a replay must be refused on the cheap path too");
    assert!(format!("{err}").contains("went backwards"), "{err}");
}

// Expiry has to bind the cached path or it binds almost nothing: a repo whose
// producer stopped signing keeps every client that already has warm metadata
// on its last good set forever, and warm is the normal state.
#[test]
fn cached_fetch_refuses_an_expired_timestamp() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());
    TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .fetch_target_cached(&cache, PINS_KEY)
        .unwrap()
        .unwrap();

    // Only `expires` moves, so the snapshot hash is unchanged and the cache
    // still hits -- which is precisely the case that used to go unchecked.
    respin_expiry(tmp.path(), "timestamp", &signer, "2020-01-01T00:00:00Z");

    let err = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .fetch_target_cached(&cache, PINS_KEY)
        .expect_err("expired metadata must be refused on the cheap path too");
    assert!(format!("{err}").contains("expired"), "{err}");
}

// A rotation is how a repo revokes a key. Following it only on a cache miss
// would leave the retired key good for as long as a client's cache stayed
// warm, which is the opposite of what revoking it was for.
#[test]
fn cached_fetch_follows_a_rotation_that_retires_the_role_key() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());
    TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .fetch_target_cached(&cache, PINS_KEY)
        .unwrap()
        .unwrap();

    // Same root key, new role keys: the published timestamp is still signed by
    // the key 2.root.json just retired.
    let successor = fresh_signer();
    write_rotated_root(tmp.path(), 2, &signer, &signer, &successor);

    let err = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .fetch_target_cached(&cache, PINS_KEY)
        .expect_err("a retired key must not still verify the timestamp");
    assert!(
        format!("{err}").contains("threshold not met for role timestamp"),
        "{err}"
    );
}

// A machine whose metadata cache stays warm never downloads snapshot or
// targets, but the cached path verifies them from the role cache, and what it
// verified has to be reported or the persisted floor never moves.
#[test]
fn the_cached_path_reports_every_role_it_verified() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());
    let cold = warm_capable(&server.base_url, &root_bytes, cache_dir.path());
    cold.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();

    let warm = warm_capable(&server.base_url, &root_bytes, cache_dir.path());
    let hit = warm.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();
    assert_eq!(hit.source, pkg_fetch_blob::TargetSource::Cache);
    assert_eq!(warm.observed_versions(), cold.observed_versions());
    assert_eq!(warm.observed_versions().timestamp, hit.timestamp_version);
}

// A timestamp-only check builds no view. It still verified a timestamp, and
// the roles it never looked at are left at zero for the caller to keep.
#[test]
fn a_timestamp_only_client_reports_just_the_timestamp() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let (_, ts) = client.fetch_timestamp().unwrap();
    let seen = client.observed_versions();
    assert_eq!((seen.root, seen.timestamp), (1, ts.version));
    assert_eq!((seen.snapshot, seen.targets), (0, 0));
}

// Nothing verified is not a floor of zero -- it is no floor at all, and a
// caller must be able to tell the difference before it overwrites one.
#[test]
fn a_client_that_did_nothing_reports_no_versions() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());

    let idle = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    assert_eq!(
        idle.observed_versions(),
        pkg_fetch_blob::TrustedVersions::default()
    );
}

// --- consistent snapshots (docs/design/repo.md) ---

/// Turn a repo back into one that predates consistent snapshots: only the
/// legacy fixed names remain under metadata/.
fn strip_write_once_names(root: &Path) {
    for e in std::fs::read_dir(root.join("metadata")).unwrap() {
        let name = e.unwrap().file_name().into_string().unwrap();
        let versioned = name.ends_with(".snapshot.json") || name.ends_with(".targets.json");
        let hashed = name.len() > 65 && name.as_bytes()[64] == b'.';
        if (versioned && name != "snapshot.json" && name != "targets.json") || hashed {
            std::fs::remove_file(root.join("metadata").join(name)).unwrap();
        }
    }
}

#[test]
fn refresh_and_metadata_targets_read_the_write_once_names() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view = client.refresh().unwrap();
    client.fetch_archive(&view).unwrap();

    let hits = server.take_hits();
    let v = view.verified.snapshot.version;
    let t = view.verified.targets.version;
    let archive_sha = &view.target("metadata/archive.json").unwrap().hashes["sha256"];
    for want in [
        format!("/metadata/{v}.snapshot.json"),
        format!("/metadata/{t}.targets.json"),
        format!("/metadata/{archive_sha}.archive.json"),
    ] {
        assert!(hits.contains(&want), "{want} not in {hits:?}");
    }
    for legacy in ["/metadata/snapshot.json", "/metadata/targets.json", "/metadata/archive.json"] {
        assert!(!hits.iter().any(|h| h == legacy), "{legacy} fetched: {hits:?}");
    }
}

// The race consistent snapshots exist to close: a command pinned a timestamp,
// the repo rolled, and the command goes on to read the roles and the archive.
#[test]
fn a_pinned_timestamp_keeps_its_chain_across_a_roll() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let (_, pinned) = client.fetch_timestamp().unwrap();
    publish_one(tmp.path(), &signer, "libbar", b"bar-payload");

    let view = client.refresh().expect("the pinned chain is still served");
    assert_eq!(
        view.verified.snapshot.version,
        pinned.meta["snapshot.json"].version
    );
    assert!(view.target("pkgs/libbar/bin/1.0.0/1/x86_64/pkg-meta").is_none());
    client.fetch_archive(&view).expect("the pinned archive is still served");
}

// The root decides, not what the server happens to carry: with consistent
// snapshots off, a metadata target is read from its legacy name even though
// the hash-named copy is there.
#[test]
fn a_root_without_consistent_snapshots_reads_only_the_legacy_names() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let mut body = pkg_tuf::Root::new(2, "2099-01-01T00:00:00Z".to_string());
    pkg_tuf::enroll_key(&mut body, pkg_tuf::RoleName::Root, &signer.key()).unwrap();
    for role in [
        pkg_tuf::RoleName::Targets,
        pkg_tuf::RoleName::Snapshot,
        pkg_tuf::RoleName::Timestamp,
    ] {
        pkg_tuf::enroll(&mut body, role, &signer).unwrap();
    }
    body.consistent_snapshot = false;
    let env = signer.sign_role(body).unwrap();
    std::fs::write(
        tmp.path().join("metadata/2.root.json"),
        serde_json::to_vec(&env).unwrap(),
    )
    .unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view = client.refresh().unwrap();
    assert!(!client.trusted_root().consistent_snapshot);
    client.fetch_archive(&view).unwrap();
    let hits = server.take_hits();
    let archive_sha = &view.target("metadata/archive.json").unwrap().hashes["sha256"];
    assert!(hits.iter().any(|h| h == "/metadata/archive.json"), "{hits:?}");
    let hashed = format!("/metadata/{archive_sha}.archive.json");
    assert!(!hits.contains(&hashed), "{hashed} fetched: {hits:?}");
}

// Two reads on one client: one arriving mid-walk waits for it rather than
// pinning an instant of its own, so both describe the same snapshot.
#[test]
fn a_read_arriving_mid_walk_sees_the_walks_instant() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let ts_bytes = std::fs::read(tmp.path().join("metadata/timestamp.json")).unwrap();
    let ts = pkg_tuf::Signed::<pkg_tuf::Timestamp>::parse(&ts_bytes).unwrap().signed;

    let server = StaticServer::new(tmp.path().to_path_buf());
    let snapshot = ts.meta["snapshot.json"].version;
    let (arrived, release) = server.hold(&format!("/metadata/{snapshot}.snapshot.json"));
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let (view, second) = thread::scope(|s| {
        let first = s.spawn(|| client.refresh());
        arrived.recv().unwrap();
        // The walk is parked on the snapshot; meanwhile the repo rolls.
        publish_one(tmp.path(), &signer, "libbar", b"bar-payload");
        let second = s.spawn(|| client.fetch_timestamp());
        thread::sleep(std::time::Duration::from_millis(50));
        release.send(()).unwrap();
        (first.join().unwrap().expect("refresh"), second.join().unwrap().unwrap().1)
    });
    assert_eq!(second.version, ts.version, "the second read pinned its own instant");
    assert_eq!(view.verified.timestamp.version, ts.version);
    let hits = server.take_hits();
    let asked = hits.iter().filter(|h| *h == "/metadata/timestamp.json").count();
    assert_eq!(asked, 1, "{hits:?}");
}

#[test]
fn a_repo_without_write_once_names_falls_back_to_the_legacy_ones() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    strip_write_once_names(tmp.path());
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view = client.refresh().unwrap();
    client.fetch_archive(&view).unwrap();
    let hits = server.take_hits();
    for legacy in ["/metadata/snapshot.json", "/metadata/targets.json", "/metadata/archive.json"] {
        assert!(hits.iter().any(|h| h == legacy), "{legacy} not in {hits:?}");
    }
}

// Against legacy names a roll can land between the timestamp and the snapshot
// it pins. One retry from a new timestamp absorbs it -- and must, with the role
// cache on, not have remembered the stale snapshot under the new timestamp.
#[test]
fn a_roll_between_timestamp_and_snapshot_is_retried_once() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let stale = std::fs::read(tmp.path().join("metadata/snapshot.json")).unwrap();
    publish_one(tmp.path(), &signer, "libbar", b"bar-payload");
    strip_write_once_names(tmp.path());
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    server.override_once("/metadata/snapshot.json", stale);
    let cache_dir = tempfile::tempdir().unwrap();
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_metadata_cache(pkg_fetch_blob::MetadataCache::new(cache_dir.path()));
    let view = client.refresh().expect("the retry reads a consistent chain");
    assert!(
        current_of(&client, &view)
            .target("pkgs/libbar/bin/1.0.0/1/x86_64/pkg-meta")
            .is_some()
    );
    let timestamps = server
        .take_hits()
        .iter()
        .filter(|h| *h == "/metadata/timestamp.json")
        .count();
    assert_eq!(timestamps, 2);
}

#[test]
fn a_chain_that_stays_broken_fails_after_one_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let stale = std::fs::read(tmp.path().join("metadata/snapshot.json")).unwrap();
    publish_one(tmp.path(), &signer, "libbar", b"bar-payload");
    strip_write_once_names(tmp.path());
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    server.override_route("/metadata/snapshot.json", stale);
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let err = client.refresh().expect_err("a stale snapshot never verifies");
    assert!(matches!(err, Error::TufChain(_)), "{err}");
    let timestamps = server
        .take_hits()
        .iter()
        .filter(|h| *h == "/metadata/timestamp.json")
        .count();
    assert_eq!(timestamps, 2);
}

/// What an attacker holding the clerk key serves: the live timestamp, re-signed
/// at a huge version. It still pins the real snapshot, so it verifies.
fn fast_forwarded_timestamp(repo: &Path, clerk: &pkg_tuf::Signer) -> Vec<u8> {
    let bytes = std::fs::read(repo.join("metadata/timestamp.json")).unwrap();
    let mut ts = pkg_tuf::Signed::<pkg_tuf::Timestamp>::parse(&bytes).unwrap().signed;
    ts.version = 1_000_000;
    clerk.sign_role(ts).unwrap().to_json_bytes().unwrap()
}

// TUF 5.3.11. A stolen clerk key fast-forwards the timestamp; the client
// records that floor. The operator rotates the clerk out and republishes at
// honest versions. Without a floor reset every refresh is a "rollback".
#[test]
fn a_clerk_rotation_resets_the_floors_a_stolen_key_raised() {
    let tmp = tempfile::tempdir().unwrap();
    let clerk = fresh_signer();
    publish_one(tmp.path(), &clerk, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    server.override_once("/metadata/timestamp.json", fast_forwarded_timestamp(tmp.path(), &clerk));
    let victim = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    victim.fetch_timestamp().unwrap();
    let raised = victim.observed_versions();
    assert_eq!(raised.timestamp, 1_000_000);

    let new_clerk = fresh_signer();
    write_rotated_root(tmp.path(), 2, &clerk, &clerk, &new_clerk);
    publish_one(tmp.path(), &new_clerk, "libbar", b"bar-payload");

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_trusted_versions(raised);
    client.refresh().expect("the rotation must let honest versions through");
    let floor = client.effective_floor().unwrap();
    assert_eq!((floor.root, floor.timestamp, floor.snapshot), (1, 0, 0));
    assert!(client.observed_versions().timestamp < 1_000_000);
}

// Rotating only the root key leaves the clerk's floors standing: a replay of
// an older set is still a rollback.
#[test]
fn a_rotation_that_keeps_the_clerk_keeps_its_floors() {
    let tmp = tempfile::tempdir().unwrap();
    let clerk = fresh_signer();
    publish_one(tmp.path(), &clerk, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let next_root = fresh_signer();
    write_rotated_root(tmp.path(), 2, &clerk, &next_root, &clerk);

    let server = StaticServer::new(tmp.path().to_path_buf());
    let floor = pkg_fetch_blob::TrustedVersions {
        root: 1,
        timestamp: 1_000_000,
        snapshot: 0,
        targets: 0,
    };
    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_trusted_versions(floor);
    let err = client.refresh().expect_err("the clerk did not change");
    assert!(format!("{err}").contains("went backwards"), "{err}");
    assert_eq!(client.effective_floor(), Some(floor));
}

// The metadata cache remembers the fast-forwarded timestamp too, and has to
// forget it for the same reason.
#[test]
fn a_clerk_rotation_also_clears_the_cached_timestamp_floor() {
    let tmp = tempfile::tempdir().unwrap();
    let clerk = fresh_signer();
    publish_one(tmp.path(), &clerk, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());

    server.override_once("/metadata/timestamp.json", fast_forwarded_timestamp(tmp.path(), &clerk));
    let victim = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    victim.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();
    let raised = victim.observed_versions();

    let new_clerk = fresh_signer();
    write_rotated_root(tmp.path(), 2, &clerk, &clerk, &new_clerk);
    publish_one(tmp.path(), &new_clerk, "libbar", b"bar-payload");

    let got = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_trusted_versions(raised)
        .fetch_target_cached(&cache, PINS_KEY)
        .expect("the cache's old timestamp floor must not wedge the client");
    assert!(got.unwrap().timestamp_version < 1_000_000);
}

// A rotation that revoked the clerk key only protects a client that follows
// it. An attacker who 404s 2.root.json leaves the client on v1, where the
// stolen key still signs; the timestamp it forges pins the snapshot the warm
// cache was stored under, so without the root floor the cache answers.
#[test]
fn a_withheld_rotation_hop_is_refused_on_the_cached_path() {
    let tmp = tempfile::tempdir().unwrap();
    let clerk = fresh_signer();
    publish_one(tmp.path(), &clerk, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let before_rotation = std::fs::read(tmp.path().join("metadata/timestamp.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());
    TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .fetch_target_cached(&cache, PINS_KEY)
        .unwrap()
        .unwrap();

    let new_clerk = fresh_signer();
    write_rotated_root(tmp.path(), 2, &clerk, &clerk, &new_clerk);
    publish_one(tmp.path(), &new_clerk, "libbar", b"bar-payload");
    let honest = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    honest.refresh().unwrap();
    let seen = honest.observed_versions();
    assert_eq!(seen.root, 2);

    std::fs::remove_file(tmp.path().join("metadata/2.root.json")).unwrap();
    let mut ts = pkg_tuf::Signed::<pkg_tuf::Timestamp>::parse(&before_rotation)
        .unwrap()
        .signed;
    ts.version = seen.timestamp + 1;
    server.override_route(
        "/metadata/timestamp.json",
        clerk.sign_role(ts).unwrap().to_json_bytes().unwrap(),
    );

    let unaware = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    assert_eq!(
        unaware
            .fetch_target_cached(&cache, PINS_KEY)
            .unwrap()
            .unwrap()
            .source,
        pkg_fetch_blob::TargetSource::Cache,
        "without a floor the forged timestamp is indistinguishable"
    );

    let victim = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_trusted_versions(seen);
    let err = victim
        .fetch_target_cached(&cache, PINS_KEY)
        .expect_err("the root floor must bind the cached path");
    assert!(format!("{err}").contains("root.json went backwards"), "{err}");
    let err = victim
        .fetch_target_cached(&cache, PINS_KEY)
        .expect_err("a failed root check must not be memoized as passed");
    assert!(format!("{err}").contains("root.json went backwards"), "{err}");
}

// Root expiry bounds a repo nobody re-signs any more. It has to hold on the
// cached path, whether the expired root was walked to or pinned directly.
#[test]
fn an_expired_root_is_refused_on_the_cached_path() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());
    TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .fetch_target_cached(&cache, PINS_KEY)
        .unwrap()
        .unwrap();

    write_root(tmp.path(), 2, "2020-01-01T00:00:00Z", &signer, &signer, &signer);
    let err = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .fetch_target_cached(&cache, PINS_KEY)
        .expect_err("a walked-to expired root must be refused");
    assert!(format!("{err}").contains("expired"), "{err}");

    let expired_root = std::fs::read(tmp.path().join("metadata/2.root.json")).unwrap();
    let err = TufClient::with_root_bytes(&server.base_url, &expired_root)
        .unwrap()
        .fetch_target_cached(&cache, PINS_KEY)
        .expect_err("a pinned expired root must be refused");
    assert!(format!("{err}").contains("expired"), "{err}");
}

// The entry's hash sits beside its bytes in an unsigned directory. A local
// user who rewrites both so they agree must not have them served: only a hash
// the signed targets.json carries vouches for cached bytes.
#[test]
fn a_self_consistent_forged_entry_is_not_served() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());
    let genuine = warm_capable(&server.base_url, &root_bytes, cache_dir.path())
        .fetch_target_cached(&cache, PINS_KEY)
        .unwrap()
        .unwrap();

    let forged = br#"{"pins":{},"schema":1}"#.to_vec();
    let mut entry = cache.load(&server.base_url, PINS_KEY).unwrap();
    entry.target_sha256 = sha256_hex(&forged);
    entry.bytes = forged;
    cache.store(&entry).unwrap();

    let got = warm_capable(&server.base_url, &root_bytes, cache_dir.path())
        .fetch_target_cached(&cache, PINS_KEY)
        .unwrap()
        .unwrap();
    assert_eq!(got.source, pkg_fetch_blob::TargetSource::Network);
    assert_eq!(got.bytes, genuine.bytes);
    assert_eq!(cache.load(&server.base_url, PINS_KEY).unwrap().bytes, genuine.bytes);
}

// The bytes were fetched and verified; failing to remember them is a slower
// next run, not a reason to throw them away.
#[test]
fn an_unwritable_cache_still_returns_the_verified_target() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let blocker = tempfile::NamedTempFile::new().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(blocker.path().join("metadata"));

    let got = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .fetch_target_cached(&cache, PINS_KEY)
        .expect("a failed cache write must not fail the fetch")
        .unwrap();
    assert_eq!(got.source, pkg_fetch_blob::TargetSource::Network);
    assert!(String::from_utf8_lossy(&got.bytes).contains("libfoo"));
}

// pkg-cli builds every client with a role cache. A second command against a
// repo that has not rolled must verify from it without touching snapshot or
// targets on the wire, and see exactly what the first saw.
#[test]
fn the_role_cache_serves_an_unrolled_repo_and_follows_a_roll() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();

    let a = warm_capable(&server.base_url, &root_bytes, cache_dir.path())
        .refresh()
        .unwrap();
    server.take_hits();
    let b = warm_capable(&server.base_url, &root_bytes, cache_dir.path())
        .refresh()
        .unwrap();
    let hits = server.take_hits();
    assert!(
        !hits.iter().any(|h| h.contains("snapshot") || h.contains("targets")),
        "{hits:?}"
    );
    assert_eq!(b.verified.snapshot.version, a.verified.snapshot.version);
    assert_eq!(b.verified.targets, a.verified.targets);

    publish_one(tmp.path(), &signer, "libbar", b"bar-payload");
    let client = warm_capable(&server.base_url, &root_bytes, cache_dir.path());
    let c = client.refresh().unwrap();
    assert!(c.verified.snapshot.version > a.verified.snapshot.version);
    let hits = server.take_hits();
    let want = format!("/metadata/{}.snapshot.json", c.verified.snapshot.version);
    assert!(hits.contains(&want), "{want} not in {hits:?}");
    assert!(current_of(&client, &c)
        .target("pkgs/libbar/bin/1.0.0/1/x86_64/pkg-meta")
        .is_some());
}

// The role cache remembers the newest timestamp it stored under. An older,
// genuinely signed one is a replay even for a client handed no floor.
#[test]
fn the_role_cache_refuses_an_older_timestamp() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let old = std::fs::read(tmp.path().join("metadata/timestamp.json")).unwrap();
    publish_one(tmp.path(), &signer, "libbar", b"bar-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    warm_capable(&server.base_url, &root_bytes, cache_dir.path())
        .refresh()
        .unwrap();

    server.override_route("/metadata/timestamp.json", old);
    let err = warm_capable(&server.base_url, &root_bytes, cache_dir.path())
        .refresh()
        .expect_err("a replayed timestamp must not be served from the role cache");
    assert!(format!("{err}").contains("timestamp rollback"), "{err}");
}

// The role cache records a stolen key's fast-forwarded timestamp as well. A
// rotation that retires that key has to clear it there too, or refresh()
// wedges on every honest version.
#[test]
fn a_clerk_rotation_also_clears_the_role_cache_timestamp_floor() {
    let tmp = tempfile::tempdir().unwrap();
    let clerk = fresh_signer();
    publish_one(tmp.path(), &clerk, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();

    server.override_once("/metadata/timestamp.json", fast_forwarded_timestamp(tmp.path(), &clerk));
    let victim = warm_capable(&server.base_url, &root_bytes, cache_dir.path());
    victim.refresh().unwrap();
    let raised = victim.observed_versions();
    assert_eq!(raised.timestamp, 1_000_000);

    let new_clerk = fresh_signer();
    write_rotated_root(tmp.path(), 2, &clerk, &clerk, &new_clerk);
    publish_one(tmp.path(), &new_clerk, "libbar", b"bar-payload");

    let view = warm_capable(&server.base_url, &root_bytes, cache_dir.path())
        .with_trusted_versions(raised)
        .refresh()
        .expect("the role cache's old timestamp floor must not wedge the client");
    assert!(view.verified.timestamp.version < 1_000_000);
}

// fetch_metadata reads unauthenticated bytes before any signature check, so
// its cap is the only bound on what a hostile server can make it buffer.
#[test]
fn refresh_refuses_metadata_one_byte_over_the_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let largest = ["timestamp.json", "snapshot.json", "targets.json"]
        .iter()
        .map(|n| std::fs::metadata(tmp.path().join("metadata").join(n)).unwrap().len())
        .max()
        .unwrap();

    let server = StaticServer::new(tmp.path().to_path_buf());
    let err = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_metadata_max_bytes(largest - 1)
        .refresh()
        .unwrap_err();
    assert!(
        matches!(err, pkg_fetch_blob::Error::BodyTooLarge { limit, .. } if limit == largest - 1),
        "{err:?}"
    );
}

#[test]
fn a_target_declared_over_the_cap_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());

    let probe = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view = probe.refresh().unwrap();
    let cur = current_of(&probe, &view);
    let key = cur.pkg_meta_keys().next().unwrap().clone();
    let len = cur.target(&key).unwrap().length;

    let capped = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_target_max_bytes(len - 1);
    let view = capped.refresh().unwrap();
    let cur = current_of(&capped, &view);
    server.take_hits();
    let err = match capped.open_mapped_target(&cur, CUR, &key) {
        Ok(_) => panic!("a target declared over the cap must be refused"),
        Err(e) => e,
    };
    assert!(
        matches!(err, pkg_fetch_blob::Error::BodyTooLarge { limit, .. } if limit == len - 1),
        "{err:?}"
    );    assert!(server.take_hits().is_empty(), "refused before any request");
}

// A body longer than its signed length is cut off at the length, not read to
// the end and then hashed.
#[test]
fn a_target_body_longer_than_its_signed_length_is_cut_off() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    let manifest = publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    let view = client.refresh().unwrap();
    let cur = current_of(&client, &view);
    let key = cur.pkg_meta_keys().next().unwrap().clone();
    let mut padded = manifest;
    padded.extend_from_slice(b"trailing");
    server.override_route(&format!("/{key}"), padded);

    let err = client.fetch_mapped_bytes(&cur, CUR, &key).unwrap_err();
    assert!(matches!(err, pkg_fetch_blob::Error::BodyTooLarge { .. }), "{err:?}");
}

// A rotation hop that errors is not the end of the chain. Treating a 500 like
// a 404 would leave the client on the superseded root, whose retired keys
// still sign, whenever the server chose to fail.
#[test]
fn a_failing_rotation_hop_is_an_error_not_the_end_of_the_chain() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    write_rotated_root(tmp.path(), 2, &signer, &fresh_signer(), &signer);
    let server = StaticServer::new(tmp.path().to_path_buf());
    server.fail_with("/metadata/2.root.json", 500, false);

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_retries(0);
    let err = client.refresh().unwrap_err();
    assert!(
        matches!(&err, pkg_fetch_blob::Error::Http { message, .. } if message.contains("status 500")),
        "{err:?}"
    );
    assert_eq!(client.trusted_root().version, 1);
}

#[test]
fn a_transient_timestamp_failure_is_retried() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    server.fail_with("/metadata/timestamp.json", 503, true);

    TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_retry_backoff(std::time::Duration::ZERO)
        .refresh()
        .expect("one 503 is absorbed by the retry");
    let timestamps = server
        .take_hits()
        .iter()
        .filter(|h| *h == "/metadata/timestamp.json")
        .count();
    assert_eq!(timestamps, 2);
}

// Only a 404 means "this repo predates hash-named copies". Any other failure
// on the hash-named metadata target propagates rather than falling back.
#[test]
fn a_failing_hash_named_metadata_target_does_not_fall_back() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_retries(0);
    let view = client.refresh().unwrap();
    let sha = view.target("metadata/current.json").unwrap().hashes["sha256"].clone();
    let hashed = format!("/metadata/{sha}.current.json");
    server.fail_with(&hashed, 500, false);
    server.take_hits();

    let err = client.fetch_current(&view).unwrap_err();
    assert!(format!("{err}").contains("status 500"), "{err}");
    let hits = server.take_hits();
    assert!(hits.contains(&hashed), "{hits:?}");
    assert!(!hits.iter().any(|h| h == "/metadata/current.json"), "{hits:?}");
}

// TUF 5.3.11 across runs. A stolen clerk key fast-forwarded the timestamp
// and two targets were cached under it. The first run after the rotation
// reads only one of them and records a floor under the new root; the run
// after that reads the other. Its entry still carries the stolen key's count
// and must not wedge the client.
#[test]
fn a_clerk_rotation_frees_every_cached_entry_not_just_the_first_read() {
    let tmp = tempfile::tempdir().unwrap();
    let clerk = fresh_signer();
    publish_one(tmp.path(), &clerk, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());

    server.override_once("/metadata/timestamp.json", fast_forwarded_timestamp(tmp.path(), &clerk));
    let victim = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    victim.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();
    victim.fetch_target_cached(&cache, CUR).unwrap().unwrap();
    let raised = victim.observed_versions();

    let new_clerk = fresh_signer();
    write_rotated_root(tmp.path(), 2, &clerk, &clerk, &new_clerk);
    publish_one(tmp.path(), &new_clerk, "libbar", b"bar-payload");

    let first = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_trusted_versions(raised);
    first.fetch_target_cached(&cache, PINS_KEY).unwrap().unwrap();
    let recorded = first.observed_versions();
    assert_eq!(recorded.root, 2);

    let got = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_trusted_versions(recorded)
        .fetch_target_cached(&cache, CUR)
        .expect("an entry counted under the retired key must not wedge a later run")
        .unwrap();
    assert_eq!(got.source, pkg_fetch_blob::TargetSource::Network);
}

// A repo recreated at the same URL under a fresh root starts its versions
// over. Entries from the old one are misses, not rollbacks.
#[test]
fn a_repo_recreated_at_the_same_url_is_a_miss_not_a_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    let old = fresh_signer();
    for name in ["liba", "libb", "libc"] {
        publish_one(&repo, &old, name, b"payload");
    }
    let old_root = std::fs::read(repo.join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(repo.clone());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());
    let before = TufClient::with_root_bytes(&server.base_url, &old_root)
        .unwrap()
        .fetch_target_cached(&cache, PINS_KEY)
        .unwrap()
        .unwrap();

    std::fs::remove_dir_all(&repo).unwrap();
    std::fs::create_dir(&repo).unwrap();
    publish_one(&repo, &fresh_signer(), "libfoo", b"foo-payload");
    let new_root = std::fs::read(repo.join("metadata/1.root.json")).unwrap();

    let got = TufClient::with_root_bytes(&server.base_url, &new_root)
        .unwrap()
        .fetch_target_cached(&cache, PINS_KEY)
        .expect("the old repo's count must not refuse the new one")
        .unwrap();
    assert!(got.timestamp_version < before.timestamp_version);
    assert_eq!(got.source, pkg_fetch_blob::TargetSource::Network);
}

// Rotating only the root key leaves the timestamp signers in place, so an
// entry's count still stands: an older timestamp is a replay.
#[test]
fn a_root_only_rotation_keeps_the_cached_timestamp_floor() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let old = std::fs::read(tmp.path().join("metadata/timestamp.json")).unwrap();
    publish_one(tmp.path(), &signer, "libbar", b"bar-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());
    TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .fetch_target_cached(&cache, PINS_KEY)
        .unwrap()
        .unwrap();

    write_rotated_root(tmp.path(), 2, &signer, &fresh_signer(), &signer);
    server.override_route("/metadata/timestamp.json", old);
    let err = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .fetch_target_cached(&cache, PINS_KEY)
        .expect_err("the timestamp keys did not change");
    assert!(format!("{err}").contains("timestamp rollback"), "{err}");
}

/// A listener that answers its first `answer` connections with a bare 404 and
/// drops every later one unanswered -- a transport error to the client. The
/// count is every connection accepted, answered or not.
/// Accepts every connection and counts it, answering 404 to a request whose
/// path `answer` picks and hanging up on the rest.
fn dropping_listener(
    answer: impl Fn(&str) -> bool + Send + 'static,
) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            count.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]);
            let path = head.split(' ').nth(1).unwrap_or("");
            if answer(path) {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
    });
    (base_url, accepted)
}

fn any_root_bytes() -> Vec<u8> {
    let scratch = tempfile::tempdir().unwrap();
    publish_one(scratch.path(), &fresh_signer(), "x", b"x");
    std::fs::read(scratch.path().join("metadata/1.root.json")).unwrap()
}

#[test]
fn fail_fast_gives_up_on_first_contact_and_stays_down() {
    let (url, accepted) = dropping_listener(|_| false);
    let client = TufClient::with_root_bytes(&url, &any_root_bytes())
        .unwrap()
        .with_retries(2)
        .with_retry_backoff(std::time::Duration::ZERO)
        .with_fail_fast();
    let first = client.refresh().expect_err("nothing answers");
    // The rotation probe, and the timestamp asked for alongside it unless the
    // probe had already failed: one attempt each.
    let tried = accepted.load(std::sync::atomic::Ordering::SeqCst);
    assert!((1..=2).contains(&tried), "{tried}");
    let again = client.refresh().expect_err("still down");
    assert!(matches!(first, Error::Http { .. }), "{first}");
    assert!(matches!(again, Error::Http { .. }), "{again}");
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), tried);
}

#[test]
fn without_fail_fast_first_contact_spends_the_retry_budget() {
    let (url, accepted) = dropping_listener(|_| false);
    let client = TufClient::with_root_bytes(&url, &any_root_bytes())
        .unwrap()
        .with_retries(2)
        .with_retry_backoff(std::time::Duration::ZERO);
    client.refresh().expect_err("nothing answers");
    client.refresh().expect_err("nothing answers");
    // Three probe attempts per refresh, plus at most one early timestamp.
    let tried = accepted.load(std::sync::atomic::Ordering::SeqCst);
    assert!((6..=8).contains(&tried), "{tried}");
}

// The slirp case the retry budget exists for: the repo answered, then started
// refusing mid-run. A 404 is an answer.
#[test]
fn fail_fast_keeps_the_retry_budget_once_the_repo_has_answered() {
    let (url, accepted) = dropping_listener(|p| p.ends_with(".root.json"));
    let client = TufClient::with_root_bytes(&url, &any_root_bytes())
        .unwrap()
        .with_retries(2)
        .with_retry_backoff(std::time::Duration::ZERO)
        .with_fail_fast();
    client.refresh().expect_err("timestamp.json is dropped");
    // The probe, the early timestamp (one attempt, never retried), then the
    // timestamp again with its full budget.
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 5);
}

/// Re-walking from the anchor every run cannot tell a forked v2 from the
/// real one by version alone, so a retired v1 root key could otherwise
/// replace every role key on a machine that already trusted the real v2.
#[test]
fn a_retired_root_key_cannot_fork_a_root_already_trusted() {
    let honest = tempfile::tempdir().unwrap();
    let s = fresh_signer();
    publish_one(honest.path(), &s, "libfoo", b"foo-payload");
    let anchor = std::fs::read(honest.path().join("metadata/1.root.json")).unwrap();
    let r2 = fresh_signer();
    let c2 = fresh_signer();
    write_rotated_root(honest.path(), 2, &s, &r2, &c2);
    publish_one(honest.path(), &c2, "libbar", b"bar-payload");
    let hs = StaticServer::new(honest.path().to_path_buf());
    let client = TufClient::with_root_bytes(&hs.base_url, &anchor).unwrap();
    client.refresh().expect("honest refresh");
    assert_eq!(client.trusted_root().version, 2);
    let floor = client.observed_versions();
    let digest = client.trusted_root_digest().unwrap();

    let evil = tempfile::tempdir().unwrap();
    publish_one(evil.path(), &s, "seed", b"seed");
    let a = fresh_signer();
    write_rotated_root(evil.path(), 2, &s, &a, &a);
    let mut n = 0;
    loop {
        publish_one(evil.path(), &a, &format!("evil{n}"), b"evil-payload");
        n += 1;
        let ts: serde_json::Value = serde_json::from_slice(
            &std::fs::read(evil.path().join("metadata/timestamp.json")).unwrap(),
        )
        .unwrap();
        if ts["signed"]["version"].as_u64().unwrap() > floor.timestamp + 1 {
            break;
        }
    }
    let es = StaticServer::new(evil.path().to_path_buf());
    let fork = || {
        TufClient::with_root_bytes(&es.base_url, &anchor)
            .unwrap()
            .with_trusted_versions(floor)
    };
    // The version floor alone is what used to let it through.
    fork().refresh().expect("a version floor alone accepts the fork");
    let err = fork()
        .with_trusted_root_digest(2, digest)
        .refresh()
        .expect_err("a forked v2 must be refused");
    assert!(err.to_string().contains("forked"), "{err}");
}

fn copy_metadata(from: &Path, to: &Path) {
    std::fs::create_dir_all(to.join("metadata")).unwrap();
    for e in std::fs::read_dir(from.join("metadata")).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            std::fs::copy(e.path(), to.join("metadata").join(e.file_name())).unwrap();
        }
    }
}

/// Adding a backup key keeps every old set valid under the new root, so
/// resetting the floors on it let a mirror replay any unexpired one.
#[test]
fn a_rotation_that_only_adds_a_key_does_not_reopen_a_replay_window() {
    use pkg_tuf::RoleName::{Root, Snapshot, Targets, Timestamp};
    let tmp = tempfile::tempdir().unwrap();
    let clerk = fresh_signer();
    publish_one(tmp.path(), &clerk, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let captured = tempfile::tempdir().unwrap();
    copy_metadata(tmp.path(), captured.path());

    publish_one(tmp.path(), &clerk, "libbar", b"bar-payload");
    publish_one(tmp.path(), &clerk, "libbaz", b"baz-payload");
    let server = StaticServer::new(tmp.path().to_path_buf());
    let first = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    first.refresh().unwrap();
    let seen = first.observed_versions();

    let backup = fresh_signer();
    let mut body = pkg_tuf::Root::new(2, "2099-01-01T00:00:00Z".to_string());
    for role in [Root, Targets, Snapshot, Timestamp] {
        pkg_tuf::enroll(&mut body, role, &clerk).unwrap();
    }
    for role in [Targets, Snapshot, Timestamp] {
        pkg_tuf::enroll(&mut body, role, &backup).unwrap();
    }
    let root2 = serde_json::to_vec(&clerk.sign_role(body).unwrap()).unwrap();
    std::fs::write(captured.path().join("metadata/2.root.json"), &root2).unwrap();

    let mirror = StaticServer::new(captured.path().to_path_buf());
    let victim = TufClient::with_root_bytes(&mirror.base_url, &root_bytes)
        .unwrap()
        .with_trusted_versions(seen);
    let err = victim.refresh().expect_err("a replayed older set must be refused");
    assert!(err.to_string().contains("went backwards"), "{err}");
}


fn read_signed<T: pkg_tuf::Role>(repo: &Path, name: &str) -> pkg_tuf::Signed<T> {
    pkg_tuf::Signed::<T>::parse(&std::fs::read(repo.join("metadata").join(name)).unwrap()).unwrap()
}

fn bind(meta: &mut pkg_tuf::MetaFile, bytes: &[u8]) {
    meta.length = Some(bytes.len() as u64);
    meta.hashes = Some([("sha256".to_string(), sha256_hex(bytes))].into_iter().collect());
}

/// The operator re-signs targets/snapshot/timestamp consistently (hashes
/// re-bound), with the given expiries. Writes both versioned and legacy names.
fn resign_consistent(
    repo: &Path,
    signer: &pkg_tuf::Signer,
    snapshot_expires: Option<&str>,
    targets_expires: Option<&str>,
) {
    let ts_env = read_signed::<pkg_tuf::Timestamp>(repo, "timestamp.json");
    let snap_env = read_signed::<pkg_tuf::Snapshot>(repo, "snapshot.json");
    let tg_env = read_signed::<pkg_tuf::Targets>(repo, "targets.json");
    let mut tg = tg_env.signed;
    if let Some(e) = targets_expires {
        tg.expires = e.to_string();
    }
    let tg_bytes = signer.sign_role(tg.clone()).unwrap().to_json_bytes().unwrap();
    let mut snap = snap_env.signed;
    if let Some(e) = snapshot_expires {
        snap.expires = e.to_string();
    }
    bind(snap.meta.get_mut("targets.json").unwrap(), &tg_bytes);
    let snap_bytes = signer.sign_role(snap.clone()).unwrap().to_json_bytes().unwrap();
    let mut ts = ts_env.signed;
    bind(ts.meta.get_mut("snapshot.json").unwrap(), &snap_bytes);
    let ts_bytes = signer.sign_role(ts).unwrap().to_json_bytes().unwrap();
    let md = repo.join("metadata");
    std::fs::write(md.join("targets.json"), &tg_bytes).unwrap();
    std::fs::write(md.join(format!("{}.targets.json", tg.version)), &tg_bytes).unwrap();
    std::fs::write(md.join("snapshot.json"), &snap_bytes).unwrap();
    std::fs::write(md.join(format!("{}.snapshot.json", snap.version)), &snap_bytes).unwrap();
    std::fs::write(md.join("timestamp.json"), &ts_bytes).unwrap();
}


/// A producer that re-signs only the timestamp keeps pinning a snapshot or
/// targets that expired; check_freshness covers all four roles, not just
/// the timestamp.
#[test]
fn a_fresh_timestamp_over_an_expired_snapshot_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    resign_consistent(tmp.path(), &signer, Some("2020-01-01T00:00:00Z"), None);
    let server = StaticServer::new(tmp.path().to_path_buf());
    let err = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .refresh()
        .expect_err("expired snapshot must be refused");
    assert!(format!("{err}").contains("snapshot") && format!("{err}").contains("expired"), "{err}");
}

#[test]
fn a_fresh_chain_over_an_expired_targets_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    resign_consistent(tmp.path(), &signer, None, Some("2020-01-01T00:00:00Z"));
    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());
    let err = warm_capable(&server.base_url, &root_bytes, cache_dir.path())
        .fetch_target_cached(&cache, "metadata/provisional_pins.json")
        .expect_err("expired targets must be refused");
    assert!(format!("{err}").contains("targets") && format!("{err}").contains("expired"), "{err}");
}

/// The digest names the signed body as served: a root re-served with one more
/// cosignature is the same root, not a fork.
#[test]
fn a_trusted_root_reserved_with_another_signature_is_not_a_fork() {
    let tmp = tempfile::tempdir().unwrap();
    let s = fresh_signer();
    publish_one(tmp.path(), &s, "libfoo", b"foo-payload");
    let anchor = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let (r2, c2) = (fresh_signer(), fresh_signer());
    write_rotated_root(tmp.path(), 2, &s, &r2, &c2);
    publish_one(tmp.path(), &c2, "libbar", b"bar-payload");
    let server = StaticServer::new(tmp.path().to_path_buf());
    let first = TufClient::with_root_bytes(&server.base_url, &anchor).unwrap();
    first.refresh().unwrap();
    let floor = first.observed_versions();
    let digest = first.trusted_root_digest().unwrap();

    let path = tmp.path().join("metadata/2.root.json");
    let env = pkg_tuf::Signed::<pkg_tuf::Root>::parse(&std::fs::read(&path).unwrap()).unwrap();
    let extra = fresh_signer().cosign(env).unwrap();
    std::fs::write(&path, extra.to_json_bytes().unwrap()).unwrap();
    let again = TufClient::with_root_bytes(&server.base_url, &anchor)
        .unwrap()
        .with_trusted_versions(floor)
        .with_trusted_root_digest(2, digest.clone());
    again.refresh().expect("the same root with one more signature");
    assert_eq!(again.trusted_root_digest().unwrap(), digest);
}

// Only verifying the timestamp waits on the root walk; fetching it does not.
// A client far from the repo pays a round trip per request in series, so the
// rotation probe and the timestamp go out together.
#[test]
fn the_timestamp_is_asked_for_while_the_rotation_probe_is_outstanding() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let (arrived, release) = server.hold("/metadata/2.root.json");

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    thread::scope(|s| {
        let refresh = s.spawn(|| client.refresh());
        arrived.recv().unwrap();
        let overlapped = server.saw("/metadata/timestamp.json");
        release.send(()).unwrap();
        refresh.join().unwrap().expect("refresh");
        assert!(overlapped, "timestamp.json waited for the rotation probe");
    });
}

// The timestamp sent alongside the probe is optional. One lost on a pooled
// keep-alive connection -- sent, never answered -- falls back to the ordinary
// fetch once its own deadline passes, instead of waiting out the agent's.
#[test]
fn an_early_timestamp_that_is_never_answered_falls_back() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let (_arrived, release) = server.hold("/metadata/timestamp.json");

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes)
        .unwrap()
        .with_early_fetch_timeout(std::time::Duration::from_millis(300));
    let (done_tx, done_rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = done_tx.send(client.refresh().map(|_| ()));
    });
    let got = done_rx.recv_timeout(std::time::Duration::from_secs(20)).expect("refresh waited on the lost request");
    got.expect("refresh");
    let hits = server.take_hits();
    let timestamps = hits.iter().filter(|h| *h == "/metadata/timestamp.json").count();
    assert_eq!(timestamps, 2, "{hits:?}");
    let _ = release.send(());
}

// A timestamp fetched alongside the probe may be signed by the keys a rotation
// retires. Once the walk adopts a new root it is asked for again, so the
// verification always sees one fetched under the root it checks against.
#[test]
fn a_rotation_asks_for_the_timestamp_again_after_the_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    write_rotated_root(tmp.path(), 2, &signer, &fresh_signer(), &signer);
    let server = StaticServer::new(tmp.path().to_path_buf());

    let client = TufClient::with_root_bytes(&server.base_url, &root_bytes).unwrap();
    client.refresh().expect("refresh");
    assert_eq!(client.trusted_root().version, 2);
    let hits = server.take_hits();
    let timestamps = hits.iter().filter(|h| *h == "/metadata/timestamp.json").count();
    assert_eq!(timestamps, 2, "{hits:?}");
}

// Readers sharing one client from several threads -- pins, sets and the index
// at once -- wait for a single walk rather than each sending their own.
#[test]
fn threads_sharing_a_client_walk_the_chain_once() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = pkg_fetch_blob::MetadataCache::new(cache_dir.path());

    let client = warm_capable(&server.base_url, &root_bytes, cache_dir.path());
    thread::scope(|s| {
        let readers: Vec<_> = (0..4)
            .map(|i| {
                let (client, cache) = (&client, &cache);
                s.spawn(move || match i % 2 {
                    0 => client.refresh().map(|_| ()),
                    _ => client.fetch_target_cached(cache, PINS_KEY).map(|_| ()),
                })
            })
            .collect();
        for r in readers {
            r.join().unwrap().expect("read");
        }
    });
    let hits = server.take_hits();
    for once in ["/metadata/2.root.json", "/metadata/timestamp.json"] {
        assert_eq!(hits.iter().filter(|h| *h == once).count(), 1, "{once}: {hits:?}");
    }
}

/// A TCP relay in front of `upstream` that counts the connections made to it.
fn counting_relay(upstream: &str) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    let upstream = upstream.trim_start_matches("http://").to_string();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = accepted.clone();
    thread::spawn(move || {
        for client in listener.incoming() {
            let Ok(client) = client else { break };
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let server = std::net::TcpStream::connect(&upstream).unwrap();
            let (mut c_in, mut s_out) = (client.try_clone().unwrap(), server.try_clone().unwrap());
            thread::spawn(move || std::io::copy(&mut c_in, &mut s_out));
            let (mut s_in, mut c_out) = (server, client);
            thread::spawn(move || std::io::copy(&mut s_in, &mut c_out));
        }
    });
    (base_url, accepted)
}

// The rotation probe and the early timestamp leave two connections behind.
// Both stay pooled, so two reads sent together after the walk reuse them
// instead of paying a handshake for the second.
#[test]
fn reads_sent_together_reuse_the_connections_the_walk_opened() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    publish_one(tmp.path(), &signer, "libfoo", b"foo-payload");
    let root_bytes = std::fs::read(tmp.path().join("metadata/1.root.json")).unwrap();
    let server = StaticServer::new(tmp.path().to_path_buf());
    let (relay, connections) = counting_relay(&server.base_url);

    let client = TufClient::with_root_bytes(&relay, &root_bytes).unwrap();
    let view = client.refresh().unwrap();
    let opened = connections.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(opened, 2, "the probe and the timestamp went out together");

    let sha = &view.target(CUR).unwrap().hashes["sha256"];
    let (arrived, release) = server.hold(&format!("/metadata/{sha}.current.json"));
    thread::scope(|s| {
        let held = s.spawn(|| client.fetch_target_bytes(&view, CUR));
        arrived.recv().unwrap();
        client.fetch_target_bytes(&view, PINS_KEY).expect("pins");
        release.send(()).unwrap();
        held.join().unwrap().expect("current.json");
    });
    assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), opened);
}
