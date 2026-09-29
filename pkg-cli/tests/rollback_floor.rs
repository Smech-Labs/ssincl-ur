//! The persisted rollback floor, end to end across two commands.
//!
//! A signature says the producer meant these bytes, not that they are the
//! current bytes, so an older validly signed set can be replayed forever by
//! anyone who can serve responses. Refusing that needs state which outlives a
//! command, and these tests hold both ends of it: a run records what it
//! trusted, and the next run refuses a repo that has gone backwards from it.
//!
//! The floor lives under `--state-root` rather than beside the metadata cache,
//! so the tests also cover the case that motivates the choice -- a wiped cache
//! must not take the protection with it.

mod support;

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, mpsc};
use std::thread;

use pkg_cli::cmd::Ctx;
use pkg_cli::common::{repo_index_for, trust_state};
use repo_server::{Nvr, PinSet, PublishItem, Repo};
use sha2::{Digest, Sha256};
use tiny_http::{Method, Response, Server, StatusCode};

use support::manifest_with_one_file;

/// XDG_CACHE_HOME and the trust-state root are both process-global, and these
/// tests run in one process.
fn env_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

const ROLES: [&str; 3] = ["timestamp.json", "snapshot.json", "targets.json"];

/// `payloads` is the caller's scratch directory, not `std::env::temp_dir()`.
/// `PublishItem` holds a path that `publish_layer` reads later, so the file has
/// to outlive this call -- but a test that parks it in the system temp dir
/// leaks one file per published item, forever, and this workspace's suites have
/// already put 600k of them in a 1M-inode tmpfs.
fn build_item(payloads: &Path, name: &str, content: &[u8]) -> PublishItem {
    let staging = tempfile::tempdir().unwrap();
    let abs_path = format!("/usr/bin/{name}");
    let staged = staging.path().join(abs_path.trim_start_matches('/'));
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();

    let mut manifest = manifest_with_one_file(name, "1.0.0", &abs_path, content);
    let mut payload_bytes: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut payload_bytes).unwrap();
    manifest.payload.size = payload_bytes.len() as u64;
    manifest.payload.sha256 = hex::encode(Sha256::digest(&payload_bytes));

    let manifest_bytes = pkg_format::canonical_bytes(&manifest);
    let payload_path = payloads.join(format!("{name}.pkg-data"));
    std::fs::create_dir_all(payloads).unwrap();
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

fn publish_current(repo_root: &Path, items: &[PublishItem], signer: &pkg_tuf::Signer) {
    let repo = Repo::open(repo_root).unwrap();
    repo.publish_layer(items, None, Some(signer)).unwrap();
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
        Some(signer),
    )
    .unwrap();
}

struct StaticServer {
    base_url: String,
    _shutdown: mpsc::Sender<()>,
}

impl StaticServer {
    fn new(root: PathBuf) -> Self {
        let server = Server::http("127.0.0.1:0").expect("bind");
        let addr = server.server_addr().to_ip().expect("ip addr");
        let base_url = format!("http://{}:{}", addr.ip(), addr.port());
        let (tx, rx) = mpsc::channel::<()>();
        thread::spawn(move || {
            loop {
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
            }
        });
        Self {
            base_url,
            _shutdown: tx,
        }
    }
}

struct Fixture {
    _tmp: tempfile::TempDir,
    repo_root: PathBuf,
    state_root: PathBuf,
    cache_home: PathBuf,
    server: StaticServer,
    signer: pkg_tuf::Signer,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let repo_root = tmp.path().join("repo");
        let state_root = tmp.path().join("state");
        let cache_home = tmp.path().join("cache");
        std::fs::create_dir_all(&repo_root).unwrap();
        std::fs::create_dir_all(&state_root).unwrap();
        let (_, priv_key) = pkg_sign::generate();
        let signer = pkg_tuf::Signer::new(priv_key).expect("tuf signer");
        let payloads = tmp.path().join("payloads");
        publish_current(
            &repo_root,
            &[build_item(&payloads, "alpha", b"alpha")],
            &signer,
        );
        let server = StaticServer::new(repo_root.clone());
        unsafe { std::env::set_var("XDG_CACHE_HOME", &cache_home) };
        trust_state::set_root(&state_root);
        Self {
            _tmp: tmp,
            repo_root,
            state_root,
            cache_home,
            server,
            signer,
        }
    }

    /// Scratch for payload files, inside the fixture's own tempdir so they go
    /// away with it.
    fn payloads(&self) -> PathBuf {
        self._tmp.path().join("payloads")
    }

    fn anchor(&self) -> PathBuf {
        self.repo_root.join("metadata/1.root.json")
    }

    fn ctx(&self) -> Ctx {
        Ctx {
            state_root: self.state_root.clone(),
            repo_dir: self.repo_root.clone(),
            payload_dir: self.repo_root.clone(),
            repo_url: vec![self.server.base_url.clone()],
            tuf_root: vec![self.anchor()],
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

    /// One command: build the index, then persist what it trusted. These are
    /// the two calls `dispatch` makes around every command.
    fn run(&self) -> Result<(), String> {
        pkg_cli::common::forget_tuf_clients();
        let out = repo_index_for(&self.ctx(), pkg_cli::common::repo::Facet::Full)
            .map(|_| ())
            .map_err(|e| e.to_string());
        pkg_cli::common::record_trusted_versions();
        out
    }

    fn floor(&self) -> Option<pkg_fetch_blob::TrustedVersions> {
        let bytes = std::fs::read(self.anchor()).unwrap();
        trust_state::load(&self.server.base_url, &trust_state::Anchor::new(&self.anchor(), &bytes))
    }

    fn capture(&self) -> tempfile::TempDir {
        let held = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(held.path().join("metadata")).unwrap();
        for f in ROLES {
            std::fs::copy(
                self.repo_root.join("metadata").join(f),
                held.path().join("metadata").join(f),
            )
            .unwrap();
        }
        held
    }

    fn replay(&self, held: &tempfile::TempDir) {
        for f in ROLES {
            std::fs::copy(
                held.path().join("metadata").join(f),
                self.repo_root.join("metadata").join(f),
            )
            .unwrap();
        }
    }

    /// An operator clearing ~/.cache, or simply a different user running the
    /// next command. Neither may take the rollback protection with it.
    fn wipe_metadata_cache(&self) {
        let _ = std::fs::remove_dir_all(self.cache_home.join("pkg/metadata"));
    }
}

// The floor has to exist before it can protect anything, and first contact is
// not a rollback of something.
#[test]
fn a_first_run_records_what_it_trusted() {
    let _g = env_lock();
    let f = Fixture::new();
    assert_eq!(f.floor(), None, "nothing trusted before the first run");

    f.run().expect("first contact refuses nothing");

    let floor = f.floor().expect("the first run records a floor");
    assert!(floor.timestamp >= 1, "{floor:?}");
    assert_eq!(floor.root, 1, "the repo has not rotated");
}

// The whole point: an older validly signed set, served back to a machine that
// has already seen a newer one.
#[test]
fn a_replayed_older_set_is_refused_by_the_next_run() {
    let _g = env_lock();
    let f = Fixture::new();
    let held = f.capture();
    f.run().expect("the current repo resolves");

    publish_current(
        &f.repo_root,
        &[
            build_item(&f.payloads(), "alpha", b"alpha"),
            build_item(&f.payloads(), "beta", b"beta"),
        ],
        &f.signer,
    );
    f.run().expect("the rolled repo resolves");
    let after_roll = f.floor().expect("floor recorded");

    f.replay(&held);
    f.wipe_metadata_cache();

    let err = f.run().expect_err("a replayed older set must be refused");
    assert!(err.contains("went backwards"), "{err}");
    assert_eq!(
        f.floor(),
        Some(after_roll),
        "a refused run must not lower the floor it refused against"
    );
}

// Rollback resistance must not cost anything in the case that is not an
// attack: a repo nobody has published to since the last command.
#[test]
fn an_unchanged_repo_keeps_resolving() {
    let _g = env_lock();
    let f = Fixture::new();
    f.run().expect("first run");
    let first = f.floor().expect("floor recorded");
    f.run().expect("an unchanged repo is not a rollback");
    assert_eq!(
        f.floor(),
        Some(first),
        "nothing moved, so the floor did not"
    );

    f.wipe_metadata_cache();
    f.run().expect("nor is it one with a cold cache");
}

// The state is under --state-root precisely so that clearing a cache cannot
// switch the protection off. Same replay, cache gone, still refused.
#[test]
fn wiping_the_metadata_cache_does_not_disarm_the_floor() {
    let _g = env_lock();
    let f = Fixture::new();
    let held = f.capture();
    f.run().expect("first run");
    publish_current(
        &f.repo_root,
        &[
            build_item(&f.payloads(), "alpha", b"alpha"),
            build_item(&f.payloads(), "beta", b"beta"),
        ],
        &f.signer,
    );
    f.run().expect("the rolled repo resolves");

    f.wipe_metadata_cache();
    f.replay(&held);
    let err = f.run().expect_err("the floor outlives the cache");
    assert!(err.contains("went backwards"), "{err}");
}

// A machine that has never talked to a repo has nothing to compare against,
// and must not treat that as an attack.
#[test]
fn a_machine_with_no_state_accepts_the_same_older_set() {
    let _g = env_lock();
    let f = Fixture::new();
    let held = f.capture();
    f.run().expect("first run");
    publish_current(
        &f.repo_root,
        &[
            build_item(&f.payloads(), "alpha", b"alpha"),
            build_item(&f.payloads(), "beta", b"beta"),
        ],
        &f.signer,
    );
    f.run().expect("the rolled repo resolves");

    f.replay(&held);
    f.wipe_metadata_cache();

    // The same bytes, to a machine that kept no floor.
    let fresh_state = tempfile::tempdir().unwrap();
    trust_state::set_root(fresh_state.path());
    f.run()
        .expect("first contact cannot be a rollback of anything");
}
