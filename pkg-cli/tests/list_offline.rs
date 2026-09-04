//! `pkg list` answers about local state, so an unreachable repo must not stop
//! it answering.
//!
//! It used to. The repo column comes from each repo's pin file, and fetching
//! that failed the whole command -- so a question about `/var/lib/pkg` died on
//! a network error, and a configured-but-down repo was treated worse than a
//! repo that was never configured at all (which has always listed fine, with
//! the column reading `-`).
//!
//! Real transport, real signed metadata: repo_server publishes a signed
//! canonical repo, tiny_http serves it, the cache warms, the server is then
//! stopped and the port closed before the second run.

mod support;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::thread;

use pkg_format::Manifest;
use repo_server::{Nvr, PinSet, PublishItem, Repo};
use support::{fixture_manifest, pkg_bin};
use tiny_http::{Method, Response, Server, StatusCode};

/// A static file server that can actually be stopped: the shutdown is sent and
/// the thread joined, so the listener is closed before the next run starts.
/// Dropping a channel sender would not do it -- the serve loop tests
/// `try_recv().is_ok()`, and a disconnected channel is an `Err`.
struct StaticServer {
    base_url: String,
    stop: mpsc::Sender<()>,
    handle: thread::JoinHandle<()>,
}

impl StaticServer {
    fn new(root: PathBuf) -> Self {
        let server = Server::http("127.0.0.1:0").expect("bind");
        let addr = server.server_addr().to_ip().expect("ip addr");
        let base_url = format!("http://{}:{}", addr.ip(), addr.port());
        let (stop, rx) = mpsc::channel::<()>();
        let handle = thread::spawn(move || loop {
            if rx.try_recv().is_ok() {
                break;
            }
            match server.recv_timeout(std::time::Duration::from_millis(50)) {
                Ok(Some(req)) => {
                    if req.method() != &Method::Get {
                        let _ = req.respond(Response::empty(StatusCode(405)));
                        continue;
                    }
                    let path = root.join(req.url().trim_start_matches('/'));
                    match std::fs::read(&path) {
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
        Self { base_url, stop, handle }
    }

    fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.handle.join();
    }
}

fn publish_item(manifest: &Manifest, tmp: &Path, payload: &[u8]) -> PublishItem {
    let manifest_bytes = pkg_format::canonical_bytes(manifest);
    let payload_path = tmp.join("payload.pkg-data");
    std::fs::write(&payload_path, payload).unwrap();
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

/// A signed repo carrying one pinned package, plus an installed state holding
/// the same one. Returns (base_url, tuf_root, state_root, server, guard).
fn served_repo() -> (String, PathBuf, PathBuf, StaticServer, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&repo_root).unwrap();
    std::fs::create_dir_all(&state_root).unwrap();

    let payload = b"payload";
    let mut m = fixture_manifest("zlib", "1.3.1");
    m.package.subpkg = "lib".into();
    m.package.release = 2;
    // publish_layer verifies the payload against the manifest's claim, so the
    // fixture's placeholder digest has to be replaced with the real one.
    m.payload.sha256 = support::sha256_hex(payload);
    m.payload.size = payload.len() as u64;

    let (_, priv_key) = pkg_sign::generate();
    let signer = pkg_tuf::Signer::new(priv_key).expect("tuf signer");
    let item = publish_item(&m, tmp.path(), payload);
    let repo = Repo::open(&repo_root).unwrap();
    repo.publish_layer(std::slice::from_ref(&item), None, Some(&signer)).unwrap();
    let mut current = std::collections::BTreeMap::new();
    current.insert(
        item.name.clone(),
        Nvr { version: item.version.clone(), release: item.release },
    );
    repo.publish_layer(&[], Some(&PinSet { current, ..Default::default() }), Some(&signer)).unwrap();

    let mut state = pkg_state::open(&state_root).unwrap();
    {
        let mut tx = state.begin_transaction().unwrap();
        tx.add(m).unwrap();
        tx.commit().unwrap();
    }
    drop(state);

    let tuf_root = repo_root.join("metadata/1.root.json");
    assert!(tuf_root.exists(), "publish should have written 1.root.json");
    let server = StaticServer::new(repo_root);
    (server.base_url.clone(), tuf_root, state_root, server, tmp)
}

fn list(base_url: &str, tuf_root: &Path, state_root: &Path, cache: &Path) -> std::process::Output {
    Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args([
            "--repo-url",
            base_url,
            "--tuf-root",
            tuf_root.to_str().unwrap(),
            "--state-root",
            state_root.to_str().unwrap(),
            "list",
        ])
        // The metadata cache follows $XDG_CACHE_HOME, so each test gets its
        // own and never reads the developer's real one.
        .env("XDG_CACHE_HOME", cache)
        .output()
        .expect("spawn pkg")
}

#[test]
fn list_survives_an_unreachable_repo_and_says_so() {
    let (base_url, tuf_root, state_root, server, tmp) = served_repo();
    let cache = tmp.path().join("cache");

    let warm = list(&base_url, &tuf_root, &state_root, &cache);
    assert!(warm.status.success(), "stderr: {}", String::from_utf8_lossy(&warm.stderr));
    let online = String::from_utf8_lossy(&warm.stdout).to_string();
    assert!(online.contains("zlib"), "{online}");
    assert!(online.contains(&base_url), "repo column should name the repo:\n{online}");

    server.shutdown();

    let offline = list(&base_url, &tuf_root, &state_root, &cache);
    assert!(
        offline.status.success(),
        "an unreachable repo must not fail a query about local state; stderr: {}",
        String::from_utf8_lossy(&offline.stderr)
    );
    let out = String::from_utf8_lossy(&offline.stdout).to_string();
    let err = String::from_utf8_lossy(&offline.stderr).to_string();
    assert_eq!(out, online, "cached metadata should give the same listing:\n{out}");
    assert!(err.contains("unreachable"), "the staleness must be announced: {err}");
    assert!(err.contains("cached metadata"), "{err}");
    // Once per repo, not once per metadata target: pins and sets are both read.
    assert_eq!(err.matches("unreachable").count(), 1, "one warning per repo: {err}");
}

/// Unreachable with nothing cached is not the same as a repo that publishes
/// nothing: the listing still comes out, the column reads `-`, and the reason
/// is on stderr rather than inferred from an empty column.
#[test]
fn an_uncached_unreachable_repo_still_lists_and_warns() {
    let (base_url, tuf_root, state_root, server, tmp) = served_repo();
    server.shutdown();

    let cold = list(&base_url, &tuf_root, &state_root, &tmp.path().join("empty-cache"));
    assert!(
        cold.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let out = String::from_utf8_lossy(&cold.stdout).to_string();
    let err = String::from_utf8_lossy(&cold.stderr).to_string();
    assert!(out.contains("zlib"), "the installed set is local and must still list:\n{out}");
    assert!(err.contains("nothing cached"), "{err}");
}
