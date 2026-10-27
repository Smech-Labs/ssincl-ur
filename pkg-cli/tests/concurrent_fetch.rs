//! Metadata reads that do not depend on each other go out together, and a
//! read the client already holds the answer to does not go out at all.
//!
//! A client far from the repo pays a round trip per request in series, so
//! what matters is overlap, not totals. The server here holds a gated request
//! until its partner arrives; a client that sends them one after the other
//! leaves the first waiting out the deadline, and the test sees it.

mod support;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use repo_server::{PinSet, PublishItem};

/// How long a gated request waits for its partner before giving up.
const PATIENCE: Duration = Duration::from_secs(3);

#[derive(Default)]
struct Seen {
    gates: Vec<(String, String)>,
    paths: Vec<String>,
    /// Gated paths that gave up on their partner.
    stranded: Vec<String>,
}

/// Serves a tree, one thread per request. A request matching one side of a
/// gate is answered only once a request matching the other side has arrived,
/// or after [`PATIENCE`]. A side is a path pattern with at most one `*`.
struct RendezvousServer {
    base_url: String,
    seen: Arc<(Mutex<Seen>, Condvar)>,
}

impl RendezvousServer {
    fn new(root: PathBuf) -> Self {
        let server = tiny_http::Server::http("127.0.0.1:0").expect("bind");
        let base_url = format!("http://{}", server.server_addr().to_ip().unwrap());
        let seen: Arc<(Mutex<Seen>, Condvar)> = Arc::default();
        let shared = seen.clone();
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let (root, seen) = (root.clone(), shared.clone());
                std::thread::spawn(move || {
                    let rel = req.url().trim_start_matches('/').to_string();
                    let (lock, arrived) = &*seen;
                    let gates = {
                        let mut s = lock.lock().unwrap();
                        s.paths.push(rel.clone());
                        s.gates.clone()
                    };
                    arrived.notify_all();
                    let partner = gates.iter().find_map(|(a, b)| {
                        matches(a, &rel)
                            .then(|| b.clone())
                            .or_else(|| matches(b, &rel).then(|| a.clone()))
                    });
                    if let Some(partner) = partner {
                        let (guard, wait) = arrived
                            .wait_timeout_while(lock.lock().unwrap(), PATIENCE, |s| {
                                !s.paths.iter().any(|p| matches(&partner, p))
                            })
                            .unwrap();
                        drop(guard);
                        if wait.timed_out() {
                            lock.lock().unwrap().stranded.push(rel.clone());
                        }
                    }
                    let _ = match std::fs::read(root.join(&rel)) {
                        Ok(b) => req.respond(tiny_http::Response::from_data(b)),
                        Err(_) => req.respond(tiny_http::Response::empty(404)),
                    };
                });
            }
        });
        Self { base_url, seen }
    }

    /// Start gating, forgetting every request so far.
    fn arm(&self, gates: &[(&str, &str)]) {
        let mut s = self.seen.0.lock().unwrap();
        s.gates = gates.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        s.paths.clear();
        s.stranded.clear();
    }

    fn stranded(&self) -> Vec<String> {
        self.seen.0.lock().unwrap().stranded.clone()
    }

    fn paths(&self) -> Vec<String> {
        self.seen.0.lock().unwrap().paths.clone()
    }
}

fn matches(pattern: &str, path: &str) -> bool {
    match pattern.split_once('*') {
        Some((head, tail)) => {
            path.len() >= head.len() + tail.len() && path.starts_with(head) && path.ends_with(tail)
        }
        None => path == pattern,
    }
}

fn item(name: &str, content: &[u8]) -> PublishItem {
    let path = format!("/usr/bin/{name}");
    let m = support::manifest_with_one_file(name, "1.0.0", &path, content);
    let (m, bytes) = support::build_payload(m, &path, content);
    support::publish_item(&m, &bytes)
}

fn publish(repo_root: &Path, items: &[PublishItem], consumes: Option<Vec<String>>) {
    std::fs::create_dir_all(repo_root).unwrap();
    let pins = PinSet { current: support::current_of(items), consumes, ..Default::default() };
    support::publish_pinned(repo_root, items, pins, &support::RepoKey::fresh());
}

/// Base and Common on one server, Common layered over Base, both added to a
/// fresh client whose cache starts empty.
struct World {
    tmp: tempfile::TempDir,
    server: RendezvousServer,
}

impl World {
    fn new(gates: &[(&str, &str)]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let srv = tmp.path().join("srv");
        publish(&srv.join("Base"), &[item("lower", b"from Base")], None);
        publish(&srv.join("Common"), &[item("upper", b"from Common")], Some(vec!["Base".into()]));
        std::fs::create_dir_all(tmp.path().join("repos.d")).unwrap();
        std::fs::create_dir_all(tmp.path().join("state")).unwrap();
        let world = Self { server: RendezvousServer::new(srv.clone()), tmp };
        for repo in ["Base", "Common"] {
            let root = std::fs::read(srv.join(repo).join("metadata/1.root.json")).unwrap();
            let url = format!("{}/{repo}", world.server.base_url);
            let fingerprint = support::sha256_hex(&root);
            let out = world.pkg(&["repo", "add", &url, "--fingerprint", &fingerprint]);
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        }
        // What `repo add` cached would answer the reads under test.
        let _ = std::fs::remove_dir_all(world.tmp.path().join("cache"));
        world.server.arm(gates);
        world
    }

    fn pkg(&self, args: &[&str]) -> std::process::Output {
        support::pkg_cmd()
            .env("XDG_CACHE_HOME", self.tmp.path().join("cache"))
            .arg("--repos-dir")
            .arg(self.tmp.path().join("repos.d"))
            .arg("--state-root")
            .arg(self.tmp.path().join("state"))
            .args(args)
            .output()
            .expect("run pkg")
    }
}

// The consume edge that orders the chain lives in each repo's pin file, and
// reading it costs that repo's whole walk. The repos do not depend on each
// other, so neither do their walks.
#[test]
fn check_update_walks_every_repo_at_once() {
    let world = World::new(&[("Base/metadata/timestamp.json", "Common/metadata/timestamp.json")]);
    let out = world.pkg(&["check-update"]);
    assert!(
        matches!(out.status.code(), Some(0) | Some(100)),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(world.server.stranded(), Vec::<String>::new(), "{:?}", world.server.paths());
}

// Once targets.json is verified it names the pin file and the current set by
// hash, and neither waits on the other.
#[test]
fn the_pin_file_is_asked_for_beside_the_index() {
    let world = World::new(&[(
        "Common/metadata/*.provisional_pins.json",
        "Common/metadata/*.current.json",
    )]);
    let out = world.pkg(&["info", "upper"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(world.server.stranded(), Vec::<String>::new(), "{:?}", world.server.paths());
}

// A package the lower repo carries currently is found in the upper repo's
// current set or not at all; the upper repo's archive is for a superseded
// build, and fetching it for every package below the top cost an install
// several MiB and seconds before the first manifest.
#[test]
fn a_lower_repos_package_never_fetches_the_upper_repos_archive() {
    let world = World::new(&[]);
    let out = world.pkg(&["install", "--dry-run", "lower"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let paths = world.server.paths();
    assert!(paths.iter().any(|p| p.starts_with("Base/pkgs/lower/")), "{paths:?}");
    assert!(!paths.iter().any(|p| p.ends_with(".archive.json")), "{paths:?}");
}

// Resolution names every package a plan installs before the engine asks for
// the first whole manifest, so none of them waits on another's round trip.
#[test]
fn a_plans_manifests_are_asked_for_together() {
    let world = World::new(&[("Base/pkgs/lower/*", "Common/pkgs/upper/*")]);
    let out = world.pkg(&["install", "--dry-run", "lower", "upper"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(world.server.stranded(), Vec::<String>::new(), "{:?}", world.server.paths());
}

// Which keys may sign a repo's packages comes from the root chain walked
// forward from the pinned anchor, so no install asks for a root before it.
#[test]
fn a_second_install_walks_no_root_it_already_holds() {
    let world = World::new(&[]);
    let out = world.pkg(&["install", "--dry-run", "lower"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    world.server.arm(&[]);
    let out = world.pkg(&["install", "--dry-run", "lower"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let paths = world.server.paths();
    assert!(!paths.iter().any(|p| p.ends_with("/1.root.json")), "{paths:?}");
}

// A fresh closure's payloads are known once the plan is, and a client far
// from the repo pays a round trip for each one it pulls on its own.
#[test]
fn an_installs_payloads_are_pulled_together() {
    let _g = support::env_lock();
    let tmp = tempfile::tempdir().unwrap();
    support::set_cache_home(&tmp.path().join("cache"));
    let srv = tmp.path().join("srv");
    let items = [item("alpha", b"alpha bytes"), item("beta", b"beta bytes")];
    publish(&srv.join("Base"), &items, None);
    let server = RendezvousServer::new(srv.clone());
    let blob = |i: &PublishItem| {
        let sha = pkg_format::parse(&i.manifest_bytes).unwrap().payload.sha256;
        format!("Base/data/{}/{}/{sha}", &sha[..2], &sha[2..4])
    };
    server.arm(&[(&blob(&items[0]), &blob(&items[1]))]);
    let (state, rootfs, proc_dir) = (tmp.path().join("state"), tmp.path().join("rootfs"), tmp.path().join("proc"));
    for d in [&state, &rootfs, &proc_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let ctx = support::ctx(
        state.clone(),
        srv.join("Base"),
        vec![format!("{}/Base", server.base_url)],
        vec![srv.join("Base/metadata/1.root.json")],
    );
    let args = pkg_cli::cli::InstallArgs {
        specs: vec!["alpha".into(), "beta".into()],
        dry_run: false,
        force: false,
        trust: Default::default(),
    };
    pkg_cli::cmd::install::run_at(&ctx, args, &rootfs, &proc_dir).expect("install");
    assert_eq!(server.stranded(), Vec::<String>::new(), "{:?}", server.paths());
    assert!(rootfs.join("usr/bin/alpha").exists() && rootfs.join("usr/bin/beta").exists());
    let staged = pkg_cli::common::cache::blobs_dir(&state);
    assert_eq!(files_under(&staged), Vec::<PathBuf>::new(), "staged copies of installed payloads stay");
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    entries
        .flatten()
        .flat_map(|e| if e.path().is_dir() { files_under(&e.path()) } else { vec![e.path()] })
        .collect()
}
