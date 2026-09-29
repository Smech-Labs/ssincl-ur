//! What `pkg upgrade` does after a repo is disabled.
//!
//! Disabling a repo shrinks the chain, and convergence is identity against
//! whatever the *remaining* chain pins -- never a comparison against what is
//! installed. So a package the disabled repo was answering for does not simply
//! stay put. This pins down the three outcomes, which differ sharply:
//!
//!   - a name the lower repo also carries rolls BACK to the lower repo's build
//!   - a subpkg only the disabled repo shipped is REMOVED
//!   - a name no remaining repo carries is HELD and reported
//!
//! Everything here is `--dry-run`: the CLI's engine targets rootfs `/`, so the
//! plan is the subject and nothing is ever applied.

mod support;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::thread;

use pkg_format::Manifest;
use repo_server::{Nvr, PinSet, PublishItem, Repo};
use sha2::{Digest, Sha256};
use support::pkg_bin;
use tiny_http::{Method, Response, Server, StatusCode};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// One publishable subpkg. `content` decides the payload digest, which is what
/// convergence compares -- two repos shipping the same N-V-R with different
/// bytes is real work, not a no-op.
fn item(
    payloads: &Path,
    name: &str,
    subpkg: &str,
    version: &str,
    content: &[u8],
) -> (PublishItem, Manifest) {
    let staging = tempfile::tempdir().unwrap();
    let rel = format!("usr/bin/{name}-{subpkg}");
    let staged = staging.path().join(&rel);
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();

    let mut manifest = support::fixture_manifest(name, version);
    manifest.package.subpkg = subpkg.to_string();
    manifest.files = vec![pkg_format::FileEntry::Regular(pkg_format::RegularFile {
        path: format!("/{rel}"),
        mode: 0o755,
        sha256: sha256_hex(content),
        size: content.len() as u64,
        uid: 0,
        gid: 0,
        build_id: None,
    })];
    let mut payload_bytes: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut payload_bytes).unwrap();
    manifest.payload.size = payload_bytes.len() as u64;
    manifest.payload.sha256 = sha256_hex(&payload_bytes);

    std::fs::create_dir_all(payloads).unwrap();
    let payload_path = payloads.join(format!("{}.pkg-data", manifest.payload.sha256));
    std::fs::write(&payload_path, &payload_bytes).unwrap();
    let publish = PublishItem {
        name: manifest.package.name.clone(),
        subpkg: manifest.package.subpkg.clone(),
        version: manifest.package.version.clone(),
        release: manifest.package.release as u64,
        arch: manifest.package.arch.clone(),
        claimed_sha256: manifest.payload.sha256.clone(),
        manifest_bytes: pkg_format::canonical_bytes(&manifest),
        payload_path,
    };
    (publish, manifest)
}

fn publish(repo_root: &Path, items: &[(PublishItem, Manifest)], consumes: Option<Vec<String>>) {
    std::fs::create_dir_all(repo_root).unwrap();
    let (_, priv_key) = pkg_sign::generate();
    let signer = pkg_tuf::Signer::new(priv_key).unwrap();
    let repo = Repo::open(repo_root).unwrap();
    let publishes: Vec<PublishItem> = items.iter().map(|(p, _)| p.clone()).collect();
    repo.publish_layer(&publishes, None, Some(&signer)).unwrap();

    let mut current = std::collections::BTreeMap::new();
    for (p, _) in items {
        current.insert(p.name.clone(), Nvr { version: p.version.clone(), release: p.release });
    }
    repo.publish_layer(&[], Some(&PinSet { current, consumes, ..Default::default() }), Some(&signer))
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
        Self { base_url, _shutdown: tx }
    }
}

/// Base and Common, where:
///   shared  -- both repos, Common newer (2.0.0 over 1.0.0)
///   widget  -- both repos at the SAME N-V-R, different bytes; Common also
///              ships a `dev` subpkg that Base does not
///   solo    -- Common only
struct World {
    _tmp: tempfile::TempDir,
    _server: StaticServer,
    repos_dir: PathBuf,
    state_root: PathBuf,
    common: Vec<Manifest>,
    base_url: String,
    serve_root: PathBuf,
}

fn world() -> World {
    let tmp = tempfile::tempdir().unwrap();
    let serve_root = tmp.path().join("srv");
    let p = tmp.path().join("payloads");

    let base_items = vec![
        item(&p, "shared", "bin", "1.0.0", b"shared from Base"),
        item(&p, "widget", "bin", "1.0.0", b"widget from Base"),
    ];
    let common_items = vec![
        item(&p, "shared", "bin", "2.0.0", b"shared from Common"),
        item(&p, "widget", "bin", "1.0.0", b"widget from Common"),
        item(&p, "widget", "dev", "1.0.0", b"widget dev, Common only"),
        item(&p, "solo", "bin", "1.0.0", b"solo, Common only"),
    ];
    publish(&serve_root.join("Base"), &base_items, None);
    publish(&serve_root.join("Common"), &common_items, Some(vec!["Base".into()]));

    let repos_dir = tmp.path().join("etc/pkg/repos.d");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&repos_dir).unwrap();
    std::fs::create_dir_all(&state_root).unwrap();
    let server = StaticServer::new(serve_root.clone());
    let base_url = server.base_url.clone();

    World {
        _tmp: tmp,
        _server: server,
        repos_dir,
        state_root,
        common: common_items.into_iter().map(|(_, m)| m).collect(),
        base_url,
        serve_root,
    }
}

impl World {
    fn pkg(&self, args: &[&str]) -> std::process::Output {
        Command::new(pkg_bin())
            .arg("--repos-dir")
            .arg(&self.repos_dir)
            .arg("--state-root")
            .arg(&self.state_root)
            .args(args)
            .output()
            .expect("run pkg")
    }

    fn add(&self, repo: &str) {
        let sha = sha256_hex(
            &std::fs::read(self.serve_root.join(repo).join("metadata/1.root.json")).unwrap(),
        );
        let url = format!("{}/{repo}", self.base_url);
        let out = self.pkg(&["repo", "add", &url, "--fingerprint", &sha]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    /// Record Common's builds as the installed set, without applying anything
    /// to a filesystem -- the plan is what these tests are about.
    fn seed_installed_from_common(&self) {
        let mut state = pkg_state::open(&self.state_root).unwrap();
        let mut tx = state.begin_transaction().unwrap();
        for m in &self.common {
            tx.add(m.clone()).unwrap();
        }
        tx.commit().unwrap();
    }

    fn upgrade_plan(&self) -> (serde_json::Value, String) {
        let out = self.pkg(&["upgrade", "--dry-run", "--json"]);
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        // Held packages print their own compact object ahead of the plan, so
        // stdout can carry two JSON documents. The plan is the pretty one.
        let start = text.find("{\n").expect("no plan object on stdout");
        (serde_json::from_str(&text[start..]).unwrap(), text)
    }
}

fn ids(entries: &serde_json::Value) -> Vec<String> {
    entries
        .as_array()
        .map(|a| {
            a.iter()
                .map(|e| {
                    let e = e.get("to").unwrap_or(e);
                    format!(
                        "{}/{} {}",
                        e["name"].as_str().unwrap_or("?"),
                        e["subpkg"].as_str().unwrap_or("?"),
                        e["version"].as_str().unwrap_or("?")
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn upgrade_on_the_full_chain_is_a_no_op() {
    let w = world();
    w.add("Base");
    w.add("Common");
    w.seed_installed_from_common();

    let (plan, text) = w.upgrade_plan();
    assert!(ids(&plan["upgrade"]).is_empty(), "{text}");
    assert!(ids(&plan["remove"]).is_empty(), "{text}");
    assert!(!text.contains("held"), "{text}");
}

#[test]
fn disabling_a_repo_rolls_its_packages_back_to_the_lower_repo() {
    let w = world();
    w.add("Base");
    w.add("Common");
    w.seed_installed_from_common();
    assert!(w.pkg(&["repo", "disable", "Common"]).status.success());

    let (plan, text) = w.upgrade_plan();
    let upgrades = ids(&plan["upgrade"]);
    let removes = ids(&plan["remove"]);

    // shared was 2.0.0 from Common; Base pins 1.0.0 and position decides, so
    // the "upgrade" is a rollback. Convergence is identity, not comparison.
    assert!(
        upgrades.iter().any(|u| u.starts_with("shared/bin 1.0.0")),
        "expected shared to roll back to Base's 1.0.0\n{text}"
    );
    // widget is the same N-V-R in both repos but different bytes, so moving to
    // Base's build is real work even though the version does not change.
    assert!(
        upgrades.iter().any(|u| u.starts_with("widget/bin 1.0.0")),
        "expected widget/bin to converge onto Base's build\n{text}"
    );
    // widget/dev exists only in Common. Base carries the widget NAME, so the
    // chain can answer for it -- and the answer is a build without that
    // subpkg, which means removal, not hold.
    assert!(
        removes.iter().any(|r| r.starts_with("widget/dev")),
        "expected widget/dev to be removed\n{text}"
    );
    // solo has no answer anywhere in the remaining chain: held, never dropped.
    assert!(text.contains("solo"), "expected solo reported\n{text}");
    assert!(
        !removes.iter().any(|r| r.starts_with("solo")),
        "solo must be held, not removed\n{text}"
    );
}

#[test]
fn a_name_no_remaining_repo_carries_is_held_and_named() {
    let w = world();
    // Common alone, then parked: nothing is left to answer for anything.
    w.add("Common");
    w.seed_installed_from_common();
    assert!(w.pkg(&["repo", "disable", "Common", "--force"]).status.success());

    let out = w.pkg(&["upgrade", "--dry-run"]);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("held"), "{text}");
    for name in ["shared", "widget", "solo"] {
        assert!(text.contains(name), "{name} not reported held\n{text}");
    }
    assert!(!text.to_lowercase().contains("remove "), "nothing may be removed\n{text}");
}

#[test]
fn re_enabling_restores_the_previous_answers() {
    let w = world();
    w.add("Base");
    w.add("Common");
    w.seed_installed_from_common();
    assert!(w.pkg(&["repo", "disable", "Common"]).status.success());
    assert!(w.pkg(&["repo", "enable", "Common"]).status.success());

    // The rollback is only pending while the repo is parked -- nothing about
    // disable is destructive on its own.
    let (plan, text) = w.upgrade_plan();
    assert!(ids(&plan["upgrade"]).is_empty(), "{text}");
    assert!(ids(&plan["remove"]).is_empty(), "{text}");
}

