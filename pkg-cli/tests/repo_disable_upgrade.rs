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
use support::StaticServer;

use std::path::{Path, PathBuf};

use pkg_format::Manifest;
use repo_server::{PinSet, PublishItem};

/// One publishable subpkg. `content` decides the payload digest, which is what
/// convergence compares -- two repos shipping the same N-V-R with different
/// bytes is real work, not a no-op.
fn item(name: &str, subpkg: &str, version: &str, content: &[u8]) -> (PublishItem, Manifest) {
    let path = format!("/usr/bin/{name}-{subpkg}");
    let mut m = support::manifest_with_one_file(name, version, &path, content);
    m.package.subpkg = subpkg.to_string();
    let (m, bytes) = support::build_payload(m, &path, content);
    (support::publish_item(&m, &bytes), m)
}

fn publish(repo_root: &Path, items: &[(PublishItem, Manifest)], consumes: Option<Vec<String>>) {
    std::fs::create_dir_all(repo_root).unwrap();
    let (_, priv_key) = pkg_sign::generate();
    let signer = pkg_tuf::Signer::new(priv_key).unwrap();
    let publishes: Vec<PublishItem> = items.iter().map(|(p, _)| p.clone()).collect();
    let pins = PinSet { current: support::current_of(&publishes), consumes, ..Default::default() };
    support::publish_pinned(repo_root, &publishes, pins, &signer);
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

    let base_items = vec![
        item("shared", "bin", "1.0.0", b"shared from Base"),
        item("widget", "bin", "1.0.0", b"widget from Base"),
    ];
    let common_items = vec![
        item("shared", "bin", "2.0.0", b"shared from Common"),
        item("widget", "bin", "1.0.0", b"widget from Common"),
        item("widget", "dev", "1.0.0", b"widget dev, Common only"),
        item("solo", "bin", "1.0.0", b"solo, Common only"),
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
        support::pkg_cmd()
            .arg("--repos-dir")
            .arg(&self.repos_dir)
            .arg("--state-root")
            .arg(&self.state_root)
            .args(args)
            .output()
            .expect("run pkg")
    }

    fn add(&self, repo: &str) {
        let sha = support::sha256_hex(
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
        (serde_json::from_str(&text).unwrap(), text)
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
    assert_eq!(plan["orphaned"], serde_json::json!([]), "{text}");
    assert_eq!(plan["held_roots"], serde_json::json!([]), "{text}");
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
    assert_eq!(plan["orphaned"], serde_json::json!(["solo/bin"]), "{text}");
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

    let (plan, text) = w.upgrade_plan();
    assert!(ids(&plan["remove"]).is_empty(), "nothing may be removed\n{text}");
    assert_eq!(
        plan["orphaned"],
        serde_json::json!(["shared/bin", "solo/bin", "widget/bin", "widget/dev"]),
        "{text}"
    );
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

