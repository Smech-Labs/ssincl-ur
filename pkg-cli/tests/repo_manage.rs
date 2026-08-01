//! `pkg repo add|remove|list` against a real signed repo over HTTP.
//!
//! The point of these tests is the trust boundary, not the plumbing: a repo
//! published by repo-server and served by tiny_http is added from its base URL
//! alone, and the paths that must refuse -- wrong fingerprint, no fingerprint
//! and no TTY, an anchor that does not verify the repo -- are exercised against
//! the same live server rather than against a mock.

mod support;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::thread;

use repo_server::{Nvr, PinSet, PublishItem, Repo};
use sha2::{Digest, Sha256};
use support::pkg_bin;
use tiny_http::{Method, Response, Server, StatusCode};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn fresh_signer() -> pkg_tuf::Signer {
    let (_, priv_key) = pkg_sign::generate();
    pkg_tuf::Signer::new(priv_key).expect("tuf signer")
}

/// Publish one package and pin it current, so the repo has a real signed
/// metadata chain with a non-empty targets set.
fn publish_repo(repo_root: &Path, name: &str, consumes: Option<Vec<String>>) {
    std::fs::create_dir_all(repo_root).unwrap();
    let signer = fresh_signer();
    let content = b"#!/bin/sh\necho hi\n";

    let staging = tempfile::tempdir().unwrap();
    let staged = staging.path().join("usr/bin/hi");
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();

    let mut manifest = support::fixture_manifest(name, "1.0.0");
    manifest.files = vec![pkg_format::FileEntry::Regular(pkg_format::RegularFile {
        path: "/usr/bin/hi".into(),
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

    let payload_path = staging.path().join("payload.pkg-data");
    std::fs::write(&payload_path, &payload_bytes).unwrap();
    let item = PublishItem {
        name: manifest.package.name.clone(),
        subpkg: manifest.package.subpkg.clone(),
        version: manifest.package.version.clone(),
        release: manifest.package.release as u64,
        arch: manifest.package.arch.clone(),
        claimed_sha256: manifest.payload.sha256.clone(),
        manifest_bytes: pkg_format::canonical_bytes(&manifest),
        payload_path,
    };

    let repo = Repo::open(repo_root).unwrap();
    repo.publish_layer(std::slice::from_ref(&item), None, Some(&signer))
        .unwrap();
    let mut current = std::collections::BTreeMap::new();
    current.insert(
        item.name.clone(),
        Nvr { version: item.version.clone(), release: item.release },
    );
    repo.publish_layer(&[], Some(&PinSet { current, consumes }), Some(&signer))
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

struct Fixture {
    _tmp: tempfile::TempDir,
    server: StaticServer,
    repos_dir: PathBuf,
    serve_root: PathBuf,
}

impl Fixture {
    /// A server root holding `names` as sibling repo trees, plus an empty
    /// repos.d for pkg to manage.
    fn with_repos(names: &[&str]) -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let serve_root = tmp.path().join("srv");
        for n in names {
            publish_repo(&serve_root.join(n), &format!("hi-{}", n.to_lowercase()), None);
        }
        let repos_dir = tmp.path().join("etc/pkg/repos.d");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let server = StaticServer::new(serve_root.clone());
        Fixture { _tmp: tmp, server, repos_dir, serve_root }
    }

    fn url(&self, repo: &str) -> String {
        format!("{}/{repo}", self.server.base_url)
    }

    fn anchor_sha(&self, repo: &str) -> String {
        let bytes =
            std::fs::read(self.serve_root.join(repo).join("metadata/1.root.json")).unwrap();
        sha256_hex(&bytes)
    }

    fn pkg(&self, args: &[&str]) -> std::process::Output {
        Command::new(pkg_bin())
            .arg("--repos-dir")
            .arg(&self.repos_dir)
            .args(args)
            .output()
            .expect("run pkg")
    }

    /// Add a repo the authenticated way, for tests whose subject is something
    /// other than the pinning decision itself.
    fn add(&self, repo: &str) -> std::process::Output {
        let sha = self.anchor_sha(repo);
        self.pkg(&["repo", "add", &self.url(repo), "--fingerprint", &sha])
    }
}

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

#[test]
fn add_with_matching_fingerprint_writes_drop_in_and_anchor() {
    let fx = Fixture::with_repos(&["Common"]);
    let out = fx.add("Common");
    assert!(out.status.success(), "{}", stderr(&out));

    let drop_in = fx.repos_dir.join("10-common.toml");
    let anchor = fx.repos_dir.parent().unwrap().join("common.root.json");
    assert!(drop_in.exists(), "drop-in not written");
    assert!(anchor.exists(), "anchor not written");

    // The anchor on disk is byte-identical to what the repo serves.
    assert_eq!(sha256_hex(&std::fs::read(&anchor).unwrap()), fx.anchor_sha("Common"));

    let body = std::fs::read_to_string(&drop_in).unwrap();
    assert!(body.contains("name = \"Common\""), "{body}");
    assert!(body.contains(&format!("url = \"{}\"", fx.url("Common"))), "{body}");
    assert!(body.contains("priority = 10"), "{body}");
    assert!(body.contains("enabled = true"), "{body}");
    assert!(body.contains(&anchor.display().to_string()), "{body}");
}

#[test]
fn the_repo_it_wrote_is_immediately_usable() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    // No --repo-url, no --tuf-root: the drop-in alone must carry the client.
    let out = fx.pkg(&["list", "--all"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("hi-common"), "{}", stdout(&out));
}

#[test]
fn a_wrong_fingerprint_refuses_and_writes_nothing() {
    let fx = Fixture::with_repos(&["Common"]);
    let out = fx.pkg(&[
        "repo",
        "add",
        &fx.url("Common"),
        "--fingerprint",
        &"ab".repeat(32),
    ]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("mismatch"), "{}", stderr(&out));
    assert!(
        std::fs::read_dir(&fx.repos_dir).unwrap().next().is_none(),
        "a refused add left files behind"
    );
    assert!(!fx.repos_dir.parent().unwrap().join("common.root.json").exists());
}

#[test]
fn without_a_fingerprint_and_without_a_tty_add_refuses() {
    let fx = Fixture::with_repos(&["Common"]);
    // Output is piped, so there is no terminal to prompt on. This is the CI
    // and script case: it must refuse rather than pin blind.
    let out = fx.pkg(&["repo", "add", &fx.url("Common")]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("--fingerprint"), "{}", stderr(&out));
    assert!(std::fs::read_dir(&fx.repos_dir).unwrap().next().is_none());
}

#[test]
fn yes_does_not_substitute_for_a_fingerprint() {
    let fx = Fixture::with_repos(&["Common"]);
    // The whole point of the gate: --yes waves through the ordinary confirm
    // dial, but must not wave through pinning an unauthenticated anchor.
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--yes"]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("--fingerprint"), "{}", stderr(&out));
    assert!(std::fs::read_dir(&fx.repos_dir).unwrap().next().is_none());
}

#[test]
fn dry_run_prints_the_fingerprint_and_writes_nothing() {
    let fx = Fixture::with_repos(&["Common"]);
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--dry-run"]);
    assert!(out.status.success(), "{}", stderr(&out));
    // This is how an operator gets the value to compare out-of-band.
    assert!(stdout(&out).contains(&fx.anchor_sha("Common")), "{}", stdout(&out));
    assert!(std::fs::read_dir(&fx.repos_dir).unwrap().next().is_none());
}

#[test]
fn an_unreachable_url_refuses_before_asking_anything() {
    let fx = Fixture::with_repos(&["Common"]);
    let out = fx.pkg(&["repo", "add", &fx.url("NoSuchRepo"), "--dry-run"]);
    assert!(!out.status.success());
    assert!(std::fs::read_dir(&fx.repos_dir).unwrap().next().is_none());
}

#[test]
fn an_anchor_that_does_not_verify_the_repo_is_refused() {
    let fx = Fixture::with_repos(&["Common", "Other"]);
    // Serve Common's tree with Other's anchor: the fetch succeeds and the
    // anchor self-verifies, but it signs nothing in this repo's chain.
    let hijacked = fx.serve_root.join("Hijacked");
    let opts = fs_extra_copy(&fx.serve_root.join("Common"), &hijacked);
    assert!(opts, "copy repo tree");
    std::fs::copy(
        fx.serve_root.join("Other/metadata/1.root.json"),
        hijacked.join("metadata/1.root.json"),
    )
    .unwrap();

    let sha = sha256_hex(&std::fs::read(hijacked.join("metadata/1.root.json")).unwrap());
    let out = fx.pkg(&["repo", "add", &fx.url("Hijacked"), "--fingerprint", &sha]);
    // Even with a fingerprint the operator vouched for, an anchor that cannot
    // verify the repo's own metadata is useless and must not be written.
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("does not verify"),
        "{}",
        stderr(&out)
    );
    assert!(std::fs::read_dir(&fx.repos_dir).unwrap().next().is_none());
}

#[test]
fn a_url_with_no_path_segment_is_refused_by_name() {
    let fx = Fixture::with_repos(&["Common"]);
    let out = fx.pkg(&["repo", "add", &fx.server.base_url]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--name"), "{}", stderr(&out));
}

#[test]
fn a_second_add_of_the_same_name_is_refused() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    let out = fx.add("Common");
    assert!(!out.status.success());
    assert!(stderr(&out).contains("already configured"), "{}", stderr(&out));
}

#[test]
fn a_later_add_ladders_above_the_earlier_one() {
    let fx = Fixture::with_repos(&["Base", "Common"]);
    assert!(fx.add("Base").status.success());
    assert!(fx.add("Common").status.success());
    assert!(fx.repos_dir.join("10-base.toml").exists());
    assert!(fx.repos_dir.join("20-common.toml").exists());

    let out = fx.pkg(&["repo", "list", "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let names: Vec<&str> =
        v["repos"].as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap()).collect();
    // Highest precedence first.
    assert_eq!(names, ["Common", "Base"]);
}

#[test]
fn an_attested_edge_to_an_unconfigured_repo_is_dropped() {
    let tmp = tempfile::tempdir().unwrap();
    let serve_root = tmp.path().join("srv");
    // Common attests that it consumes Base, but Base is never added here.
    publish_repo(&serve_root.join("Common"), "hi-common", Some(vec!["Base".into()]));
    let repos_dir = tmp.path().join("etc/pkg/repos.d");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let server = StaticServer::new(serve_root.clone());
    let fx = Fixture { _tmp: tmp, server, repos_dir, serve_root };

    assert!(fx.add("Common").status.success());
    let body = std::fs::read_to_string(fx.repos_dir.join("10-common.toml")).unwrap();
    // Writing the edge would make every later pkg command fail dangling.
    assert!(!body.contains("consumes"), "{body}");

    let out = fx.pkg(&["repo", "list"]);
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn an_attested_edge_to_a_configured_repo_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    let serve_root = tmp.path().join("srv");
    publish_repo(&serve_root.join("Base"), "hi-base", None);
    publish_repo(&serve_root.join("Common"), "hi-common", Some(vec!["Base".into()]));
    let repos_dir = tmp.path().join("etc/pkg/repos.d");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let server = StaticServer::new(serve_root.clone());
    let fx = Fixture { _tmp: tmp, server, repos_dir, serve_root };

    assert!(fx.add("Base").status.success());
    assert!(fx.add("Common").status.success());
    let body = std::fs::read_to_string(fx.repos_dir.join("20-common.toml")).unwrap();
    assert!(body.contains("consumes = [\"Base\"]"), "{body}");
}

#[test]
fn consumes_naming_an_unconfigured_repo_is_refused() {
    let fx = Fixture::with_repos(&["Common"]);
    let sha = fx.anchor_sha("Common");
    let out = fx.pkg(&[
        "repo",
        "add",
        &fx.url("Common"),
        "--fingerprint",
        &sha,
        "--consumes",
        "Ghost",
    ]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("Ghost"), "{}", stderr(&out));
    assert!(std::fs::read_dir(&fx.repos_dir).unwrap().next().is_none());
}

#[test]
fn remove_drops_the_drop_in_and_the_anchor() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    let anchor = fx.repos_dir.parent().unwrap().join("common.root.json");

    let out = fx.pkg(&["repo", "remove", "Common", "--yes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!fx.repos_dir.join("10-common.toml").exists());
    assert!(!anchor.exists(), "anchor left behind");
}

#[test]
fn remove_keep_anchor_leaves_the_anchor() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    let anchor = fx.repos_dir.parent().unwrap().join("common.root.json");

    let out = fx.pkg(&["repo", "remove", "Common", "--keep-anchor", "--yes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!fx.repos_dir.join("10-common.toml").exists());
    assert!(anchor.exists(), "--keep-anchor did not keep it");
}

#[test]
fn remove_refuses_while_another_repo_consumes_it() {
    let tmp = tempfile::tempdir().unwrap();
    let serve_root = tmp.path().join("srv");
    publish_repo(&serve_root.join("Base"), "hi-base", None);
    publish_repo(&serve_root.join("Common"), "hi-common", Some(vec!["Base".into()]));
    let repos_dir = tmp.path().join("etc/pkg/repos.d");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let server = StaticServer::new(serve_root.clone());
    let fx = Fixture { _tmp: tmp, server, repos_dir, serve_root };
    assert!(fx.add("Base").status.success());
    assert!(fx.add("Common").status.success());

    let out = fx.pkg(&["repo", "remove", "Base", "--yes"]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("Common"), "{}", stderr(&out));
    assert!(fx.repos_dir.join("10-base.toml").exists(), "refused remove deleted it anyway");

    // --force is the documented override, and the config is then dangling.
    let out = fx.pkg(&["repo", "remove", "Base", "--yes", "--force"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!fx.repos_dir.join("10-base.toml").exists());
    let out = fx.pkg(&["repo", "list"]);
    assert!(!out.status.success(), "dangling edge should refuse");
}

#[test]
fn remove_without_yes_and_without_a_tty_refuses() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    let out = fx.pkg(&["repo", "remove", "Common"]);
    assert!(!out.status.success());
    assert!(fx.repos_dir.join("10-common.toml").exists(), "declined remove deleted it");
}

#[test]
fn remove_of_an_unknown_repo_names_what_is_configured() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    let out = fx.pkg(&["repo", "remove", "Nope", "--yes"]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("Nope"), "{err}");
    assert!(err.contains("Common"), "{err}");
}

#[test]
fn list_on_an_empty_repos_dir_says_so_rather_than_printing_nothing() {
    let fx = Fixture::with_repos(&[]);
    let out = fx.pkg(&["repo", "list"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("No repos configured"), "{}", stdout(&out));
}

#[test]
fn list_hides_disabled_repos_until_all() {
    let fx = Fixture::with_repos(&["Common"]);
    let sha = fx.anchor_sha("Common");
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &sha, "--disabled"]);
    assert!(out.status.success(), "{}", stderr(&out));

    let out = fx.pkg(&["repo", "list"]);
    assert!(out.status.success());
    assert!(!stdout(&out).contains("Common"), "{}", stdout(&out));
    assert!(stdout(&out).contains("disabled repo"), "{}", stdout(&out));

    let out = fx.pkg(&["repo", "list", "--all"]);
    assert!(stdout(&out).contains("Common"), "{}", stdout(&out));
}

#[test]
fn add_json_requires_a_fingerprint_and_reports_the_write() {
    let fx = Fixture::with_repos(&["Common"]);
    // --json cannot prompt, so the unauthenticated path must refuse.
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--json"]);
    assert!(!out.status.success());

    let sha = fx.anchor_sha("Common");
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &sha, "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["name"], "Common");
    assert_eq!(v["fingerprint"], sha);
    assert_eq!(v["authenticated"], true);
    assert_eq!(v["written"], true);
    assert_eq!(v["priority"], 10);
    assert!(v["packages"].as_u64().unwrap() >= 1);
}

/// Recursive directory copy; the tree is small and this avoids a dev-dep.
fn fs_extra_copy(from: &Path, to: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(from) else {
        return false;
    };
    if std::fs::create_dir_all(to).is_err() {
        return false;
    }
    for e in entries.flatten() {
        let src = e.path();
        let dst = to.join(e.file_name());
        let ok = if src.is_dir() {
            fs_extra_copy(&src, &dst)
        } else {
            std::fs::copy(&src, &dst).is_ok()
        };
        if !ok {
            return false;
        }
    }
    true
}
