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
    publish_repo_as(repo_root, name, consumes, None, None)
}

/// As [`publish_repo`], with the repo also attesting a name and stream --
/// what a producer publishes once repos belong to product lines.
fn publish_repo_as(
    repo_root: &Path,
    name: &str,
    consumes: Option<Vec<String>>,
    attest_name: Option<&str>,
    attest_stream: Option<&str>,
) {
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
    repo.publish_layer(
        &[],
        Some(&PinSet {
            current,
            consumes,
            name: attest_name.map(str::to_string),
            stream: attest_stream.map(str::to_string),
        }),
        Some(&signer),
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

/// A server serving repos nested under a stream directory, each attesting its
/// own stream-qualified name -- the shape a real deployment publishes.
fn streamed() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let serve_root = tmp.path().join("srv");
    publish_repo_as(
        &serve_root.join("Sandcastle/Base"),
        "hi-base",
        None,
        Some("Sandcastle-Base"),
        Some("Sandcastle"),
    );
    publish_repo_as(
        &serve_root.join("Sandcastle/Common"),
        "hi-common",
        Some(vec!["Sandcastle-Base".into()]),
        Some("Sandcastle-Common"),
        Some("Sandcastle"),
    );
    let repos_dir = tmp.path().join("etc/pkg/repos.d");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let server = StaticServer::new(serve_root.clone());
    Fixture { _tmp: tmp, server, repos_dir, serve_root }
}

// The URL's last segment is `Base` for both /Sandcastle/Base and a flat
// /Base, so naming from the URL silently mis-names the repo -- and the wrong
// name then picks the wrong anchor filename and drops the attested edge.
#[test]
fn the_name_comes_from_the_repo_not_the_url() {
    let fx = streamed();
    let sha = fx.anchor_sha("Sandcastle/Base");
    let out = fx.pkg(&["repo", "add", &fx.url("Sandcastle/Base"), "--fingerprint", &sha]);
    assert!(out.status.success(), "{}", stderr(&out));

    let listed = fx.pkg(&["repo", "list"]);
    assert!(
        stdout(&listed).contains("Sandcastle-Base"),
        "expected the attested name, got: {}",
        stdout(&listed)
    );
    assert!(
        !stdout(&listed).contains("\nBase "),
        "must not fall back to the URL segment: {}",
        stdout(&listed)
    );
}

// The attested name drives the anchor filename too, so a second stream's Base
// does not collide with the first.
#[test]
fn the_attested_name_drives_the_anchor_filename() {
    let fx = streamed();
    let sha = fx.anchor_sha("Sandcastle/Base");
    assert!(
        fx.pkg(&["repo", "add", &fx.url("Sandcastle/Base"), "--fingerprint", &sha])
            .status
            .success()
    );
    let anchor = fx.repos_dir.parent().unwrap().join("sandcastle-base.root.json");
    assert!(anchor.is_file(), "expected {}", anchor.display());
}

// An explicit --name still wins over what the repo says about itself.
#[test]
fn an_explicit_name_overrides_the_attested_one() {
    let fx = streamed();
    let sha = fx.anchor_sha("Sandcastle/Base");
    let out = fx.pkg(&[
        "repo", "add", &fx.url("Sandcastle/Base"), "--fingerprint", &sha, "--name", "Mine",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&fx.pkg(&["repo", "list"])).contains("Mine"));
}

// A repo that states no name keeps the old behaviour: the URL segment.
#[test]
fn a_repo_stating_no_name_still_falls_back_to_the_url() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    assert!(stdout(&fx.pkg(&["repo", "list"])).contains("Common"));
}

// Replacing an existing anchor is a re-pin, not an add. The anchor write is an
// unconditional overwrite and only the config path was guarded, so an add
// whose derived filename collided silently swapped out the trust root another
// repo was still verifying against. The filename is the lowercased name, so
// two names differing only in case collide while passing the duplicate check.
#[test]
fn an_add_refuses_to_overwrite_a_different_anchor() {
    let fx = base_and_common();
    assert!(fx.add("Base").status.success());
    let anchor = fx.repos_dir.parent().unwrap().join("base.root.json");
    let before = std::fs::read(&anchor).unwrap();

    let sha = fx.anchor_sha("Common");
    let out = fx.pkg(&[
        "repo", "add", &fx.url("Common"), "--fingerprint", &sha, "--name", "base",
    ]);
    assert!(!out.status.success(), "must refuse: {}", stdout(&out));
    assert!(
        stderr(&out).contains("DIFFERENT trust anchor"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        std::fs::read(&anchor).unwrap(),
        before,
        "the existing anchor must be byte-untouched"
    );
}

// A repo whose anchor is already on disk byte-for-byte is a re-add, not a
// re-pin, and must not be refused -- otherwise removing and re-adding a repo
// with --keep-anchor becomes impossible.
#[test]
fn re_adding_with_the_same_anchor_bytes_is_allowed() {
    let fx = base_and_common();
    assert!(fx.add("Base").status.success());
    let anchor = fx.repos_dir.parent().unwrap().join("base.root.json");
    let before = std::fs::read(&anchor).unwrap();

    let out = fx.pkg(&["repo", "remove", "Base", "--yes", "--keep-anchor"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(anchor.is_file(), "anchor kept");

    let out = fx.add("Base");
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read(&anchor).unwrap(), before);
}

// Two product lines in one chain resolves packages across builds that were
// never tested together. Refused where a human is standing, not at resolve
// time, which would brick a machine mid-migration.
#[test]
fn adding_a_second_stream_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let serve_root = tmp.path().join("srv");
    publish_repo_as(
        &serve_root.join("Sandcastle/Base"),
        "hi-s",
        None,
        Some("Sandcastle-Base"),
        Some("Sandcastle"),
    );
    publish_repo_as(
        &serve_root.join("Khufu/Base"),
        "hi-k",
        None,
        Some("Khufu-Base"),
        Some("Khufu"),
    );
    let repos_dir = tmp.path().join("etc/pkg/repos.d");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let server = StaticServer::new(serve_root.clone());
    let fx = Fixture { _tmp: tmp, server, repos_dir, serve_root };

    let s = fx.anchor_sha("Sandcastle/Base");
    assert!(
        fx.pkg(&["repo", "add", &fx.url("Sandcastle/Base"), "--fingerprint", &s])
            .status
            .success()
    );

    let k = fx.anchor_sha("Khufu/Base");
    let out = fx.pkg(&["repo", "add", &fx.url("Khufu/Base"), "--fingerprint", &k]);
    assert!(!out.status.success(), "must refuse: {}", stdout(&out));
    assert!(stderr(&out).contains("Sandcastle"), "{}", stderr(&out));
    assert!(stderr(&out).contains("Khufu"), "{}", stderr(&out));

    // The migration window is the one legitimate case, and is opt-in.
    let out = fx.pkg(&[
        "repo", "add", &fx.url("Khufu/Base"), "--fingerprint", &k, "--allow-mixed-stream",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
}

// Two repos of the same stream are not a mixed chain.
#[test]
fn adding_a_second_repo_of_the_same_stream_is_fine() {
    let fx = streamed();
    let b = fx.anchor_sha("Sandcastle/Base");
    let c = fx.anchor_sha("Sandcastle/Common");
    assert!(
        fx.pkg(&["repo", "add", &fx.url("Sandcastle/Base"), "--fingerprint", &b])
            .status
            .success()
    );
    let out = fx.pkg(&["repo", "add", &fx.url("Sandcastle/Common"), "--fingerprint", &c]);
    assert!(out.status.success(), "{}", stderr(&out));
}

// Every repo shipped before streams existed states none, and a stream-less
// repo is neutral -- it must never trip the check in either direction.
#[test]
fn a_stream_less_repo_never_conflicts() {
    let fx = base_and_common();
    assert!(fx.add("Base").status.success());
    let out = fx.add("Common");
    assert!(out.status.success(), "{}", stderr(&out));
}

// The stream is written into the drop-in, so it survives without a fetch.
#[test]
fn the_attested_stream_is_recorded_and_listed() {
    let fx = streamed();
    let b = fx.anchor_sha("Sandcastle/Base");
    assert!(
        fx.pkg(&["repo", "add", &fx.url("Sandcastle/Base"), "--fingerprint", &b])
            .status
            .success()
    );
    let toml = std::fs::read_to_string(fx.repos_dir.join("10-sandcastle-base.toml")).unwrap();
    assert!(toml.contains(r#"stream = "Sandcastle""#), "{toml}");
    assert!(stdout(&fx.pkg(&["repo", "list"])).contains("stream Sandcastle"));
}

/// A server with Base, and a Common that attests it consumes Base.
fn base_and_common() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let serve_root = tmp.path().join("srv");
    publish_repo(&serve_root.join("Base"), "hi-base", None);
    publish_repo(&serve_root.join("Common"), "hi-common", Some(vec!["Base".into()]));
    let repos_dir = tmp.path().join("etc/pkg/repos.d");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let server = StaticServer::new(serve_root.clone());
    Fixture { _tmp: tmp, server, repos_dir, serve_root }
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

/// A removed repo's anti-rollback floor goes with it, so re-adding it with a
/// fresh root starts from first contact instead of a floor it can never meet.
#[test]
fn remove_drops_the_repo_trust_floor() {
    let fx = Fixture::with_repos(&["Common"]);
    let state = fx.repos_dir.parent().unwrap().join("state");
    let sr = state.to_str().unwrap();
    let sha = fx.anchor_sha("Common");
    let url = fx.url("Common");
    let out = fx.pkg(&["--state-root", sr, "repo", "add", &url, "--fingerprint", &sha]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = fx.pkg(&["--state-root", sr, "list", "--all"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let floors = || std::fs::read_dir(state.join("trust")).map_or(0, |d| {
        d.filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".json")).count()
    });
    assert_eq!(floors(), 1, "no floor recorded to remove");

    let out = fx.pkg(&["--state-root", sr, "repo", "remove", "Common", "--yes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(floors(), 0);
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
fn remove_json_without_yes_reports_nothing_on_stdout() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    let out = fx.pkg(&["repo", "remove", "Common", "--json"]);
    assert!(!out.status.success());
    assert!(stdout(&out).is_empty(), "refused remove reported a result: {}", stdout(&out));
    assert!(fx.repos_dir.join("10-common.toml").exists(), "declined remove deleted it");

    let out = fx.pkg(&["repo", "remove", "Common", "--json", "--yes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["kind"], "repo-remove");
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
fn disable_parks_a_repo_without_discarding_anything() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    let drop_in = fx.repos_dir.join("10-common.toml");
    let before = std::fs::read_to_string(&drop_in).unwrap();
    let anchor = fx.repos_dir.parent().unwrap().join("common.root.json");

    let out = fx.pkg(&["repo", "disable", "Common"]);
    assert!(out.status.success(), "{}", stderr(&out));

    let after = std::fs::read_to_string(&drop_in).unwrap();
    assert!(after.contains("enabled = false"), "{after}");
    // Everything that would have to be re-derived survives untouched.
    assert!(after.contains(&fx.url("Common")), "{after}");
    assert!(after.contains("priority = 10"), "{after}");
    assert!(anchor.exists(), "disable discarded the anchor");
    assert_eq!(
        before.replace("enabled = true", "enabled = false"),
        after,
        "disable changed something other than enabled"
    );

    // Parked means gone from the working chain, but still listed under --all.
    let out = fx.pkg(&["repo", "list"]);
    assert!(!stdout(&out).contains("Common"), "{}", stdout(&out));
    assert!(fx.pkg(&["repo", "list", "--all"]).stdout.windows(6).any(|w| w == b"Common"));
}

#[test]
fn enable_restores_the_parked_repo_to_working_order() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    assert!(fx.pkg(&["repo", "disable", "Common"]).status.success());

    let out = fx.pkg(&["repo", "enable", "Common"]);
    assert!(out.status.success(), "{}", stderr(&out));
    // The round trip has to leave a repo that actually resolves again.
    let out = fx.pkg(&["list", "--all"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("hi-common"), "{}", stdout(&out));
}

#[test]
fn toggling_to_the_state_it_is_already_in_is_a_no_op_not_an_error() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    let out = fx.pkg(&["repo", "enable", "Common"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("already enabled"), "{}", stdout(&out));

    let out = fx.pkg(&["repo", "disable", "Common", "--json"]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["changed"], true);
    let out = fx.pkg(&["repo", "disable", "Common", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["changed"], false);
    assert_eq!(v["enabled"], false);
}

#[test]
fn disable_refuses_while_another_enabled_repo_consumes_it() {
    let fx = base_and_common();
    assert!(fx.add("Base").status.success());
    assert!(fx.add("Common").status.success());

    let out = fx.pkg(&["repo", "disable", "Base"]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("Common"), "{}", stderr(&out));
    // Refused means untouched, not half-applied.
    let body = std::fs::read_to_string(fx.repos_dir.join("10-base.toml")).unwrap();
    assert!(body.contains("enabled = true"), "{body}");

    // Disabling the consumer first is the documented way out.
    assert!(fx.pkg(&["repo", "disable", "Common"]).status.success());
    assert!(fx.pkg(&["repo", "disable", "Base"]).status.success());
    assert!(fx.pkg(&["repo", "list"]).status.success());
}

#[test]
fn disable_force_applies_and_the_chain_then_refuses() {
    let fx = base_and_common();
    assert!(fx.add("Base").status.success());
    assert!(fx.add("Common").status.success());

    let out = fx.pkg(&["repo", "disable", "Base", "--force"]);
    assert!(out.status.success(), "{}", stderr(&out));
    // --force is documented as breaking the chain, so prove it really does --
    // otherwise the guard it bypasses was theatre.
    let out = fx.pkg(&["repo", "list"]);
    assert!(!out.status.success(), "dangling edge should refuse: {}", stdout(&out));
}

#[test]
fn enable_refuses_when_the_repos_own_edge_would_dangle() {
    let fx = base_and_common();
    assert!(fx.add("Base").status.success());
    assert!(fx.add("Common").status.success());
    // Park both, then bring only the consumer back: its edge points at a repo
    // that is still parked, which refuses every later command.
    assert!(fx.pkg(&["repo", "disable", "Common"]).status.success());
    assert!(fx.pkg(&["repo", "disable", "Base"]).status.success());

    let out = fx.pkg(&["repo", "enable", "Common"]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("Base"), "{}", stderr(&out));
    let body = std::fs::read_to_string(fx.repos_dir.join("20-common.toml")).unwrap();
    assert!(body.contains("enabled = false"), "{body}");

    // Enabling in dependency order works without --force.
    assert!(fx.pkg(&["repo", "enable", "Base"]).status.success());
    assert!(fx.pkg(&["repo", "enable", "Common"]).status.success());
    assert!(fx.pkg(&["repo", "list"]).status.success());
}

#[test]
fn enable_refuses_to_create_a_duplicate_enabled_name() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    // A second drop-in for the same name, parked. Enabling it would make two
    // enabled repos named Common, which load_dir refuses outright.
    let parked = std::fs::read_to_string(fx.repos_dir.join("10-common.toml"))
        .unwrap()
        .replace("enabled = true", "enabled = false")
        .replace("priority = 10", "priority = 30");
    std::fs::write(fx.repos_dir.join("30-common.toml"), parked).unwrap();

    // Two drop-ins carry the name, so the toggle refuses to guess which.
    let out = fx.pkg(&["repo", "enable", "Common"]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("30-common.toml"), "{}", stderr(&out));
    assert!(fx.pkg(&["repo", "list"]).status.success());
}

#[test]
fn toggling_an_unknown_repo_names_what_is_configured() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    for verb in ["enable", "disable"] {
        let out = fx.pkg(&["repo", verb, "Nope"]);
        assert!(!out.status.success());
        let err = stderr(&out);
        assert!(err.contains("Nope") && err.contains("Common"), "{err}");
    }
}

#[test]
fn add_json_requires_a_fingerprint_and_reports_the_write() {
    let fx = Fixture::with_repos(&["Common"]);
    // --json cannot prompt, so the unauthenticated path must refuse.
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--json"]);
    assert!(!out.status.success());
    assert!(!stdout(&out).contains("\"ok\""), "refused add reported a result: {}", stdout(&out));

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
