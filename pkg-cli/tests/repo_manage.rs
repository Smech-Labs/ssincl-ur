//! `pkg repo add|remove|list` against a real signed repo over HTTP.
//!
//! The point of these tests is the trust boundary, not the plumbing: a repo
//! published by repo-server and served by the loopback harness is added from its base URL
//! alone, and the paths that must refuse -- wrong fingerprint, no fingerprint
//! and no TTY, an anchor that does not verify the repo -- are exercised against
//! the same live server rather than against a mock.

mod support;
use support::{sha256_hex, StaticServer};

use std::path::{Path, PathBuf};

use repo_server::PinSet;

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
    let content = b"#!/bin/sh\necho hi\n";
    let m = support::manifest_with_one_file(name, "1.0.0", "/usr/bin/hi", content);
    let (m, bytes) = support::build_payload(m, "/usr/bin/hi", content);
    let items = [support::publish_item(&m, &bytes)];
    let pins = PinSet {
        current: support::current_of(&items),
        consumes,
        name: attest_name.map(str::to_string),
        stream: attest_stream.map(str::to_string),
    };
    support::publish_pinned(repo_root, &items, pins, &support::RepoKey::fresh());
}

/// Serve `serve_root` with an empty repos.d beside it.
fn serve(tmp: tempfile::TempDir, serve_root: PathBuf) -> Fixture {
    let repos_dir = tmp.path().join("etc/pkg/repos.d");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let server = StaticServer::new(serve_root.clone());
    Fixture { _tmp: tmp, server, repos_dir, serve_root }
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
        serve(tmp, serve_root)
    }

    fn url(&self, repo: &str) -> String {
        format!("{}/{repo}", self.server.base_url)
    }

    fn anchor_sha(&self, repo: &str) -> String {
        let bytes =
            std::fs::read(self.serve_root.join(repo).join("metadata/1.root.json")).unwrap();
        sha256_hex(&bytes)
    }

    fn state_root(&self) -> PathBuf {
        self._tmp.path().join("state")
    }

    fn pkg(&self, args: &[&str]) -> std::process::Output {
        support::pkg_cmd()
            .arg("--repos-dir")
            .arg(&self.repos_dir)
            .arg("--state-root")
            .arg(self.state_root())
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
    serve(tmp, serve_root)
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
    let list = stdout(&fx.pkg(&["repo", "list"]));
    assert!(list.lines().any(|l| l.starts_with("Common ")), "{list}");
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
    assert!(stderr(&out).contains("already holds"), "{}", stderr(&out));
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
    assert!(!stdout(&out).contains("kept as it is"), "{}", stdout(&out));
    assert_eq!(std::fs::read(&anchor).unwrap(), before);
}

/// An anchor kept across a rotation is the same trust relationship: the re-add
/// pins the newest root, which the kept one walks forward to, and the kept
/// file stays as it is because its content keys the rollback floor.
#[test]
fn re_adding_over_a_kept_anchor_after_a_rotation_is_allowed() {
    let tmp = tempfile::tempdir().unwrap();
    let serve_root = tmp.path().join("srv");
    let repo_root = serve_root.join("Common");
    std::fs::create_dir_all(&repo_root).unwrap();
    let online = support::RepoKey::fresh();
    let content = b"#!/bin/sh\necho hi\n";
    let m = support::manifest_with_one_file("hi", "1.0.0", "/usr/bin/hi", content);
    let (m, bytes) = support::build_payload(m, "/usr/bin/hi", content);
    let items = [support::publish_item(&m, &bytes)];
    let pins = PinSet { current: support::current_of(&items), ..Default::default() };
    support::publish_pinned(&repo_root, &items, pins, &online);
    let fx = serve(tmp, serve_root);
    assert!(fx.add("Common").status.success());
    let anchor = fx.repos_dir.parent().unwrap().join("common.root.json");
    let before = std::fs::read(&anchor).unwrap();
    let out = fx.pkg(&["repo", "remove", "Common", "--yes", "--keep-anchor"]);
    assert!(out.status.success(), "{}", stderr(&out));

    rotate_to(&repo_root, &online.tuf, 2);
    let v2 = sha256_hex(&std::fs::read(repo_root.join("metadata/2.root.json")).unwrap());
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &v2]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("kept as it is"), "{}", stdout(&out));
    // Trust still starts at the kept v1 anchor, so nothing is dropped.
    assert!(!stdout(&out).contains("WARNING: packages signed by"), "{}", stdout(&out));
    assert_eq!(std::fs::read(&anchor).unwrap(), before, "the kept anchor was rewritten");
    let out = fx.pkg(&["list", "--all"]);
    assert!(out.status.success(), "{}", stderr(&out));
}

/// An unrelated root left at the anchor path by a removed repo is refused,
/// and the message names the file instead of a `remove` nothing can satisfy.
#[test]
fn a_leftover_unrelated_anchor_is_refused_by_file() {
    let fx = base_and_common();
    let anchor = fx.repos_dir.parent().unwrap().join("common.root.json");
    let base_root = std::fs::read(fx.serve_root.join("Base/metadata/1.root.json")).unwrap();
    std::fs::write(&anchor, &base_root).unwrap();

    let out = fx.add("Common");
    assert!(!out.status.success(), "{}", stdout(&out));
    let e = stderr(&out);
    assert!(e.contains(&anchor.display().to_string()) && e.contains("no configured"), "{e}");
    assert!(!e.contains("pkg repo remove"), "{e}");
    assert_eq!(std::fs::read(&anchor).unwrap(), base_root);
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
    let fx = serve(tmp, serve_root);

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
    serve(tmp, serve_root)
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
    assert!(stdout(&out).contains("matches the fingerprint you supplied"), "{}", stdout(&out));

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
    assert!(stderr(&out).contains("NoSuchRepo/metadata/1.root.json: 404"), "{}", stderr(&out));
    assert!(std::fs::read_dir(&fx.repos_dir).unwrap().next().is_none());
}

#[test]
fn an_anchor_that_does_not_verify_the_repo_is_refused() {
    let fx = Fixture::with_repos(&["Common", "Other"]);
    // Serve Common's tree with Other's anchor: the fetch succeeds and the
    // anchor self-verifies, but it signs nothing in this repo's chain.
    let hijacked = fx.serve_root.join("Hijacked");
    fs_extra_copy(&fx.serve_root.join("Common"), &hijacked);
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
fn an_add_onto_an_occupied_drop_in_file_is_refused_and_names_priority() {
    let fx = Fixture::with_repos(&["Common"]);
    let stray = fx.repos_dir.join("10-common.toml");
    std::fs::create_dir_all(&fx.repos_dir).unwrap();
    std::fs::write(&stray, "name = \"Other\"\npath = \"/nonexistent\"\nenabled = false\n").unwrap();
    let sha = fx.anchor_sha("Common");
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &sha, "--priority", "10"]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("already exists; pass --priority"), "{}", stderr(&out));
    assert!(std::fs::read_to_string(&stray).unwrap().contains("Other"));
}

#[test]
fn priority_zero_is_a_slot_and_a_negative_one_is_refused() {
    let fx = Fixture::with_repos(&["Base", "Common"]);
    let sha = fx.anchor_sha("Common");
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &sha, "--priority=-1"]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("priority must not be negative, got -1"), "{}", stderr(&out));
    assert!(std::fs::read_dir(&fx.repos_dir).unwrap().next().is_none());

    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &sha, "--priority", "0"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(fx.repos_dir.join("00-common.toml").exists());
    let sha = fx.anchor_sha("Base");
    let out = fx.pkg(&["repo", "add", &fx.url("Base"), "--fingerprint", &sha, "--priority", "5"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(fx.repos_dir.join("05-base.toml").exists());
}

#[test]
fn the_plan_states_attestations_only_when_the_repo_makes_some() {
    let fx = base_and_common();
    let out = fx.add("Base");
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stdout(&out).contains("Attests:"), "{}", stdout(&out));
    let out = fx.add("Common");
    assert!(stdout(&out).contains("\nAttests:   consumes Base\n"), "{}", stdout(&out));

    let fx = streamed();
    let sha = fx.anchor_sha("Sandcastle/Base");
    let out = fx.pkg(&["repo", "add", &fx.url("Sandcastle/Base"), "--fingerprint", &sha]);
    assert!(
        stdout(&out).contains("\nAttests:   name Sandcastle-Base; stream Sandcastle\n"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn only_a_dropped_attested_edge_is_logged() {
    let fx = base_and_common();
    let sha = fx.anchor_sha("Base");
    let out = fx.pkg(&["-v", "repo", "add", &fx.url("Base"), "--fingerprint", &sha]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stderr(&out).contains("dropped attested"), "{}", stderr(&out));

    let fx = base_and_common();
    let sha = fx.anchor_sha("Common");
    let out = fx.pkg(&["-v", "repo", "add", &fx.url("Common"), "--fingerprint", &sha]);
    assert!(
        stderr(&out).contains("dropped attested consumes edge(s) not configured here: Base"),
        "{}",
        stderr(&out)
    );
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
    let fx = serve(tmp, serve_root);

    assert!(fx.add("Common").status.success());
    let body = std::fs::read_to_string(fx.repos_dir.join("10-common.toml")).unwrap();
    // Writing the edge would make every later pkg command fail dangling.
    assert!(!body.contains("consumes"), "{body}");

    let out = fx.pkg(&["repo", "list"]);
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn an_attested_edge_to_a_configured_repo_is_written() {
    let fx = base_and_common();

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
fn remove_drops_its_own_anchor_beside_another_repos() {
    let fx = Fixture::with_repos(&["Base", "Common"]);
    assert!(fx.add("Base").status.success());
    assert!(fx.add("Common").status.success());
    let etc = fx.repos_dir.parent().unwrap();

    let out = fx.pkg(&["repo", "remove", "Common", "--yes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!etc.join("common.root.json").exists(), "anchor left behind");
    assert!(etc.join("base.root.json").exists());
    assert!(!stdout(&out).contains("WARNING"), "{}", stdout(&out));
}

/// A removed repo's anti-rollback floor goes with it, so re-adding it with a
/// fresh root starts from first contact instead of a floor it can never meet.
#[test]
fn remove_drops_the_repo_trust_floor() {
    let fx = Fixture::with_repos(&["Common"]);
    let state = fx.state_root();
    assert!(fx.add("Common").status.success());
    let out = fx.pkg(&["list", "--all"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let floors = || std::fs::read_dir(state.join("trust")).map_or(0, |d| {
        d.filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".json")).count()
    });
    assert_eq!(floors(), 1, "no floor recorded to remove");

    let out = fx.pkg(&["repo", "remove", "Common", "--yes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(floors(), 0);
}

fn floor_count(state: &Path) -> usize {
    std::fs::read_dir(state.join("trust")).map_or(0, |d| {
        d.filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".json")).count()
    })
}

/// The floor is keyed on (url, anchor content), so the rename the add error
/// suggests -- add the URL under a new name, remove the old -- leaves two
/// drop-ins on one floor, and removing the first must not drop it.
#[test]
fn remove_keeps_a_floor_another_repo_still_uses() {
    let fx = Fixture::with_repos(&["Common"]);
    let state = fx.state_root();
    assert!(fx.add("Common").status.success());
    let sha = fx.anchor_sha("Common");
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &sha, "--name", "Common2"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = fx.pkg(&["list", "--all"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(floor_count(&state), 1, "one floor shared by both");

    let out = fx.pkg(&["repo", "remove", "Common", "--yes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(floor_count(&state), 1, "Common2 lost its floor");
    let s = stdout(&fx.pkg(&["repo", "list", "--trust"]));
    assert!(s.contains("seen     root v1"), "{s}");

    let out = fx.pkg(&["repo", "remove", "Common2", "--yes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(floor_count(&state), 0);
}

/// A kept anchor keeps its floor: a re-add of it is the same trust
/// relationship and resumes the rollback defence instead of first contact.
#[test]
fn remove_keep_anchor_keeps_the_floor() {
    let fx = Fixture::with_repos(&["Common"]);
    let state = fx.state_root();
    assert!(fx.add("Common").status.success());
    assert!(fx.pkg(&["list", "--all"]).status.success());
    assert_eq!(floor_count(&state), 1);

    let out = fx.pkg(&["repo", "remove", "Common", "--keep-anchor", "--yes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(floor_count(&state), 1);
    assert!(fx.add("Common").status.success());
    let s = stdout(&fx.pkg(&["repo", "list", "--trust"]));
    assert!(s.contains("seen     root v1"), "{s}");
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
    let fx = base_and_common();
    assert!(fx.add("Base").status.success());
    assert!(fx.add("Common").status.success());

    let out = fx.pkg(&["repo", "remove", "Base", "--yes"]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("Common"), "{}", stderr(&out));
    assert!(fx.repos_dir.join("10-base.toml").exists(), "refused remove deleted it anyway");

    // --force is the documented override, and the config is then dangling.
    let out = fx.pkg(&["repo", "remove", "Base", "--yes", "--force"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("WARNING: Common still consume(s) it"), "{}", stdout(&out));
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
fn list_notes_hidden_disabled_repos_only_when_some_are_hidden() {
    let fx = Fixture::with_repos(&["Base", "Common"]);
    assert!(fx.add("Base").status.success());
    let out = fx.pkg(&["repo", "list"]);
    assert!(!stdout(&out).contains("disabled repo"), "{}", stdout(&out));

    let sha = fx.anchor_sha("Common");
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &sha, "--disabled"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = fx.pkg(&["repo", "list"]);
    assert!(stdout(&out).contains("\n1 disabled repo(s) not shown; pass --all."), "{}", stdout(&out));
    let out = fx.pkg(&["repo", "list", "--all"]);
    assert!(!stdout(&out).contains("disabled repo"), "{}", stdout(&out));
}

/// F3 (review 2026-10-27): an enabled provenance-only repo was counted as
/// "disabled".
#[test]
fn list_counts_provenance_only_repos_apart_from_disabled_ones() {
    let fx = Fixture::with_repos(&[]);
    let drop_in = |name: &str, body: &str| {
        let tree = fx.serve_root.join(name);
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(
            fx.repos_dir.join(format!("{name}.toml")),
            format!("name = \"{name}\"\npath = \"{}\"\n{body}", tree.display()),
        )
        .unwrap();
    };
    drop_in("Buildroot", "enabled = true\nprovenance_only = true\n");
    let out = fx.pkg(&["repo", "list"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("1 provenance-only repo(s) not shown; pass --all."), "{}", stdout(&out));
    assert!(!stdout(&out).contains("disabled"), "{}", stdout(&out));

    drop_in("Parked", "enabled = false\n");
    let out = fx.pkg(&["repo", "list"]);
    assert!(stdout(&out).contains("1 disabled and 1 provenance-only repo(s) not shown"), "{}", stdout(&out));
    let out = fx.pkg(&["repo", "list", "--all"]);
    let row = stdout(&out).lines().find(|l| l.starts_with("Buildroot")).map(str::to_string).unwrap_or_default();
    assert!(row.contains("prov"), "{}", stdout(&out));
}

#[test]
fn list_prints_a_consumes_line_only_for_a_repo_with_edges() {
    let fx = Fixture::with_repos(&["Base", "Common"]);
    assert!(fx.add("Base").status.success());
    assert!(fx.add("Common").status.success());
    let out = fx.pkg(&["repo", "list"]);
    assert!(!stdout(&out).contains("  consumes"), "{}", stdout(&out));

    let fx = base_and_common();
    assert!(fx.add("Base").status.success());
    assert!(fx.add("Common").status.success());
    let out = fx.pkg(&["repo", "list"]);
    assert_eq!(stdout(&out).matches("  consumes").count(), 1, "{}", stdout(&out));
    assert!(stdout(&out).contains("  consumes Base\n"), "{}", stdout(&out));
}

#[test]
fn list_json_gives_each_repo_its_own_config_path() {
    let fx = Fixture::with_repos(&["Base", "Common"]);
    assert!(fx.add("Base").status.success());
    assert!(fx.add("Common").status.success());
    let out = fx.pkg(&["repo", "list", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    for (r, file) in v["repos"].as_array().unwrap().iter().zip(["20-common.toml", "10-base.toml"]) {
        assert_eq!(r["config_path"], fx.repos_dir.join(file).display().to_string(), "{r}");
    }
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
    assert!(stderr(&out).contains("Base is consumed by Common"), "{}", stderr(&out));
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
fn remove_refuses_a_name_two_drop_ins_carry() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    let parked = std::fs::read_to_string(fx.repos_dir.join("10-common.toml"))
        .unwrap()
        .replace("enabled = true", "enabled = false")
        .replace("priority = 10", "priority = 30");
    std::fs::write(fx.repos_dir.join("30-common.toml"), parked).unwrap();

    let out = fx.pkg(&["repo", "remove", "Common", "--yes"]);
    assert!(!out.status.success(), "{}", stdout(&out));
    let e = stderr(&out);
    assert!(e.contains("10-common.toml") && e.contains("30-common.toml"), "{e}");
    assert!(fx.repos_dir.join("10-common.toml").exists());
    assert!(fx.repos_dir.join("30-common.toml").exists());
    assert!(fx.repos_dir.parent().unwrap().join("common.root.json").exists());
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
fn fs_extra_copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if src.is_dir() {
            fs_extra_copy(&src, &dst);
        } else {
            std::fs::copy(&src, &dst).unwrap();
        }
    }
}

/// A served repo that has rotated once, the 2026-10-03 cutover shape: v1 one
/// online key, v2 an offline root key and a clerk, co-signed by the v1 key.
/// Returns the fixture and the sha256 of 1.root.json and 2.root.json.
fn rotated(name: &str) -> (Fixture, String, String) {
    let (fx, v1, v2, _) = rotated_keyed(name);
    (fx, v1, v2)
}

/// [`rotated`], also returning the v1 key that signed `hi`.
fn rotated_keyed(name: &str) -> (Fixture, String, String, String) {
    let tmp = tempfile::tempdir().unwrap();
    let serve_root = tmp.path().join("srv");
    let repo_root = serve_root.join(name);
    std::fs::create_dir_all(&repo_root).unwrap();
    let online = support::RepoKey::fresh();
    let content = b"#!/bin/sh\necho hi\n";
    let m = support::manifest_with_one_file("hi", "1.0.0", "/usr/bin/hi", content);
    let (m, bytes) = support::build_payload(m, "/usr/bin/hi", content);
    let items = [support::publish_item(&m, &bytes)];
    let pins = PinSet { current: support::current_of(&items), ..Default::default() };
    support::publish_pinned(&repo_root, &items, pins, &online);
    let v1 = rotate_to(&repo_root, &online.tuf, 2);
    let fx = serve(tmp, serve_root);
    let v2 = sha256_hex(&std::fs::read(repo_root.join("metadata/2.root.json")).unwrap());
    (fx, v1, v2, online.public_hex())
}

/// Install `version` naming a fresh offline root and clerk, signed by them and
/// by `old_root`; returns the sha256 of the root it replaces.
fn rotate_to(repo_root: &Path, old_root: &pkg_tuf::Signer, version: u64) -> String {
    use pkg_tuf::RoleName;
    let meta = repo_root.join("metadata");
    let prev_path = meta.join(format!("{}.root.json", version - 1));
    let prev_bytes = std::fs::read(&prev_path).unwrap();
    let (offline, clerk) = (fresh_signer(), fresh_signer());
    let mut r = pkg_tuf::verify_root(&prev_bytes, None).unwrap();
    r.version = version;
    r.keys.clear();
    r.roles.clear();
    pkg_tuf::enroll(&mut r, RoleName::Root, &offline).unwrap();
    for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        pkg_tuf::enroll(&mut r, role, &clerk).unwrap();
    }
    let env = old_root.cosign(offline.sign_role(r).unwrap()).unwrap();
    let bytes = env.to_json_bytes().unwrap();
    repo_server::Repo::open(repo_root).unwrap().install_root(&bytes, &clerk).unwrap();
    sha256_hex(&prev_bytes)
}

fn json(out: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", stdout(out)))
}

#[test]
fn a_retired_clerks_packages_are_refused_once_pinned_past_it() {
    // `hi` was signed by the v1 online key; v2 enrolled a new clerk. The
    // client pins v2, and roots before the anchor bring no keys.
    let (fx, _, v2) = rotated("Common");
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &v2]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("WARNING: packages signed by"), "{}", stdout(&out));
    assert!(!fx.repos_dir.parent().unwrap().join("common.roots").exists());
    let out = fx.pkg(&["--json", "repo", "add", &fx.url("Common"), "--name", "Again", "--fingerprint", &v2, "--dry-run"]);
    assert_eq!(json(&out)["refused_clerks"].as_array().map(Vec::len), Some(1), "{}", stdout(&out));
    let out = fx.pkg(&["install", "hi"]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("hi/bin 1.0.0-1 is signed by"), "{}", stderr(&out));
    assert!(stderr(&out).contains("--trust-key"), "{}", stderr(&out));
}

/// MINOR-4 of the 2026-10-27 release review: compose names keys of its own,
/// and the per-repo manifest check must take them too, or the build a
/// retired clerk signed is refused by the advice it is given.
#[test]
fn a_compose_trust_key_reaches_the_manifest_check() {
    let (fx, _, v2, old) = rotated_keyed("Common");
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &v2]);
    assert!(out.status.success(), "{}", stderr(&out));
    let target = fx.repos_dir.parent().unwrap().join("composed");
    let compose = |extra: &[&str]| {
        let mut a = vec!["compose", "root", "--output", target.to_str().unwrap(), "--closure", "hi"];
        a.extend_from_slice(extra);
        fx.pkg(&a)
    };
    let stranger = support::RepoKey::fresh().public_hex();
    let out = compose(&["--trust-key", &stranger]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("is signed by"), "{}", stderr(&out));
    let out = compose(&["--trust-key", &old]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(target.join("usr/bin/hi").is_file());
}

/// The case a clerk rotation leaves behind: added with the published
/// fingerprint of the root before the rotation, the repo still installs what
/// the retired clerk signed, from the roots `repo add` saved and never from
/// the mirror.
#[test]
fn an_older_fingerprint_saves_its_roots_and_keeps_their_clerk() {
    let (fx, v1, _) = rotated("Common");
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &v1]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stdout(&out).contains("WARNING: packages signed by"), "{}", stdout(&out));
    let etc = fx.repos_dir.parent().unwrap().to_path_buf();
    assert_eq!(sha256_hex(&std::fs::read(etc.join("common.roots/1.root.json")).unwrap()), v1);
    assert!(stdout(&out).contains(&format!("common.roots/1.root.json (sha256 {v1})")), "{}", stdout(&out));
    let out = fx.pkg(&["install", "--dry-run", "hi"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = fx.pkg(&["repo", "list", "--trust"]);
    assert!(stdout(&out).contains(&format!("saved    root v1 sha256 {v1}\n")), "{}", stdout(&out));

    // A saved root that does not lead into the anchor is ignored, loudly.
    std::fs::write(etc.join("common.roots/1.root.json"), b"{}").unwrap();
    let out = fx.pkg(&["install", "--dry-run", "hi"]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("do not lead into the anchor"), "{}", stderr(&out));
    let out = fx.pkg(&["repo", "list", "--trust"]);
    assert!(stdout(&out).contains("saved    root v1 sha256"), "{}", stdout(&out));
    assert!(stdout(&out).contains("(does not lead into the anchor; ignored)"), "{}", stdout(&out));

    // --json names what it saves.
    let out = fx.pkg(&["--json", "repo", "add", &fx.url("Common"), "--name", "Again", "--fingerprint", &v1, "--dry-run"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let v = json(&out);
    assert_eq!(v["saved_roots"][0]["root_version"], 1);
    assert_eq!(v["saved_roots"][0]["sha256"], v1);
    assert_eq!(v["refused_clerks"], serde_json::json!([]));

    let out = fx.pkg(&["repo", "remove", "Common", "--yes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!etc.join("common.roots").exists(), "the saved roots outlived the repo");
}

#[test]
fn a_trust_key_admits_a_retired_clerks_build_for_one_run() {
    let (fx, _, v2, old) = rotated_keyed("Common");
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &v2]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = fx.pkg(&["install", "--dry-run", "hi", "--trust-key", &old]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains("for this run only (--trust-key)"), "{}", stderr(&out));
    let out = fx.pkg(&["install", "--dry-run", "hi"]);
    assert!(!out.status.success(), "the key outlived its run: {}", stdout(&out));
    let out = fx.pkg(&["install", "--dry-run", "hi", "--trust-key", &"ab".repeat(32)]);
    assert!(!out.status.success(), "an unrelated key admitted it: {}", stdout(&out));
}

#[test]
fn add_pins_the_newest_root_not_1_root_json() {
    let (fx, v1, v2) = rotated("Common");
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &v2]);
    assert!(out.status.success(), "{}", stderr(&out));
    let anchor = fx.repos_dir.parent().unwrap().join("common.root.json");
    assert_eq!(sha256_hex(&std::fs::read(&anchor).unwrap()), v2, "pinned something other than 2.root.json");
    assert_ne!(v1, v2);
}

#[test]
fn a_fingerprint_of_the_older_root_still_authenticates_and_says_which() {
    let (fx, v1, v2) = rotated("Common");
    let out = fx.pkg(&["--json", "repo", "add", &fx.url("Common"), "--fingerprint", &v1, "--dry-run"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let v = json(&out);
    assert_eq!(v["root_version"], 2);
    assert_eq!(v["matched_version"], 1);
    assert_eq!(v["authenticated"], true);
    assert_eq!(v["fingerprint"], v2);

    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &v1, "--dry-run"]);
    assert!(stdout(&out).contains("matches root version 1"), "{}", stdout(&out));
    assert!(stdout(&out).contains("metadata/2.root.json (newest"), "{}", stdout(&out));
}

#[test]
fn a_fingerprint_of_no_root_in_the_chain_refuses() {
    let (fx, _, v2) = rotated("Common");
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &"ab".repeat(32)]);
    assert!(!out.status.success());
    let e = stderr(&out);
    assert!(e.contains("fingerprint mismatch") && e.contains(&v2) && e.contains("root version 2"), "{e}");
    assert!(!fx.repos_dir.parent().unwrap().join("common.root.json").exists());
}

/// A substituted anchor is reported as one, before any check that reads what
/// the (possibly forged) repo attests and steers the operator toward a flag.
#[test]
fn a_wrong_fingerprint_is_reported_before_the_name_clash() {
    let fx = Fixture::with_repos(&["Common"]);
    assert!(fx.add("Common").status.success());
    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &"ab".repeat(32)]);
    assert!(!out.status.success());
    let e = stderr(&out);
    assert!(e.contains("fingerprint mismatch") && !e.contains("already configured"), "{e}");
}

/// The matched version is the version the root declares, not its position in
/// the walk: a 1.root.json declaring version 3 is version 3.
#[test]
fn the_matched_version_is_the_roots_declared_version() {
    let tmp = tempfile::tempdir().unwrap();
    let serve_root = tmp.path().join("srv");
    let repo_root = serve_root.join("Common");
    std::fs::create_dir_all(&repo_root).unwrap();
    let online = support::RepoKey::fresh();
    let content = b"#!/bin/sh\necho hi\n";
    let m = support::manifest_with_one_file("hi", "1.0.0", "/usr/bin/hi", content);
    let (m, bytes) = support::build_payload(m, "/usr/bin/hi", content);
    let items = [support::publish_item(&m, &bytes)];
    let pins = PinSet { current: support::current_of(&items), ..Default::default() };
    support::publish_pinned(&repo_root, &items, pins, &online);
    let first = repo_root.join("metadata/1.root.json");
    let mut r = pkg_tuf::verify_root(&std::fs::read(&first).unwrap(), None).unwrap();
    r.version = 3;
    let v3 = online.tuf.sign_role(r).unwrap().to_json_bytes().unwrap();
    std::fs::write(&first, &v3).unwrap();
    let fx = serve(tmp, serve_root);
    let sha = sha256_hex(&v3);

    let out = fx.pkg(&["--json", "repo", "add", &fx.url("Common"), "--fingerprint", &sha, "--dry-run"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let v = json(&out);
    assert_eq!(v["root_version"], 3);
    assert_eq!(v["matched_version"], 3);

    let out = fx.pkg(&["repo", "add", &fx.url("Common"), "--fingerprint", &sha, "--dry-run"]);
    assert!(stdout(&out).contains("matches the fingerprint you supplied"), "{}", stdout(&out));
}

#[test]
fn list_trust_shows_the_anchor_and_the_current_root() {
    let fx = Fixture::with_repos(&["Common"]);
    let before = fx.anchor_sha("Common");
    assert!(fx.add("Common").status.success());

    // Offline by default: no trust rows without the flag.
    let out = fx.pkg(&["repo", "list"]);
    assert!(!stdout(&out).contains("anchor   "), "{}", stdout(&out));

    let out = fx.pkg(&["repo", "list", "--trust"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let s = stdout(&out);
    assert!(s.contains(&format!("anchor   root v1 sha256 {before}")), "{s}");
    assert!(s.contains(&format!("current  root v1 sha256 {before}")), "{s}");
    assert!(s.contains("seen     nothing recorded yet"), "{s}");

    let v = json(&fx.pkg(&["--json", "repo", "list", "--trust"]));
    let t = &v["repos"][0]["trust"];
    assert_eq!(t["anchor"]["root_version"], 1);
    assert_eq!(t["current"]["sha256"], before);
}

#[test]
fn list_trust_walks_past_an_old_anchor_to_the_rotated_root() {
    // Pinned at v1 before the repo rotated: the machine-side picture after a
    // cutover, until the anchor package catches up.
    let tmp = tempfile::tempdir().unwrap();
    let serve_root = tmp.path().join("srv");
    let repo_root = serve_root.join("Common");
    std::fs::create_dir_all(&repo_root).unwrap();
    let online = support::RepoKey::fresh();
    let content = b"#!/bin/sh\necho hi\n";
    let m = support::manifest_with_one_file("hi", "1.0.0", "/usr/bin/hi", content);
    let (m, bytes) = support::build_payload(m, "/usr/bin/hi", content);
    let items = [support::publish_item(&m, &bytes)];
    let pins = PinSet { current: support::current_of(&items), ..Default::default() };
    support::publish_pinned(&repo_root, &items, pins, &online);
    let fx = serve(tmp, serve_root);
    assert!(fx.add("Common").status.success());
    rotate_to(&repo_root, &online.tuf, 2);
    let v2 = sha256_hex(&std::fs::read(repo_root.join("metadata/2.root.json")).unwrap());

    let s = stdout(&fx.pkg(&["repo", "list", "--trust"]));
    assert!(s.contains("anchor   root v1"), "{s}");
    assert!(s.contains(&format!("current  root v2 sha256 {v2}")), "{s}");
}

/// Each row stands alone: a recorded floor shows, and a row whose walk or
/// anchor fails says why on that row while the rest still print, exit 0.
#[test]
fn list_trust_reports_a_floor_and_every_failure_on_its_own_row() {
    let fx = base_and_common();
    assert!(fx.add("Base").status.success());
    assert!(fx.add("Common").status.success());
    let out = fx.pkg(&["list", "--all"]);
    assert!(out.status.success(), "{}", stderr(&out));
    std::fs::write(fx.serve_root.join("Common/metadata/2.root.json"), b"not a root").unwrap();
    let etc = fx.repos_dir.parent().unwrap();
    std::fs::write(
        fx.repos_dir.join("40-gone.toml"),
        format!(
            "name = \"Gone\"\nurl = \"{}\"\ntuf_root = \"{}\"\npriority = 40\n",
            fx.url("Base"),
            etc.join("gone.root.json").display()
        ),
    )
    .unwrap();
    std::fs::write(
        fx.repos_dir.join("50-local.toml"),
        format!("name = \"Local\"\npath = \"{}\"\npriority = 50\n", etc.join("local").display()),
    )
    .unwrap();

    let out = fx.pkg(&["repo", "list", "--trust"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let s = stdout(&out);
    let row = |name: &str| -> String {
        let mut lines = s.lines().skip_while(|l| !l.starts_with(&format!("{name} ")));
        let head = lines.next().unwrap_or_else(|| panic!("no {name} row: {s}"));
        std::iter::once(head).chain(lines.take_while(|l| l.starts_with(' '))).collect::<Vec<_>>().join("\n")
    };
    let base = row("Base");
    assert!(base.contains("seen     root v1") && base.contains("current  root v1"), "{base}");
    let common = row("Common");
    assert!(common.contains("seen     root v1"), "{common}");
    assert!(common.contains("current  unavailable: ") && common.contains("2.root.json"), "{common}");
    let gone = row("Gone");
    assert!(gone.contains("anchor   unavailable: ") && gone.contains("gone.root.json"), "{gone}");
    let local = row("Local");
    assert!(local.contains("current  unavailable: local repo, nothing to walk"), "{local}");

    let v = json(&fx.pkg(&["--json", "repo", "list", "--trust"]));
    let by = |n: &str| v["repos"].as_array().unwrap().iter().find(|r| r["name"] == n).unwrap()["trust"].clone();
    assert_eq!(by("Base")["seen_root_version"], 1);
    assert!(by("Common")["current"]["error"].as_str().unwrap().contains("2.root.json"));
    assert_eq!(by("Local")["seen_root_version"], serde_json::Value::Null);
}

/// A clerk enrolled by a rotation past the pinned anchor: once any command
/// has refreshed the repo and walked to it, the offline SBOM lookup credits
/// that clerk's packages to the repo instead of reading NOASSERTION.
#[test]
fn a_clerk_enrolled_past_the_anchor_is_credited_once_a_refresh_walked_to_it() {
    use pkg_tuf::RoleName;
    let tmp = tempfile::tempdir().unwrap();
    let serve_root = tmp.path().join("srv");
    let repo_root = serve_root.join("Common");
    std::fs::create_dir_all(&repo_root).unwrap();
    let online = support::RepoKey::fresh();
    let content = b"#!/bin/sh\necho hi\n";
    let m = support::manifest_with_one_file("hi", "1.0.0", "/usr/bin/hi", content);
    let (m, bytes) = support::build_payload(m, "/usr/bin/hi", content);
    let items = [support::publish_item(&m, &bytes)];
    let pins = PinSet { current: support::current_of(&items), ..Default::default() };
    support::publish_pinned(&repo_root, &items, pins, &online);
    let fx = serve(tmp, serve_root);
    assert!(fx.add("Common").status.success());

    let clerk_key = pkg_sign::PrivateKey::from_bytes([42; 32]);
    let clerk = pkg_tuf::Signer::new(clerk_key.clone()).unwrap();
    let offline = fresh_signer();
    let v1 = std::fs::read(repo_root.join("metadata/1.root.json")).unwrap();
    let mut r = pkg_tuf::verify_root(&v1, None).unwrap();
    r.version = 2;
    r.keys.clear();
    r.roles.clear();
    pkg_tuf::enroll(&mut r, RoleName::Root, &offline).unwrap();
    for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        pkg_tuf::enroll(&mut r, role, &clerk).unwrap();
    }
    let v2 = online.tuf.cosign(offline.sign_role(r).unwrap()).unwrap().to_json_bytes().unwrap();
    repo_server::Repo::open(&repo_root).unwrap().install_root(&v2, &clerk).unwrap();

    let mut installed = support::manifest_with_one_file("new", "1.0.0", "/usr/bin/new", b"x");
    installed.signature.public_key = pkg_sign::encode_pubkey(&clerk_key.public_key());
    installed.signature.value = pkg_sign::sign(&clerk_key, &installed).to_hex();
    support::seed_installed(&fx.state_root(), &[installed]);
    let supplier = |fx: &Fixture| {
        let out = fx.pkg(&["sbom"]);
        assert!(out.status.success(), "{}", stderr(&out));
        let v = json(&out);
        let p = v["packages"].as_array().unwrap().iter().find(|p| {
            p["name"].as_str().is_some_and(|n| n.starts_with("new/"))
        });
        p.unwrap()["supplier"].as_str().unwrap().to_string()
    };
    assert_eq!(supplier(&fx), "NOASSERTION", "no refresh has seen v2 yet");

    let out = fx.pkg(&["list", "--all"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let kept: Vec<_> = std::fs::read_dir(fx.state_root().join("trust"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "roots"))
        .map(|e| e.path().join("2.root.json"))
        .collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(std::fs::read(&kept[0]).unwrap(), v2, "kept as served");
    assert_eq!(supplier(&fx), format!("Organization: {}", fx.url("Common")));
}
