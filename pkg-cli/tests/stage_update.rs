//! `pkg stage-update` end-to-end against the real binary.
//!
//! The claim worth testing is not "bytes were downloaded" but the round trip:
//! staged blobs actually satisfy a later install, so the expensive half really
//! did move off the upgrade's critical path.

use std::process::Output;

use pkg_format::Manifest;

mod support;
use support::{fixture_manifest, pkg_bin};

/// A repo whose payload blobs really exist, so a plan can be materialized.
struct Repo {
    _tmp: tempfile::TempDir,
    root: std::path::PathBuf,
    state_root: std::path::PathBuf,
    repos_dir: std::path::PathBuf,
    cache_home: std::path::PathBuf,
}

impl Repo {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let state_root = tmp.path().join("state");
        let repos_dir = tmp.path().join("repos.d");
        let cache_home = tmp.path().join("cache");
        for d in [&root.join("metadata"), &state_root, &repos_dir, &cache_home] {
            std::fs::create_dir_all(d).unwrap();
        }
        Self { _tmp: tmp, root, state_root, repos_dir, cache_home }
    }

    /// Publish a manifest plus a real payload blob whose digest matches.
    fn publish(&self, name: &str, version: &str, release: u32, body: &[u8]) -> Manifest {
        let mut m = fixture_manifest(name, version);
        m.package.release = release;
        m.payload.sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(body));
        m.payload.size = body.len() as u64;
        support::write_manifest_canonical(&self.root, &m);
        let p = repo_layout::data_path(&self.root, &m.payload.sha256).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
        m
    }

    /// Publish with a REAL tar.zst payload and a signature, so the manifest
    /// can be extracted and verified rather than merely resolved. Returns the
    /// manifest and the trust-anchor pubkey for `--trust-key`.
    fn publish_real(
        &self,
        name: &str,
        version: &str,
        release: u32,
        abs_path: &str,
        content: &[u8],
    ) -> (Manifest, String) {
        use pkg_format::{FileEntry, RegularFile};
        let mut m = fixture_manifest(name, version);
        m.package.release = release;
        m.files = vec![FileEntry::Regular(RegularFile {
            path: abs_path.into(),
            mode: 0o755,
            sha256: hex::encode(<sha2::Sha256 as sha2::Digest>::digest(content)),
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        })];

        let staging = tempfile::tempdir().unwrap();
        let staged = staging.path().join(abs_path.trim_start_matches('/'));
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::write(&staged, content).unwrap();
        let mut buf: Vec<u8> = Vec::new();
        pkg_payload::write_payload(staging.path(), &m, &mut buf).unwrap();
        m.payload.size = buf.len() as u64;
        m.payload.sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&buf));

        let (pk, sk) = pkg_sign::generate();
        m.signature.public_key = pkg_sign::encode_pubkey(&pk);
        m.signature.value = pkg_sign::sign(&sk, &m).to_hex();

        support::write_manifest_canonical(&self.root, &m);
        support::write_payload_canonical(&self.root, &m.payload.sha256, &buf);
        (m, pkg_sign::encode_pubkey(&pk))
    }

    fn install(&self, m: &Manifest) {
        let mut state = pkg_state::open(&self.state_root).unwrap();
        let mut tx = state.begin_transaction().unwrap();
        tx.add(m.clone()).unwrap();
        tx.commit().unwrap();
    }

    fn provisional(&self, pins: &[(&str, &str, u32)]) {
        let entries: Vec<String> = pins
            .iter()
            .map(|(n, v, r)| format!("\"{n}\":{{\"version\":\"{v}\",\"release\":{r}}}"))
            .collect();
        std::fs::write(
            self.root.join("metadata/provisional_pins.json"),
            format!("{{\"pins\":{{{}}}}}", entries.join(",")),
        )
        .unwrap();
    }

    fn run(&self, sub: &[&str]) -> Output {
        self.run_as(None, sub)
    }

    /// `home` overrides $HOME and clears XDG_CACHE_HOME, standing in for a
    /// different user running the command -- which is what `sudo` produces.
    fn run_as(&self, home: Option<&std::path::Path>, sub: &[&str]) -> Output {
        let mut args: Vec<String> = vec![
            "--repo".into(),
            self.root.to_str().unwrap().into(),
            "--state-root".into(),
            self.state_root.to_str().unwrap().into(),
            "--repos-dir".into(),
            self.repos_dir.to_str().unwrap().into(),
        ];
        args.extend(sub.iter().map(|s| s.to_string()));
        let mut cmd = std::process::Command::new(pkg_bin());
        cmd.args(&args);
        match home {
            // Metadata cache still follows $HOME; pin it into the tempdir so
            // the test never touches the developer's real cache.
            None => {
                cmd.env("XDG_CACHE_HOME", &self.cache_home);
            }
            Some(h) => {
                cmd.env_remove("XDG_CACHE_HOME").env("HOME", h);
            }
        }
        cmd.output().expect("spawn pkg")
    }

    /// Staged blobs follow the state root, so an operator staging and root
    /// applying land on the same directory regardless of whose HOME is set.
    fn blobs_dir(&self) -> std::path::PathBuf {
        self.state_root.join("cache/blobs")
    }

    fn staged_count(&self) -> usize {
        let data = self.blobs_dir().join("data");
        let mut n = 0;
        let mut stack = vec![data];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    n += 1;
                }
            }
        }
        n
    }
}

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn ok(out: &Output) -> String {
    assert!(
        out.status.success(),
        "expected success\nstdout: {}\nstderr: {}",
        stdout_of(out),
        String::from_utf8_lossy(&out.stderr)
    );
    stdout_of(out)
}

/// Staging is the upgrade plan, and a bare upgrade installs a member added to
/// a set root; staging must fetch it too, or the upgrade misses the cache.
#[test]
fn staging_fetches_a_member_added_to_a_set_root() {
    let repo = Repo::new();
    repo.install(&repo.publish("grep", "3.12", 11, b"grep-bytes"));
    repo.publish("htop", "3.4.1", 2, b"htop-bytes");
    repo.provisional(&[("grep", "3.12", 11), ("htop", "3.4.1", 2)]);
    std::fs::write(
        repo.root.join("metadata/sets.json"),
        r#"{"schema":1,"sets":{"console":{"members":["grep","htop"]}}}"#,
    )
    .unwrap();
    let mut state = pkg_state::open(&repo.state_root).unwrap();
    state.update_roots(|roots| roots.add_set("console")).unwrap();
    drop(state);

    ok(&repo.run(&["--config", support::empty_config().to_str().unwrap(), "stage-update"]));
    assert_eq!(repo.staged_count(), 1, "only htop's blob is new work");
}

/// A dry run reports the work and writes nothing -- the flag exists so an
/// operator on a metered link can find out the size first.
#[test]
fn dry_run_reports_without_downloading() {
    let repo = Repo::new();
    repo.install(&repo.publish("grep", "3.11", 1, b"old-bytes"));
    repo.publish("grep", "3.12", 11, b"new-bytes-are-longer");
    repo.provisional(&[("grep", "3.12", 11)]);

    let out = ok(&repo.run(&["stage-update", "--dry-run"]));
    assert!(out.contains("would stage"), "{out}");
    assert_eq!(repo.staged_count(), 0, "dry run must not write blobs");
}

#[test]
fn staging_writes_the_blobs_the_plan_needs() {
    let repo = Repo::new();
    repo.install(&repo.publish("grep", "3.11", 1, b"old-bytes"));
    let newer = repo.publish("grep", "3.12", 11, b"new-bytes");
    repo.provisional(&[("grep", "3.12", 11)]);

    let out = ok(&repo.run(&["stage-update"]));
    assert!(out.contains("staged"), "{out}");
    let staged = repo_layout::data_path(&repo.blobs_dir(), &newer.payload.sha256).unwrap();
    assert!(staged.is_file(), "the pinned payload is staged");
    assert_eq!(std::fs::read(staged).unwrap(), b"new-bytes");
}

#[test]
fn staging_named_packages_stages_only_those() {
    let repo = Repo::new();
    repo.install(&repo.publish("grep", "3.11", 1, b"old-grep"));
    repo.install(&repo.publish("sed", "4.8", 1, b"old-sed"));
    let grep = repo.publish("grep", "3.12", 11, b"new-grep");
    let sed = repo.publish("sed", "4.9", 1, b"new-sed");
    repo.provisional(&[("grep", "3.12", 11), ("sed", "4.9", 1)]);
    let staged = |m: &Manifest| {
        repo_layout::data_path(&repo.blobs_dir(), &m.payload.sha256).unwrap().is_file()
    };

    let sub = format!("grep/{}", grep.package.subpkg);
    ok(&repo.run(&["stage-update", &sub]));
    assert!(staged(&grep) && !staged(&sed));
    ok(&repo.run(&["stage-update", "sed"]));
    assert!(staged(&sed));
}

#[test]
fn staging_a_name_that_is_not_installed_fails() {
    let repo = Repo::new();
    repo.install(&repo.publish("grep", "3.11", 1, b"old-grep"));
    repo.provisional(&[("grep", "3.11", 1)]);
    let out = repo.run(&["stage-update", "grpe"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not installed"));
}

/// Running it twice must not re-download: already-staged blobs are the whole
/// reason to keep them.
#[test]
fn staging_is_idempotent() {
    let repo = Repo::new();
    repo.install(&repo.publish("grep", "3.11", 1, b"old-bytes"));
    repo.publish("grep", "3.12", 11, b"new-bytes");
    repo.provisional(&[("grep", "3.12", 11)]);

    ok(&repo.run(&["stage-update"]));
    let after_first = repo.staged_count();
    let out = ok(&repo.run(&["stage-update"]));
    assert!(out.contains("nothing to stage"), "{out}");
    assert_eq!(repo.staged_count(), after_first);
}

/// The round trip that justifies the feature: stage the bytes, take the
/// repo's copy away, and a real materialization still succeeds from the
/// staged cache alone.
///
/// Driven through `compose root`, which extracts real payloads into a target
/// directory. `pkg upgrade` would be the more obvious verb but has no
/// `--root`, so an apply would run against the live filesystem -- not
/// something a test may do.
#[test]
fn a_staged_blob_satisfies_a_later_materialization_without_the_repo_payload() {
    let repo = Repo::new();
    let content = b"#!/bin/sh\necho staged\n";
    // The older build is only ever in local state, never published: `compose`
    // resolves the current set by sole-or-refuse rather than through the pin
    // file, so a second published N-V-R of one name would read as ambiguous.
    let mut old = fixture_manifest("hello", "1.0.0");
    old.payload.sha256 = support::placeholder_digest("hello", "1.0.0");
    repo.install(&old);
    let (newer, trust_key) = repo.publish_real("hello", "2.0.0", 1, "/usr/bin/hello", content);
    repo.provisional(&[("hello", "2.0.0", 1)]);

    ok(&repo.run(&["stage-update"]));

    // Only the staged copy remains, so a successful compose proves the staged
    // bytes are what satisfied it.
    std::fs::remove_file(repo_layout::data_path(&repo.root, &newer.payload.sha256).unwrap())
        .unwrap();

    let target = repo._tmp.path().join("rootfs");
    let out = repo.run(&[
        "compose",
        "root",
        "--output",
        target.to_str().unwrap(),
        "--closure",
        "hello",
        "--trust-key",
        &trust_key,
    ]);
    assert!(
        out.status.success(),
        "compose should materialize from staged bytes\nstdout: {}\nstderr: {}",
        stdout_of(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(target.join("usr/bin/hello")).unwrap(),
        content,
        "the staged payload is what landed"
    );
}

/// Control for the test above: with neither a repo payload nor a staged copy,
/// the same compose must fail. Without this, the round trip could be passing
/// for some unrelated reason.
#[test]
fn without_staging_the_same_materialization_fails() {
    let repo = Repo::new();
    let content = b"#!/bin/sh\necho staged\n";
    let (newer, trust_key) = repo.publish_real("hello", "2.0.0", 1, "/usr/bin/hello", content);
    repo.provisional(&[("hello", "2.0.0", 1)]);
    std::fs::remove_file(repo_layout::data_path(&repo.root, &newer.payload.sha256).unwrap())
        .unwrap();

    let target = repo._tmp.path().join("rootfs");
    let out = repo.run(&[
        "compose",
        "root",
        "--output",
        target.to_str().unwrap(),
        "--closure",
        "hello",
        "--trust-key",
        &trust_key,
    ]);
    // And it must fail for the RIGHT reason -- missing payload bytes, not a
    // resolution problem that would make the round trip above prove nothing.
    assert!(!out.status.success(), "no bytes anywhere must fail: {}", stdout_of(&out));
    let err = String::from_utf8_lossy(&out.stderr).to_lowercase();
    assert!(
        err.contains("payload") || err.contains(&newer.payload.sha256),
        "expected a payload-not-found failure, got: {err}"
    );
}

/// Staging pins bytes for a plan that may never be applied, so the cache has
/// to be shrinkable. --prune drops what the current plan does not name.
#[test]
fn prune_drops_blobs_the_current_plan_no_longer_needs() {
    let repo = Repo::new();
    repo.install(&repo.publish("grep", "3.11", 1, b"old-bytes"));
    let superseded = repo.publish("grep", "3.12", 11, b"staged-then-superseded");
    repo.provisional(&[("grep", "3.12", 11)]);
    ok(&repo.run(&["stage-update"]));
    assert!(repo_layout::data_path(&repo.blobs_dir(), &superseded.payload.sha256)
        .unwrap()
        .is_file());

    // The repo rolls on: the pin now names a build whose bytes were never
    // staged, stranding what was.
    repo.publish("grep", "3.13", 1, b"the-new-current");
    repo.provisional(&[("grep", "3.13", 1)]);

    let out = ok(&repo.run(&["stage-update", "--prune"]));
    assert!(out.contains("pruned"), "{out}");
    assert!(
        !repo_layout::data_path(&repo.blobs_dir(), &superseded.payload.sha256)
            .unwrap()
            .is_file(),
        "the stranded blob is gone"
    );
}

#[test]
fn prune_dry_run_reports_and_deletes_nothing() {
    let repo = Repo::new();
    repo.install(&repo.publish("grep", "3.11", 1, b"old-bytes"));
    let superseded = repo.publish("grep", "3.12", 11, b"staged-then-superseded");
    repo.provisional(&[("grep", "3.12", 11)]);
    ok(&repo.run(&["stage-update"]));
    repo.publish("grep", "3.13", 1, b"the-new-current");
    repo.provisional(&[("grep", "3.13", 1)]);

    let out = ok(&repo.run(&["stage-update", "--prune", "--dry-run"]));
    assert!(out.contains("would prune 1"), "{out}");
    assert!(repo_layout::data_path(&repo.blobs_dir(), &superseded.payload.sha256)
        .unwrap()
        .is_file());
}

#[test]
fn prune_refuses_package_names() {
    let repo = Repo::new();
    let out = repo.run(&["stage-update", "--prune", "grep"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be used with"));
}

#[test]
fn prune_keeps_what_the_plan_still_needs() {
    let repo = Repo::new();
    repo.install(&repo.publish("grep", "3.11", 1, b"old-bytes"));
    let wanted = repo.publish("grep", "3.12", 11, b"still-wanted");
    repo.provisional(&[("grep", "3.12", 11)]);
    ok(&repo.run(&["stage-update"]));

    ok(&repo.run(&["stage-update", "--prune"]));
    assert!(
        repo_layout::data_path(&repo.blobs_dir(), &wanted.payload.sha256)
            .unwrap()
            .is_file(),
        "a blob the plan still names must survive"
    );
}

#[test]
fn json_reports_counts_and_bytes() {
    let repo = Repo::new();
    repo.install(&repo.publish("grep", "3.11", 1, b"old-bytes"));
    repo.publish("grep", "3.12", 11, b"0123456789");
    repo.provisional(&[("grep", "3.12", 11)]);

    let out = ok(&repo.run(&["stage-update", "--json"]));
    let doc: serde_json::Value = serde_json::from_str(out.trim()).expect("json");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["dry_run"], false);
    assert_eq!(doc["blobs"], 1);
    assert_eq!(doc["bytes"], 10);
}

/// Nothing to do is a clean exit, not an error.
#[test]
fn nothing_to_stage_when_everything_is_at_pin() {
    let repo = Repo::new();
    let m = repo.publish("grep", "3.12", 11, b"current");
    repo.install(&m);
    repo.provisional(&[("grep", "3.12", 11)]);

    let out = ok(&repo.run(&["stage-update"]));
    assert!(out.contains("nothing to stage"), "{out}");
}

/// The incremental case, which is the normal one: a repo that rolled a single
/// package must re-stage that package's blob and reuse everything else.
#[test]
fn a_second_run_only_fetches_what_actually_changed() {
    let repo = Repo::new();
    repo.install(&repo.publish("aaa", "1.0", 1, b"aaa-old"));
    repo.install(&repo.publish("bbb", "1.0", 1, b"bbb-old"));
    let aaa = repo.publish("aaa", "2.0", 1, b"aaa-new");
    repo.publish("bbb", "2.0", 1, b"bbb-new");
    repo.provisional(&[("aaa", "2.0", 1), ("bbb", "2.0", 1)]);
    assert!(ok(&repo.run(&["stage-update"])).contains("staged 2 of 2"));

    // Only bbb moves.
    repo.publish("bbb", "3.0", 1, b"bbb-newer");
    repo.provisional(&[("aaa", "2.0", 1), ("bbb", "3.0", 1)]);

    let out = ok(&repo.run(&["stage-update"]));
    assert!(
        out.contains("staged 1 of 2"),
        "only the rolled package re-stages: {out}"
    );
    // aaa's blob is the same file from round one, untouched.
    assert_eq!(
        std::fs::read(repo_layout::data_path(&repo.blobs_dir(), &aaa.payload.sha256).unwrap())
            .unwrap(),
        b"aaa-new"
    );
}

/// A staged blob that is the wrong size is damaged, not done. Trusting it
/// would make stage-update report success and push the failure out to the
/// upgrade's extraction, which is the one place staging exists to protect.
#[test]
fn a_truncated_staged_blob_is_restaged() {
    let repo = Repo::new();
    repo.install(&repo.publish("grep", "3.11", 1, b"old-bytes"));
    let newer = repo.publish("grep", "3.12", 11, b"the-full-payload");
    repo.provisional(&[("grep", "3.12", 11)]);
    ok(&repo.run(&["stage-update"]));

    let staged = repo_layout::data_path(&repo.blobs_dir(), &newer.payload.sha256).unwrap();
    std::fs::write(&staged, b"trunc").unwrap();

    let out = ok(&repo.run(&["stage-update"]));
    assert!(out.contains("staged 1 of 1"), "the damaged blob is re-fetched: {out}");
    assert_eq!(std::fs::read(&staged).unwrap(), b"the-full-payload");
}

/// Same-size corruption survives the cheap size check by construction, so
/// --verify exists to re-hash and catch it.
#[test]
fn verify_restages_a_same_size_corruption() {
    let repo = Repo::new();
    repo.install(&repo.publish("grep", "3.11", 1, b"old-bytes"));
    let newer = repo.publish("grep", "3.12", 11, b"abcdefgh");
    repo.provisional(&[("grep", "3.12", 11)]);
    ok(&repo.run(&["stage-update"]));

    let staged = repo_layout::data_path(&repo.blobs_dir(), &newer.payload.sha256).unwrap();
    std::fs::write(&staged, b"ABCDEFGH").unwrap(); // same length, different bytes

    // The default tier cannot see this -- that is what makes --verify a
    // separate flag rather than the default.
    assert!(ok(&repo.run(&["stage-update"])).contains("nothing to stage"));

    let out = ok(&repo.run(&["stage-update", "--verify"]));
    assert!(out.contains("staged 1 of 1"), "--verify re-hashes and refetches: {out}");
    assert_eq!(std::fs::read(&staged).unwrap(), b"abcdefgh");
}

/// A blob whose bytes do not hash to the digest the manifest names is not
/// that blob. Staging must refuse it and leave nothing behind, or the cache
/// would hold known-bad bytes that every later run then treats as "present,
/// nothing to do".
///
/// The local-repo case is the one that matters: fetching from a remote runs
/// through a verifying reader already, but a local repo directory is copied
/// byte-for-byte with no check of its own.
#[test]
fn a_repo_blob_that_does_not_match_its_digest_is_refused() {
    let repo = Repo::new();
    repo.install(&repo.publish("grep", "3.11", 1, b"old-bytes"));
    let newer = repo.publish("grep", "3.12", 11, b"the-real-payload");
    repo.provisional(&[("grep", "3.12", 11)]);

    // Corrupt the repo-side blob, leaving the manifest's digest untouched.
    let repo_blob = repo_layout::data_path(&repo.root, &newer.payload.sha256).unwrap();
    std::fs::write(&repo_blob, b"not-the-real-payload").unwrap();

    let out = repo.run(&["stage-update"]);
    assert!(!out.status.success(), "staging bad bytes must fail: {}", stdout_of(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("digest mismatch"), "and say why: {err}");

    // Nothing landed, so a later run cannot mistake the corruption for a hit.
    assert!(
        !repo_layout::data_path(&repo.blobs_dir(), &newer.payload.sha256)
            .unwrap()
            .exists(),
        "a rejected blob must not be left in the cache"
    );
    assert_eq!(repo.staged_count(), 0);
}

/// The reuse contract in one test: a valid staged blob is never downloaded
/// again, even across a plan that grows.
#[test]
fn a_growing_plan_only_downloads_the_additions() {
    let repo = Repo::new();
    repo.install(&repo.publish("aaa", "1.0", 1, b"aaa-old"));
    let aaa_new = repo.publish("aaa", "2.0", 1, b"aaa-new");
    repo.provisional(&[("aaa", "2.0", 1)]);
    assert!(ok(&repo.run(&["stage-update"])).contains("staged 1 of 1"));
    let aaa_mtime = std::fs::metadata(
        repo_layout::data_path(&repo.blobs_dir(), &aaa_new.payload.sha256).unwrap(),
    )
    .unwrap()
    .modified()
    .unwrap();

    // A second package joins the installed set, so the plan grows.
    repo.install(&repo.publish("bbb", "1.0", 1, b"bbb-old"));
    repo.publish("bbb", "2.0", 1, b"bbb-new");
    repo.provisional(&[("aaa", "2.0", 1), ("bbb", "2.0", 1)]);

    let out = ok(&repo.run(&["stage-update"]));
    assert!(out.contains("staged 1 of 2"), "only the addition downloads: {out}");
    assert_eq!(
        std::fs::metadata(
            repo_layout::data_path(&repo.blobs_dir(), &aaa_new.payload.sha256).unwrap()
        )
        .unwrap()
        .modified()
        .unwrap(),
        aaa_mtime,
        "the reused blob was not rewritten"
    );
}

/// A download is published by an atomic rename, never written in place at its
/// content-addressed path. Two observable consequences are asserted here.
///
/// A failed stage must leave the destination untouched -- no partial blob at
/// the path a later run (or an upgrade) would treat as staged. And a
/// successful run must leave nothing but blobs behind: no temp file loitering
/// in the cache to be mistaken for one, or to accumulate.
#[test]
fn a_failed_download_publishes_nothing_and_leaves_no_debris() {
    let repo = Repo::new();
    repo.install(&repo.publish("grep", "3.11", 1, b"old-bytes"));
    let good = repo.publish("aaa", "1.0", 1, b"a-good-payload");
    repo.install(&good);
    let bad = repo.publish("grep", "3.12", 11, b"the-real-payload");
    repo.provisional(&[("grep", "3.12", 11), ("aaa", "1.0", 1)]);

    // Corrupt the repo-side blob so staging it fails mid-write, after bytes
    // have already been streamed.
    std::fs::write(
        repo_layout::data_path(&repo.root, &bad.payload.sha256).unwrap(),
        b"wrong-bytes-entirely",
    )
    .unwrap();

    assert!(!repo.run(&["stage-update"]).status.success());

    // Nothing at the failed blob's path: not a short file, not an empty one.
    assert!(
        !repo_layout::data_path(&repo.blobs_dir(), &bad.payload.sha256)
            .unwrap()
            .exists(),
        "a failed download must not publish a partial blob"
    );

    // And no temp debris anywhere under the cache: every file present is a
    // blob at its own digest-named path.
    for f in all_files(&repo.blobs_dir()) {
        let name = f.file_name().unwrap().to_str().unwrap().to_string();
        assert!(
            name.len() == 64 && name.bytes().all(|c| c.is_ascii_hexdigit()),
            "unexpected non-blob file left in the cache: {}",
            f.display()
        );
    }
}

fn all_files(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out
}

/// The staged cache must not be keyed on the user. Staging is something an
/// operator does; applying is something root does, and `sudo` sets HOME from
/// the target user under the default `env_reset`. A cache under $HOME meant
/// the bytes were staged to one directory and looked for in another, so the
/// staged copy was silently invisible and everything was re-fetched.
#[test]
fn staged_blobs_are_visible_to_a_different_user_than_staged_them() {
    let repo = Repo::new();
    let content = b"#!/bin/sh\necho staged\n";
    let mut old = fixture_manifest("hello", "1.0.0");
    old.payload.sha256 = support::placeholder_digest("hello", "1.0.0");
    repo.install(&old);
    let (newer, trust_key) = repo.publish_real("hello", "2.0.0", 1, "/usr/bin/hello", content);
    repo.provisional(&[("hello", "2.0.0", 1)]);

    let as_operator = repo._tmp.path().join("home-operator");
    let as_root = repo._tmp.path().join("home-root");
    std::fs::create_dir_all(&as_operator).unwrap();
    std::fs::create_dir_all(&as_root).unwrap();

    ok(&repo.run_as(Some(&as_operator), &["stage-update"]));

    // Only the staged copy can satisfy what follows.
    std::fs::remove_file(repo_layout::data_path(&repo.root, &newer.payload.sha256).unwrap())
        .unwrap();

    let target = repo._tmp.path().join("rootfs");
    let out = repo.run_as(
        Some(&as_root),
        &[
            "compose",
            "root",
            "--output",
            target.to_str().unwrap(),
            "--closure",
            "hello",
            "--trust-key",
            &trust_key,
        ],
    );
    assert!(
        out.status.success(),
        "a different user must still find the staged bytes\nstdout: {}\nstderr: {}",
        stdout_of(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(target.join("usr/bin/hello")).unwrap(), content);
}

/// A dry run installs nothing, so it must reclaim nothing. This is the
/// dangerous direction: if the reclaim ever ran before the dry-run
/// early-return, `pkg upgrade --dry-run` would silently destroy exactly what
/// `stage-update` had just fetched.
///
/// Safe to drive through the real `upgrade` because a dry run never reaches
/// the apply, and so never writes to the test host's filesystem -- which is
/// also why the successful-reclaim case cannot be tested here and is covered
/// by the unit tests on `reclaim_installed` instead.
#[test]
fn a_dry_run_upgrade_reclaims_nothing() {
    let repo = Repo::new();
    let newer = repo.publish("grep", "3.12", 11, b"payload-bytes");
    repo.install(&repo.publish("grep", "3.11", 1, b"old-bytes"));
    repo.provisional(&[("grep", "3.12", 11)]);
    ok(&repo.run(&["stage-update"]));
    let staged = repo_layout::data_path(&repo.blobs_dir(), &newer.payload.sha256).unwrap();
    assert!(staged.is_file(), "staged before the dry run");

    let out = ok(&repo.run(&["upgrade", "--dry-run"]));
    assert!(!out.contains("reclaimed"), "a dry run reclaims nothing: {out}");
    assert!(staged.is_file(), "a dry run must not touch the staged cache");
}
