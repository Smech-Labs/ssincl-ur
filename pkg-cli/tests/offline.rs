//! The air-gap round trip end to end, driving the real `pkg` binary:
//! `offline export-pins` on the air-gapped system, `offline bundle-create` on
//! the connected one, `offline upgrade` back on the air-gapped one.
//!
//! The apply step runs `--dry-run` throughout, as every other pkg-cli
//! integration test does: `pkg upgrade` has no `--root`, so a real apply would
//! write to the test host's filesystem. The plan it prints is the plan the
//! transaction would run, and it is what these assertions are about.
//!
//! Specification: `docs/design/offline-update.md`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pkg_format::Manifest;

mod support;
use support::{
    build_payload, manifest_with_one_file, pkg_bin, write_manifest_canonical,
    write_payload_canonical,
};

fn run(args: &[&str]) -> Output {
    let mut cmd = Command::new(pkg_bin());
    // Default the repo config away from the host, but only when the caller
    // has not chosen one: a few tests configure a chain deliberately, and
    // clap refuses a repeated --repos-dir rather than taking the last.
    if !args.contains(&"--repos-dir") {
        cmd.arg("--repos-dir").arg(support::empty_repos_dir());
    }
    cmd.args(args).output().expect("spawn pkg")
}

fn ok(out: &Output) -> String {
    assert!(
        out.status.success(),
        "expected success\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn failed(out: &Output) -> String {
    assert!(
        !out.status.success(),
        "expected failure\nstdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// One repo plus one system's state. The repo stands in for the connected
/// host's chain and the state for the air-gapped system's; the round trip only
/// ever passes files between them.
struct Env {
    _tmp: tempfile::TempDir,
    repo: PathBuf,
    state: PathBuf,
    tuf: PathBuf,
    media: PathBuf,
    /// Every published manifest is signed with this one key, so a single
    /// `--trust-key` covers a whole bundle.
    trust_key: String,
    secret: pkg_sign::PrivateKey,
}

impl Env {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let state = tmp.path().join("state");
        let tuf = tmp.path().join("tuf");
        let media = tmp.path().join("media");
        std::fs::create_dir_all(repo.join("metadata")).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        std::fs::create_dir_all(&media).unwrap();
        support::write_tuf_dir(&tuf);
        let _ = pkg_state::open(&state).unwrap();
        let (pk, sk) = pkg_sign::generate();
        Self {
            _tmp: tmp,
            repo,
            state,
            tuf,
            media,
            trust_key: pkg_sign::encode_pubkey(&pk),
            secret: sk,
        }
    }

    /// A manifest whose single file's content is `content`, signed. Distinct
    /// content means a distinct payload digest, which is what identity is.
    fn pkg(&self, name: &str, subpkg: &str, version: &str, release: u32, content: &[u8]) -> Pkg {
        let path = format!("/usr/share/{name}/{subpkg}");
        let mut m = manifest_with_one_file(name, version, &path, content);
        m.package.subpkg = subpkg.into();
        m.package.release = release;
        let (mut m, bytes) = build_payload(m, &path, content);
        m.signature.public_key = self.trust_key.clone();
        m.signature.value = pkg_sign::sign(&self.secret, &m).to_hex();
        Pkg { manifest: m, payload: bytes }
    }

    fn publish(&self, p: &Pkg) {
        write_manifest_canonical(&self.repo, &p.manifest);
        write_payload_canonical(&self.repo, &p.manifest.payload.sha256, &p.payload);
    }

    fn install(&self, p: &Pkg) {
        support::seed_installed(&self.state, std::slice::from_ref(&p.manifest));
    }

    fn pin(&self, pins: &[(&str, &str, u32)]) {
        support::write_pin_file(&self.repo, "pins.json", pins);
    }

    /// Leg 1, on the air-gapped system.
    fn export_pins(&self, extra: &[&str]) -> Output {
        let mut args = vec![
            "--state-root",
            self.state.to_str().unwrap(),
            "offline",
            "export-pins",
            "--hostname",
            "airgap-1",
            "--output",
            self.media.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        run(&args)
    }

    fn pins_path(&self) -> PathBuf {
        self.media.join("airgap-1.pins.toml")
    }

    fn bundle_path(&self) -> PathBuf {
        self.media.join("airgap-1.pkgtar")
    }

    /// Leg 2, on the connected system.
    fn bundle_create(&self, extra: &[&str]) -> Output {
        let pins = self.pins_path();
        let mut args = vec![
            "--repo",
            self.repo.to_str().unwrap(),
            "offline",
            "bundle-create",
            "--pins",
            pins.to_str().unwrap(),
            "--output-dir",
            self.media.to_str().unwrap(),
            "--tuf-dir",
            self.tuf.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        run(&args)
    }

    /// Leg 3, back on the air-gapped system. Deliberately does not pass
    /// `--repo`: the bundle is the only source of packages there.
    fn offline_upgrade(&self, extra: &[&str]) -> Output {
        let state = self.state.clone();
        self.offline_upgrade_at(&state, extra)
    }

    fn offline_upgrade_at(&self, state_root: &Path, extra: &[&str]) -> Output {
        let bundle = self.bundle_path();
        let mut args = vec![
            "--state-root",
            state_root.to_str().unwrap(),
            // These tests are about which subpackage the plan upgrades,
            // removes or leaves alone, so they read the flat list rather than
            // the collapsed default.
            "--collapse=none",
            "offline",
            "upgrade",
            bundle.to_str().unwrap(),
            "--dry-run",
        ];
        args.extend_from_slice(extra);
        run(&args)
    }

    fn trusted(&self) -> Vec<&str> {
        vec!["--trust-key", &self.trust_key]
    }
}

struct Pkg {
    manifest: Manifest,
    payload: Vec<u8>,
}

/// The whole point: a system with no route to the repo ends up planning the
/// same upgrade an online one would.
#[test]
fn the_round_trip_plans_the_upgrade() {
    let env = Env::new();
    let old = env.pkg("libfoo", "bin", "1.0.0", 1, b"old bytes");
    let new = env.pkg("libfoo", "bin", "2.0.0", 1, b"new bytes");
    env.publish(&old);
    env.publish(&new);
    env.install(&old);
    env.pin(&[("libfoo", "2.0.0", 1)]);

    let exported = ok(&env.export_pins(&[]));
    assert!(exported.contains("airgap-1.pins.toml"), "{exported}");
    let pins_text = std::fs::read_to_string(env.pins_path()).unwrap();
    assert!(pins_text.contains("hostname = \"airgap-1\""), "{pins_text}");
    assert!(pins_text.contains("version = \"1.0.0\""), "{pins_text}");

    let built = ok(&env.bundle_create(&[]));
    assert!(built.contains("airgap-1.pkgtar"), "{built}");
    assert!(env.bundle_path().is_file(), "bundle not written");

    // No --trust-key: libfoo is already installed here, signed by this key, so
    // the system already holds the anchor and accepting the bundle extends no
    // new trust.
    let plan = ok(&env.offline_upgrade(&[]));
    assert!(
        plan.contains("~ libfoo/bin 1.0.0-1 -> 2.0.0-1"),
        "the plan is the upgrade an online run would make: {plan}"
    );
}

/// An empty delta is an answer, not a file. Writing a bundle that does nothing
/// would leave the operator carrying it across the gap to find out.
#[test]
fn a_current_system_gets_no_bundle() {
    let env = Env::new();
    let p = env.pkg("libfoo", "bin", "1.0.0", 1, b"bytes");
    env.publish(&p);
    env.install(&p);
    env.pin(&[("libfoo", "1.0.0", 1)]);

    ok(&env.export_pins(&[]));
    let out = ok(&env.bundle_create(&[]));
    assert!(out.contains("already current"), "{out}");
    assert!(!env.bundle_path().exists(), "no bundle should be written");
}

/// A package that did not move is absent from the bundle -- and must not then
/// be reported held on the receiving side. Held means "no repo pins this any
/// more"; absence from a delta means "unchanged", and conflating the two is the
/// failure this whole design exists to avoid.
#[test]
fn an_unchanged_package_is_neither_shipped_nor_held() {
    let env = Env::new();
    let foo_old = env.pkg("libfoo", "bin", "1.0.0", 1, b"foo old");
    let foo_new = env.pkg("libfoo", "bin", "2.0.0", 1, b"foo new");
    let bar = env.pkg("libbar", "bin", "3.0.0", 1, b"bar");
    env.publish(&foo_old);
    env.publish(&foo_new);
    env.publish(&bar);
    env.install(&foo_old);
    env.install(&bar);
    env.pin(&[("libfoo", "2.0.0", 1), ("libbar", "3.0.0", 1)]);

    ok(&env.export_pins(&[]));
    let built = ok(&env.bundle_create(&[]));
    assert!(built.contains("1 package(s)"), "only libfoo moves: {built}");

    let plan = ok(&env.offline_upgrade(&env.trusted()));
    assert!(plan.contains("libfoo"), "{plan}");
    assert!(!plan.to_lowercase().contains("held"), "libbar is not held: {plan}");
    assert!(!plan.contains("libbar"), "libbar is untouched: {plan}");
}

/// The name-granularity rule, which is the subtle one. `bin` moved and `lib`
/// reproduced byte-identically at the new N-V-R. If the bundle carried `bin`
/// alone, its derived pin would name a `libfoo` that has no `lib`, and the
/// receiving side would correctly conclude the pinned build sheds `lib` and
/// remove it.
#[test]
fn an_unchanged_sibling_subpkg_rides_along_instead_of_being_removed() {
    let env = Env::new();
    let bin_old = env.pkg("libfoo", "bin", "1.0.0", 1, b"bin v1");
    let lib_old = env.pkg("libfoo", "lib", "1.0.0", 1, b"lib unchanged");
    let bin_new = env.pkg("libfoo", "bin", "2.0.0", 1, b"bin v2");
    // Same bytes as lib_old: a subpkg that reproduced identically across the
    // version bump.
    let lib_new = env.pkg("libfoo", "lib", "2.0.0", 1, b"lib unchanged");
    for p in [&bin_old, &lib_old, &bin_new, &lib_new] {
        env.publish(p);
    }
    env.install(&bin_old);
    env.install(&lib_old);
    env.pin(&[("libfoo", "2.0.0", 1)]);

    ok(&env.export_pins(&[]));
    let built = ok(&env.bundle_create(&[]));
    assert!(built.contains("2 subpkg(s)"), "both subpkgs ship: {built}");

    let plan = ok(&env.offline_upgrade(&env.trusted()));
    assert!(plan.contains("~ libfoo/bin 1.0.0-1 -> 2.0.0-1"), "{plan}");
    assert!(
        !plan.contains("remove:"),
        "an unchanged sibling must not be removed: {plan}"
    );
}

/// A release bump that reproduced byte-identically is still a move. Online,
/// `pkg upgrade` rewrites the label; a bundle that skipped it left the
/// air-gapped side on the old label with check-update offering the new one
/// forever. It ships, bytes and all, and the plan is the relabel.
#[test]
fn a_reproduced_release_bump_ships_and_relabels() {
    let env = Env::new();
    let old = env.pkg("ncurses", "lib", "6.6", 19, b"same bytes");
    let new = env.pkg("ncurses", "lib", "6.6", 20, b"same bytes");
    assert_eq!(old.manifest.payload.sha256, new.manifest.payload.sha256);
    env.publish(&old);
    env.publish(&new);
    env.install(&old);
    env.pin(&[("ncurses", "6.6", 20)]);

    ok(&env.export_pins(&[]));
    let built = ok(&env.bundle_create(&[]));
    assert!(built.contains("1 package(s)"), "{built}");
    assert!(env.bundle_path().is_file(), "bundle not written");

    let plan = ok(&env.offline_upgrade(&[]));
    assert!(plan.contains("ncurses/lib 6.6-19 -> 6.6-20"), "the plan relabels: {plan}");
}

/// The other half of that rule: when the pinned build genuinely no longer
/// carries a subpkg, it is removed.
#[test]
fn a_shed_subpkg_is_removed() {
    let env = Env::new();
    let bin_old = env.pkg("libfoo", "bin", "1.0.0", 1, b"bin v1");
    let lib_old = env.pkg("libfoo", "lib", "1.0.0", 1, b"lib v1");
    let bin_new = env.pkg("libfoo", "bin", "2.0.0", 1, b"bin v2");
    for p in [&bin_old, &lib_old, &bin_new] {
        env.publish(p);
    }
    env.install(&bin_old);
    env.install(&lib_old);
    env.pin(&[("libfoo", "2.0.0", 1)]);

    ok(&env.export_pins(&[]));
    ok(&env.bundle_create(&[]));
    let plan = ok(&env.offline_upgrade(&env.trusted()));
    assert!(plan.contains("remove:"), "{plan}");
    assert!(plan.contains("- libfoo/lib 1.0.0-1"), "the shed subpkg goes: {plan}");
}

/// A name the connected chain does not pin is reported there, never guessed at,
/// and is simply not in the bundle.
#[test]
fn a_held_name_is_reported_by_bundle_create() {
    let env = Env::new();
    let foo_old = env.pkg("libfoo", "bin", "1.0.0", 1, b"foo old");
    let foo_new = env.pkg("libfoo", "bin", "2.0.0", 1, b"foo new");
    let orphan = env.pkg("liborphan", "bin", "1.0.0", 1, b"orphan");
    env.publish(&foo_old);
    env.publish(&foo_new);
    env.install(&foo_old);
    env.install(&orphan);
    // liborphan is installed but no repo in the chain pins it.
    env.pin(&[("libfoo", "2.0.0", 1)]);

    ok(&env.export_pins(&[]));
    let built = ok(&env.bundle_create(&[]));
    assert!(built.contains("liborphan"), "{built}");
    assert!(built.contains("held"), "{built}");

    let plan = ok(&env.offline_upgrade(&env.trusted()));
    assert!(!plan.contains("liborphan"), "left alone by the apply: {plan}");
}

/// The trust anchors come from the system's own installed manifests, which is
/// why the common case needs no flag. That set is recorded in the pins file
/// too, but the receiving side re-derives it: the file crossed untrusted
/// media, and a set that conferred trust would be attacker-controlled.
#[test]
fn the_trust_anchors_come_from_installed_state() {
    let env = Env::new();
    let old = env.pkg("libfoo", "bin", "1.0.0", 1, b"old");
    let new = env.pkg("libfoo", "bin", "2.0.0", 1, b"new");
    env.publish(&old);
    env.publish(&new);
    env.install(&old);
    env.pin(&[("libfoo", "2.0.0", 1)]);
    ok(&env.export_pins(&[]));

    let pins_text = std::fs::read_to_string(env.pins_path()).unwrap();
    assert!(pins_text.contains(&env.trust_key), "the key is recorded: {pins_text}");

    ok(&env.bundle_create(&[]));

    // Strip the key from the pins file: it is not what the apply consults.
    std::fs::write(
        env.pins_path(),
        pins_text.replace(&env.trust_key, &"00".repeat(32)),
    )
    .unwrap();
    let plan = ok(&env.offline_upgrade(&[]));
    assert!(plan.contains("~ libfoo/bin 1.0.0-1 -> 2.0.0-1"), "{plan}");
}

/// A system with nothing installed has no key to learn from, and there is
/// nothing to verify against. That is the one case that has to stop and ask.
#[test]
fn a_bare_system_with_no_key_is_refused_with_a_reason() {
    let env = Env::new();
    let old = env.pkg("libfoo", "bin", "1.0.0", 1, b"old");
    let new = env.pkg("libfoo", "bin", "2.0.0", 1, b"new");
    env.publish(&old);
    env.publish(&new);
    env.install(&old);
    env.pin(&[("libfoo", "2.0.0", 1)]);
    ok(&env.export_pins(&[]));
    ok(&env.bundle_create(&[]));

    let bare = tempfile::tempdir().unwrap();
    let state = bare.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let _ = pkg_state::open(&state).unwrap();
    let err = failed(&env.offline_upgrade_at(&state, &[]));
    assert!(err.contains("--trust-key"), "{err}");
    assert!(err.contains("no installed packages"), "{err}");
}

/// A bundle signed by a key this system has never run anything from is
/// refused, and the artifact is named -- "the bundle is bad" is not something
/// an operator can act on.
#[test]
fn a_bundle_signed_by_an_unknown_key_is_refused_and_named() {
    let env = Env::new();
    let old = env.pkg("libfoo", "bin", "1.0.0", 1, b"old");
    // Signed by someone else entirely.
    let mut new = env.pkg("libfoo", "bin", "2.0.0", 1, b"new");
    let (pk, sk) = pkg_sign::generate();
    new.manifest.signature.public_key = pkg_sign::encode_pubkey(&pk);
    new.manifest.signature.value = pkg_sign::sign(&sk, &new.manifest).to_hex();
    env.publish(&old);
    env.publish(&new);
    env.install(&old);
    env.pin(&[("libfoo", "2.0.0", 1)]);
    ok(&env.export_pins(&[]));

    // The connected side predicts the refusal while it can still be fixed.
    let built = env.bundle_create(&[]);
    ok(&built);
    let warned = String::from_utf8_lossy(&built.stderr);
    assert!(warned.contains("never installed from"), "{warned}");
    assert!(warned.contains("airgap-1"), "{warned}");

    let err = failed(&env.offline_upgrade(&[]));
    assert!(err.contains("libfoo/bin"), "the artifact is named: {err}");
    assert!(err.contains("2.0.0"), "{err}");
    assert!(err.contains("signs nothing installed here") && err.contains("--trust-key"), "{err}");

    // ... and naming the rotated key deliberately is how it gets applied.
    let rotated = pkg_sign::encode_pubkey(&pk);
    let plan = ok(&env.offline_upgrade(&["--trust-key", &rotated]));
    assert!(plan.contains("~ libfoo/bin 1.0.0-1 -> 2.0.0-1"), "{plan}");
}

#[test]
fn no_verify_applies_but_says_so() {
    let env = Env::new();
    let old = env.pkg("libfoo", "bin", "1.0.0", 1, b"old");
    let new = env.pkg("libfoo", "bin", "2.0.0", 1, b"new");
    env.publish(&old);
    env.publish(&new);
    env.install(&old);
    env.pin(&[("libfoo", "2.0.0", 1)]);
    ok(&env.export_pins(&[]));
    ok(&env.bundle_create(&[]));

    let out = env.offline_upgrade(&["--no-verify"]);
    let plan = ok(&out);
    assert!(plan.contains("libfoo/bin"), "{plan}");
    let warned = String::from_utf8_lossy(&out.stderr);
    assert!(warned.contains("--no-verify"), "the skip is announced: {warned}");
}

/// The two ends upgrade on different schedules, so "which pkg wrote this" is
/// exactly the question a mismatch has to answer.
#[test]
fn a_pins_file_from_another_schema_is_refused_by_number() {
    let env = Env::new();
    let p = env.pkg("libfoo", "bin", "1.0.0", 1, b"bytes");
    env.publish(&p);
    env.install(&p);
    env.pin(&[("libfoo", "1.0.0", 1)]);
    ok(&env.export_pins(&[]));

    let text = std::fs::read_to_string(env.pins_path()).unwrap();
    std::fs::write(env.pins_path(), text.replace("schema = 1", "schema = 99")).unwrap();
    let err = failed(&env.bundle_create(&[]));
    assert!(err.contains("99"), "{err}");
    assert!(err.contains("re-export"), "{err}");
}

#[test]
fn export_pins_json_reports_counts() {
    let env = Env::new();
    let bin = env.pkg("libfoo", "bin", "1.0.0", 1, b"bin");
    let lib = env.pkg("libfoo", "lib", "1.0.0", 1, b"lib");
    env.install(&bin);
    env.install(&lib);

    let out = ok(&env.export_pins(&["--json"]));
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], serde_json::Value::Bool(true));
    assert_eq!(v["hostname"], "airgap-1");
    assert_eq!(v["packages"], 1);
    assert_eq!(v["subpkgs"], 2);
}

/// P7 (review 2026-10-27): with no --output the pins land in the current
/// directory, and a link planted at that name is replaced, never followed.
#[test]
fn export_pins_to_a_bare_name_replaces_a_planted_link() {
    let env = Env::new();
    env.install(&env.pkg("libfoo", "bin", "1.0.0", 1, b"bin"));
    let cwd = tempfile::tempdir().unwrap();
    let victim = cwd.path().join("victim");
    std::fs::write(&victim, b"keep me").unwrap();
    std::os::unix::fs::symlink(&victim, cwd.path().join("airgap-1.pins.toml")).unwrap();
    let out = Command::new(pkg_bin())
        .current_dir(cwd.path())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args(["--state-root", env.state.to_str().unwrap(), "offline", "export-pins", "--hostname", "airgap-1"])
        .output()
        .expect("spawn pkg");
    ok(&out);
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
    let written = std::fs::symlink_metadata(cwd.path().join("airgap-1.pins.toml")).unwrap();
    assert!(written.is_file());
}

/// An export under `SOURCE_DATE_EPOCH` is stamped with it rather than the
/// clock, so re-exporting an unchanged system reproduces the file.
#[test]
fn export_pins_honours_source_date_epoch() {
    let env = Env::new();
    env.install(&env.pkg("libfoo", "bin", "1.0.0", 1, b"bin"));
    let export = || {
        let out = Command::new(pkg_bin())
            .arg("--repos-dir")
            .arg(support::empty_repos_dir())
            .args(["--state-root", env.state.to_str().unwrap(), "offline", "export-pins"])
            .args(["--hostname", "airgap-1", "--output", env.media.to_str().unwrap()])
            .env("SOURCE_DATE_EPOCH", "1790000000")
            .output()
            .expect("spawn pkg");
        ok(&out);
        std::fs::read(env.pins_path()).unwrap()
    };
    let first = export();
    assert_eq!(first, export());
    let text = String::from_utf8(first).unwrap();
    assert!(text.contains("generated = \"2026-09-21T14:13:20Z\""), "{text}");
}

/// A pins file names its own host; the bundle is stamped from it rather than
/// from whatever the connected host happens to be called.
#[test]
fn the_bundle_is_stamped_with_the_air_gapped_hostname() {
    let env = Env::new();
    let old = env.pkg("libfoo", "bin", "1.0.0", 1, b"old");
    let new = env.pkg("libfoo", "bin", "2.0.0", 1, b"new");
    env.publish(&old);
    env.publish(&new);
    env.install(&old);
    env.pin(&[("libfoo", "2.0.0", 1)]);
    ok(&env.export_pins(&[]));

    let text = std::fs::read_to_string(env.pins_path()).unwrap();
    std::fs::write(
        env.pins_path(),
        text.replace("hostname = \"airgap-1\"", "hostname = \"vault-7\""),
    )
    .unwrap();
    ok(&env.bundle_create(&[]));
    assert!(env.media.join("vault-7.pkgtar").is_file(), "stamped from the pins file");
}

#[test]
fn bundle_create_json_reports_the_delta_and_the_empty_case() {
    let env = Env::new();
    let old = env.pkg("libfoo", "bin", "1.0.0", 1, b"old");
    let new = env.pkg("libfoo", "bin", "2.0.0", 1, b"new");
    env.publish(&old);
    env.publish(&new);
    env.install(&old);
    env.pin(&[("libfoo", "2.0.0", 1)]);
    ok(&env.export_pins(&[]));

    let out = ok(&env.bundle_create(&["--json"]));
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], serde_json::Value::Bool(true));
    assert_eq!(v["hostname"], "airgap-1");
    assert_eq!(v["packages"], 1);
    assert_eq!(v["subpkgs"], 1);
    assert!(v["bytes"].as_u64().unwrap() > 0);
    assert!(v["path"].as_str().unwrap().ends_with("airgap-1.pkgtar"));

    // Same host, now current: the empty delta has to be machine-readable too,
    // and its null path is what says "no file was written".
    let env2 = Env::new();
    let p = env2.pkg("libbar", "bin", "1.0.0", 1, b"bytes");
    env2.publish(&p);
    env2.install(&p);
    env2.pin(&[("libbar", "1.0.0", 1)]);
    ok(&env2.export_pins(&[]));
    let out = ok(&env2.bundle_create(&["--json"]));
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["packages"], 0);
    assert_eq!(v["path"], serde_json::Value::Null);
}

#[test]
fn a_trust_key_file_is_accepted() {
    let env = Env::new();
    let old = env.pkg("libfoo", "bin", "1.0.0", 1, b"old");
    let new = env.pkg("libfoo", "bin", "2.0.0", 1, b"new");
    env.publish(&old);
    env.publish(&new);
    env.install(&old);
    env.pin(&[("libfoo", "2.0.0", 1)]);
    ok(&env.export_pins(&[]));
    ok(&env.bundle_create(&[]));

    let key_file = env.media.join("release.pub");
    // With a trailing newline, as any key file written by an editor has.
    std::fs::write(&key_file, format!("{}\n", env.trust_key)).unwrap();
    let plan = ok(&env.offline_upgrade(&["--trust-key-file", key_file.to_str().unwrap()]));
    assert!(plan.contains("~ libfoo/bin 1.0.0-1 -> 2.0.0-1"), "{plan}");
}

/// A blob the store cannot produce is named by digest and package, not blamed
/// on --payload-dir.
#[test]
fn a_missing_payload_names_the_blob_and_the_package() {
    let env = Env::new();
    let old = env.pkg("libfoo", "bin", "1.0.0", 1, b"old");
    let new = env.pkg("libfoo", "bin", "2.0.0", 1, b"new");
    env.publish(&old);
    env.publish(&new);
    env.install(&old);
    env.pin(&[("libfoo", "2.0.0", 1)]);
    ok(&env.export_pins(&[]));
    let blob = repo_layout::data_path(&env.repo, &new.manifest.payload.sha256).unwrap();
    std::fs::remove_file(blob).unwrap();

    let out = env.bundle_create(&[]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains(&new.manifest.payload.sha256) && err.contains("libfoo/bin 2.0.0-1"), "{err}");
}

/// The hostname stamp is convenience, so nothing stops a bundle reaching the
/// wrong machine. It must then be inert, not destructive.
#[test]
fn a_bundle_for_another_system_touches_nothing() {
    let env = Env::new();
    let old = env.pkg("libfoo", "bin", "1.0.0", 1, b"old");
    let new = env.pkg("libfoo", "bin", "2.0.0", 1, b"new");
    env.publish(&old);
    env.publish(&new);
    env.install(&old);
    env.pin(&[("libfoo", "2.0.0", 1)]);
    ok(&env.export_pins(&[]));
    ok(&env.bundle_create(&[]));

    let elsewhere = tempfile::tempdir().unwrap();
    let other_state = elsewhere.path().join("state");
    std::fs::create_dir_all(&other_state).unwrap();
    let mut state = pkg_state::open(&other_state).unwrap();
    let mut tx = state.begin_transaction().unwrap();
    tx.add(env.pkg("libother", "bin", "1.0.0", 1, b"other").manifest).unwrap();
    tx.commit().unwrap();
    drop(state);

    let out = ok(&env.offline_upgrade_at(&other_state, &env.trusted()));
    assert!(out.contains("nothing this system has installed"), "{out}");
    assert!(!out.contains("libother"), "{out}");

    let mut json = env.trusted();
    json.push("--json");
    let out = ok(&env.offline_upgrade_at(&other_state, &json));
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert_eq!(v["kind"], "plan");
    for list in ["install", "remove", "upgrade", "fetches"] {
        assert_eq!(v[list], serde_json::json!([]), "{list}: {out}");
    }
}

#[test]
fn export_pins_on_an_empty_state_root_is_refused() {
    let env = Env::new();
    let err = failed(&env.export_pins(&[]));
    assert!(err.contains("nothing to export"), "{err}");
}

/// A bundle built from a chain the air-gapped system does not follow is a real
/// operator mistake. It is named, but it does not stop the build: which repos
/// the connected host configures is that host's business.
///
/// The warning needs both ends to name a chain. An air-gapped system usually
/// configures no repos at all, and warning about that on every build would be
/// noise, so it stays silent unless there is something to compare.
#[test]
fn a_chain_mismatch_warns_and_proceeds() {
    let env = Env::new();
    let old = env.pkg("libfoo", "bin", "1.0.0", 1, b"old");
    let new = env.pkg("libfoo", "bin", "2.0.0", 1, b"new");
    env.publish(&old);
    env.publish(&new);
    env.install(&old);
    env.pin(&[("libfoo", "2.0.0", 1)]);
    ok(&env.export_pins(&[]));

    // The pins file claims a chain this host does not have.
    let text = std::fs::read_to_string(env.pins_path()).unwrap();
    let repos_line = text.lines().find(|l| l.starts_with("repos =")).unwrap().to_string();
    std::fs::write(
        env.pins_path(),
        text.replace(&repos_line, "repos = [\"Base\"]"),
    )
    .unwrap();

    // ... and this host configures a named one, so there is a comparison to make.
    let repos_d = env.media.join("repos.d");
    std::fs::create_dir_all(&repos_d).unwrap();
    std::fs::write(
        repos_d.join("common.toml"),
        format!(
            "name = \"Common\"\npath = \"{}\"\npriority = 20\nenabled = true\n",
            env.repo.display()
        ),
    )
    .unwrap();

    let pins = env.pins_path();
    let out = run(&[
        "--repos-dir",
        repos_d.to_str().unwrap(),
        "offline",
        "bundle-create",
        "--pins",
        pins.to_str().unwrap(),
        "--output-dir",
        env.media.to_str().unwrap(),
        "--tuf-dir",
        env.tuf.to_str().unwrap(),
    ]);
    ok(&out);
    let warned = String::from_utf8_lossy(&out.stderr);
    assert!(warned.contains("warning"), "{warned}");
    assert!(warned.contains("Base"), "the chain it expected is named: {warned}");
    assert!(warned.contains("Common"), "and the one in use: {warned}");
    assert!(env.bundle_path().is_file(), "and the bundle is still built");
}

/// The routine air-gapped shape: the system configures no repos, so its pins
/// file names no chain and nothing is warned about.
#[test]
fn no_configured_chain_means_no_mismatch_warning() {
    let env = Env::new();
    let old = env.pkg("libfoo", "bin", "1.0.0", 1, b"old");
    let new = env.pkg("libfoo", "bin", "2.0.0", 1, b"new");
    env.publish(&old);
    env.publish(&new);
    env.install(&old);
    env.pin(&[("libfoo", "2.0.0", 1)]);
    ok(&env.export_pins(&[]));

    let text = std::fs::read_to_string(env.pins_path()).unwrap();
    assert!(text.contains("repos = []"), "no chain to record: {text}");
    let out = env.bundle_create(&[]);
    ok(&out);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("warning"), "nothing to warn about: {stderr}");
}

/// The two file arguments an operator most plausibly gets wrong -- a bundle
/// path off the media that was not mounted, and a key file that is not there --
/// must name the path rather than failing somewhere downstream.
#[test]
fn a_missing_bundle_or_key_file_names_the_path() {
    let env = Env::new();
    let p = env.pkg("libfoo", "bin", "1.0.0", 1, b"bytes");
    env.publish(&p);
    env.install(&p);

    let err = failed(&run(&[
        "--state-root",
        env.state.to_str().unwrap(),
        "offline",
        "upgrade",
        env.media.join("not-here.pkgtar").to_str().unwrap(),
        "--trust-key",
        &env.trust_key,
    ]));
    assert!(err.contains("not-here.pkgtar"), "{err}");

    let err = failed(&run(&[
        "--state-root",
        env.state.to_str().unwrap(),
        "offline",
        "upgrade",
        env.media.join("not-here.pkgtar").to_str().unwrap(),
        "--trust-key-file",
        env.media.join("no-such.pub").to_str().unwrap(),
    ]));
    assert!(err.contains("no-such.pub"), "{err}");
}

/// A subpkg the system does not have is not bundled, even when its name moved.
///
/// Caught on the dogfood VM: expanding each installed name to the chain's full
/// subpkg set turned 211 installed subpkgs into 2166 goals and a 1.9 GiB
/// bundle, most of it `dev` / `doc` / `man` artifacts the guest never had.
/// `pkg upgrade` never installs a fresh subpkg, so none of it could ever have
/// landed -- it was pure freight.
#[test]
fn a_subpkg_the_system_does_not_have_is_not_bundled() {
    let env = Env::new();
    let bin_old = env.pkg("libfoo", "bin", "1.0.0", 1, b"bin v1");
    let bin_new = env.pkg("libfoo", "bin", "2.0.0", 1, b"bin v2");
    // The repo also carries dev and doc at both versions. The system has
    // neither, and an upgrade would never install them.
    let extras: Vec<Pkg> = ["dev", "doc"]
        .iter()
        .flat_map(|s| {
            [
                env.pkg("libfoo", s, "1.0.0", 1, format!("{s} v1").as_bytes()),
                env.pkg("libfoo", s, "2.0.0", 1, format!("{s} v2").as_bytes()),
            ]
        })
        .collect();
    env.publish(&bin_old);
    env.publish(&bin_new);
    for p in &extras {
        env.publish(p);
    }
    env.install(&bin_old);
    env.pin(&[("libfoo", "2.0.0", 1)]);

    ok(&env.export_pins(&[]));
    let built = ok(&env.bundle_create(&["--json"]));
    let v: serde_json::Value = serde_json::from_str(&built).unwrap();
    assert_eq!(v["packages"], 1);
    assert_eq!(v["subpkgs"], 1, "only the installed subpkg ships: {built}");

    let plan = ok(&env.offline_upgrade(&[]));
    assert!(plan.contains("~ libfoo/bin 1.0.0-1 -> 2.0.0-1"), "{plan}");
    assert!(!plan.contains("libfoo/dev"), "{plan}");
    assert!(!plan.contains("libfoo/doc"), "{plan}");
    // ... and nothing is removed: the system never had them to lose.
    assert!(!plan.contains("remove:"), "{plan}");
}

/// Every bundle entry is buffered before a signature is checked, so the caps
/// follow the file: a few KiB declaring a 300 MiB entry is refused up front,
/// not read into memory under the format's 8 GiB per-entry ceiling.
#[test]
fn a_bundle_declaring_far_more_than_its_size_is_refused_unread() {
    let env = Env::new();
    let mut header = tar::Header::new_gnu();
    header.set_path("data/00/00/bomb").unwrap();
    header.set_size(300 << 20);
    header.set_mode(0o644);
    header.set_cksum();
    let mut raw = header.as_bytes().to_vec();
    raw.extend(std::iter::repeat_n(0u8, 4096));
    let packed = zstd::encode_all(&raw[..], 3).unwrap();
    std::fs::write(env.bundle_path(), packed).unwrap();
    let err = failed(&env.offline_upgrade(&env.trusted()));
    assert!(err.contains("exceeds the per-entry cap"), "{err}");
}

/// A bundle carries no freshness, so an older one validly signed by an
/// installed key still applies (offline-update.md accepts that). It must not
/// apply silently.
#[test]
fn a_bundle_that_takes_a_package_back_says_so() {
    let env = Env::new();
    let new = env.pkg("libfoo", "bin", "2.0.0", 1, b"new");
    let old = env.pkg("libfoo", "bin", "1.0.0", 1, b"old");
    env.publish(&old);
    env.install(&new);
    env.pin(&[("libfoo", "1.0.0", 1)]);
    ok(&env.export_pins(&[]));
    ok(&env.bundle_create(&[]));

    let out = env.offline_upgrade(&[]);
    let plan = ok(&out);
    assert!(plan.contains("~ libfoo/bin 2.0.0-1 -> 1.0.0-1"), "{plan}");
    let warned = String::from_utf8_lossy(&out.stderr);
    assert!(warned.contains("libfoo/bin goes back from 2.0.0-1 to 1.0.0-1"), "{warned}");
}
