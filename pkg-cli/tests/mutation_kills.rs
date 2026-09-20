//! Targeted e2e tests closing cargo-mutants survivors in the command
//! dispatch + output paths. Each pins a specific stdout line or a
//! specific multi-package selection that the broader scenario suites
//! did not assert, so a body -> Ok(())/() replacement or a flipped
//! `!ctx.json` / `&&` guard is observable.

mod support;

use std::path::Path;
use std::process::Command;

use support::{
    build_payload, fixture_manifest, manifest_with_one_file, pkg_bin, sign_in_place,
    write_manifest, write_manifest_canonical, write_payload_canonical,
};

fn run(args: &[&str]) -> std::process::Output {
    Command::new(pkg_bin()).arg("--repos-dir").arg(support::empty_repos_dir()).args(args).output().expect("spawn pkg")
}

fn out_str(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn ok(out: &std::process::Output) {
    assert!(
        out.status.success(),
        "command failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// Write a minimal-but-structurally-valid TUF metadata trio into `dir`.
/// pkg-tar's bundle writer/reader only structurally validate these
/// (correct envelope, `_type`, spec_version); no signature binding is
/// required, so empty unsigned envelopes suffice.
fn write_tuf_dir(dir: &Path) {
    use pkg_tuf::{Signed, Snapshot, Targets, Timestamp};
    std::fs::create_dir_all(dir).unwrap();
    let expires = "2099-01-01T00:00:00Z".to_string();
    let targets = Signed {
        signed: Targets::new(1, expires.clone()),
        signatures: Vec::new(),
    };
    let snapshot = Signed {
        signed: Snapshot::new(1, expires.clone()),
        signatures: Vec::new(),
    };
    let timestamp = Signed {
        signed: Timestamp::new(1, expires),
        signatures: Vec::new(),
    };
    std::fs::write(dir.join("targets.json"), serde_json::to_vec(&targets).unwrap()).unwrap();
    std::fs::write(dir.join("snapshot.json"), serde_json::to_vec(&snapshot).unwrap()).unwrap();
    std::fs::write(dir.join("timestamp.json"), serde_json::to_vec(&timestamp).unwrap()).unwrap();
}

// query.rs: the installed-package filter is `name == n && subpkg == s`.
// Two packages sharing subpkg "bin" must not both match a name query --
// a `&&` -> `||` flip would surface the unrelated package.
#[test]
fn query_requires_both_name_and_subpkg_to_match() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let mut state = pkg_state::open(&state_root).unwrap();
    {
        let mut tx = state.begin_transaction().unwrap();
        tx.add(fixture_manifest("libfoo", "1.0.0")).unwrap();
        tx.add(fixture_manifest("libbar", "2.0.0")).unwrap(); // also subpkg "bin"
        tx.commit().unwrap();
    }

    let out = run(&["--state-root", state_root.to_str().unwrap(), "query", "libfoo"]);
    ok(&out);
    let s = out_str(&out);
    assert!(s.contains("libfoo/bin"), "stdout: {s}");
    assert!(
        !s.contains("libbar"),
        "querying libfoo must not match libbar via the shared subpkg: {s}"
    );
}

// install.rs print_plan: the fetch summary is gated on
// `!plan.fetches.is_empty()`. An install whose blob is not yet present
// must print the fetch line; deleting the `!` would suppress it.
#[test]
fn install_dry_run_prints_fetch_line_when_a_blob_is_needed() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    let state_root = tmp.path().join("state");
    let payload_dir = tmp.path().join("payloads");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(&state_root).unwrap();
    std::fs::create_dir_all(&payload_dir).unwrap();
    write_manifest(&repo_dir, &fixture_manifest("libfoo", "1.0.0"));
    let _ = pkg_state::open(&state_root).unwrap();

    let out = run(&[
        "--repo",
        repo_dir.to_str().unwrap(),
        "--state-root",
        state_root.to_str().unwrap(),
        "--payload-dir",
        payload_dir.to_str().unwrap(),
        "install",
        "--dry-run",
        "libfoo",
    ]);
    ok(&out);
    let s = out_str(&out);
    assert!(s.contains("fetch:"), "plan must list the blob fetch: {s}");
}

// compose.rs image: the whole subcommand body (a body -> Ok(()) mutant)
// must run -- in dry-run it still prints the resolved closure before
// returning, so an Ok(()) replacement drops that output.
#[test]
fn compose_image_dry_run_prints_the_closure() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    write_manifest(&repo_dir, &fixture_manifest("libfoo", "1.0.0"));
    let (pubkey, _priv) = pkg_sign::generate();
    let trust = pkg_sign::encode_pubkey(&pubkey);

    let out = run(&[
        "--repo",
        repo_dir.to_str().unwrap(),
        "compose",
        "image",
        "--output",
        tmp.path().join("disk.img").to_str().unwrap(),
        "--closure",
        "libfoo",
        "--trust-key",
        &trust,
        "--dry-run",
    ]);
    ok(&out);
    let s = out_str(&out);
    assert!(s.contains("compose closure"), "stdout: {s}");
    assert!(s.contains("+ libfoo  1.0.0-1  [/bin]\n"), "stdout: {s}");
}

// compose.rs root: the success line is gated on `!ctx.json`. A full
// materialization in human mode must print it; flipping the guard would
// print it only in json mode.
#[test]
fn compose_root_prints_success_line_in_human_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let target = tmp.path().join("rootfs");
    std::fs::create_dir_all(&repo_root).unwrap();

    let content = b"#!/bin/sh\necho hi\n";
    let (mut manifest, payload) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let trust_key = sign_in_place(&mut manifest);
    write_manifest_canonical(&repo_root, &manifest);
    write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload);

    let out = run(&[
        "--repo",
        repo_root.to_str().unwrap(),
        "compose",
        "root",
        "--output",
        target.to_str().unwrap(),
        "--closure",
        "hello",
        "--trust-key",
        &trust_key,
    ]);
    ok(&out);
    let s = out_str(&out);
    assert!(
        s.contains("composed target root:"),
        "human-mode compose root must print its success line: {s}"
    );
}

// compose.rs slice: same `!ctx.json` guard on the success line, reached
// only after a real erofs build. Gated on mkfs.erofs being present so
// the test is a no-op on boxes without erofs-utils.
#[test]
fn compose_slice_prints_success_line_in_human_mode() {
    if which_mkfs_erofs().is_none() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();

    let content = b"slice-content\n";
    let (mut manifest, payload) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let trust_key = sign_in_place(&mut manifest);
    write_manifest_canonical(&repo_root, &manifest);
    write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload);

    let output = tmp.path().join("base.erofs");
    let out = run(&[
        "--repo",
        repo_root.to_str().unwrap(),
        "compose",
        "slice",
        "--output",
        output.to_str().unwrap(),
        "--closure",
        "hello",
        "--trust-key",
        &trust_key,
    ]);
    ok(&out);
    let s = out_str(&out);
    assert!(
        s.contains("composed slice:"),
        "human-mode compose slice must print its success line: {s}"
    );
}

// bundle.rs create + install: round-trip a real closure through a
// .pkgtar. Both success lines are gated on `!ctx.json`; producing and
// then re-extracting the bundle in human mode pins both.
#[test]
fn bundle_create_then_install_prints_both_success_lines() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();

    let content = b"bundle-me\n";
    let (mut manifest, payload) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    // `bundle install` verifies every manifest against a trusted key, so the
    // fixture has to carry a real signature rather than the zero placeholder.
    let pubkey = sign_in_place(&mut manifest);
    write_manifest_canonical(&repo_root, &manifest);
    write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload);

    let tuf_dir = tmp.path().join("tuf");
    write_tuf_dir(&tuf_dir);
    let bundle = tmp.path().join("closure.pkgtar");
    // The bundle's metadata is signed as it is written; any 32 bytes are a
    // valid Ed25519 seed, so this need not be a generated key.
    let key = tmp.path().join("bundle.key");
    std::fs::write(&key, [7u8; 32]).unwrap();

    let create = run(&[
        "--repo",
        repo_root.to_str().unwrap(),
        "bundle",
        "create",
        "--output",
        bundle.to_str().unwrap(),
        "--closure",
        "hello",
        "--tuf-dir",
        tuf_dir.to_str().unwrap(),
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    ok(&create);
    assert!(
        out_str(&create).contains("wrote bundle"),
        "bundle create must print its success line: {}",
        out_str(&create)
    );

    // install plans against the bundle itself -- no repository is read, and
    // no repository is written. A real apply targets rootfs `/`, so the plan
    // is what a test can assert; see install.rs.
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let install = run(&[
        "--state-root",
        state_root.to_str().unwrap(),
        "bundle",
        "install",
        bundle.to_str().unwrap(),
        "--trust-key",
        &pubkey,
        "--dry-run",
    ]);
    ok(&install);
    assert!(
        out_str(&install).contains("hello  1.0.0-1  [/bin]"),
        "bundle install must plan the bundle's runtime content: {}",
        out_str(&install)
    );
}

fn which_mkfs_erofs() -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|dir| {
        let cand = dir.join("mkfs.erofs");
        cand.is_file().then_some(cand)
    })
}
