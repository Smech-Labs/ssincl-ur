//! End-to-end "install from a remote repo" loop.
//!
//! Real-shaped data path: repo_server::Repo::publish_layer
//! writes the canonical layout under a tempdir (signed TUF
//! metadata + pkgs/ + data/); a tiny_http static-file server
//! exposes it as HTTPS-shaped URLs; pkg-cli's repo_index_for +
//! payload_store_for + pkg_install::Engine::apply land the file
//! on a tmp rootfs.
//!
//! This is the proof that the publish -> fetch -> install loop
//! closes over the network, not just over a local FS.

mod support;
use support::StaticServer;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use pkg_cli::cmd::Ctx;
use pkg_cli::common::{payload_store_for, repo_index_for};
use pkg_install::{Engine, Goal, PackageSpec};
use pkg_resolve::PackageId;
use repo_server::{PinSet, PublishItem};
use support::{build_payload, current_of, manifest_with_one_file, publish_item, publish_pinned};

fn build_item(name: &str, abs_path: &str, content: &[u8]) -> PublishItem {
    let m = manifest_with_one_file(name, "1.0.0", abs_path, content);
    let (m, bytes) = build_payload(m, abs_path, content);
    publish_item(&m, &bytes)
}

fn fresh_signer() -> support::RepoKey {
    support::RepoKey::fresh()
}

/// Publish `item` and pin it current, so it lands in `targets.json` (the
/// install-latest / search / info hot path reads only the current set now).
fn publish_current(repo_root: &Path, item: &PublishItem, signer: &support::RepoKey) {
    let items = std::slice::from_ref(item);
    let pins = PinSet { current: current_of(items), ..Default::default() };
    publish_pinned(repo_root, items, pins, signer);
}

fn ctx_with(
    repo_dir: PathBuf,
    state_root: PathBuf,
    repo_url: Option<String>,
    tuf_root: Option<PathBuf>,
) -> Ctx {
    let (urls, roots) = (repo_url.into_iter().collect(), tuf_root.into_iter().collect());
    support::ctx(state_root, repo_dir, urls, roots)
}

#[test]
fn install_loop_against_signed_http_repo_lands_file() {
    let _g = support::env_lock();
    let cache = tempfile::tempdir().unwrap();
    support::set_cache_home(cache.path());
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let state_root = tmp.path().join("state");
    let rootfs = tmp.path().join("rootfs");
    let proc_dir = tmp.path().join("proc");
    for p in [&repo_root, &state_root, &rootfs, &proc_dir] {
        std::fs::create_dir_all(p).unwrap();
    }

    // Publish a signed canonical repo.
    let signer = fresh_signer();
    let content = b"#!/bin/sh\necho hello-remote\n";
    let item = build_item("hello", "/usr/bin/hello", content);
    publish_current(&repo_root, &item, &signer);

    let root_path = repo_root.join("metadata/1.root.json");
    assert!(root_path.exists(), "1.root.json should exist after publish");

    let server = StaticServer::new(repo_root.clone());

    // Build a Ctx that points at the HTTP repo with the trust
    // root, and load the repo + store via the same code path the
    // binary uses.
    let ctx = ctx_with(
        repo_root.clone(),
        state_root.clone(),
        Some(server.base_url.clone()),
        Some(root_path),
    );
    let repo_idx = repo_index_for(&ctx, pkg_cli::common::repo::Facet::Full).expect("repo_index_for");
    let store = payload_store_for(&ctx).expect("payload_store_for");

    let mut engine = Engine::open_with(
        &ctx.state_root,
        &repo_idx,
        &*store,
        rootfs.clone(),
        proc_dir.clone(),
    )
    .expect("engine open");

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "hello", "bin",
        )))])
        .expect("plan");
    assert_eq!(plan.fetches.len(), 1);
    assert_eq!(plan.fetches[0].data_sha256, item.claimed_sha256);

    let result = engine.apply(plan).expect("apply");
    assert_eq!(result.installed.len(), 1);

    let extracted = rootfs.join("usr/bin/hello");
    assert_eq!(std::fs::read(&extracted).unwrap(), content);
    let mode = std::fs::metadata(&extracted).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o755);
}

#[test]
fn install_across_two_signed_http_repos_lands_second_repo_package() {
    let _g = support::env_lock();
    let cache = tempfile::tempdir().unwrap();
    support::set_cache_home(cache.path());
    // Two independently-signed stage repos, each on its own HTTP server with
    // its own trust root. The requested package lives only in the SECOND
    // repo; the merged index must resolve it and the multi-store must fetch
    // its blob from the repo that actually holds it.
    let tmp = tempfile::tempdir().unwrap();
    let base_root = tmp.path().join("base");
    let common_root = tmp.path().join("common");
    let state_root = tmp.path().join("state");
    let rootfs = tmp.path().join("rootfs");
    let proc_dir = tmp.path().join("proc");
    for p in [&base_root, &common_root, &state_root, &rootfs, &proc_dir] {
        std::fs::create_dir_all(p).unwrap();
    }

    let base_signer = fresh_signer();
    let common_signer = fresh_signer();
    let base_item = build_item("hello", "/usr/bin/hello", b"i am base\n");
    let common_content = b"i am common\n";
    let common_item = build_item("world", "/usr/bin/world", common_content);
    publish_current(&base_root, &base_item, &base_signer);
    publish_current(&common_root, &common_item, &common_signer);

    let base_server = StaticServer::new(base_root.clone());
    let common_server = StaticServer::new(common_root.clone());

    let ctx = support::ctx(
        state_root.clone(),
        base_root.clone(),
        vec![base_server.base_url.clone(), common_server.base_url.clone()],
        vec![
            base_root.join("metadata/1.root.json"),
            common_root.join("metadata/1.root.json"),
        ],
    );

    let repo_idx = repo_index_for(&ctx, pkg_cli::common::repo::Facet::Full).expect("repo_index_for");
    // The union carries both repos' packages.
    assert!(!repo_idx.candidates(&PackageId::new("hello", "bin")).is_empty());
    assert!(!repo_idx.candidates(&PackageId::new("world", "bin")).is_empty());

    let store = payload_store_for(&ctx).expect("payload_store_for");
    let mut engine =
        Engine::open_with(&ctx.state_root, &repo_idx, &*store, rootfs.clone(), proc_dir.clone())
            .expect("engine open");

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new("world", "bin")))])
        .expect("plan");
    let result = engine.apply(plan).expect("apply");
    assert_eq!(result.installed.len(), 1);
    assert_eq!(std::fs::read(rootfs.join("usr/bin/world")).unwrap(), common_content);
}

#[test]
fn repo_index_for_rejects_mismatched_repo_url_and_tuf_root_counts() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("1.root.json");
    std::fs::write(&root, b"not parsed in this path").unwrap();
    let ctx = support::ctx(
        tmp.path().to_path_buf(),
        tmp.path().to_path_buf(),
        vec!["http://a.invalid".into(), "http://b.invalid".into()],
        vec![root],
    );
    let err = match repo_index_for(&ctx, pkg_cli::common::repo::Facet::Full) {
        Ok(_) => panic!("expected InvalidArg on count mismatch"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(msg.contains("2 --repo-url but 1 --tuf-root"), "{msg}");
}

#[test]
fn repo_index_for_rejects_repo_url_without_tuf_root() {
    let tmp = tempfile::tempdir().unwrap();
    let ctx = ctx_with(
        tmp.path().to_path_buf(),
        tmp.path().to_path_buf(),
        Some("https://repo.example.invalid".into()),
        None,
    );
    let err = match repo_index_for(&ctx, pkg_cli::common::repo::Facet::Full) {
        Ok(_) => panic!("expected InvalidArg"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(msg.contains("--tuf-root"), "{msg}");
}

#[test]
fn repo_index_for_rejects_tuf_root_without_repo_url() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_root = tmp.path().join("1.root.json");
    std::fs::write(&fake_root, b"not parsed in this path").unwrap();
    let ctx = ctx_with(
        tmp.path().to_path_buf(),
        tmp.path().to_path_buf(),
        None,
        Some(fake_root),
    );
    let err = match repo_index_for(&ctx, pkg_cli::common::repo::Facet::Full) {
        Ok(_) => panic!("expected InvalidArg"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(msg.contains("--repo-url"), "{msg}");
}

#[test]
fn repo_index_for_surfaces_missing_root_file() {
    let tmp = tempfile::tempdir().unwrap();
    let ctx = ctx_with(
        tmp.path().to_path_buf(),
        tmp.path().to_path_buf(),
        Some("https://repo.example.invalid".into()),
        Some(tmp.path().join("nope/1.root.json")),
    );
    let err = match repo_index_for(&ctx, pkg_cli::common::repo::Facet::Full) {
        Ok(_) => panic!("expected Io error"),
        Err(e) => e,
    };
    // The Io variant of Error is keyed off a path; just check
    // that the error mentions the missing root path.
    let msg = format!("{err}");
    assert!(msg.contains("1.root.json"), "{msg}");
}

#[test]
fn repo_index_for_surfaces_bad_root_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let bad_root = tmp.path().join("1.root.json");
    std::fs::write(&bad_root, b"definitely not a TUF root").unwrap();
    let ctx = ctx_with(
        tmp.path().to_path_buf(),
        tmp.path().to_path_buf(),
        Some("https://repo.example.invalid".into()),
        Some(bad_root),
    );
    let err = match repo_index_for(&ctx, pkg_cli::common::repo::Facet::Full) {
        Ok(_) => panic!("expected InvalidArg"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(msg.contains("tuf root invalid: json parse error"), "{msg}");
}

#[test]
fn search_finds_manifest_in_signed_http_repo_via_binary() {

    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();

    let signer = fresh_signer();
    let item = build_item("libsearchme", "/usr/share/libsearchme/marker", b"x");
    publish_current(&repo_root, &item, &signer);
    let root_path = repo_root.join("metadata/1.root.json");
    let server = StaticServer::new(repo_root.clone());

    let out = support::pkg_cmd()
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args([
            "--repo-url",
            &server.base_url,
            "--tuf-root",
            root_path.to_str().unwrap(),
            "search",
            "searchme",
        ])
        .output()
        .expect("spawn pkg");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("libsearchme  1.0.0  [/bin]"), "stdout: {}", stdout);
}

#[test]
fn info_by_name_looks_up_signed_http_repo_via_binary() {

    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();

    let signer = fresh_signer();
    let item = build_item("libinfome", "/usr/share/libinfome/marker", b"x");
    publish_current(&repo_root, &item, &signer);
    let root_path = repo_root.join("metadata/1.root.json");
    let server = StaticServer::new(repo_root.clone());

    let out = support::pkg_cmd()
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args([
            "--repo-url",
            &server.base_url,
            "--tuf-root",
            root_path.to_str().unwrap(),
            "info",
            "libinfome",
        ])
        .output()
        .expect("spawn pkg");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("libinfome/bin 1.0.0"), "stdout: {}", stdout);
}

#[test]
fn info_path_mode_still_works_against_local_file() {
    // Confirm the existing path-based info call site is preserved
    // by the new dual-mode positional. No --repo-url; just a path
    // arg that names an existing file on disk.

    let tmp = tempfile::tempdir().unwrap();
    let item = build_item("libpathmode", "/usr/share/libpathmode/marker", b"x");
    let manifest_path = tmp.path().join("manifest.toml");
    std::fs::write(&manifest_path, &item.manifest_bytes).unwrap();

    let out = support::pkg_cmd()
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args(["info", manifest_path.to_str().unwrap()])
        .output()
        .expect("spawn pkg");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("libpathmode/bin"), "stdout: {}", stdout);
}

#[test]
fn info_by_unknown_name_without_repo_errors_clearly() {

    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    let repo_dir = tmp.path().join("empty-repo");
    std::fs::create_dir_all(&state_root).unwrap();
    std::fs::create_dir_all(&repo_dir).unwrap();

    let out = support::pkg_cmd()
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args([
            "--state-root",
            state_root.to_str().unwrap(),
            "--repo",
            repo_dir.to_str().unwrap(),
            "info",
            "ghost",
        ])
        .output()
        .expect("spawn pkg");
    assert!(!out.status.success(), "expected non-zero exit");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no package named ghost"),
        "stderr: {}",
        stderr
    );
}

#[test]
fn install_explicit_version_resolves_a_superseded_pkg_via_archive() {

    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    let signer = fresh_signer();

    // Publish libhistory + libcurrent into the archive; pin ONLY libcurrent, so
    // libhistory is not in targets.json (the current set).
    let hist = build_item("libhistory", "/usr/share/libhistory/marker", b"h");
    let curr = build_item("libcurrent", "/usr/share/libcurrent/marker", b"c");
    let pins = PinSet { current: current_of(std::slice::from_ref(&curr)), ..Default::default() };
    publish_pinned(&repo_root, &[hist.clone(), curr.clone()], pins, &signer);

    let root_path = repo_root.join("metadata/1.root.json");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let server = StaticServer::new(repo_root.clone());
    let run = |spec: &str| {
        support::pkg_cmd()
            .arg("--repos-dir")
            .arg(support::empty_repos_dir())
            .args([
                "--repo-url",
                &server.base_url,
                "--tuf-root",
                root_path.to_str().unwrap(),
                "--state-root",
                state_root.to_str().unwrap(),
                "install",
                "--dry-run",
                spec,
            ])
            .output()
            .expect("spawn pkg")
    };

    // Explicit version folds the archive -> the superseded pkg resolves.
    let out = run("libhistory=1.0.0");
    assert!(
        out.status.success(),
        "explicit-version install of an archived pkg must resolve; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("libhistory"));

    // Without a version it stays on the current set -> not found.
    let out = run("libhistory");
    assert!(
        !out.status.success(),
        "install-latest must NOT see the non-current pkg (stayed on the current set)"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no package named libhistory"), "{err}");
}

#[test]
fn an_evicted_build_is_not_offered_and_the_note_says_why() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    let signer = fresh_signer();
    let hist = build_item("libhistory", "/usr/share/libhistory/marker", b"h");
    let curr = build_item("libcurrent", "/usr/share/libcurrent/marker", b"c");
    let pins = PinSet { current: current_of(std::slice::from_ref(&curr)), ..Default::default() };
    publish_pinned(&repo_root, &[hist.clone(), curr], pins, &signer);
    let build = repo_server::BuildId { name: hist.name.clone(), version: hist.version.clone(), release: hist.release };
    repo_server::Repo::open(&repo_root).unwrap().evict(&signer.tuf, &[build]).unwrap();

    let root_path = repo_root.join("metadata/1.root.json");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let server = StaticServer::new(repo_root.clone());
    let out = support::pkg_cmd()
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args([
            "--repo-url",
            &server.base_url,
            "--tuf-root",
            root_path.to_str().unwrap(),
            "--state-root",
            state_root.to_str().unwrap(),
            "install",
            "--dry-run",
            "libhistory=1.0.0",
        ])
        .output()
        .expect("spawn pkg");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "an evicted build must not resolve");
    assert!(err.contains("1 older libhistory package(s)") && err.contains("evicted"), "{err}");
}

#[test]
fn a_local_pin_resolves_a_build_only_the_archive_still_lists() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    let hist = build_item("libhistory", "/usr/share/libhistory/marker", b"h");
    let curr = build_item("libcurrent", "/usr/share/libcurrent/marker", b"c");
    let pins = PinSet { current: current_of(std::slice::from_ref(&curr)), ..Default::default() };
    publish_pinned(&repo_root, &[hist.clone(), curr], pins, &fresh_signer());

    let pins_d = tmp.path().join("pins.d");
    std::fs::create_dir_all(&pins_d).unwrap();
    std::fs::write(
        pins_d.join("local.toml"),
        format!("[[pin]]\nname = \"libhistory\"\nversion = \"{}\"\nrelease = {}\n", hist.version, hist.release),
    )
    .unwrap();
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let server = StaticServer::new(repo_root.clone());
    let out = support::pkg_cmd()
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--pins-dir")
        .arg(&pins_d)
        .args(["--repo-url", &server.base_url, "--tuf-root"])
        .arg(repo_root.join("metadata/1.root.json"))
        .arg("--state-root")
        .arg(&state_root)
        .args(["install", "--dry-run", "libhistory"])
        .output()
        .expect("spawn pkg");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(!err.contains("no configured repo serves"), "{err}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("libhistory"));
}

/// Publish `item` exactly as given, pinned current, under `key`'s TUF roles.
fn publish_as_is(repo_root: &Path, item: PublishItem, key: &support::RepoKey) {
    let items = [item];
    let pins = PinSet { current: current_of(&items), ..Default::default() };
    let repo = repo_server::Repo::open(repo_root).unwrap();
    repo.publish_layer(&items, None, Some(&key.tuf)).unwrap();
    repo.publish_layer(&[], Some(&pins), Some(&key.tuf)).unwrap();
}

fn plan_install(repo_root: &Path, name: &str) -> std::process::Output {
    let server = StaticServer::new(repo_root.to_path_buf());
    let state_root = repo_root.with_file_name("state");
    std::fs::create_dir_all(&state_root).unwrap();
    support::pkg_cmd()
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args(["--repo-url", &server.base_url, "--tuf-root"])
        .arg(repo_root.join("metadata/1.root.json"))
        .arg("--state-root")
        .arg(&state_root)
        .args(["install", "--dry-run", name])
        .output()
        .expect("spawn pkg")
}

#[test]
fn a_pinned_manifest_with_a_zeroed_signature_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    let key = fresh_signer();
    let mut item = key.signed(&build_item("forged", "/usr/bin/forged", b"f"));
    let mut m = pkg_format::parse(&item.manifest_bytes).unwrap();
    m.signature.value = "00".repeat(64);
    item.manifest_bytes = pkg_format::canonical_bytes(&m);
    publish_as_is(&repo_root, item, &key);

    let out = plan_install(&repo_root, "forged");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a hash-pinned but unsigned manifest installed: {err}");
    assert!(err.contains("forged/bin 1.0.0-1: signature INVALID"), "{err}");
}

#[test]
fn a_manifest_signed_by_a_key_the_chain_never_enrolled_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    let (key, stranger) = (fresh_signer(), fresh_signer());
    let item = stranger.signed(&build_item("stray", "/usr/bin/stray", b"s"));
    publish_as_is(&repo_root, item, &key);

    let out = plan_install(&repo_root, "stray");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a manifest from an unenrolled key installed: {err}");
    let short = &stranger.public_hex()[..16];
    assert!(err.contains(&format!("stray/bin 1.0.0-1 is signed by {short}")), "{err}");
    assert!(err.contains("does not enroll from this system's anchor on"), "{err}");
}
