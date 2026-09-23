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

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;

use pkg_cli::cmd::Ctx;
use pkg_cli::common::{payload_store_for, repo_index_for};
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_install::{Engine, Goal, PackageSpec};
use pkg_resolve::PackageId;
use repo_server::{Nvr, PinSet, PublishItem, Repo};
use sha2::{Digest, Sha256};
use tiny_http::{Method, Response, Server, StatusCode};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn manifest_with_one_file(
    name: &str,
    version: &str,
    abs_path: &str,
    content: &[u8],
) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License { spdx: "MIT".into(), files: vec![] },
        files: vec![FileEntry::Regular(RegularFile {
            path: abs_path.into(),
            mode: 0o755,
            sha256: sha256_hex(content),
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

/// Build a real payload (`pkg_payload::write_payload`) for `content`
/// at `abs_path`, finalise the manifest with the computed sha + size,
/// and return the PublishItem repo-server consumes.
fn build_item(name: &str, abs_path: &str, content: &[u8]) -> PublishItem {
    let staging = tempfile::tempdir().unwrap();
    let rel = abs_path.trim_start_matches('/');
    let staged = staging.path().join(rel);
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();

    let mut manifest = manifest_with_one_file(name, "1.0.0", abs_path, content);
    let mut payload_bytes: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut payload_bytes).unwrap();
    manifest.payload.size = payload_bytes.len() as u64;
    manifest.payload.sha256 = sha256_hex(&payload_bytes);

    let manifest_bytes = pkg_format::canonical_bytes(&manifest);
    // Unique per call: tests run concurrently in one process and several build
    // an item named "hello", so a pid+name path lets one test's payload
    // overwrite another's between publish and fetch.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let payload_path = support::scratch().join(format!("remote-{seq}-{name}.pkg-data"));
    std::fs::write(&payload_path, &payload_bytes).unwrap();
    PublishItem {
        name: manifest.package.name.clone(),
        subpkg: manifest.package.subpkg.clone(),
        version: manifest.package.version.clone(),
        release: manifest.package.release as u64,
        arch: manifest.package.arch.clone(),
        claimed_sha256: manifest.payload.sha256.clone(),
        manifest_bytes,
        payload_path,
    }
}

fn fresh_signer() -> pkg_tuf::Signer {
    let (_, priv_key) = pkg_sign::generate();
    pkg_tuf::Signer::new(priv_key).expect("tuf signer")
}

/// Publish `item` and pin it current, so it lands in `targets.json` (the
/// install-latest / search / info hot path reads only the current set now).
fn publish_current(repo_root: &Path, item: &PublishItem, signer: &pkg_tuf::Signer) {
    let repo = Repo::open(repo_root).unwrap();
    repo.publish_layer(std::slice::from_ref(item), None, Some(signer))
        .unwrap();
    let mut current = std::collections::BTreeMap::new();
    current.insert(
        item.name.clone(),
        Nvr {
            version: item.version.clone(),
            release: item.release,
        },
    );
    repo.publish_layer(&[], Some(&PinSet { current, ..Default::default() }), Some(signer))
        .unwrap();
}

/// Static-file server over the tempdir; same shape as the one
/// in pkg-fetch-blob's TUF tests.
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
                    let path = root.join(&rel);
                    match std::fs::read(&path) {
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
        Self {
            base_url,
            _shutdown: tx,
        }
    }
}

fn ctx_with(
    repo_dir: PathBuf,
    state_root: PathBuf,
    repo_url: Option<String>,
    tuf_root: Option<PathBuf>,
) -> Ctx {
    Ctx {
        state_root,
        repo_dir: repo_dir.clone(),
        payload_dir: repo_dir,
        repo_url: repo_url.into_iter().collect(),
        tuf_root: tuf_root.into_iter().collect(),
        repos_dir: PathBuf::new(),
        configured: Vec::new(),
        include_subpkgs: Vec::new(),
        confirm: Default::default(),
        license: Default::default(),
        assume_yes: true,
        collapse: None,
        json: false,
    }
}

#[test]
fn install_loop_against_signed_http_repo_lands_file() {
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

    let ctx = Ctx {
        state_root: state_root.clone(),
        repo_dir: base_root.clone(),
        payload_dir: base_root.clone(),
        repo_url: vec![base_server.base_url.clone(), common_server.base_url.clone()],
        tuf_root: vec![
            base_root.join("metadata/1.root.json"),
            common_root.join("metadata/1.root.json"),
        ],
        repos_dir: PathBuf::new(),
        configured: Vec::new(),
        include_subpkgs: Vec::new(),
        confirm: Default::default(),
        license: Default::default(),
        assume_yes: true,
        collapse: None,
        json: false,
    };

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
    let ctx = Ctx {
        state_root: tmp.path().to_path_buf(),
        repo_dir: tmp.path().to_path_buf(),
        payload_dir: tmp.path().to_path_buf(),
        repo_url: vec!["http://a.invalid".into(), "http://b.invalid".into()],
        tuf_root: vec![root],
        repos_dir: PathBuf::new(),
        configured: Vec::new(),
        include_subpkgs: Vec::new(),
        confirm: Default::default(),
        license: Default::default(),
        assume_yes: true,
        collapse: None,
        json: false,
    };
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
    assert!(msg.contains("root") || msg.contains("tuf"), "{msg}");
}

#[allow(dead_code)]
fn touch_unused_path_helper(_p: &Path) {}

#[test]
fn search_finds_manifest_in_signed_http_repo_via_binary() {
    use std::process::Command;
    use support::pkg_bin;

    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();

    let signer = fresh_signer();
    let item = build_item("libsearchme", "/usr/share/libsearchme/marker", b"x");
    publish_current(&repo_root, &item, &signer);
    let root_path = repo_root.join("metadata/1.root.json");
    let server = StaticServer::new(repo_root.clone());

    let out = Command::new(pkg_bin())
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
    use std::process::Command;
    use support::pkg_bin;

    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();

    let signer = fresh_signer();
    let item = build_item("libinfome", "/usr/share/libinfome/marker", b"x");
    publish_current(&repo_root, &item, &signer);
    let root_path = repo_root.join("metadata/1.root.json");
    let server = StaticServer::new(repo_root.clone());

    let out = Command::new(pkg_bin())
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
    use std::process::Command;
    use support::pkg_bin;

    let tmp = tempfile::tempdir().unwrap();
    let item = build_item("libpathmode", "/usr/share/libpathmode/marker", b"x");
    let manifest_path = tmp.path().join("manifest.toml");
    std::fs::write(&manifest_path, &item.manifest_bytes).unwrap();

    let out = Command::new(pkg_bin())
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
    use std::process::Command;
    use support::pkg_bin;

    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    let repo_dir = tmp.path().join("empty-repo");
    std::fs::create_dir_all(&state_root).unwrap();
    std::fs::create_dir_all(&repo_dir).unwrap();

    let out = Command::new(pkg_bin())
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
    use std::process::Command;
    use support::pkg_bin;

    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    let signer = fresh_signer();

    // Publish libhistory + libcurrent into the archive; pin ONLY libcurrent, so
    // libhistory is not in targets.json (the current set).
    let hist = build_item("libhistory", "/usr/share/libhistory/marker", b"h");
    let curr = build_item("libcurrent", "/usr/share/libcurrent/marker", b"c");
    let repo = Repo::open(&repo_root).unwrap();
    repo.publish_layer(&[hist.clone(), curr.clone()], None, Some(&signer))
        .unwrap();
    let mut current = std::collections::BTreeMap::new();
    current.insert(
        "libcurrent".to_string(),
        Nvr { version: "1.0.0".into(), release: 1 },
    );
    repo.publish_layer(&[], Some(&PinSet { current, ..Default::default() }), Some(&signer))
        .unwrap();

    let root_path = repo_root.join("metadata/1.root.json");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let server = StaticServer::new(repo_root.clone());
    let run = |spec: &str| {
        Command::new(pkg_bin())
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
}
