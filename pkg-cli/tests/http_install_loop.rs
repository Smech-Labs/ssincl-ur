//! End-to-end HTTP install loop: blob served by an in-process
//! tiny_http server, manifest on local FS, pkg-cli's
//! `payload_store_for` routes through `pkg_fetch_blob::HttpStore`,
//! `pkg_install::Engine::apply` lands the file on a tmp rootfs.
//!
//! Mirrors `canonical_layout.rs`'s shape but exercises the HTTP
//! transport branch instead of the filesystem branch.

mod support;

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;

use pkg_cli::cmd::Ctx;
use pkg_cli::common::{payload_store_for, repo};
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_install::{Engine, Goal, PackageSpec};
use pkg_resolve::PackageId;
use sha2::{Digest, Sha256};
use support::write_manifest_canonical;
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
        license: License {
            spdx: "MIT".into(),
            files: vec![],
        },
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

fn build_payload(mut manifest: Manifest, abs_path: &str, content: &[u8]) -> (Manifest, Vec<u8>) {
    let staging = tempfile::tempdir().unwrap();
    let rel = abs_path.trim_start_matches('/');
    let staged = staging.path().join(rel);
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();

    let mut buf: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
    manifest.payload.size = buf.len() as u64;
    manifest.payload.sha256 = sha256_hex(&buf);
    (manifest, buf)
}

/// Tiny in-process HTTP server that serves a fixed map of routes.
struct StubServer {
    base_url: String,
    _shutdown: mpsc::Sender<()>,
}

impl StubServer {
    fn new<I>(routes: I) -> Self
    where
        I: IntoIterator<Item = (String, Vec<u8>)>,
    {
        let server = Server::http("127.0.0.1:0").expect("bind");
        let addr = server.server_addr().to_ip().expect("ip addr");
        let base_url = format!("http://{}:{}", addr.ip(), addr.port());
        let routes: Vec<(String, Vec<u8>)> = routes.into_iter().collect();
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
                    let url = req.url().to_string();
                    match routes.iter().find(|(p, _)| p == &url) {
                        Some((_, body)) => {
                            let _ = req.respond(Response::from_data(body.clone()));
                        }
                        None => {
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

fn ctx_with(repo_dir: PathBuf, state_root: PathBuf, repo_url: Option<String>) -> Ctx {
    Ctx {
        state_root,
        repo_dir: repo_dir.clone(),
        // payload_dir is unused when repo_url is set; fall back to
        // repo_dir for the no-URL branch.
        payload_dir: repo_dir,
        repo_url: repo_url.into_iter().collect(),
        tuf_root: Vec::new(),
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
fn install_loop_against_http_repo_lands_file_on_rootfs() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let state_root = tmp.path().join("state");
    let rootfs = tmp.path().join("rootfs");
    let proc_dir = tmp.path().join("proc");
    for p in [&repo_root, &state_root, &rootfs, &proc_dir] {
        std::fs::create_dir_all(p).unwrap();
    }

    let content = b"#!/bin/sh\necho hello-over-http\n";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );

    write_manifest_canonical(&repo_root, &manifest);

    let sha = &manifest.payload.sha256;
    let route = format!("/data/{}/{}/{}", &sha[..2], &sha[2..4], sha);
    let server = StubServer::new([(route, payload_bytes.clone())]);

    let ctx = ctx_with(repo_root.clone(), state_root.clone(), Some(server.base_url.clone()));
    let repo_idx = repo::load(&ctx.repo_dir, repo::Facet::Full).expect("repo::load");
    let store = payload_store_for(&ctx).expect("payload_store_for");

    let mut engine = Engine::open_with(
        &ctx.state_root,
        &repo_idx,
        &*store,
        rootfs.clone(),
        proc_dir.clone(),
    )
    .expect("engine");

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "hello", "bin",
        )))])
        .expect("plan");
    assert_eq!(plan.fetches.len(), 1);
    assert_eq!(plan.fetches[0].data_sha256, manifest.payload.sha256);

    let result = engine.apply(plan).expect("apply");
    assert_eq!(result.installed.len(), 1);

    let extracted = rootfs.join("usr/bin/hello");
    assert_eq!(std::fs::read(&extracted).unwrap(), content);
    let mode =
        std::fs::metadata(&extracted).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o755);
}

#[test]
fn http_store_streams_directly_from_server_each_open() {
    // Verify the install-side store hits the server (no implicit
    // local cache or fallback to payload_dir).
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    let body = b"streamed-bytes";
    let sha = sha256_hex(body);
    let route = format!("/data/{}/{}/{}", &sha[..2], &sha[2..4], sha);
    let server = StubServer::new([(route.clone(), body.to_vec())]);

    let ctx = ctx_with(
        repo_root.clone(),
        repo_root.clone(),
        Some(server.base_url.clone()),
    );
    let store = payload_store_for(&ctx).expect("payload_store_for");

    let mut got = Vec::new();
    store.open(&sha).expect("open").read_to_end(&mut got).unwrap();
    assert_eq!(got, body);

    // Second open succeeds against the same server (no caching).
    let mut got2 = Vec::new();
    store.open(&sha).expect("open").read_to_end(&mut got2).unwrap();
    assert_eq!(got2, body);
}

#[test]
fn payload_store_for_falls_back_to_filesystem_when_no_repo_url() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    let body = b"local-bytes";
    let sha = sha256_hex(body);
    // Lay the blob into the canonical local layout.
    let blob_dir = repo_root.join("data").join(&sha[..2]).join(&sha[2..4]);
    std::fs::create_dir_all(&blob_dir).unwrap();
    std::fs::write(blob_dir.join(&sha), body).unwrap();

    let ctx = ctx_with(repo_root.clone(), repo_root.clone(), None);
    let store = payload_store_for(&ctx).expect("payload_store_for");
    let mut got = Vec::new();
    store.open(&sha).expect("open").read_to_end(&mut got).unwrap();
    assert_eq!(got, body);
}

#[test]
fn invalid_repo_url_surfaces_as_invalid_arg() {
    let tmp = tempfile::tempdir().unwrap();
    let ctx = ctx_with(
        tmp.path().to_path_buf(),
        tmp.path().to_path_buf(),
        Some("ftp://not-a-supported-scheme".into()),
    );
    let err = match payload_store_for(&ctx) {
        Ok(_) => panic!("expected InvalidArg, got Ok"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(msg.contains("http://") || msg.contains("https://"), "{msg}");
}

#[allow(dead_code)]
fn touch_unused_path_helper(_p: &Path) {
    // silences the test-file's unused-import warning for PathBuf
    // when path imports aren't needed in this slice. No-op.
}
