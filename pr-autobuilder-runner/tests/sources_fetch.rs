//! Integration test for [`fetch_all`]: synthesise a tar.zst archive,
//! serve it from a tiny localhost HTTP responder on an ephemeral
//! port, point a UpstreamTree at it, run fetch_all end-to-end, and
//! verify the unpacked contents.
//!
//! Uses sync `std::net::TcpListener` + a worker thread rather than
//! tokio because `ureq` is sync and the runner-side fetch path runs
//! outside any tokio runtime.

#![cfg(unix)]

use std::io::{Cursor, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::thread;

use autobuilder_core::{Source, SourcesToml, UpstreamTree};
use pr_autobuilder_runner::fetch_all;

/// Build a minimal tar.zst archive containing one regular file.
fn build_tar_zst(filename: &str, body: &[u8]) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, filename, body)
            .expect("tar append");
        builder.finish().expect("tar finish");
    }
    zstd::encode_all(Cursor::new(tar_bytes), 0).expect("zstd encode")
}

/// Serve `body` exactly once on a fresh 127.0.0.1 ephemeral port.
/// Returns the URL prefix and a JoinHandle the test must hold until
/// the request completes.
fn serve_once(body: Vec<u8>) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        // Read until we see "\r\n\r\n" or fill a small buffer.
        let mut buf = [0u8; 8192];
        let mut total = 0;
        while total < buf.len() {
            match socket.read(&mut buf[total..]) {
                Ok(0) => break,
                Ok(n) => {
                    total += n;
                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = socket.write_all(resp.as_bytes());
        let _ = socket.write_all(&body);
        let _ = socket.flush();
    });
    (format!("http://127.0.0.1:{port}"), handle)
}

#[test]
fn fetch_all_downloads_and_unpacks_tar_zst() {
    let archive = build_tar_zst("greeting.txt", b"hello-from-tarball");
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(&archive);
    let expected_sha = hex::encode(h.finalize());

    let (url_prefix, _handle) = serve_once(archive);
    let url = format!("{url_prefix}/m4.tar.zst");

    let tree = UpstreamTree {
        root: PathBuf::from("/tmp/stub"),
        sources: SourcesToml {
            sources: vec![Source {
                name: "main".into(),
                url: url.clone(),
                sha256: expected_sha.clone(),
                unpack_to: PathBuf::from("."),
            }],
        },
        overrides: Default::default(),
        patches: autobuilder_patch::PatchSeries { patches: vec![] },
        lua: None,
    };

    let working = tempfile::tempdir().unwrap();
    let fetched = fetch_all(&tree, working.path()).expect("fetch");

    assert_eq!(fetched.len(), 1);
    assert_eq!(fetched[0].sha256, expected_sha);
    assert_eq!(fetched[0].url, url);

    // The tarball's "greeting.txt" should appear under the working
    // directory (unpack_to was ".").
    let extracted = working.path().join("greeting.txt");
    assert!(extracted.exists(), "missing {extracted:?}");
    assert_eq!(std::fs::read(&extracted).unwrap(), b"hello-from-tarball");

    // The content-addressed cache holds the raw archive under
    // .fetched/<sha>.
    let cached = working.path().join(".fetched").join(&expected_sha);
    assert!(cached.exists(), "missing cache entry {cached:?}");
}

#[test]
fn fetch_all_rejects_sha256_mismatch() {
    let archive = build_tar_zst("x.txt", b"abc");
    let bogus_sha = "0".repeat(64);

    let (url_prefix, _handle) = serve_once(archive);
    let url = format!("{url_prefix}/m4.tar.zst");

    let tree = UpstreamTree {
        root: PathBuf::from("/tmp/stub"),
        sources: SourcesToml {
            sources: vec![Source {
                name: "main".into(),
                url,
                sha256: bogus_sha,
                unpack_to: PathBuf::from("."),
            }],
        },
        overrides: Default::default(),
        patches: autobuilder_patch::PatchSeries { patches: vec![] },
        lua: None,
    };

    let working = tempfile::tempdir().unwrap();
    let err = fetch_all(&tree, working.path()).expect_err("sha mismatch");
    assert!(
        matches!(&err, pr_autobuilder_runner::Error::Publish { message }
                 if message.contains("sha256 mismatch")),
        "{err:?}"
    );
}

#[test]
fn fetch_all_errors_on_unreachable_url() {
    let tree = UpstreamTree {
        root: PathBuf::from("/tmp/stub"),
        sources: SourcesToml {
            sources: vec![Source {
                name: "main".into(),
                // Port 1 is reserved; the connection should refuse fast.
                url: "http://127.0.0.1:1/m4.tar.gz".into(),
                sha256: "0".repeat(64),
                unpack_to: PathBuf::from("."),
            }],
        },
        overrides: Default::default(),
        patches: autobuilder_patch::PatchSeries { patches: vec![] },
        lua: None,
    };

    let working = tempfile::tempdir().unwrap();
    let err = fetch_all(&tree, working.path()).expect_err("unreachable");
    assert!(
        matches!(&err, pr_autobuilder_runner::Error::Publish { message }
                 if message.contains("HTTP GET")),
        "{err:?}"
    );
}
