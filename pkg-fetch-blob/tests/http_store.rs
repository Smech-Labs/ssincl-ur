//! Integration tests for `HttpStore` against an in-process
//! `tiny_http` server. No real network -- the server listens on
//! 127.0.0.1 on an OS-assigned port. Each test creates a fresh
//! server, picks the blobs it wants to serve, then makes a single
//! request through the store under test.

use std::io::Read;
use std::sync::mpsc;
use std::thread;

use pkg_fetch_blob::{Error, HttpStore};
use pkg_install::PayloadStore;
use sha2::{Digest, Sha256};
use tiny_http::{Method, Response, Server, StatusCode};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Spawn a tiny_http server that serves a fixed map of url-path ->
/// (status, bytes). Returns the base URL and a handle that kills
/// the server thread on drop.
struct StubServer {
    base_url: String,
    _shutdown: mpsc::Sender<()>,
}

impl StubServer {
    fn new<I>(routes: I) -> Self
    where
        I: IntoIterator<Item = (String, u16, Vec<u8>)>,
    {
        let server = Server::http("127.0.0.1:0").expect("bind");
        let addr = server.server_addr().to_ip().expect("ip addr");
        let base_url = format!("http://{}:{}", addr.ip(), addr.port());
        let routes: Vec<(String, u16, Vec<u8>)> = routes.into_iter().collect();
        let (tx, rx) = mpsc::channel::<()>();
        thread::spawn(move || {
            loop {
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
                        let hit = routes.iter().find(|(p, _, _)| p == &url);
                        match hit {
                            Some((_, 200, body)) => {
                                let _ = req.respond(Response::from_data(body.clone()));
                            }
                            Some((_, code, _)) => {
                                let _ = req.respond(Response::empty(*code));
                            }
                            None => {
                                let _ = req.respond(Response::empty(404));
                            }
                        }
                    }
                    Ok(None) => continue,
                    Err(_) => break,
                }
            }
        });
        Self {
            base_url,
            _shutdown: tx,
        }
    }
}

#[test]
fn open_returns_bytes_that_hash_to_expected_sha() {
    let body = b"good-blob-bytes".to_vec();
    let sha = sha256_hex(&body);
    let route = format!("/data/{}/{}/{}", &sha[..2], &sha[2..4], sha);
    let server = StubServer::new([(route, 200, body.clone())]);

    let store = HttpStore::new(&server.base_url).unwrap();
    let mut reader = store.open(&sha).expect("open");
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).expect("read");
    assert_eq!(buf, body);
}

#[test]
fn tampered_body_surfaces_mismatch_on_eof() {
    // Server returns bytes whose actual sha differs from the
    // canonical URL's sha. VerifyingReader catches it on the EOF
    // read.
    let actual_body = b"tampered".to_vec();
    let expected_sha = sha256_hex(b"original");
    let route = format!(
        "/data/{}/{}/{}",
        &expected_sha[..2],
        &expected_sha[2..4],
        expected_sha
    );
    let server = StubServer::new([(route, 200, actual_body)]);

    let store = HttpStore::new(&server.base_url).unwrap();
    let mut reader = store.open(&expected_sha).expect("open");
    let mut buf = Vec::new();
    let err = reader.read_to_end(&mut buf).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("sha256 mismatch"), "{err}");
}

#[test]
fn missing_blob_maps_to_not_found() {
    // Server has no routes; any GET returns 404.
    let server: StubServer = StubServer::new(std::iter::empty());
    let store = HttpStore::new(&server.base_url).unwrap();
    let sha = sha256_hex(b"nothing");
    let err = match store.open(&sha) {
        Ok(_) => panic!("expected NotFound"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    assert!(err.to_string().contains(&sha), "{err}");
}

#[test]
fn server_500_surfaces_as_other_io_error() {
    let body = b"unused".to_vec();
    let sha = sha256_hex(&body);
    let route = format!("/data/{}/{}/{}", &sha[..2], &sha[2..4], sha);
    let server = StubServer::new([(route, 500, body)]);
    let store = HttpStore::new(&server.base_url).unwrap();
    let err = match store.open(&sha) {
        Ok(_) => panic!("expected error"),
        Err(e) => e,
    };
    assert_ne!(err.kind(), std::io::ErrorKind::NotFound);
    assert!(err.to_string().contains("status 500"), "{err}");
}

#[test]
fn body_over_max_bytes_surfaces_invalid_data() {
    let body = vec![0u8; 4096];
    let sha = sha256_hex(&body);
    let route = format!("/data/{}/{}/{}", &sha[..2], &sha[2..4], sha);
    let server = StubServer::new([(route, 200, body)]);

    let store = HttpStore::new(&server.base_url)
        .unwrap()
        .with_max_bytes(1024);
    let mut reader = store.open(&sha).expect("open");
    let mut buf = Vec::new();
    let err = reader.read_to_end(&mut buf).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("max_bytes"), "{err}");
}

#[test]
fn fetch_to_writes_only_after_successful_verify() {
    let body = b"persistable-bytes".to_vec();
    let sha = sha256_hex(&body);
    let route = format!("/data/{}/{}/{}", &sha[..2], &sha[2..4], sha);
    let server = StubServer::new([(route, 200, body.clone())]);
    let store = HttpStore::new(&server.base_url).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("blob");
    let written = pkg_fetch_blob::fetch_to(&store, &sha, &dest).unwrap();
    assert_eq!(written, body.len() as u64);
    assert_eq!(std::fs::read(&dest).unwrap(), body);
}

#[test]
fn fetch_to_leaves_destination_untouched_on_mismatch() {
    let actual_body = b"wrong".to_vec();
    let expected_sha = sha256_hex(b"right");
    let route = format!(
        "/data/{}/{}/{}",
        &expected_sha[..2],
        &expected_sha[2..4],
        expected_sha
    );
    let server = StubServer::new([(route, 200, actual_body)]);
    let store = HttpStore::new(&server.base_url).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("blob");
    let err = pkg_fetch_blob::fetch_to(&store, &expected_sha, &dest).unwrap_err();
    assert!(matches!(err, Error::Io { .. }), "{err}");
    assert!(!dest.exists(), "dest should not be written on mismatch");
    // No scratch file of any spelling lingers either.
    let leftovers: Vec<String> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        leftovers.is_empty(),
        "scratch files left behind: {leftovers:?}"
    );
}
