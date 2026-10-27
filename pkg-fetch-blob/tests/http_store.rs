//! Integration tests for `HttpStore` against an in-process
//! `tiny_http` server. No real network -- the server listens on
//! 127.0.0.1 on an OS-assigned port. Each test creates a fresh
//! server, picks the blobs it wants to serve, then makes a single
//! request through the store under test.

use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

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
    /// Every path asked for, in arrival order.
    hits: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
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
        let hits = std::sync::Arc::<std::sync::Mutex<Vec<String>>>::default();
        let log = hits.clone();
        thread::spawn(move || {
            loop {
                if !matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                    break;
                }
                match server.recv_timeout(std::time::Duration::from_millis(50)) {
                    Ok(Some(req)) => {
                        if req.method() != &Method::Get {
                            let _ = req.respond(Response::empty(StatusCode(405)));
                            continue;
                        }
                        let url = req.url().to_string();
                        log.lock().unwrap().push(url.clone());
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
            hits,
            _shutdown: tx,
        }
    }

    fn take_hits(&self) -> Vec<String> {
        std::mem::take(&mut *self.hits.lock().unwrap())
    }
}

/// Server that fails its first `fail_first` GETs with 503, then
/// serves `body` at `route` with 200. Counts every request so a
/// test can assert exactly how many attempts the client made.
struct FlakyServer {
    base_url: String,
    hits: Arc<AtomicUsize>,
    _shutdown: mpsc::Sender<()>,
}

impl FlakyServer {
    fn new(route: String, fail_first: usize, status: u16, body: Vec<u8>) -> Self {
        let server = Server::http("127.0.0.1:0").expect("bind");
        let addr = server.server_addr().to_ip().expect("ip addr");
        let base_url = format!("http://{}:{}", addr.ip(), addr.port());
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let (tx, rx) = mpsc::channel::<()>();
        thread::spawn(move || {
            loop {
                if !matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                    break;
                }
                match server.recv_timeout(std::time::Duration::from_millis(50)) {
                    Ok(Some(req)) => {
                        if req.method() != &Method::Get {
                            let _ = req.respond(Response::empty(StatusCode(405)));
                            continue;
                        }
                        let n = hits_srv.fetch_add(1, Ordering::SeqCst);
                        if req.url() != route {
                            let _ = req.respond(Response::empty(404));
                        } else if n < fail_first {
                            let _ = req.respond(Response::empty(status));
                        } else {
                            let _ = req.respond(Response::from_data(body.clone()));
                        }
                    }
                    Ok(None) => continue,
                    Err(_) => break,
                }
            }
        });
        Self {
            base_url,
            hits,
            _shutdown: tx,
        }
    }
}

#[test]
fn open_retries_transient_5xx_then_succeeds() {
    let body = b"eventually-served".to_vec();
    let sha = sha256_hex(&body);
    let route = format!("/data/{}/{}/{}", &sha[..2], &sha[2..4], sha);
    // Fail the first two attempts; the third (retries=2) succeeds.
    let server = FlakyServer::new(route, 2, 503, body.clone());

    let store = HttpStore::new(&server.base_url)
        .unwrap()
        .with_retries(2)
        .with_retry_backoff(Duration::ZERO);
    let mut reader = store.open(&sha).expect("open should succeed after retries");
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).expect("read");
    assert_eq!(buf, body);
    assert_eq!(server.hits.load(Ordering::SeqCst), 3, "one initial + two retries");
}

#[test]
fn open_gives_up_after_exhausting_retries() {
    let body = b"never-served".to_vec();
    let sha = sha256_hex(&body);
    let route = format!("/data/{}/{}/{}", &sha[..2], &sha[2..4], sha);
    // Always 503; one retry means two attempts, both fail.
    let server = FlakyServer::new(route, usize::MAX, 503, body);

    let store = HttpStore::new(&server.base_url)
        .unwrap()
        .with_retries(1)
        .with_retry_backoff(Duration::ZERO);
    let err = match store.open(&sha) {
        Ok(_) => panic!("expected error after exhausting retries"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("status 503"), "{err}");
    assert_eq!(server.hits.load(Ordering::SeqCst), 2, "one initial + one retry");
}

#[test]
fn open_retries_429_then_succeeds() {
    let body = b"rate-limited-then-ok".to_vec();
    let sha = sha256_hex(&body);
    let route = format!("/data/{}/{}/{}", &sha[..2], &sha[2..4], sha);
    // 429 (Too Many Requests) is transient: one failure, one retry.
    let server = FlakyServer::new(route, 1, 429, body.clone());

    let store = HttpStore::new(&server.base_url)
        .unwrap()
        .with_retries(1)
        .with_retry_backoff(Duration::ZERO);
    let mut reader = store.open(&sha).expect("open should retry past 429");
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).expect("read");
    assert_eq!(buf, body);
    assert_eq!(server.hits.load(Ordering::SeqCst), 2, "one initial + one retry");
}

#[test]
fn open_does_not_retry_404() {
    let body = b"present".to_vec();
    let sha = sha256_hex(&body);
    let route = format!("/data/{}/{}/{}", &sha[..2], &sha[2..4], sha);
    // 404 for the real route: terminal, must not be retried even
    // with a retry budget available.
    let server = FlakyServer::new(route, usize::MAX, 404, body);

    let store = HttpStore::new(&server.base_url)
        .unwrap()
        .with_retries(3)
        .with_retry_backoff(Duration::ZERO);
    let err = match store.open(&sha) {
        Ok(_) => panic!("expected NotFound"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(server.hits.load(Ordering::SeqCst), 1, "404 is terminal, no retry");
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
    // A 500 is transient, so the store retries it and then gives up. Zero
    // backoff keeps that instant: the default schedule would sleep out its
    // whole budget here re-proving a failure this server serves forever.
    let store = HttpStore::new(&server.base_url)
        .unwrap()
        .with_retry_backoff(Duration::ZERO);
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

#[test]
fn open_content_fetches_from_each_sibling_store_and_verifies() {
    use pkg_fetch_blob::ContentStore;

    let body = b"content-addressed-blob".to_vec();
    let sha = sha256_hex(&body);
    // Same shard, different prefix per store.
    let routes: Vec<(String, u16, Vec<u8>)> = ["sources", "recipes", "provenance"]
        .iter()
        .map(|p| (format!("/{p}/{}/{}/{}", &sha[..2], &sha[2..4], sha), 200u16, body.clone()))
        .collect();
    let server = StubServer::new(routes);
    let store = HttpStore::new(&server.base_url).unwrap();

    for st in [ContentStore::Sources, ContentStore::Recipes, ContentStore::Provenance] {
        let mut reader = store.open_content(st, &sha).unwrap_or_else(|e| panic!("{st:?}: {e}"));
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).expect("read");
        assert_eq!(buf, body, "{st:?} body");
    }
}

#[test]
fn open_content_verifies_the_body_hashes_to_sha() {
    use pkg_fetch_blob::ContentStore;

    let expected_sha = sha256_hex(b"the-real-bundle");
    let route = format!("/recipes/{}/{}/{}", &expected_sha[..2], &expected_sha[2..4], expected_sha);
    // Server hands back different bytes -> must fail on EOF, same as data/.
    let server = StubServer::new([(route, 200u16, b"tampered-bundle".to_vec())]);
    let store = HttpStore::new(&server.base_url).unwrap();

    let mut reader = store.open_content(ContentStore::Recipes, &expected_sha).unwrap();
    let mut buf = Vec::new();
    let err = reader.read_to_end(&mut buf).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn fetch_trust_root_returns_the_bytes_verbatim() {
    // Verbatim matters: the caller pins these exact bytes after matching
    // their sha256 against an out-of-band fingerprint, so any rewriting
    // here would break the comparison the whole handoff rests on.
    let body = br#"{"signed":{"_type":"root"},"signatures":[]}"#.to_vec();
    let server = StubServer::new([("/metadata/1.root.json".to_string(), 200u16, body.clone())]);

    let got = pkg_fetch_blob::fetch_trust_root(&server.base_url).expect("fetch");
    assert_eq!(got, body);
}

#[test]
fn fetch_trust_root_tolerates_a_trailing_slash_on_the_base() {
    // Repo urls in dispatch.toml are written with a trailing slash
    // ("http://pc-dad.lan:8082/Buildroot-3.4/"), so a naive join would ask
    // for //metadata/1.root.json.
    let body = b"{}".to_vec();
    let server = StubServer::new([("/metadata/1.root.json".to_string(), 200u16, body.clone())]);

    let got = pkg_fetch_blob::fetch_trust_root(&format!("{}/", server.base_url)).expect("fetch");
    assert_eq!(got, body);
}

#[test]
fn fetch_trust_root_absent_anchor_is_not_found() {
    let server = StubServer::new([]);
    let err = pkg_fetch_blob::fetch_trust_root(&server.base_url).unwrap_err();
    assert!(
        matches!(err, pkg_fetch_blob::Error::NotFound { .. }),
        "404 must surface as NotFound, got {err:?}"
    );    assert_eq!(
        err.to_string(),
        format!("{}/metadata/1.root.json: 404 not found", server.base_url)
    );
}

#[test]
fn fetch_trust_root_rejects_a_non_http_base() {
    let err = pkg_fetch_blob::fetch_trust_root("file:///etc/passwd").unwrap_err();
    assert!(matches!(err, pkg_fetch_blob::Error::InvalidBaseUrl(..)), "got {err:?}");
}

// The anchor comes from a server nobody trusts yet; the cap is all that bounds
// what it can make this buffer.
#[test]
fn fetch_trust_root_refuses_a_body_over_the_metadata_cap() {
    let body = vec![b' '; pkg_fetch_blob::tuf_client::DEFAULT_METADATA_MAX_BYTES as usize + 1];
    let server = StubServer::new([("/metadata/1.root.json".to_string(), 200u16, body)]);
    let err = pkg_fetch_blob::fetch_trust_root(&server.base_url).unwrap_err();
    assert!(
        matches!(err, pkg_fetch_blob::Error::BodyTooLarge { limit, .. }
            if limit == pkg_fetch_blob::tuf_client::DEFAULT_METADATA_MAX_BYTES),
        "{err:?}"
    );
}

#[test]
fn fetch_trust_root_accepts_a_body_exactly_at_the_metadata_cap() {
    let body = vec![b' '; pkg_fetch_blob::tuf_client::DEFAULT_METADATA_MAX_BYTES as usize];
    let server = StubServer::new([("/metadata/1.root.json".to_string(), 200u16, body.clone())]);
    let got = pkg_fetch_blob::fetch_trust_root(&server.base_url).expect("at the cap is allowed");
    assert_eq!(got.len(), body.len());
}

// The backoff is what lets a retry outlast a slow-clearing condition. Every
// other retry test runs with a zero base, so only this one sees it applied:
// two retries at a 50ms base wait 50ms then 100ms.
#[test]
fn retries_wait_out_the_backoff() {
    let body = b"eventually-served".to_vec();
    let sha = sha256_hex(&body);
    let route = format!("/data/{}/{}/{}", &sha[..2], &sha[2..4], sha);
    let server = FlakyServer::new(route, 2, 503, body);

    let store = HttpStore::new(&server.base_url)
        .unwrap()
        .with_retries(2)
        .with_retry_backoff(Duration::from_millis(50));
    let started = std::time::Instant::now();
    store.open(&sha).expect("open should succeed after retries");
    assert!(started.elapsed() >= Duration::from_millis(150), "{:?}", started.elapsed());
}

mod root_chain {
    use super::StubServer;
    use pkg_tuf::{RoleName, Root, Signer};

    fn signer(b: u8) -> Signer {
        Signer::new(pkg_sign::PrivateKey::from_bytes([b; 32])).unwrap()
    }

    /// `version` with `root_key` as root and `clerk` for the online roles,
    /// signed by every key in `signers`.
    fn root(version: u64, root_key: &Signer, clerk: &Signer, signers: &[&Signer]) -> Vec<u8> {
        let mut r = Root::new(version, "2099-01-01T00:00:00Z".into());
        pkg_tuf::enroll(&mut r, RoleName::Root, root_key).unwrap();
        for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
            pkg_tuf::enroll(&mut r, role, clerk).unwrap();
        }
        let mut env = signers[0].sign_role(r).unwrap();
        for s in &signers[1..] {
            env = s.cosign(env).unwrap();
        }
        env.to_json_bytes().unwrap()
    }

    /// v1 single online key, v2 the cutover to an offline root, v3 a clerk swap.
    fn rotated() -> Vec<Vec<u8>> {
        let (online, offline, c1, c2) = (signer(1), signer(2), signer(3), signer(4));
        vec![
            root(1, &online, &online, &[&online]),
            root(2, &offline, &c1, &[&offline, &online]),
            root(3, &offline, &c2, &[&offline]),
        ]
    }

    fn serve(roots: &[Vec<u8>]) -> StubServer {
        StubServer::new(
            roots
                .iter()
                .enumerate()
                .map(|(i, b)| (format!("/metadata/{}.root.json", i + 1), 200u16, b.clone())),
        )
    }

    #[test]
    fn the_walk_returns_every_root_verbatim_oldest_first() {
        let roots = rotated();
        let server = serve(&roots);
        assert_eq!(pkg_fetch_blob::fetch_root_chain(&server.base_url).unwrap(), roots);
        let slash = format!("{}/", server.base_url);
        assert_eq!(pkg_fetch_blob::fetch_root_chain(&slash).unwrap(), roots);
    }

    #[test]
    fn an_unrotated_repo_is_a_chain_of_one() {
        let roots = rotated();
        let server = serve(&roots[..1]);
        assert_eq!(pkg_fetch_blob::fetch_root_chain(&server.base_url).unwrap(), roots[..1]);
    }

    #[test]
    fn a_walk_from_a_held_anchor_starts_there() {
        let roots = rotated();
        let server = serve(&roots);
        let got = pkg_fetch_blob::walk_root_chain(&server.base_url, roots[1].clone()).unwrap();
        assert_eq!(got, roots[1..]);
    }

    #[test]
    fn a_hop_the_previous_root_did_not_sign_ends_in_an_error() {
        let (online, offline, c1) = (signer(1), signer(2), signer(3));
        let roots = vec![
            root(1, &online, &online, &[&online]),
            root(2, &offline, &c1, &[&offline]),
        ];
        let server = serve(&roots);
        let e = pkg_fetch_blob::fetch_root_chain(&server.base_url).unwrap_err().to_string();
        assert!(e.contains("2.root.json does not continue the chain"), "{e}");
    }

    // Roots never change once published, so a second walk asks only whether
    // there is a newer one.
    #[test]
    fn a_cached_walk_asks_only_past_the_newest_root() {
        let roots = rotated();
        let server = serve(&roots);
        let dir = tempfile::tempdir().unwrap();
        let cache = pkg_fetch_blob::MetadataCache::new(dir.path());
        let walk = || pkg_fetch_blob::fetch_root_chain_cached(&server.base_url, &cache, &roots[2]).unwrap();
        assert_eq!(walk(), roots);
        server.take_hits();
        assert_eq!(walk(), roots);
        assert_eq!(server.take_hits(), ["/metadata/4.root.json"]);
    }

    #[test]
    fn a_rotation_past_the_cached_roots_is_still_walked() {
        let roots = rotated();
        let server = serve(&roots);
        let dir = tempfile::tempdir().unwrap();
        let cache = pkg_fetch_blob::MetadataCache::new(dir.path());
        cache.store_root(&server.base_url, 1, &roots[0]);
        cache.store_root(&server.base_url, 2, &roots[1]);
        let got = pkg_fetch_blob::fetch_root_chain_cached(&server.base_url, &cache, &roots[2]).unwrap();
        assert_eq!(got, roots);
        assert_eq!(server.take_hits(), ["/metadata/3.root.json", "/metadata/4.root.json"]);
    }

    // The cache directory is not signed; a held root is only as good as the
    // predecessor that verifies it.
    #[test]
    fn a_held_root_that_does_not_verify_is_fetched_again() {
        let roots = rotated();
        let server = serve(&roots);
        let dir = tempfile::tempdir().unwrap();
        let cache = pkg_fetch_blob::MetadataCache::new(dir.path());
        let rogue = signer(9);
        cache.store_root(&server.base_url, 1, &roots[0]);
        cache.store_root(&server.base_url, 2, &root(2, &rogue, &rogue, &[&rogue]));
        let got = pkg_fetch_blob::fetch_root_chain_cached(&server.base_url, &cache, &roots[2]).unwrap();
        assert_eq!(got, roots);
        assert_eq!(cache.load_root(&server.base_url, 2).unwrap(), roots[1]);
    }

    /// A chain from other keys, as a repo recreated at the same URL has.
    fn other_chain() -> Vec<Vec<u8>> {
        let (k, c) = (signer(5), signer(6));
        vec![root(1, &k, &k, &[&k]), root(2, &k, &c, &[&k]), root(3, &k, &k, &[&k])]
    }

    // S2 of the 2026-10-27 review: a held v1 that only signs itself was
    // kept forever, and the chain never reached the anchor again.
    #[test]
    fn a_forged_held_v1_is_forgotten_and_fetched_again() {
        let roots = rotated();
        let server = serve(&roots);
        let dir = tempfile::tempdir().unwrap();
        let cache = pkg_fetch_blob::MetadataCache::new(dir.path());
        let rogue = signer(9);
        cache.store_root(&server.base_url, 1, &root(1, &rogue, &rogue, &[&rogue]));
        let got = pkg_fetch_blob::fetch_root_chain_cached(&server.base_url, &cache, &roots[1]).unwrap();
        assert_eq!(got, roots);
        assert_eq!(cache.load_root(&server.base_url, 1).unwrap(), roots[0]);
    }

    #[test]
    fn a_repo_recreated_with_more_roots_is_walked_afresh() {
        let roots = rotated();
        let server = serve(&roots);
        let dir = tempfile::tempdir().unwrap();
        let cache = pkg_fetch_blob::MetadataCache::new(dir.path());
        for (i, b) in other_chain()[..2].iter().enumerate() {
            cache.store_root(&server.base_url, i as u64 + 1, b);
        }
        let got = pkg_fetch_blob::fetch_root_chain_cached(&server.base_url, &cache, &roots[2]).unwrap();
        assert_eq!(got, roots);
    }

    #[test]
    fn a_repo_recreated_with_fewer_roots_is_walked_afresh() {
        let roots = rotated();
        let server = serve(&roots[..2]);
        let dir = tempfile::tempdir().unwrap();
        let cache = pkg_fetch_blob::MetadataCache::new(dir.path());
        for (i, b) in other_chain().iter().enumerate() {
            cache.store_root(&server.base_url, i as u64 + 1, b);
        }
        let got = pkg_fetch_blob::fetch_root_chain_cached(&server.base_url, &cache, &roots[1]).unwrap();
        assert_eq!(got, roots[..2]);
        assert!(cache.load_root(&server.base_url, 3).is_none(), "the old repo's v3 is still held");
    }

    #[test]
    fn a_starting_root_that_does_not_verify_is_refused() {
        let server = serve(&[]);
        let e = pkg_fetch_blob::walk_root_chain(&server.base_url, b"{}".to_vec()).unwrap_err();
        assert!(e.to_string().contains("starting root does not verify"), "{e}");
    }
}
