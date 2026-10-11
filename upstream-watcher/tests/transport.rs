//! Layer-1 validation: `poll_once` end-to-end through the real
//! [`upstream_watcher::UreqFetcher`] against a loopback fixture
//! server. Exercises the live transport stack (agent construction,
//! user-agent header, status mapping, body read) that the in-crate
//! unit tests mock away, while `cargo test` stays offline.

use std::time::Duration;

use tempfile::tempdir;
use tiny_http::{Header, Response, Server};
use upstream_watcher::{SourceKind, WatchConfig, poll_once};

const RELEASE_OK: &str = r#"{
  "tag_name": "v2.0.1",
  "tarball_url": "https://api.github.com/repos/owner/repo/tarball/v2.0.1"
}"#;

/// Serve exactly one HTTP response on a loopback ephemeral port.
/// Returns the base url and a handle yielding "<method> <path> <ua>"
/// for the request that arrived.
fn serve_one(status: u16, body: &'static str) -> (String, std::thread::JoinHandle<String>) {
    let server = Server::http("127.0.0.1:0").expect("bind loopback");
    let addr = server.server_addr().to_ip().expect("ip listener");
    let url = format!("http://{addr}");
    let handle = std::thread::spawn(move || {
        let req = server
            .recv_timeout(Duration::from_secs(30))
            .expect("recv")
            .expect("one request within 30s");
        let ua = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("User-Agent"))
            .map(|h| h.value.to_string())
            .unwrap_or_default();
        let summary = format!("{} {} {}", req.method(), req.url(), ua);
        let resp = Response::from_string(body)
            .with_status_code(status)
            .with_header(
                Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap(),
            );
        req.respond(resp).expect("respond");
        summary
    });
    (url, handle)
}

fn cfg(api_base: String, base: &std::path::Path) -> WatchConfig {
    WatchConfig {
        source_kind: SourceKind::GithubReleases {
            repo: "owner/repo".into(),
        },
        upstream_url: api_base,
        recipe_dir: base.join("repo"),
        state_root: base.join("state"),
        poll_interval: Duration::from_secs(0),
    }
}

#[test]
fn observes_release_through_real_transport() {
    let dir = tempdir().unwrap();
    let (url, served) = serve_one(200, RELEASE_OK);
    let v = poll_once(&cfg(url, dir.path()))
        .unwrap()
        .expect("new version");
    assert_eq!(v.raw, "v2.0.1");
    assert_eq!(
        v.artifact_url,
        "https://api.github.com/repos/owner/repo/tarball/v2.0.1"
    );
    let summary = served.join().unwrap();
    assert!(
        summary.starts_with("GET /repos/owner/repo/releases/latest "),
        "{summary}"
    );
    assert!(summary.contains("upstream-watcher/"), "{summary}");
}

#[test]
fn real_transport_404_means_no_releases_yet() {
    let dir = tempdir().unwrap();
    let (url, served) = serve_one(404, r#"{"message":"Not Found"}"#);
    assert_eq!(poll_once(&cfg(url, dir.path())).unwrap(), None);
    served.join().unwrap();
}

#[test]
fn real_transport_5xx_surfaces_http_status() {
    let dir = tempdir().unwrap();
    let (url, served) = serve_one(503, "unavailable");
    let err = poll_once(&cfg(url, dir.path())).unwrap_err();
    match err {
        upstream_watcher::Error::HttpStatus { status, .. } => assert_eq!(status, 503),
        other => panic!("{other:?}"),
    }
    served.join().unwrap();
}

#[test]
fn real_transport_connection_refused_is_transport_error() {
    let dir = tempdir().unwrap();
    // Bind-then-drop yields a port nothing listens on.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let err = poll_once(&cfg(format!("http://127.0.0.1:{port}"), dir.path())).unwrap_err();
    assert!(
        matches!(err, upstream_watcher::Error::Http { .. }),
        "{err:?}"
    );
}

#[test]
fn real_transport_malformed_json_is_a_json_error() {
    let dir = tempdir().unwrap();
    let (url, served) = serve_one(200, "{\"tag_name\": ");
    let err = poll_once(&cfg(url, dir.path())).unwrap_err();
    assert!(matches!(err, upstream_watcher::Error::Json { .. }), "{err:?}");
    served.join().unwrap();
}

#[test]
fn real_transport_follows_a_redirect() {
    let dir = tempdir().unwrap();
    let server = Server::http("127.0.0.1:0").expect("bind loopback");
    let addr = server.server_addr().to_ip().expect("ip listener");
    let url = format!("http://{addr}");
    let target = format!("{url}/moved");
    let handle = std::thread::spawn(move || {
        let first = server.recv().expect("first request");
        let resp = Response::from_string("")
            .with_status_code(301)
            .with_header(Header::from_bytes(&b"Location"[..], target.as_bytes()).unwrap());
        first.respond(resp).expect("respond");
        let second = server.recv().expect("redirected request");
        let path = second.url().to_string();
        second.respond(Response::from_string(RELEASE_OK)).expect("respond");
        path
    });
    let v = poll_once(&cfg(url, dir.path())).unwrap().expect("new version");
    assert_eq!(v.raw, "v2.0.1");
    assert_eq!(handle.join().unwrap(), "/moved");
}

#[test]
fn real_transport_rejects_an_oversized_body() {
    let dir = tempdir().unwrap();
    let body: &'static str = Box::leak(format!("\"{}\"", "x".repeat(11 * 1024 * 1024)).into_boxed_str());
    let (url, served) = serve_one(200, body);
    let err = poll_once(&cfg(url, dir.path())).unwrap_err();
    assert!(matches!(err, upstream_watcher::Error::Http { .. }), "{err:?}");
    let _ = served.join();
}
