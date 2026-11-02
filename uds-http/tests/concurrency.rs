//! The shape that starved under tiny_http 0.12.0: more connections
//! open at once than there are workers. One request per connection
//! means a waiting connection sits in the listen backlog, not in a
//! pool whose wake-up can be lost.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use uds_http::{HttpResponse, serve_unix};

const ROUNDS: usize = 50;
const CONNECTIONS: usize = 6;
const WORKERS: usize = 2;

fn socket_path(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path().join("api.sock")
}

#[test]
fn every_concurrent_connection_is_answered_with_fewer_workers_than_clients() {
    let dir = tempfile::tempdir().unwrap();
    let socket = socket_path(&dir);
    let handle = serve_unix(&socket, WORKERS, |req| {
        HttpResponse::json(200, format!(r#"{{"url":"{}"}}"#, req.url()))
    })
    .unwrap();

    for round in 0..ROUNDS {
        // Open every connection before writing on any, so the backlog
        // holds more than the pool can be serving.
        let conns: Vec<UnixStream> = (0..CONNECTIONS)
            .map(|_| UnixStream::connect(&socket).unwrap())
            .collect();
        for (i, mut c) in conns.iter().enumerate() {
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let path = format!("/r{round}/c{i}");
            c.write_all(format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n").as_bytes())
                .unwrap();
        }
        for (i, mut c) in conns.iter().enumerate() {
            let mut raw = String::new();
            c.read_to_string(&mut raw)
                .unwrap_or_else(|e| panic!("round {round}: connection {i} never answered: {e}"));
            assert!(
                raw.starts_with("HTTP/1.1 200 OK\r\n"),
                "round {round}: connection {i} got {raw:?}"
            );
            assert!(
                raw.ends_with(&format!(r#"{{"url":"/r{round}/c{i}"}}"#)),
                "round {round}: connection {i} got {raw:?}"
            );
        }
    }
    handle.shutdown();
}

#[test]
fn a_connection_that_sends_nothing_does_not_cost_the_worker() {
    let dir = tempfile::tempdir().unwrap();
    let socket = socket_path(&dir);
    let handle = serve_unix(&socket, 1, |_| HttpResponse::json(200, "{}")).unwrap();

    for _ in 0..20 {
        drop(UnixStream::connect(&socket).unwrap());
    }
    let mut c = UnixStream::connect(&socket).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(b"GET /after HTTP/1.1\r\nHost: t\r\n\r\n").unwrap();
    let mut raw = String::new();
    c.read_to_string(&mut raw).unwrap();
    assert!(raw.starts_with("HTTP/1.1 200 OK\r\n"), "{raw:?}");
    handle.shutdown();
}

#[test]
fn a_smuggling_shaped_request_is_refused_before_the_handler() {
    let dir = tempfile::tempdir().unwrap();
    let socket = socket_path(&dir);
    let handle = serve_unix(&socket, 1, |_| {
        panic!("the handler must not see a request with ambiguous framing")
    })
    .unwrap();

    for raw_request in [
        "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: identity\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: +3\r\n\r\n",
    ] {
        let mut c = UnixStream::connect(&socket).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(raw_request.as_bytes()).unwrap();
        let mut raw = String::new();
        c.read_to_string(&mut raw).unwrap();
        assert!(
            raw.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{raw_request:?} got {raw:?}"
        );
    }
    handle.shutdown();
}
