//! serve_unix's own edges: binding, a stale socket file, a panicking
//! handler, HEAD, and shutdown.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use uds_http::{Error, HttpResponse, serve_unix};

fn exchange(socket: &std::path::Path, raw_request: &str) -> String {
    let mut c = UnixStream::connect(socket).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(raw_request.as_bytes()).unwrap();
    let mut raw = String::new();
    c.read_to_string(&mut raw).unwrap();
    raw
}

#[test]
fn a_socket_path_that_cannot_be_bound_names_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("missing/api.sock");
    match serve_unix(&socket, 1, |_| HttpResponse::json(200, "{}")) {
        Err(Error::Bind { path, .. }) => assert_eq!(path, socket),
        Err(e) => panic!("expected a bind error, got {e}"),
        Ok(_) => panic!("bound a socket under a missing directory"),
    }
}

#[test]
fn a_stale_socket_file_from_a_previous_run_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("api.sock");
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    assert!(socket.exists(), "fixture must leave the socket file behind");

    let handle = serve_unix(&socket, 1, |_| HttpResponse::json(200, "{}")).unwrap();
    let raw = exchange(&socket, "GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    assert!(raw.starts_with("HTTP/1.1 200 OK\r\n"), "{raw:?}");
    handle.shutdown();
}

#[test]
fn a_handler_panic_is_a_500_and_the_worker_survives() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("api.sock");
    let handle = serve_unix(&socket, 1, |req| {
        if req.url() == "/boom" {
            panic!("handler bug");
        }
        HttpResponse::json(200, "{}")
    })
    .unwrap();

    let raw = exchange(&socket, "GET /boom HTTP/1.1\r\nHost: t\r\n\r\n");
    assert!(raw.starts_with("HTTP/1.1 500 Internal Server Error\r\n"), "{raw:?}");
    assert!(raw.ends_with("request handler panicked\"}"), "{raw:?}");
    let raw = exchange(&socket, "GET /ok HTTP/1.1\r\nHost: t\r\n\r\n");
    assert!(raw.starts_with("HTTP/1.1 200 OK\r\n"), "{raw:?}");
    handle.shutdown();
}

#[test]
fn a_head_request_gets_the_length_and_no_body() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("api.sock");
    let handle = serve_unix(&socket, 1, |_| HttpResponse::json(200, "{\"a\":1}")).unwrap();
    let raw = exchange(&socket, "HEAD / HTTP/1.1\r\nHost: t\r\n\r\n");
    assert!(raw.contains("Content-Length: 7\r\n"), "{raw:?}");
    assert!(raw.ends_with("\r\n\r\n"), "a HEAD response carried a body: {raw:?}");
    handle.shutdown();
}

#[test]
fn shutdown_stops_every_worker_and_the_listener() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("api.sock");
    let handle = serve_unix(&socket, 2, |_| HttpResponse::json(200, "{}")).unwrap();
    let raw = exchange(&socket, "GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    assert!(raw.starts_with("HTTP/1.1 200 OK\r\n"), "{raw:?}");
    handle.shutdown();
    assert!(UnixStream::connect(&socket).is_err(), "still accepting after shutdown");
}
