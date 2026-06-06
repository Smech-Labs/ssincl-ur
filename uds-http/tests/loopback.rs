use std::io::{Read, Write};
use std::ops::ControlFlow;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, sync_channel};
use std::thread;
use std::time::Duration;

use tempfile::tempdir;
use uds_http::{Client, Error, HttpResponse, serve_unix};

fn find(buf: &[u8], pat: &[u8]) -> Option<usize> {
    buf.windows(pat.len()).position(|w| w == pat)
}

fn content_length(buf: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(buf).ok()?;
    for line in text.split("\r\n") {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                return v.trim().parse().ok();
            }
        }
    }
    None
}

/// One-shot hand-written UDS HTTP server: captures the raw request,
/// replies with `response` verbatim, closes.
fn stub_server(socket: PathBuf, response: Vec<u8>) -> Receiver<Vec<u8>> {
    let (tx, rx) = sync_channel(1);
    let (ready_tx, ready_rx) = sync_channel(1);
    thread::spawn(move || {
        let listener = UnixListener::bind(&socket).unwrap();
        ready_tx.send(()).unwrap();
        let (mut conn, _) = listener.accept().unwrap();
        let mut buf = vec![0u8; 65536];
        let mut read = 0;
        loop {
            let n = conn.read(&mut buf[read..]).unwrap_or(0);
            if n == 0 {
                break;
            }
            read += n;
            if let Some(header_end) = find(&buf[..read], b"\r\n\r\n") {
                let total = header_end + 4 + content_length(&buf[..read]).unwrap_or(0);
                while read < total {
                    let n = conn.read(&mut buf[read..]).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    read += n;
                }
                break;
            }
        }
        let _ = tx.send(buf[..read].to_vec());
        let _ = conn.write_all(&response);
        let _ = conn.flush();
    });
    ready_rx.recv().unwrap();
    rx
}

#[test]
fn content_length_round_trip() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let body = "{\"ok\":true}";
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let rx = stub_server(socket.clone(), response.into_bytes());
    let resp = Client::new(&socket)
        .request(
            "GET",
            "/api/v1/jobs/abc",
            &[("authorization", "Bearer x")],
            None,
        )
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, body.as_bytes());
    assert_eq!(resp.header("content-type"), Some("application/json"));
    assert_eq!(resp.header("Content-Type"), Some("application/json"));
    let req = String::from_utf8(rx.recv().unwrap()).unwrap();
    assert!(req.starts_with("GET /api/v1/jobs/abc HTTP/1.1\r\n"));
    assert!(req.contains("Host: localhost\r\n"));
    assert!(req.contains("Connection: close\r\n"));
    assert!(req.contains("authorization: Bearer x\r\n"));
}

#[test]
fn post_carries_body_and_content_length() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response =
        b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let rx = stub_server(socket.clone(), response);
    let body = b"{\"recipe_path\":\"/x\"}";
    let resp = Client::new(&socket)
        .request(
            "POST",
            "/api/v1/jobs",
            &[("content-type", "application/json")],
            Some(body),
        )
        .unwrap();
    assert_eq!(resp.status, 202);
    assert!(resp.body.is_empty());
    let req = String::from_utf8(rx.recv().unwrap()).unwrap();
    assert!(req.contains("POST /api/v1/jobs HTTP/1.1\r\n"));
    assert!(req.contains(&format!("Content-Length: {}\r\n", body.len())));
    assert!(req.ends_with("{\"recipe_path\":\"/x\"}"));
}

#[test]
fn chunked_round_trip() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let resp = Client::new(&socket)
        .request("GET", "/x", &[], None)
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello world");
}

#[test]
fn chunked_with_extensions_and_trailers() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5;ext=val\r\nhello\r\n0\r\nX-Footer: ok\r\n\r\n".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let resp = Client::new(&socket)
        .request("GET", "/x", &[], None)
        .unwrap();
    assert_eq!(resp.body, b"hello");
}

#[test]
fn oversized_content_length_fails_closed() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response =
        b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\n".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let err = Client::new(&socket)
        .max_body(1000)
        .request("GET", "/x", &[], None)
        .unwrap_err();
    assert!(
        matches!(err, Error::BodyTooLarge { limit: 1000 }),
        "got {err:?}"
    );
}

#[test]
fn oversized_chunk_fails_closed_before_allocation() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    // Declares a 16 MiB chunk but sends no data; the cap check must
    // fire before any read or allocation of that size.
    let response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1000000\r\n"
            .to_vec();
    let _rx = stub_server(socket.clone(), response);
    let err = Client::new(&socket)
        .max_body(1000)
        .request("GET", "/x", &[], None)
        .unwrap_err();
    assert!(
        matches!(err, Error::BodyTooLarge { limit: 1000 }),
        "got {err:?}"
    );
}

#[test]
fn accumulated_chunks_over_cap_fail_closed() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nabcdef\r\n6\r\nabcdef\r\n0\r\n\r\n".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let err = Client::new(&socket)
        .max_body(10)
        .request("GET", "/x", &[], None)
        .unwrap_err();
    assert!(
        matches!(err, Error::BodyTooLarge { limit: 10 }),
        "got {err:?}"
    );
}

#[test]
fn chunked_truncation_is_protocol_error_in_request() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nhello \r\n".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let err = Client::new(&socket)
        .request("GET", "/x", &[], None)
        .unwrap_err();
    assert!(matches!(err, Error::Protocol(_)), "got {err:?}");
}

#[test]
fn closed_before_status_line_is_protocol_error() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let _rx = stub_server(socket.clone(), Vec::new());
    let err = Client::new(&socket)
        .request("GET", "/x", &[], None)
        .unwrap_err();
    assert!(matches!(err, Error::Protocol(_)), "got {err:?}");
}

#[test]
fn read_timeout_surfaces_as_error() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = thread::spawn(move || {
        let (conn, _) = listener.accept().unwrap();
        thread::sleep(Duration::from_millis(300));
        drop(conn);
    });
    let err = Client::new(&socket)
        .timeout(Duration::from_millis(50))
        .request("GET", "/x", &[], None)
        .unwrap_err();
    assert!(matches!(err, Error::Io(_)), "got {err:?}");
    server.join().unwrap();
}

#[test]
fn sse_yields_events_including_multi_line_data() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: one\n\ndata: l1\ndata: l2\n\n: keepalive\n\nevent: state\nid: 7\ndata: two\n\n".to_vec();
    let rx = stub_server(socket.clone(), response);
    let mut events = Vec::new();
    Client::new(&socket)
        .sse("/events", &[("authorization", "Bearer x")], |e| {
            events.push(e.to_string());
            ControlFlow::Continue(())
        })
        .unwrap();
    assert_eq!(events, vec!["one", "l1\nl2", "two"]);
    let req = String::from_utf8(rx.recv().unwrap()).unwrap();
    assert!(req.starts_with("GET /events HTTP/1.1\r\n"));
    assert!(req.contains("Accept: text/event-stream\r\n"));
    assert!(req.contains("authorization: Bearer x\r\n"));
}

#[test]
fn sse_over_chunked_without_terminal_chunk_ends_gracefully() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n9\r\ndata: a\n\n\r\n9\r\ndata: b\n\n\r\n".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let mut events = Vec::new();
    Client::new(&socket)
        .sse("/events", &[], |e| {
            events.push(e.to_string());
            ControlFlow::Continue(())
        })
        .unwrap();
    assert_eq!(events, vec!["a", "b"]);
}

#[test]
fn sse_break_stops_the_stream() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response =
        b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ndata: one\n\ndata: two\n\n".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let mut events = Vec::new();
    Client::new(&socket)
        .sse("/events", &[], |e| {
            events.push(e.to_string());
            ControlFlow::Break(())
        })
        .unwrap();
    assert_eq!(events, vec!["one"]);
}

#[test]
fn sse_non_2xx_is_a_status_error() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response =
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let err = Client::new(&socket)
        .sse("/events", &[], |_| ControlFlow::Continue(()))
        .unwrap_err();
    assert!(matches!(err, Error::Status(404)), "got {err:?}");
}

#[test]
fn serve_unix_routes_and_survives_handler_panics() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("api.sock");
    // A single worker proves panic isolation: the same thread must
    // serve the request that follows the panicking one.
    let handle = serve_unix(&socket, 1, |req| {
        let method = req.method().as_str().to_string();
        let url = req.url().to_string();
        match (method.as_str(), url.as_str()) {
            ("GET", "/panic") => panic!("handler blew up"),
            ("GET", "/ok") => HttpResponse::json(200, r#"{"ok":true}"#),
            ("POST", "/echo") => {
                let mut body = Vec::new();
                let _ = req.as_reader().read_to_end(&mut body);
                HttpResponse::new(200, "text/plain", body)
            }
            _ => HttpResponse::json(404, r#"{"error":"no such route"}"#),
        }
    })
    .unwrap();

    let client = Client::new(&socket).timeout(Duration::from_secs(5));
    let resp = client.request("GET", "/panic", &[], None).unwrap();
    assert_eq!(resp.status, 500);
    assert!(String::from_utf8_lossy(&resp.body).contains("panicked"));

    let resp = client.request("GET", "/ok", &[], None).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, br#"{"ok":true}"#);
    assert_eq!(resp.header("content-type"), Some("application/json"));

    let resp = client
        .request("POST", "/echo", &[], Some(b"hello"))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello");
    assert_eq!(resp.header("content-type"), Some("text/plain"));

    let resp = client.request("GET", "/nope", &[], None).unwrap();
    assert_eq!(resp.status, 404);

    handle.shutdown();
}

#[test]
fn serve_unix_replaces_a_stale_socket_file() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("api.sock");
    std::fs::write(&socket, b"stale").unwrap();
    let handle = serve_unix(&socket, 2, |_| HttpResponse::json(200, "{}")).unwrap();
    let resp = Client::new(&socket).request("GET", "/", &[], None).unwrap();
    assert_eq!(resp.status, 200);
    handle.shutdown();
}
