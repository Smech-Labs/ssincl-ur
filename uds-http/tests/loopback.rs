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
fn a_request_head_that_would_split_is_refused_before_connecting() {
    type Headers<'a> = &'a [(&'a str, &'a str)];
    let cases: [(&str, &str, Headers, &str); 6] = [
        ("GET", "/x HTTP/1.1\r\nAuthorization: Bearer y\r\n\r\n", &[], "request path"),
        ("GET", "/a b", &[], "request path"),
        ("G T", "/x", &[], "request method"),
        ("GET", "/x", &[("x-a", "v\nx-b: w")], "value for header x-a"),
        ("GET", "/x", &[("x-a: b", "v")], "header name"),
        ("GET", "/x", &[("", "v")], "header name"),
    ];
    for (method, path, headers, want) in cases {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("s.sock");
        // No server: a refused head must fail before connect.
        let err = Client::new(&socket).request(method, path, headers, None).unwrap_err();
        assert!(matches!(&err, Error::Protocol(m) if m.contains(want)), "{want}: got {err:?}");
    }
}

#[test]
fn the_request_head_is_exactly_as_documented() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let rx = stub_server(socket.clone(), b"HTTP/1.1 204 No Content\r\n\r\n".to_vec());
    Client::new(&socket)
        .request("PUT", "/p?q=1", &[("x-a", "v w\tz")], Some(b"hi"))
        .unwrap();
    assert_eq!(
        rx.recv().unwrap(),
        b"PUT /p?q=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 2\r\nx-a: v w\tz\r\n\r\nhi"
    );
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

fn request_against(response: &[u8]) -> Result<uds_http::Response, Error> {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let _rx = stub_server(socket.clone(), response.to_vec());
    Client::new(&socket).request("GET", "/x", &[], None)
}

#[test]
fn a_head_torn_by_eof_is_protocol_error_not_an_empty_200() {
    for (response, want) in [
        (&b"HTTP/1.1 200"[..], "mid status line"),
        (b"HTTP/1.1 200 OK\r\n", "end of headers"),
        (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n", "end of headers"),
        (b"HTTP/1.1 200 OK\r\nContent-Le", "end of headers"),
    ] {
        let err = request_against(response).unwrap_err();
        assert!(
            matches!(&err, Error::Protocol(m) if m.contains(want)),
            "{:?}: got {err:?}",
            String::from_utf8_lossy(response)
        );
    }
}

#[test]
fn a_malformed_or_conflicting_content_length_is_refused() {
    for (cl, want) in [
        (&b"Content-Length: 5x\r\n"[..], "invalid content-length"),
        (b"Content-Length: -1\r\n", "invalid content-length"),
        (b"Content-Length:\r\n", "invalid content-length"),
        (b"Content-Length: 5\r\nContent-Length: 9\r\n", "conflicting content-length"),
    ] {
        let response = [&b"HTTP/1.1 200 OK\r\n"[..], cl, b"\r\nhello"].concat();
        let err = request_against(&response).unwrap_err();
        assert!(matches!(&err, Error::Protocol(m) if m.contains(want)), "got {err:?}");
    }
}

#[test]
fn a_repeated_identical_content_length_is_accepted() {
    let resp =
        request_against(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello")
            .unwrap();
    assert_eq!(resp.body, b"hello");
}

#[test]
fn a_chunk_not_terminated_by_crlf_is_refused() {
    let err = request_against(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcde\r\n0\r\n\r\n",
    )
    .unwrap_err();
    assert!(matches!(&err, Error::Protocol(m) if m.contains("CRLF")), "got {err:?}");
}

#[test]
fn a_head_torn_by_eof_is_protocol_error_in_sse_too() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let _rx = stub_server(
        socket.clone(),
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n".to_vec(),
    );
    let err = Client::new(&socket)
        .sse("/e", &[], |_| ControlFlow::Continue(()))
        .unwrap_err();
    assert!(matches!(&err, Error::Protocol(m) if m.contains("end of headers")), "got {err:?}");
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
fn default_constants_have_expected_values() {
    // 64 MiB body cap, 30s timeout. Pins the arithmetic constants so a
    // mutated `*` (-> + or /) in their definition is caught.
    assert_eq!(uds_http::DEFAULT_MAX_BODY, 67_108_864);
    assert_eq!(uds_http::DEFAULT_TIMEOUT, Duration::from_secs(30));
}

#[test]
fn body_exactly_at_cap_succeeds() {
    // Two 3-byte chunks, cap 6: the accumulated body is exactly the cap,
    // which must succeed. `>` -> `>=` would reject it, and `+` -> `*`
    // (3*3=9 > 6) would too.
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let resp = Client::new(&socket)
        .max_body(6)
        .request("GET", "/x", &[], None)
        .unwrap();
    assert_eq!(resp.body, b"abcdef");
}

#[test]
fn content_length_exactly_at_cap_succeeds() {
    // Declared length equals the cap: `> max_body` is false, so it is read.
    // `> ` -> `>=` would fail it closed.
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response =
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let resp = Client::new(&socket)
        .max_body(5)
        .request("GET", "/x", &[], None)
        .unwrap();
    assert_eq!(resp.body, b"hello");
}

#[test]
fn chunk_size_exactly_at_cap_succeeds() {
    // A single chunk whose size equals the cap is allowed; `>` -> `>=` on
    // the per-chunk cap check would reject it.
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let resp = Client::new(&socket)
        .max_body(5)
        .request("GET", "/x", &[], None)
        .unwrap();
    assert_eq!(resp.body, b"hello");
}

#[test]
fn non_chunked_transfer_encoding_uses_content_length() {
    // Transfer-Encoding present but not "chunked": the body is framed by
    // Content-Length. The `k == "transfer-encoding" && v == "chunked"`
    // guard must require both -- `&&` -> `||` would switch to chunked
    // framing on the header name alone and misparse the body.
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let resp = Client::new(&socket)
        .request("GET", "/x", &[], None)
        .unwrap();
    assert_eq!(resp.body, b"hello");
}

#[test]
fn truncated_content_length_errors_in_request() {
    // Declares 100 bytes, sends 5 then closes. In request mode the
    // unexpected EOF is an error (lenient_eof is false), so the graceful
    // guard must not fire.
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response =
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let err = Client::new(&socket)
        .request("GET", "/x", &[], None)
        .unwrap_err();
    assert!(matches!(err, Error::Io(_)), "got {err:?}");
}

#[test]
fn truncated_content_length_ends_sse_gracefully() {
    // Same truncation, but SSE mode treats the unclean EOF as a graceful
    // end. The guard `lenient_eof && is_graceful` (and is_graceful itself)
    // must hold -- a forced-false guard would error here.
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 100\r\nConnection: close\r\n\r\ndata: a\n\n".to_vec();
    let _rx = stub_server(socket.clone(), response);
    Client::new(&socket)
        .sse("/e", &[], |_| ControlFlow::Continue(()))
        .unwrap();
}

#[test]
fn truncated_chunk_body_errors_in_request() {
    // Chunk declares 6 bytes, only 3 arrive before close: the read_exact of
    // the chunk body hits EOF, which is an error in request mode.
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nhel".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let err = Client::new(&socket)
        .request("GET", "/x", &[], None)
        .unwrap_err();
    assert!(matches!(err, Error::Io(_)), "got {err:?}");
}

#[test]
fn truncated_chunk_body_ends_sse_gracefully() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nhel".to_vec();
    let _rx = stub_server(socket.clone(), response);
    Client::new(&socket)
        .sse("/e", &[], |_| ControlFlow::Continue(()))
        .unwrap();
}

#[test]
fn missing_chunk_trailing_crlf_errors_in_request() {
    // Chunk body fully arrives but the connection closes before the
    // trailing CRLF: the read_exact of the CRLF hits EOF, an error in
    // request mode.
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc".to_vec();
    let _rx = stub_server(socket.clone(), response);
    let err = Client::new(&socket)
        .request("GET", "/x", &[], None)
        .unwrap_err();
    assert!(matches!(err, Error::Io(_)), "got {err:?}");
}

#[test]
fn missing_chunk_trailing_crlf_ends_sse_gracefully() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc".to_vec();
    let _rx = stub_server(socket.clone(), response);
    Client::new(&socket)
        .sse("/e", &[], |_| ControlFlow::Continue(()))
        .unwrap();
}

#[test]
fn invalid_utf8_chunk_size_line_errors_even_in_sse() {
    // The chunk-size line carries non-UTF-8 bytes: read_line surfaces
    // InvalidData, which is NOT a graceful EOF. Even an SSE stream must
    // error rather than end silently -- pins is_graceful's classification
    // and the size-line graceful guard.
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    let mut response =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    response.extend_from_slice(&[0xff, 0xff, b'\r', b'\n']);
    let _rx = stub_server(socket.clone(), response);
    let err = Client::new(&socket)
        .sse("/e", &[], |_| ControlFlow::Continue(()))
        .unwrap_err();
    assert!(matches!(err, Error::Io(_)), "got {err:?}");
}

/// Sends `response`, then holds the connection open for 600ms before
/// closing -- so a client read past the response blocks and times out.
fn holding_server(socket: PathBuf, response: Vec<u8>) {
    let listener = UnixListener::bind(&socket).unwrap();
    thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        let mut scratch = [0u8; 4096];
        let _ = conn.read(&mut scratch);
        let _ = conn.write_all(&response);
        let _ = conn.flush();
        thread::sleep(Duration::from_millis(600));
        drop(conn);
    });
}

#[test]
fn until_eof_read_timeout_errors_in_request() {
    // No Content-Length and no chunked framing -> read-until-EOF. The
    // server holds the connection open, so the read times out; in request
    // mode a timeout is an error (the graceful guard must stay false).
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    holding_server(
        socket.clone(),
        b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec(),
    );
    let err = Client::new(&socket)
        .timeout(Duration::from_millis(100))
        .request("GET", "/x", &[], None)
        .unwrap_err();
    assert!(matches!(err, Error::Io(_)), "got {err:?}");
}

#[test]
fn until_eof_read_timeout_ends_sse_gracefully() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    holding_server(
        socket.clone(),
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n".to_vec(),
    );
    Client::new(&socket)
        .timeout(Duration::from_millis(100))
        .sse("/e", &[], |_| ControlFlow::Continue(()))
        .unwrap();
}

#[test]
fn chunked_size_line_read_timeout_ends_sse_gracefully() {
    // One full chunk arrives, then the server stalls before the next
    // size line. In SSE mode the read-line timeout ends the stream
    // gracefully; the size-line graceful guard must fire on a timeout.
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("s.sock");
    holding_server(
        socket.clone(),
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n".to_vec(),
    );
    Client::new(&socket)
        .timeout(Duration::from_millis(100))
        .sse("/e", &[], |_| ControlFlow::Continue(()))
        .unwrap();
}

#[test]
fn shutdown_stops_serving() {
    // After shutdown the workers are unblocked and joined and the server
    // is dropped, so the socket is no longer served. A no-op shutdown
    // would leave the workers running and the request would still succeed.
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("api.sock");
    let handle = serve_unix(&socket, 1, |_| HttpResponse::json(200, "{}")).unwrap();
    Client::new(&socket).request("GET", "/", &[], None).unwrap();
    handle.shutdown();
    let res = Client::new(&socket)
        .timeout(Duration::from_millis(200))
        .request("GET", "/", &[], None);
    assert!(res.is_err(), "server must stop serving after shutdown");
}

#[test]
fn join_blocks_until_workers_exit() {
    // join() blocks until the workers exit; with the server still running
    // they never do, so the joining thread must not finish. A no-op join
    // would return immediately.
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("api.sock");
    let handle = serve_unix(&socket, 1, |_| HttpResponse::json(200, "{}")).unwrap();
    let joiner = thread::spawn(move || handle.join());
    thread::sleep(Duration::from_millis(150));
    assert!(
        !joiner.is_finished(),
        "join must block while the server is still running"
    );
    // The joiner is intentionally left blocked (handle was moved into it);
    // the leaked thread and server are reaped at process exit.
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

#[test]
fn serve_unix_reports_a_bind_failure() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("missing-dir/s.sock");
    match serve_unix(&socket, 1, |_| HttpResponse::json(200, "{}")) {
        Err(Error::Bind { path, .. }) => assert_eq!(path, socket),
        Err(e) => panic!("got {e:?}"),
        Ok(_) => panic!("bound under a missing directory"),
    }
}

#[test]
fn an_invalid_content_type_falls_back_to_octet_stream() {
    let tmp = tempdir().unwrap();
    let socket = tmp.path().join("api.sock");
    let handle = serve_unix(&socket, 1, |req| {
        let ct = if req.url() == "/crlf" { "bad\r\nx-injected: yes" } else { "t\u{ff}pe" };
        HttpResponse::new(200, ct, "x")
    })
    .unwrap();
    for path in ["/crlf", "/non-ascii"] {
        let resp = Client::new(&socket).request("GET", path, &[], None).unwrap();
        assert_eq!(resp.header("content-type"), Some("application/octet-stream"), "{path}");
        assert_eq!(resp.header("x-injected"), None, "{path}");
        assert_eq!(resp.body, b"x");
    }
    handle.shutdown();
}
