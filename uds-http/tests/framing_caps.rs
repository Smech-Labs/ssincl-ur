//! Structural caps on response framing.
//!
//! `max_body` bounds the body. It never bounded the *framing* around
//! it: the status line, each header line, the number of header lines,
//! the chunk size line, the trailer drain, or the SSE parser's line and
//! event buffers. Each of those was a `read_line` that grows a `String`
//! for as long as a peer sends bytes without a newline, or a loop that
//! spins for as long as it sends lines.
//!
//! Every test here points the client at a server that never stops
//! talking and never closes, and asserts the client gives up promptly.
//! That is the property under test -- not the wording of the error.
//! Against an uncapped client these do not merely fail, they never
//! return, which is why each one runs the client on its own thread
//! behind a `recv_timeout` rather than calling it inline.

use std::io::{Read, Write};
use std::ops::ControlFlow;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::mpsc::sync_channel;
use std::thread;
use std::time::Duration;

use tempfile::tempdir;
use uds_http::{Client, Error};

/// How long a capped client is allowed to take before we call it hung.
/// Every cap here trips inside a megabyte of input over a loopback
/// socket, so this is orders of magnitude of headroom.
const PATIENCE: Duration = Duration::from_secs(10);

/// A server that sends `prelude`, then repeats `filler` until the peer
/// goes away. It never closes the connection on its own, so a client
/// that does not bound its own reads waits here forever.
fn endless_server(socket: PathBuf, prelude: Vec<u8>, filler: Vec<u8>) {
    let (ready_tx, ready_rx) = sync_channel(1);
    thread::spawn(move || {
        let listener = UnixListener::bind(&socket).unwrap();
        ready_tx.send(()).unwrap();
        let (mut conn, _) = listener.accept().unwrap();
        let mut scratch = [0u8; 4096];
        let _ = conn.read(&mut scratch);
        if conn.write_all(&prelude).is_err() {
            return;
        }
        // Stops only when the client hangs up (EPIPE).
        while conn.write_all(&filler).is_ok() {}
    });
    ready_rx.recv().unwrap();
}

/// Run `f` against a fresh endless server and return its outcome,
/// failing the test rather than hanging if the client never returns.
fn against_endless(
    name: &str,
    prelude: &[u8],
    filler: Vec<u8>,
    f: impl FnOnce(Client) -> Result<(), Error> + Send + 'static,
) -> Error {
    let dir = tempdir().unwrap();
    let socket = dir.path().join(name);
    endless_server(socket.clone(), prelude.to_vec(), filler);

    let (tx, rx) = sync_channel(1);
    thread::spawn(move || {
        let _ = tx.send(f(Client::new(&socket)));
    });
    match rx.recv_timeout(PATIENCE) {
        Ok(Ok(())) => panic!("client accepted an unbounded response"),
        Ok(Err(e)) => e,
        Err(_) => panic!("client did not return within {PATIENCE:?} -- the read is unbounded"),
    }
}

fn get(c: Client) -> Result<(), Error> {
    c.request("GET", "/x", &[], None).map(|_| ())
}

#[test]
fn an_endless_status_line_is_refused() {
    let err = against_endless("s", b"", vec![b'A'; 4096], get);
    assert!(matches!(&err, Error::Protocol(m) if m.contains("status line")), "got {err:?}");
}

#[test]
fn an_endless_header_line_is_refused() {
    let err = against_endless("h", b"HTTP/1.1 200 OK\r\nx: ", vec![b'A'; 4096], get);
    assert!(matches!(&err, Error::Protocol(m) if m.contains("header line")), "got {err:?}");
}

#[test]
fn an_endless_run_of_header_lines_is_refused() {
    // Colon-less, so it never grows `headers` -- the loop itself is
    // what has to be bounded.
    let err = against_endless("hf", b"HTTP/1.1 200 OK\r\n", b"junk\r\n".repeat(64), get);
    assert!(matches!(&err, Error::Protocol(m) if m.contains("header lines")), "got {err:?}");
}

#[test]
fn an_endless_chunk_size_line_is_refused() {
    let err = against_endless(
        "c",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        vec![b'a'; 4096],
        get,
    );
    assert!(matches!(&err, Error::Protocol(m) if m.contains("chunk size line")), "got {err:?}");
}

#[test]
fn an_endless_trailer_drain_is_refused() {
    // The body is already complete at the terminal chunk; the trailer
    // drain used to tolerate anything, including never ending.
    let err = against_endless(
        "t",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n",
        b"t: v\r\n".repeat(32),
        get,
    );
    assert!(matches!(&err, Error::Protocol(m) if m.contains("trailer")), "got {err:?}");
}

#[test]
fn an_endless_sse_line_is_refused() {
    let err = against_endless(
        "sl",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n",
        vec![b'x'; 4096],
        |c| c.max_body(64 * 1024).sse("/e", &[], |_| ControlFlow::Continue(())),
    );
    assert!(matches!(&err, Error::Protocol(m) if m.contains("sse line")), "got {err:?}");
}

#[test]
fn an_sse_event_that_never_ends_is_refused() {
    // Well-formed lines, but no blank line ever terminates the event,
    // so the joined `data:` payload is what grows.
    let err = against_endless(
        "se",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n",
        b"data: filler\n".repeat(256),
        |c| c.max_body(64 * 1024).sse("/e", &[], |_| ControlFlow::Continue(())),
    );
    assert!(matches!(&err, Error::Protocol(m) if m.contains("sse event")), "got {err:?}");
}

#[test]
fn a_peer_that_never_reads_cannot_block_the_write_forever() {
    // The read side has always carried a timeout; the write side did
    // not. A server that accepts the connection and then never reads
    // fills the socket buffer and parks `write_all` indefinitely.
    let dir = tempdir().unwrap();
    let socket = dir.path().join("w");
    let (ready_tx, ready_rx) = sync_channel(1);
    let held = socket.clone();
    thread::spawn(move || {
        let listener = UnixListener::bind(&held).unwrap();
        ready_tx.send(()).unwrap();
        let (conn, _) = listener.accept().unwrap();
        // Hold the connection open and never read a byte.
        thread::sleep(Duration::from_secs(120));
        drop(conn);
    });
    ready_rx.recv().unwrap();

    let (tx, rx) = sync_channel(1);
    thread::spawn(move || {
        // Comfortably past any UDS socket buffer, so the write blocks
        // rather than fitting in the kernel's buffer.
        let body = vec![b'x'; 16 * 1024 * 1024];
        let c = Client::new(&socket).timeout(Duration::from_millis(300));
        let _ = tx.send(c.request("POST", "/x", &[], Some(&body)).map(|_| ()));
    });
    match rx.recv_timeout(PATIENCE) {
        Ok(Ok(())) => panic!("request succeeded against a server that never read it"),
        Ok(Err(_)) => {}
        Err(_) => panic!("write blocked past {PATIENCE:?} -- there is no write timeout"),
    }
}

/// Serve `response` once, then close.
fn request_against(name: &str, response: Vec<u8>) -> Result<uds_http::Response, Error> {
    let dir = tempdir().unwrap();
    let socket = dir.path().join(name);
    let listener = UnixListener::bind(&socket).unwrap();
    thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        let mut scratch = [0u8; 4096];
        let _ = conn.read(&mut scratch);
        let _ = conn.write_all(&response);
    });
    Client::new(&socket).request("GET", "/x", &[], None)
}

fn line(prefix: &str, total: usize) -> String {
    format!("{prefix}{}\r\n", "x".repeat(total - prefix.len() - 2))
}

fn chunked(trailers: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n{trailers}\r\n")
        .into_bytes()
}

fn assert_cap(err: Error, what: &str) {
    assert!(matches!(&err, Error::Protocol(m) if m.contains(what)), "got {err:?}");
}

#[test]
fn the_status_line_cap_is_exactly_8k() {
    let ok = format!("{}Content-Length: 0\r\n\r\n", line("HTTP/1.1 200 ", 8192));
    assert_eq!(request_against("s", ok.into_bytes()).unwrap().status, 200);
    let over = format!("{}Content-Length: 0\r\n\r\n", line("HTTP/1.1 200 ", 8193));
    assert_cap(request_against("s", over.into_bytes()).unwrap_err(), "status line exceeds");
}

#[test]
fn the_header_line_cap_is_exactly_16k() {
    let ok = format!("HTTP/1.1 200 OK\r\n{}Content-Length: 0\r\n\r\n", line("x: ", 16384));
    assert_eq!(request_against("h", ok.into_bytes()).unwrap().status, 200);
    let over = format!("HTTP/1.1 200 OK\r\n{}Content-Length: 0\r\n\r\n", line("x: ", 16385));
    assert_cap(request_against("h", over.into_bytes()).unwrap_err(), "header line exceeds");
}

#[test]
fn the_header_count_cap_is_exactly_128_reads() {
    // The blank line that ends the head is a read too.
    let head = |n: usize| {
        format!("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n{}\r\n", "x: y\r\n".repeat(n - 1))
            .into_bytes()
    };
    assert_eq!(request_against("hc", head(127)).unwrap().headers.len(), 127);
    assert_cap(request_against("hc", head(128)).unwrap_err(), "header lines");
}

#[test]
fn the_chunk_size_line_cap_is_exactly_1k() {
    let body = |total: usize| {
        let size = format!("{}3\r\n", "0".repeat(total - 3));
        format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{size}abc\r\n0\r\n\r\n")
            .into_bytes()
    };
    assert_eq!(request_against("c", body(1024)).unwrap().body, b"abc");
    assert_cap(request_against("c", body(1025)).unwrap_err(), "chunk size line exceeds");
}

#[test]
fn the_trailer_line_cap_is_exactly_8k() {
    assert_eq!(request_against("tl", chunked(&line("t: ", 8192))).unwrap().body, b"abc");
    assert_cap(request_against("tl", chunked(&line("t: ", 8193))).unwrap_err(), "chunk trailer exceeds");
}

#[test]
fn an_over_long_trailer_line_without_newline_fails_closed() {
    let mut response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n".to_vec();
    response.extend(vec![b'a'; 8193]);
    assert_cap(request_against("tn", response).unwrap_err(), "chunk trailer exceeds");
}

#[test]
fn the_trailer_count_cap_is_exactly_64_reads() {
    // 63 trailers plus the terminating blank line is 64 reads.
    assert_eq!(request_against("tc", chunked(&"t: v\r\n".repeat(63))).unwrap().body, b"abc");
    assert_cap(request_against("tc", chunked(&"t: v\r\n".repeat(64))).unwrap_err(), "trailer lines");
}

#[test]
fn a_trailer_drain_torn_by_eof_keeps_the_body() {
    let response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n".to_vec();
    assert_eq!(request_against("te", response).unwrap().body, b"abc");
}

#[test]
fn a_trailer_drain_that_times_out_keeps_the_body() {
    let dir = tempdir().unwrap();
    let socket = dir.path().join("tt");
    let listener = UnixListener::bind(&socket).unwrap();
    thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        let mut scratch = [0u8; 4096];
        let _ = conn.read(&mut scratch);
        let _ = conn
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n");
        thread::sleep(Duration::from_millis(600));
    });
    let resp = Client::new(&socket)
        .timeout(Duration::from_millis(100))
        .request("GET", "/x", &[], None)
        .unwrap();
    assert_eq!(resp.body, b"abc");
}
