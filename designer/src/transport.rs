//! Minimal HTTP/1.1 client over a Unix domain socket.
//!
//! Buffered responses only -- one shot per request, body collected
//! before return. SSE streaming is a separate concern that lands
//! when designer's poll cadence stops being good enough.
//!
//! Supports both `Content-Length: N` and `Transfer-Encoding: chunked`
//! response framings. No keep-alive, no compression. The dispatcher
//! serves HTTP/1.1 over a Tokio UnixListener, so the wire is just
//! plain bytes.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::error::Error;

/// One-shot HTTP request over a Unix socket. Returns the status code
/// and the full body bytes. `read_timeout` applies to socket reads;
/// `None` disables.
pub fn request(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    read_timeout: Option<Duration>,
) -> Result<(u16, Vec<u8>), Error> {
    let mut stream = UnixStream::connect(socket).map_err(Error::Io)?;
    if let Some(t) = read_timeout {
        stream.set_read_timeout(Some(t)).map_err(Error::Io)?;
    }
    write_request(&mut stream, method, path, headers, body)?;
    stream.flush().map_err(Error::Io)?;

    let mut reader = BufReader::new(stream);
    let (status, response_headers) = read_status_and_headers(&mut reader)?;
    let body = read_body(&mut reader, &response_headers)?;
    Ok((status, body))
}

fn write_request<W: Write>(
    w: &mut W,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<(), Error> {
    let body_len = body.map(|b| b.len()).unwrap_or(0);
    write!(w, "{method} {path} HTTP/1.1\r\nHost: dispatcher\r\n")?;
    write!(w, "Content-Length: {body_len}\r\nConnection: close\r\n")?;
    for (k, v) in headers {
        write!(w, "{k}: {v}\r\n")?;
    }
    write!(w, "\r\n")?;
    if let Some(b) = body {
        w.write_all(b)?;
    }
    Ok(())
}

fn read_status_and_headers<R: BufRead>(
    r: &mut R,
) -> Result<(u16, Vec<(String, String)>), Error> {
    let mut status_line = String::new();
    r.read_line(&mut status_line)?;
    if status_line.is_empty() {
        return Err(Error::DispatcherProtocol(
            "empty status line (connection closed before reply)".into(),
        ));
    }
    // "HTTP/1.1 202 Accepted\r\n"
    let mut parts = status_line.split_ascii_whitespace();
    let _ver = parts
        .next()
        .ok_or_else(|| Error::DispatcherProtocol("status line missing version".into()))?;
    let code: u16 = parts
        .next()
        .ok_or_else(|| Error::DispatcherProtocol("status line missing code".into()))?
        .parse()
        .map_err(|_| Error::DispatcherProtocol("status code not a number".into()))?;

    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        r.read_line(&mut line)?;
        if line == "\r\n" || line.is_empty() {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Ok((code, headers))
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let lname = name.to_ascii_lowercase();
    headers
        .iter()
        .find(|(k, _)| *k == lname)
        .map(|(_, v)| v.as_str())
}

fn read_body<R: BufRead>(
    r: &mut R,
    headers: &[(String, String)],
) -> Result<Vec<u8>, Error> {
    if header_value(headers, "transfer-encoding")
        .map(|v| v.eq_ignore_ascii_case("chunked"))
        .unwrap_or(false)
    {
        return read_chunked(r);
    }
    if let Some(len) = header_value(headers, "content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf)?;
        return Ok(buf);
    }
    // Neither framing -- read to EOF (server set Connection: close).
    let mut buf = Vec::new();
    r.read_to_end(&mut buf)?;
    Ok(buf)
}

fn read_chunked<R: BufRead>(r: &mut R) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        r.read_line(&mut size_line)?;
        let size_str = size_line
            .split(';')
            .next()
            .unwrap_or("")
            .trim_end_matches(['\r', '\n'])
            .trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| {
            Error::DispatcherProtocol(format!("invalid chunk size {size_str:?}"))
        })?;
        if size == 0 {
            // Skip trailers + final CRLF.
            loop {
                let mut trailing = String::new();
                let n = r.read_line(&mut trailing)?;
                if n == 0 || trailing == "\r\n" {
                    break;
                }
            }
            return Ok(out);
        }
        let mut buf = vec![0u8; size];
        r.read_exact(&mut buf)?;
        out.extend_from_slice(&buf);
        let mut tail = [0u8; 2];
        r.read_exact(&mut tail)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc::sync_channel;
    use std::thread;
    use tempfile::tempdir;

    /// Spawn a one-shot UDS HTTP server. Records the raw request the
    /// client sent; replies with `response`. Returns the captured
    /// request after the client connects.
    fn stub_server(
        socket: std::path::PathBuf,
        response: &'static [u8],
    ) -> std::sync::mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = sync_channel(1);
        let (ready_tx, ready_rx) = sync_channel(1);
        thread::spawn(move || {
            let listener = UnixListener::bind(&socket).unwrap();
            ready_tx.send(()).unwrap();
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 65536];
            // Read the request headers + body. Heuristic: read until
            // we see \r\n\r\n then read Content-Length bytes.
            let mut read = 0;
            loop {
                let n = conn.read(&mut buf[read..]).unwrap_or(0);
                if n == 0 {
                    break;
                }
                read += n;
                if let Some(_idx) = find_marker(&buf[..read], b"\r\n\r\n") {
                    // We may still have body bytes pending; eagerly
                    // try to read the full Content-Length.
                    if let Some(cl) = parse_content_length(&buf[..read]) {
                        let header_end = find_marker(&buf[..read], b"\r\n\r\n").unwrap() + 4;
                        let total = header_end + cl;
                        while read < total {
                            let n = conn.read(&mut buf[read..]).unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            read += n;
                        }
                    }
                    break;
                }
            }
            // Best-effort: the test may have dropped the receiver
            // (e.g. when it only cares about the response side).
            let _ = tx.send(buf[..read].to_vec());
            conn.write_all(response).unwrap();
            conn.flush().unwrap();
        });
        ready_rx.recv().unwrap();
        rx
    }

    fn find_marker(buf: &[u8], pat: &[u8]) -> Option<usize> {
        buf.windows(pat.len()).position(|w| w == pat)
    }

    fn parse_content_length(buf: &[u8]) -> Option<usize> {
        let text = std::str::from_utf8(buf).ok()?;
        for line in text.split("\r\n") {
            if let Some(v) = line.strip_prefix("Content-Length:") {
                return v.trim().parse().ok();
            }
            if let Some(v) = line.strip_prefix("content-length:") {
                return v.trim().parse().ok();
            }
        }
        None
    }

    #[test]
    fn round_trip_content_length() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("s.sock");
        let body = "{\"ok\":true}";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let leaked: &'static [u8] = Box::leak(response.into_bytes().into_boxed_slice());
        let rx = stub_server(socket.clone(), leaked);
        let (code, body) = request(
            &socket,
            "GET",
            "/api/v1/jobs/abc",
            &[("authorization", "Bearer x")],
            None,
            None,
        )
        .unwrap();
        assert_eq!(code, 200);
        assert_eq!(std::str::from_utf8(&body).unwrap(), "{\"ok\":true}");
        let req = rx.recv().unwrap();
        let req_str = std::str::from_utf8(&req).unwrap();
        assert!(req_str.starts_with("GET /api/v1/jobs/abc HTTP/1.1\r\n"));
        assert!(req_str.contains("authorization: Bearer x\r\n"));
    }

    #[test]
    fn round_trip_chunked() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("s.sock");
        // Two chunks "hello " and "world", then zero-length terminator.
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n";
        let _ = stub_server(socket.clone(), response);
        let (code, body) = request(&socket, "GET", "/x", &[], None, None).unwrap();
        assert_eq!(code, 200);
        assert_eq!(std::str::from_utf8(&body).unwrap(), "hello world");
    }

    #[test]
    fn post_carries_body_and_content_length() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("s.sock");
        let response = b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let rx = stub_server(socket.clone(), response);
        let body = b"{\"recipe_path\":\"/x\"}";
        let (code, _) = request(
            &socket,
            "POST",
            "/api/v1/jobs",
            &[("content-type", "application/json")],
            Some(body),
            None,
        )
        .unwrap();
        assert_eq!(code, 202);
        let req = rx.recv().unwrap();
        let req_str = std::str::from_utf8(&req).unwrap();
        assert!(req_str.contains("POST /api/v1/jobs HTTP/1.1\r\n"));
        assert!(req_str.contains(&format!("Content-Length: {}\r\n", body.len())));
        assert!(req_str.contains("content-type: application/json\r\n"));
        assert!(req_str.ends_with("{\"recipe_path\":\"/x\"}"));
    }

    #[test]
    fn closed_before_status_line_surfaces_protocol_error() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("s.sock");
        let _ = stub_server(socket.clone(), b"");
        let err = request(&socket, "GET", "/x", &[], None, None).unwrap_err();
        assert!(matches!(err, Error::DispatcherProtocol(_)), "got {err:?}");
    }
}
