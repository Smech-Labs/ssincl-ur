//! Minimal HTTP/1.1 client over a Unix domain socket.
//!
//! Two response framings supported:
//!
//! - `Content-Length: N` -- read N bytes.
//! - `Transfer-Encoding: chunked` -- decode hex-length-framed chunks
//!   until the terminating zero-length chunk.
//!
//! Two access modes:
//!
//! - [`request_with_timeout`]: one-shot, buffers the whole body and
//!   returns it. Right for small JSON responses (most endpoints).
//! - [`open_stream`]: returns a [`BodyStream`] you pull chunks from
//!   one at a time. Right for SSE endpoints where the client wants
//!   to render events as they arrive rather than wait for the
//!   connection to close.
//!
//! Optional idle read timeout via `SO_RCVTIMEO`. In streaming mode
//! a timeout converts "no more data soon" into a graceful EOF
//! (`read_chunk` returns `Ok(None)`). In buffered mode it returns
//! whatever was read so far.
//!
//! No keep-alive, no compression. The dispatcher serves HTTP/1.1
//! over `tokio::net::UnixListener`, so the wire is plain bytes --
//! no UDS-specific framing wrapper.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::error::Error;

/// HTTP request that buffers the whole response body before
/// returning. See module docs for framing details.
pub fn request_with_timeout(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    read_timeout: Option<Duration>,
) -> Result<(u16, Vec<u8>), Error> {
    let (status, mut stream) = open_stream(socket, method, path, headers, body, read_timeout)?;
    let mut out = Vec::new();
    while let Some(chunk) = stream.read_chunk()? {
        out.extend_from_slice(&chunk);
    }
    Ok((status, out))
}

/// HTTP request that returns the status code plus a streaming
/// reader the caller pulls bytes from. The body is *not* read in
/// advance.
///
/// Use this when the server may keep the connection open after
/// the initial reply (SSE) and the client wants to act on bytes
/// as they arrive rather than waiting for EOF.
pub fn open_stream(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    read_timeout: Option<Duration>,
) -> Result<(u16, BodyStream), Error> {
    let stream = UnixStream::connect(socket).map_err(|source| Error::Connect {
        path: socket.to_path_buf(),
        source,
    })?;
    if let Some(d) = read_timeout {
        stream.set_read_timeout(Some(d)).map_err(Error::Io)?;
    }
    let mut stream_w = stream.try_clone().map_err(Error::Io)?;
    let mut req = Vec::with_capacity(256);
    write!(req, "{method} {path} HTTP/1.1\r\n").unwrap();
    write!(req, "Host: localhost\r\n").unwrap();
    write!(req, "Connection: close\r\n").unwrap();
    if let Some(b) = body {
        write!(req, "Content-Length: {}\r\n", b.len()).unwrap();
    } else if matches!(method, "POST" | "PUT" | "PATCH") {
        write!(req, "Content-Length: 0\r\n").unwrap();
    }
    for (name, val) in headers {
        write!(req, "{name}: {val}\r\n").unwrap();
    }
    req.extend_from_slice(b"\r\n");
    if let Some(b) = body {
        req.extend_from_slice(b);
    }
    stream_w.write_all(&req).map_err(Error::Io)?;
    stream_w.flush().map_err(Error::Io)?;
    drop(stream_w);

    let mut reader = BufReader::new(stream);

    let mut status_line = String::new();
    reader.read_line(&mut status_line).map_err(Error::Io)?;
    let status_line = status_line.trim_end_matches(['\r', '\n']);
    let mut parts = status_line.splitn(3, ' ');
    let _ver = parts.next().ok_or_else(|| Error::Http("no version".into()))?;
    let code_str = parts.next().ok_or_else(|| Error::Http("no code".into()))?;
    let status: u16 = code_str
        .parse()
        .map_err(|_| Error::Http(format!("bad status code: {code_str}")))?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(Error::Io)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let val = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().ok();
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && val.eq_ignore_ascii_case("chunked")
            {
                chunked = true;
            }
        }
    }

    let mode = if chunked {
        BodyMode::Chunked
    } else if let Some(n) = content_length {
        BodyMode::ContentLength { remaining: n }
    } else {
        BodyMode::UntilEof
    };
    Ok((
        status,
        BodyStream {
            reader,
            mode,
            timeout_is_eof: read_timeout.is_some(),
        },
    ))
}

/// Streaming reader over an HTTP response body. Pull bytes one
/// chunk at a time via [`BodyStream::read_chunk`].
pub struct BodyStream {
    reader: BufReader<UnixStream>,
    mode: BodyMode,
    /// Whether a `WouldBlock` / `TimedOut` read should be reported
    /// as graceful EOF rather than an error. True iff a read
    /// timeout was set on the underlying socket.
    timeout_is_eof: bool,
}

enum BodyMode {
    /// HTTP/1.1 chunked encoding. Each `read_chunk` call returns
    /// the contents of one chunk-frame (the body bytes only, not
    /// the size line or trailing CRLF). Reading a zero-length
    /// chunk transitions to `Done`.
    Chunked,
    /// `Content-Length`-framed. The whole body is delivered in one
    /// `read_chunk` call; subsequent calls return `None`.
    ContentLength { remaining: usize },
    /// No framing; read until the server closes the connection.
    UntilEof,
    Done,
}

impl BodyStream {
    /// Read the next chunk of body data.
    ///
    /// Returns `Ok(Some(bytes))` when more data arrived, `Ok(None)`
    /// when the body is fully consumed (or a graceful EOF -- a
    /// read timeout when the socket has one set), and `Err(_)` on
    /// any other failure.
    pub fn read_chunk(&mut self) -> Result<Option<Vec<u8>>, Error> {
        match &mut self.mode {
            BodyMode::Done => Ok(None),
            BodyMode::ContentLength { remaining } => {
                if *remaining == 0 {
                    self.mode = BodyMode::Done;
                    return Ok(None);
                }
                let mut buf = vec![0u8; *remaining];
                self.reader.read_exact(&mut buf).map_err(Error::Io)?;
                *remaining = 0;
                self.mode = BodyMode::Done;
                Ok(Some(buf))
            }
            BodyMode::UntilEof => {
                let mut buf = Vec::new();
                match self.reader.read_to_end(&mut buf) {
                    Ok(_) => {
                        self.mode = BodyMode::Done;
                        if buf.is_empty() { Ok(None) } else { Ok(Some(buf)) }
                    }
                    Err(e) if is_timeout(&e) && self.timeout_is_eof => {
                        self.mode = BodyMode::Done;
                        if buf.is_empty() { Ok(None) } else { Ok(Some(buf)) }
                    }
                    Err(e) => Err(Error::Io(e)),
                }
            }
            BodyMode::Chunked => self.read_chunked_one(),
        }
    }

    fn read_chunked_one(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let mut size_line = String::new();
        match self.reader.read_line(&mut size_line) {
            Ok(0) => {
                self.mode = BodyMode::Done;
                return Ok(None);
            }
            Ok(_) => {}
            Err(e) if is_timeout(&e) && self.timeout_is_eof => {
                self.mode = BodyMode::Done;
                return Ok(None);
            }
            Err(e) => return Err(Error::Io(e)),
        }
        let line = size_line.trim_end_matches(['\r', '\n']);
        let size_str = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| Error::Http(format!("bad chunk size: {size_str:?}")))?;
        if size == 0 {
            // Skip optional trailer headers up to the blank line.
            loop {
                let mut t = String::new();
                match self.reader.read_line(&mut t) {
                    Ok(0) => break,
                    Ok(_) => {
                        if t.trim_end_matches(['\r', '\n']).is_empty() {
                            break;
                        }
                    }
                    Err(e) if is_timeout(&e) && self.timeout_is_eof => break,
                    Err(_) => break,
                }
            }
            self.mode = BodyMode::Done;
            return Ok(None);
        }
        let mut buf = vec![0u8; size];
        match self.reader.read_exact(&mut buf) {
            Ok(()) => {}
            Err(e) if is_timeout(&e) && self.timeout_is_eof => {
                self.mode = BodyMode::Done;
                return Ok(None);
            }
            Err(e) => return Err(Error::Io(e)),
        }
        let mut crlf = [0u8; 2];
        match self.reader.read_exact(&mut crlf) {
            Ok(()) => {}
            Err(e) if is_timeout(&e) && self.timeout_is_eof => {
                self.mode = BodyMode::Done;
            }
            Err(e) => return Err(Error::Io(e)),
        }
        Ok(Some(buf))
    }
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mock a UnixStream pair, write the wire bytes into one half,
    /// close it, return the other half ready for a HTTP-style read.
    /// We feed only the response (no request -- the test asserts
    /// against `open_stream`'s parser by constructing the body
    /// stream manually).
    fn body_stream_chunked(wire: &[u8]) -> BodyStream {
        let (a, mut b) = UnixStream::pair().unwrap();
        b.write_all(wire).unwrap();
        drop(b);
        BodyStream {
            reader: BufReader::new(a),
            mode: BodyMode::Chunked,
            timeout_is_eof: false,
        }
    }

    #[test]
    fn read_chunk_returns_each_chunk_in_order() {
        let wire = b"5\r\nhello\r\n7\r\n, world\r\n0\r\n\r\n";
        let mut s = body_stream_chunked(wire);
        assert_eq!(s.read_chunk().unwrap().as_deref(), Some(&b"hello"[..]));
        assert_eq!(s.read_chunk().unwrap().as_deref(), Some(&b", world"[..]));
        assert!(s.read_chunk().unwrap().is_none());
        // Subsequent calls keep returning None.
        assert!(s.read_chunk().unwrap().is_none());
    }

    #[test]
    fn read_chunk_handles_extensions_and_trailers() {
        let wire = b"5;foo=bar\r\nhello\r\n0\r\nX-Footer: ok\r\n\r\n";
        let mut s = body_stream_chunked(wire);
        assert_eq!(s.read_chunk().unwrap().as_deref(), Some(&b"hello"[..]));
        assert!(s.read_chunk().unwrap().is_none());
    }

    #[test]
    fn read_chunk_surfaces_bad_size_as_http_error() {
        let wire = b"nothex\r\n";
        let mut s = body_stream_chunked(wire);
        let err = s.read_chunk().expect_err("bad size");
        assert!(matches!(err, Error::Http(_)));
    }
}
