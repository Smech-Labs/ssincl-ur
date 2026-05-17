//! Minimal HTTP/1.1 client over a Unix domain socket.
//!
//! Single request per connection; `Connection: close` semantics. Two
//! response framings supported:
//!
//! - `Content-Length: N` -- read N bytes, return.
//! - `Transfer-Encoding: chunked` -- decode hex-length-framed chunks
//!   until the terminating zero-length chunk.
//!
//! No keep-alive, no compression. Bodies are returned whole (the
//! daemon's payloads are small JSON or SSE replays).
//!
//! `request_with_timeout` additionally takes an optional idle read
//! timeout. If the daemon keeps a stream open (e.g. the events
//! endpoint, which appends live tail after the snapshot replay), an
//! idle timeout converts "no more data soon" into a graceful EOF --
//! whatever was read up to that point is returned as the body.
//!
//! The dispatcher serves HTTP/1.1 over `tokio::net::UnixListener`,
//! so the wire is plain bytes -- no UDS-specific framing wrapper.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::error::Error;

/// HTTP request with an optional idle read timeout. When `Some(d)`
/// is supplied, the socket's `SO_RCVTIMEO` is set to `d`; a read
/// that blocks longer than `d` returns the bytes accumulated so
/// far as a graceful EOF. Used by SSE endpoints where the daemon
/// keeps the stream open after the replay snapshot completes.
pub fn request_with_timeout(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    read_timeout: Option<Duration>,
) -> Result<(u16, Vec<u8>), Error> {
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

    let body = if chunked {
        read_chunked(&mut reader, read_timeout)?
    } else if let Some(n) = content_length {
        let mut buf = vec![0u8; n];
        reader.read_exact(&mut buf).map_err(Error::Io)?;
        buf
    } else {
        let mut buf = Vec::new();
        match reader.read_to_end(&mut buf) {
            Ok(_) => buf,
            Err(e) if is_timeout(&e) && read_timeout.is_some() => buf,
            Err(e) => return Err(Error::Io(e)),
        }
    };
    Ok((status, body))
}

/// Decode `Transfer-Encoding: chunked` body bytes.
///
/// Format: `<hex-length>[;ext]\r\n<bytes>\r\n` repeated, terminated
/// by a zero-length chunk. Optional trailer headers after the
/// terminator are skipped (we don't expose them).
///
/// When `read_timeout` is set, a timeout mid-stream is treated as
/// graceful EOF: whatever chunks have been fully read are returned.
/// A partial chunk that times out is dropped.
fn read_chunked(
    reader: &mut BufReader<UnixStream>,
    read_timeout: Option<Duration>,
) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        match reader.read_line(&mut size_line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if is_timeout(&e) && read_timeout.is_some() => break,
            Err(e) => return Err(Error::Io(e)),
        }
        let line = size_line.trim_end_matches(['\r', '\n']);
        // Chunk extensions after `;` are allowed but ignored.
        let size_str = line.split(';').next().unwrap_or("").trim();
        let size = match usize::from_str_radix(size_str, 16) {
            Ok(n) => n,
            Err(_) => return Err(Error::Http(format!("bad chunk size: {size_str:?}"))),
        };
        if size == 0 {
            // Skip optional trailer headers up to the next blank line.
            loop {
                let mut t = String::new();
                match reader.read_line(&mut t) {
                    Ok(0) => break,
                    Ok(_) => {
                        if t.trim_end_matches(['\r', '\n']).is_empty() {
                            break;
                        }
                    }
                    Err(e) if is_timeout(&e) && read_timeout.is_some() => break,
                    Err(_) => break,
                }
            }
            break;
        }
        let mut buf = vec![0u8; size];
        match reader.read_exact(&mut buf) {
            Ok(()) => out.extend_from_slice(&buf),
            Err(e) if is_timeout(&e) && read_timeout.is_some() => break,
            Err(e) => return Err(Error::Io(e)),
        }
        // Trailing CRLF after the chunk body.
        let mut crlf = [0u8; 2];
        match reader.read_exact(&mut crlf) {
            Ok(()) => {}
            Err(e) if is_timeout(&e) && read_timeout.is_some() => break,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(out)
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

    // Single chunk + zero terminator.
    #[test]
    fn read_chunked_single_chunk() {
        let wire = b"5\r\nhello\r\n0\r\n\r\n";
        let stream = mock_stream(wire);
        let mut r = BufReader::new(stream);
        let out = read_chunked(&mut r, None).expect("decode");
        assert_eq!(out, b"hello");
    }

    // Multiple chunks concatenate into the original body.
    #[test]
    fn read_chunked_multi_chunk_concatenates() {
        let wire = b"5\r\nhello\r\n7\r\n, world\r\n0\r\n\r\n";
        let stream = mock_stream(wire);
        let mut r = BufReader::new(stream);
        let out = read_chunked(&mut r, None).expect("decode");
        assert_eq!(out, b"hello, world");
    }

    // Chunk extensions after `;` are ignored.
    #[test]
    fn read_chunked_ignores_extensions() {
        let wire = b"5;foo=bar\r\nhello\r\n0\r\n\r\n";
        let stream = mock_stream(wire);
        let mut r = BufReader::new(stream);
        let out = read_chunked(&mut r, None).expect("decode");
        assert_eq!(out, b"hello");
    }

    // Trailer headers between the terminator and final CRLF are
    // tolerated and dropped.
    #[test]
    fn read_chunked_skips_trailers() {
        let wire = b"5\r\nhello\r\n0\r\nX-Footer: ok\r\n\r\n";
        let stream = mock_stream(wire);
        let mut r = BufReader::new(stream);
        let out = read_chunked(&mut r, None).expect("decode");
        assert_eq!(out, b"hello");
    }

    fn mock_stream(bytes: &[u8]) -> UnixStream {
        let (a, mut b) = UnixStream::pair().unwrap();
        b.write_all(bytes).unwrap();
        drop(b);
        a
    }
}
