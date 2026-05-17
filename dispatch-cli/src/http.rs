//! Minimal HTTP/1.1 client over a Unix domain socket.
//!
//! Targeted at the dispatch daemon. Just enough HTTP for: a single
//! request per connection, `Content-Length`-framed request and
//! response bodies, no chunked encoding, no keep-alive, no
//! compression. Bodies are read whole into memory (the daemon's
//! responses are small JSON values). SSE streaming endpoints
//! (`/events`, `/log?live=true`) are out of scope here -- the v0
//! CLI snapshots state instead of tailing.
//!
//! The dispatcher's axum server hangs off `tokio::net::UnixListener`,
//! so the wire is plain HTTP/1.1 over a stream byte-for-byte. No
//! special framing.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::error::Error;

/// One-shot HTTP request over a Unix domain socket.
///
/// `method` and `path` are the request-line tokens. `headers` are
/// extra headers to send beyond the always-emitted Host /
/// Content-Length / Connection: close. `body` is the optional
/// request body; the Content-Length header is computed from its
/// length when present.
///
/// Returns the parsed status and the response body bytes.
pub fn request(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), Error> {
    let stream = UnixStream::connect(socket).map_err(|source| Error::Connect {
        path: socket.to_path_buf(),
        source,
    })?;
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

    // Status line: "HTTP/1.1 <code> <reason>\r\n"
    let mut status_line = String::new();
    reader.read_line(&mut status_line).map_err(Error::Io)?;
    let status_line = status_line.trim_end_matches(['\r', '\n']);
    let mut parts = status_line.splitn(3, ' ');
    let _ver = parts.next().ok_or_else(|| Error::Http("no version".into()))?;
    let code_str = parts.next().ok_or_else(|| Error::Http("no code".into()))?;
    let status: u16 = code_str
        .parse()
        .map_err(|_| Error::Http(format!("bad status code: {code_str}")))?;

    // Headers up to the empty line.
    let mut content_length: Option<usize> = None;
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
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse().ok();
            }
        }
    }

    // Body. If Content-Length is set, read exactly that many bytes;
    // otherwise read until EOF (Connection: close semantics).
    let mut body = Vec::new();
    match content_length {
        Some(n) => {
            body.resize(n, 0);
            reader.read_exact(&mut body).map_err(Error::Io)?;
        }
        None => {
            reader.read_to_end(&mut body).map_err(Error::Io)?;
        }
    }
    Ok((status, body))
}
