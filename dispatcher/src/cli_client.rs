//! Tiny blocking HTTP/1.1 client over a Unix domain socket.
//!
//! Used by the `dispatch rebuild` / `dispatch rebuild-world`
//! subcommands to drive an already-running dispatcher's HTTP API
//! without pulling in async runtime machinery for a single
//! request/response. axum on the server side speaks plain HTTP/1.1
//! with `Connection: close` honoured -- the dispatcher closes the
//! socket after the response, so the client just reads to EOF.
//!
//! Scope: one POST + one JSON response, Content-Length only. Chunked
//! transfer-encoding is rejected -- the endpoints this client talks
//! to (POST /api/v1/jobs) emit Content-Length responses. The streaming
//! SSE / log-tail endpoints are not for this client.
//!
//! Errors are surfaced through the dispatcher's existing `Error`
//! type so the subcommand can report them uniformly. The body of a
//! non-2xx response is returned verbatim so the caller can render
//! the dispatcher's own error envelope.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::Error;

const READ_TIMEOUT_SECS: u64 = 60;
const WRITE_TIMEOUT_SECS: u64 = 30;

/// Outcome of one HTTP/1.1 exchange.
#[derive(Debug)]
pub struct UdsResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl UdsResponse {
    /// True for any 2xx status.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Render the body as UTF-8 with lossy fallback. Used for error
    /// reporting so the operator sees the dispatcher's own envelope.
    pub fn body_str(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Issue an HTTP request to `socket_path`. `body` is the request
/// payload (already JSON-encoded); pass an empty slice for GETs.
///
/// The connection is one-shot: the request carries `Connection:
/// close`, the response is read to EOF. Content-Length is honoured
/// when present and otherwise the entire post-headers payload is
/// taken as the body. Chunked responses are explicitly rejected --
/// this client is not meant for the streaming endpoints.
pub fn request(
    socket_path: &Path,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &[u8],
) -> Result<UdsResponse, Error> {
    let mut stream = UnixStream::connect(socket_path).map_err(|e| Error::State {
        message: format!("connect unix:{}: {e}", socket_path.display()),
    })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(READ_TIMEOUT_SECS)))
        .map_err(|e| Error::State {
            message: format!("set_read_timeout: {e}"),
        })?;
    stream
        .set_write_timeout(Some(Duration::from_secs(WRITE_TIMEOUT_SECS)))
        .map_err(|e| Error::State {
            message: format!("set_write_timeout: {e}"),
        })?;

    let mut req = String::new();
    req.push_str(&format!("{method} {path} HTTP/1.1\r\n"));
    req.push_str("Host: localhost\r\n");
    req.push_str("Connection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).map_err(|e| Error::State {
        message: format!("write request head: {e}"),
    })?;
    if !body.is_empty() {
        stream.write_all(body).map_err(|e| Error::State {
            message: format!("write request body: {e}"),
        })?;
    }
    stream.flush().map_err(|e| Error::State {
        message: format!("flush request: {e}"),
    })?;

    let mut raw = Vec::with_capacity(4096);
    stream.read_to_end(&mut raw).map_err(|e| Error::State {
        message: format!("read response: {e}"),
    })?;

    parse_response(&raw)
}

/// Split a raw HTTP/1.1 response into status + body.
///
/// Pulled out for unit-testability without a live socket.
pub(crate) fn parse_response(raw: &[u8]) -> Result<UdsResponse, Error> {
    let sep = find_header_separator(raw).ok_or_else(|| Error::State {
        message: "malformed response: no header/body separator".into(),
    })?;

    let head = std::str::from_utf8(&raw[..sep]).map_err(|_| Error::State {
        message: "malformed response: header is not valid utf-8".into(),
    })?;

    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(|| Error::State {
        message: "malformed response: empty head".into(),
    })?;

    let mut parts = status_line.splitn(3, ' ');
    let _version = parts.next().ok_or_else(|| Error::State {
        message: format!("malformed status line: {status_line:?}"),
    })?;
    let status_str = parts.next().ok_or_else(|| Error::State {
        message: format!("malformed status line: {status_line:?}"),
    })?;
    let status: u16 = status_str.parse().map_err(|e| Error::State {
        message: format!("non-numeric status in {status_line:?}: {e}"),
    })?;

    let mut content_length: Option<usize> = None;
    for h in lines {
        if let Some((name, value)) = h.split_once(':') {
            let n = name.trim().to_ascii_lowercase();
            if n == "transfer-encoding" && value.trim().eq_ignore_ascii_case("chunked") {
                return Err(Error::State {
                    message: "dispatcher returned chunked transfer-encoding; \
                              this client speaks Content-Length only"
                        .into(),
                });
            }
            if n == "content-length" {
                content_length = value.trim().parse().ok();
            }
        }
    }

    let body_start = sep + 4;
    let body: Vec<u8> = match content_length {
        Some(n) if body_start + n <= raw.len() => raw[body_start..body_start + n].to_vec(),
        _ => raw[body_start..].to_vec(),
    };

    Ok(UdsResponse { status, body })
}

fn find_header_separator(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_response_extracts_status_and_body() {
        let raw = b"HTTP/1.1 202 Accepted\r\n\
                    Content-Type: application/json\r\n\
                    Content-Length: 13\r\n\
                    \r\n\
                    {\"ok\":true}\r\n";
        let resp = parse_response(raw).expect("parse");
        assert_eq!(resp.status, 202);
        assert_eq!(resp.body, b"{\"ok\":true}\r\n");
        assert!(resp.is_success());
    }

    #[test]
    fn parse_response_handles_missing_content_length_by_taking_rest() {
        let raw = b"HTTP/1.1 200 OK\r\n\
                    Connection: close\r\n\
                    \r\n\
                    body-bytes";
        let resp = parse_response(raw).expect("parse");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"body-bytes");
    }

    #[test]
    fn parse_response_rejects_chunked_transfer_encoding() {
        let raw = b"HTTP/1.1 200 OK\r\n\
                    Transfer-Encoding: chunked\r\n\
                    \r\n";
        let err = parse_response(raw).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("chunked"),
            "expected chunked rejection, got: {msg}"
        );
    }

    #[test]
    fn parse_response_404_keeps_body_for_caller() {
        let raw = b"HTTP/1.1 404 Not Found\r\n\
                    Content-Type: application/json\r\n\
                    Content-Length: 23\r\n\
                    \r\n\
                    {\"code\":\"not_found\"}xx";
        let resp = parse_response(raw).expect("parse");
        assert_eq!(resp.status, 404);
        assert!(!resp.is_success());
        assert_eq!(resp.body, b"{\"code\":\"not_found\"}xx");
    }

    #[test]
    fn parse_response_no_separator_errors() {
        let raw = b"HTTP/1.1 200 OK\r\nfoo";
        let err = parse_response(raw).unwrap_err();
        assert!(format!("{err}").contains("no header/body separator"));
    }
}
