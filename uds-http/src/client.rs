use std::io::{BufRead, BufReader, Read, Write};
use std::ops::ControlFlow;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::Error;
use crate::sse;

pub const DEFAULT_MAX_BODY: usize = 64 * 1024 * 1024;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

const FRAME_READ: usize = 64 * 1024;

/// Structural caps on the response *framing*, as opposed to the body
/// (which `max_body` bounds). Every one of these guards a `read_line`
/// that would otherwise grow a `String` for as long as a peer keeps
/// sending bytes without a newline, or a loop that would spin for as
/// long as it keeps sending lines. These are deliberately generous
/// against what our own daemons emit -- a PASETO bearer token is the
/// largest real header -- and are not tunable: a peer that needs more
/// than this is malfunctioning, not underprovisioned.
const MAX_STATUS_LINE: usize = 8 * 1024;
const MAX_HEADER_LINE: usize = 16 * 1024;
const MAX_HEADER_LINES: usize = 128;
const MAX_CHUNK_SIZE_LINE: usize = 1024;
const MAX_TRAILER_LINE: usize = 8 * 1024;
const MAX_TRAILER_LINES: usize = 64;

/// [`BufRead::read_line`] that refuses a line longer than `cap` bytes
/// (terminator included) rather than growing `out` without bound.
///
/// `take` bounds what the underlying reader may hand over, so the
/// allocation is bounded before it happens rather than checked after.
/// A short read that stops exactly at `cap` without a terminator is
/// the over-long case; anything shorter is a genuine EOF and stays the
/// caller's business, since the callers differ on how tolerant of a
/// truncated stream they are.
fn read_line_capped(
    reader: &mut BufReader<UnixStream>,
    out: &mut String,
    cap: usize,
    what: &str,
) -> Result<usize, Error> {
    let n = reader.by_ref().take(cap as u64).read_line(out)?;
    if n == cap && !out.ends_with('\n') {
        return Err(Error::Protocol(format!("{what} exceeds {cap} bytes")));
    }
    Ok(n)
}

/// Refuse anything that would put a byte on the wire outside the field
/// it came in: a space or control byte in the method or path, a
/// malformed header name, or CR/LF/NUL in a header value.
fn check_request_head(method: &str, path: &str, headers: &[(&str, &str)]) -> Result<(), Error> {
    let token = |s: &str| !s.is_empty() && s.bytes().all(|b| b > 0x20 && b != 0x7f);
    if !token(method) {
        return Err(Error::Protocol(format!("invalid request method {method:?}")));
    }
    if !token(path) {
        return Err(Error::Protocol(format!("invalid request path {path:?}")));
    }
    for (k, v) in headers {
        if !token(k) || k.contains(':') {
            return Err(Error::Protocol(format!("invalid header name {k:?}")));
        }
        if v.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(Error::Protocol(format!("invalid value for header {k}")));
        }
    }
    Ok(())
}

/// One request per fresh UDS connection; no keep-alive, no
/// compression. Response bodies are capped at `max_body`.
pub struct Client {
    socket: PathBuf,
    timeout: Duration,
    max_body: usize,
}

/// A fully buffered response. Header names are lowercased.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }
}

impl Client {
    pub fn new(socket: &Path) -> Client {
        Client {
            socket: socket.to_path_buf(),
            timeout: DEFAULT_TIMEOUT,
            max_body: DEFAULT_MAX_BODY,
        }
    }

    /// Socket read timeout. In `request` a timeout is an error; in
    /// `sse` it ends the stream gracefully (idle cutoff).
    pub fn timeout(mut self, d: Duration) -> Client {
        self.timeout = d;
        self
    }

    /// Response-body cap. Larger declared or accumulated bodies fail
    /// closed with [`Error::BodyTooLarge`] before allocation.
    pub fn max_body(mut self, bytes: usize) -> Client {
        self.max_body = bytes;
        self
    }

    pub fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<Response, Error> {
        let mut opened = self.open(method, path, headers, body, false)?;
        let mut out = Vec::new();
        while let Some(frame) = opened.stream.next_frame()? {
            if out.len() + frame.len() > self.max_body {
                return Err(Error::BodyTooLarge {
                    limit: self.max_body,
                });
            }
            out.extend_from_slice(&frame);
        }
        Ok(Response {
            status: opened.status,
            headers: opened.headers,
            body: out,
        })
    }

    /// Streaming GET yielding each SSE `data:` field payload. A
    /// non-2xx status is an error; `max_body` bounds each frame but
    /// not the stream total.
    pub fn sse(
        &self,
        path: &str,
        headers: &[(&str, &str)],
        mut on_event: impl FnMut(&str) -> ControlFlow<()>,
    ) -> Result<(), Error> {
        let mut all_headers = vec![("Accept", "text/event-stream")];
        all_headers.extend_from_slice(headers);
        let mut opened = self.open("GET", path, &all_headers, None, true)?;
        if !(200..300).contains(&opened.status) {
            return Err(Error::Status(opened.status));
        }
        // `max_body` is the caller's declared tolerance for how much
        // this client will buffer, so it bounds a single line and a
        // single event too. Without it a stream that never emits a
        // newline, or never terminates an event, grows unboundedly --
        // the one allocation path `next_frame`'s per-frame cap does
        // not cover.
        let mut parser = sse::Parser::with_limits(self.max_body, self.max_body);
        while let Some(frame) = opened.stream.next_frame()? {
            for event in parser.feed(&frame)? {
                if on_event(&event).is_break() {
                    return Ok(());
                }
            }
        }
        for event in parser.flush()? {
            if on_event(&event).is_break() {
                return Ok(());
            }
        }
        Ok(())
    }

    fn open(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        lenient_eof: bool,
    ) -> Result<OpenResponse, Error> {
        check_request_head(method, path, headers)?;
        let stream = UnixStream::connect(&self.socket).map_err(|source| Error::Connect {
            path: self.socket.clone(),
            source,
        })?;
        stream.set_read_timeout(Some(self.timeout))?;
        // Without this a peer that accepts the connection and then
        // never reads leaves `write_all` below blocked forever. The
        // read side has always been bounded; the write side was not.
        stream.set_write_timeout(Some(self.timeout))?;

        let mut req = Vec::with_capacity(256);
        let body_len = body.map(|b| b.len()).unwrap_or(0);
        write!(req, "{method} {path} HTTP/1.1\r\n").expect("write to vec");
        write!(req, "Host: localhost\r\n").expect("write to vec");
        write!(req, "Connection: close\r\n").expect("write to vec");
        write!(req, "Content-Length: {body_len}\r\n").expect("write to vec");
        for (k, v) in headers {
            write!(req, "{k}: {v}\r\n").expect("write to vec");
        }
        req.extend_from_slice(b"\r\n");
        if let Some(b) = body {
            req.extend_from_slice(b);
        }
        (&stream).write_all(&req)?;
        (&stream).flush()?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        read_line_capped(
            &mut reader,
            &mut status_line,
            MAX_STATUS_LINE,
            "status line",
        )?;
        if status_line.is_empty() {
            return Err(Error::Protocol(
                "connection closed before status line".into(),
            ));
        }
        if !status_line.ends_with('\n') {
            return Err(Error::Protocol("connection closed mid status line".into()));
        }
        let mut parts = status_line.split_ascii_whitespace();
        parts
            .next()
            .ok_or_else(|| Error::Protocol("status line missing version".into()))?;
        let status: u16 = parts
            .next()
            .ok_or_else(|| Error::Protocol("status line missing code".into()))?
            .parse()
            .map_err(|_| Error::Protocol("status code not a number".into()))?;

        let mut headers = Vec::new();
        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        let mut header_lines = 0usize;
        loop {
            // Counted per line read, not per header kept: a peer
            // streaming colon-less junk never grows `headers`, and
            // would otherwise hold this loop open indefinitely.
            header_lines += 1;
            if header_lines > MAX_HEADER_LINES {
                return Err(Error::Protocol(format!(
                    "response exceeds {MAX_HEADER_LINES} header lines"
                )));
            }
            let mut line = String::new();
            read_line_capped(&mut reader, &mut line, MAX_HEADER_LINE, "header line")?;
            if !line.ends_with('\n') {
                return Err(Error::Protocol(
                    "connection closed before end of headers".into(),
                ));
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let k = k.trim().to_ascii_lowercase();
                let v = v.trim().to_string();
                if k == "content-length" {
                    let n: usize = v
                        .parse()
                        .map_err(|_| Error::Protocol(format!("invalid content-length {v:?}")))?;
                    if content_length.is_some_and(|prev| prev != n) {
                        return Err(Error::Protocol("conflicting content-length".into()));
                    }
                    content_length = Some(n);
                }
                if k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked") {
                    chunked = true;
                }
                headers.push((k, v));
            }
        }

        let mode = if chunked {
            Mode::Chunked
        } else if let Some(n) = content_length {
            if n > self.max_body {
                return Err(Error::BodyTooLarge {
                    limit: self.max_body,
                });
            }
            Mode::ContentLength { remaining: n }
        } else {
            Mode::UntilEof
        };
        Ok(OpenResponse {
            status,
            headers,
            stream: BodyStream {
                reader,
                mode,
                cap: self.max_body,
                lenient_eof,
            },
        })
    }
}

struct OpenResponse {
    status: u16,
    headers: Vec<(String, String)>,
    stream: BodyStream,
}

struct BodyStream {
    reader: BufReader<UnixStream>,
    mode: Mode,
    cap: usize,
    /// Streaming mode: read timeouts and unclean EOF end the stream
    /// gracefully instead of erroring (SSE servers often just close).
    lenient_eof: bool,
}

enum Mode {
    Chunked,
    ContentLength { remaining: usize },
    UntilEof,
    Done,
}

impl BodyStream {
    fn next_frame(&mut self) -> Result<Option<Vec<u8>>, Error> {
        match &mut self.mode {
            Mode::Done => Ok(None),
            Mode::ContentLength { remaining } => {
                if *remaining == 0 {
                    self.mode = Mode::Done;
                    return Ok(None);
                }
                let n = (*remaining).min(FRAME_READ);
                let mut buf = vec![0u8; n];
                if let Err(e) = self.reader.read_exact(&mut buf) {
                    self.tolerate(e)?;
                    return Ok(None);
                }
                *remaining -= n;
                Ok(Some(buf))
            }
            Mode::UntilEof => {
                let mut buf = vec![0u8; FRAME_READ];
                match self.reader.read(&mut buf) {
                    Ok(0) => {
                        self.mode = Mode::Done;
                        Ok(None)
                    }
                    Ok(n) => {
                        buf.truncate(n);
                        Ok(Some(buf))
                    }
                    Err(e) => self.tolerate(e).map(|()| None),
                }
            }
            Mode::Chunked => self.next_chunk(),
        }
    }

    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let mut size_line = String::new();
        match read_line_capped(
            &mut self.reader,
            &mut size_line,
            MAX_CHUNK_SIZE_LINE,
            "chunk size line",
        ) {
            Ok(0) => {
                self.mode = Mode::Done;
                if self.lenient_eof {
                    return Ok(None);
                }
                return Err(Error::Protocol(
                    "connection closed before terminal chunk".into(),
                ));
            }
            Ok(_) => {}
            Err(Error::Io(e)) => {
                self.tolerate(e)?;
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
        let size_str = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| Error::Protocol(format!("invalid chunk size {size_str:?}")))?;
        if size == 0 {
            let mut trailer_lines = 0usize;
            loop {
                trailer_lines += 1;
                if trailer_lines > MAX_TRAILER_LINES {
                    return Err(Error::Protocol(format!(
                        "terminal chunk exceeds {MAX_TRAILER_LINES} trailer lines"
                    )));
                }
                let mut trailer = String::new();
                match read_line_capped(
                    &mut self.reader,
                    &mut trailer,
                    MAX_TRAILER_LINE,
                    "chunk trailer",
                ) {
                    Ok(0) => break,
                    Ok(_) if trailer.trim_end_matches(['\r', '\n']).is_empty() => break,
                    Ok(_) => {}
                    // The body is already complete, so a torn trailer
                    // drain stays tolerated -- but an over-long line is
                    // a cap breach, not a torn stream, and fails closed
                    // like every other cap in this client.
                    Err(e @ Error::Protocol(_)) => return Err(e),
                    Err(_) => break,
                }
            }
            self.mode = Mode::Done;
            return Ok(None);
        }
        if size > self.cap {
            return Err(Error::BodyTooLarge { limit: self.cap });
        }
        let mut buf = vec![0u8; size];
        if let Err(e) = self.reader.read_exact(&mut buf) {
            self.tolerate(e)?;
            return Ok(None);
        }
        let mut crlf = [0u8; 2];
        match self.reader.read_exact(&mut crlf) {
            Ok(()) if crlf != *b"\r\n" => {
                return Err(Error::Protocol("chunk not terminated by CRLF".into()));
            }
            Ok(()) => {}
            Err(e) => self.tolerate(e)?,
        }
        Ok(Some(buf))
    }

    /// Streaming mode ends the stream on a timeout or torn read; request
    /// mode surfaces it.
    fn tolerate(&mut self, e: std::io::Error) -> Result<(), Error> {
        if self.lenient_eof && is_graceful(&e) {
            self.mode = Mode::Done;
            Ok(())
        } else {
            Err(Error::Io(e))
        }
    }
}

fn is_graceful(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::UnexpectedEof
    )
}
