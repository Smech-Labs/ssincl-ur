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
        let mut parser = sse::Parser::new();
        while let Some(frame) = opened.stream.next_frame()? {
            for event in parser.feed(&frame) {
                if on_event(&event).is_break() {
                    return Ok(());
                }
            }
        }
        for event in parser.flush() {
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
        let stream = UnixStream::connect(&self.socket).map_err(|source| Error::Connect {
            path: self.socket.clone(),
            source,
        })?;
        stream.set_read_timeout(Some(self.timeout))?;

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
        reader.read_line(&mut status_line)?;
        if status_line.is_empty() {
            return Err(Error::Protocol(
                "connection closed before status line".into(),
            ));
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
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let k = k.trim().to_ascii_lowercase();
                let v = v.trim().to_string();
                if k == "content-length" {
                    content_length = v.parse().ok();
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
                match self.reader.read_exact(&mut buf) {
                    Ok(()) => {}
                    Err(e) if self.lenient_eof && is_graceful(&e) => {
                        self.mode = Mode::Done;
                        return Ok(None);
                    }
                    Err(e) => return Err(Error::Io(e)),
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
                    Err(e) if self.lenient_eof && is_graceful(&e) => {
                        self.mode = Mode::Done;
                        Ok(None)
                    }
                    Err(e) => Err(Error::Io(e)),
                }
            }
            Mode::Chunked => self.next_chunk(),
        }
    }

    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let mut size_line = String::new();
        match self.reader.read_line(&mut size_line) {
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
            Err(e) if self.lenient_eof && is_graceful(&e) => {
                self.mode = Mode::Done;
                return Ok(None);
            }
            Err(e) => return Err(Error::Io(e)),
        }
        let size_str = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| Error::Protocol(format!("invalid chunk size {size_str:?}")))?;
        if size == 0 {
            loop {
                let mut trailer = String::new();
                match self.reader.read_line(&mut trailer) {
                    Ok(0) => break,
                    Ok(_) if trailer.trim_end_matches(['\r', '\n']).is_empty() => break,
                    Ok(_) => {}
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
        match self.reader.read_exact(&mut buf) {
            Ok(()) => {}
            Err(e) if self.lenient_eof && is_graceful(&e) => {
                self.mode = Mode::Done;
                return Ok(None);
            }
            Err(e) => return Err(Error::Io(e)),
        }
        let mut crlf = [0u8; 2];
        match self.reader.read_exact(&mut crlf) {
            Ok(()) => {}
            Err(e) if self.lenient_eof && is_graceful(&e) => {
                self.mode = Mode::Done;
            }
            Err(e) => return Err(Error::Io(e)),
        }
        Ok(Some(buf))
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
