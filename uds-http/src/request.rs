//! Request head parsing and body framing for the serve path. httparse
//! owns the request line and headers; framing and chunk decoding are
//! here, where tiny_http 0.12.0's two CVEs were.

use std::io::{BufRead, Read, Take};

use crate::error::Error;

/// Request line plus headers. A longer head is refused, not buffered.
pub const MAX_HEAD: usize = 16 * 1024;

/// Backstop on the body a handler can be handed, so a handler that
/// reads to end is bounded even without a cap of its own. Above every
/// real cap in the tree (designer 32 MiB, dispatch-web 16 MiB): this
/// bounds a malfunctioning or hostile peer, it does not size requests.
pub const MAX_BODY: u64 = 64 * 1024 * 1024;

const MAX_HEADERS: usize = 64;
const MAX_CHUNK_LINE: usize = 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Framing {
    Empty,
    Length(u64),
    Chunked,
}

#[derive(Debug)]
pub(crate) struct Head {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub framing: Framing,
}

/// A request with its body still on the connection.
pub struct Request<'a> {
    head: Head,
    body: Body<'a>,
}

impl<'a> Request<'a> {
    /// Read one request off `reader`: the head, then the body it
    /// frames. `Ok(None)` is a clean close before any byte arrived.
    /// For a server harness that wants this crate's parser instead of
    /// its own; `serve_unix` uses the same path.
    pub fn read_from(reader: &'a mut dyn BufRead) -> Result<Option<Request<'a>>, Error> {
        match read_head(&mut *reader)? {
            Some(head) => Ok(Some(request(head, reader))),
            None => Ok(None),
        }
    }
}

impl Request<'_> {
    pub fn method(&self) -> &str {
        &self.head.method
    }

    pub fn url(&self) -> &str {
        &self.head.url
    }

    /// First match, case-insensitive on the name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn headers(&self) -> &[(String, String)] {
        &self.head.headers
    }

    pub fn as_reader(&mut self) -> &mut dyn Read {
        &mut self.body
    }
}

enum Body<'a> {
    Empty,
    Length(Take<&'a mut dyn BufRead>),
    Chunked(Chunked<'a>),
}

impl Read for Body<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Body::Empty => Ok(0),
            Body::Length(r) => r.read(out),
            Body::Chunked(r) => r.read(out),
        }
    }
}

/// `Ok(None)` for a head that is still incomplete.
pub(crate) fn parse_head(buf: &[u8]) -> Result<Option<Head>, Error> {
    let mut store = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut store);
    match req.parse(buf) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(e) => return Err(Error::Protocol(format!("malformed request: {e}"))),
    }
    let method = req
        .method
        .ok_or_else(|| Error::Protocol("request has no method".into()))?;
    let url = req
        .path
        .ok_or_else(|| Error::Protocol("request has no path".into()))?;
    let headers = req
        .headers
        .iter()
        .map(|h| {
            let value = std::str::from_utf8(h.value)
                .map_err(|_| Error::Protocol(format!("header {} is not UTF-8", h.name)))?;
            Ok((h.name.to_string(), value.trim().to_string()))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let framing = framing(&headers)?;
    Ok(Some(Head {
        method: method.to_string(),
        url: url.to_string(),
        headers,
        framing,
    }))
}

/// Refuse every framing a front-end proxy could read differently. Stock
/// tiny_http chunk-decoded any Transfer-Encoding value and discarded
/// Content-Length (CVE-2026-66752).
fn framing(headers: &[(String, String)]) -> Result<Framing, Error> {
    let mut length: Option<u64> = None;
    let mut chunked = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Protocol(format!(
                    "invalid Content-Length {value:?}"
                )));
            }
            let n = value
                .parse::<u64>()
                .map_err(|_| Error::Protocol(format!("invalid Content-Length {value:?}")))?;
            if length.replace(n).is_some_and(|prior| prior != n) {
                return Err(Error::Protocol("conflicting Content-Length headers".into()));
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(Error::Protocol(format!(
                    "unsupported Transfer-Encoding {value:?}"
                )));
            }
            chunked = true;
        }
    }
    match (chunked, length) {
        (true, Some(_)) => Err(Error::Protocol(
            "both Transfer-Encoding and Content-Length".into(),
        )),
        (true, None) => Ok(Framing::Chunked),
        (false, Some(n)) => Ok(Framing::Length(n)),
        (false, None) => Ok(Framing::Empty),
    }
}

/// Read one head off `reader`, line by line so the body stays buffered.
/// `Ok(None)` is a clean close before any bytes arrived.
pub(crate) fn read_head<R: BufRead + ?Sized>(reader: &mut R) -> Result<Option<Head>, Error> {
    let mut buf = Vec::new();
    loop {
        let room = MAX_HEAD + 1 - buf.len();
        let n = (&mut *reader)
            .take(room as u64)
            .read_until(b'\n', &mut buf)?;
        if n == 0 {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(Error::Protocol("connection closed mid-head".into()))
            };
        }
        if buf.len() > MAX_HEAD {
            return Err(Error::Protocol(format!(
                "request head exceeds {MAX_HEAD} bytes"
            )));
        }
        let line = &buf[buf.len() - n..];
        if line == b"\r\n" || line == b"\n" {
            return parse_head(&buf)?
                .map(Some)
                .ok_or_else(|| Error::Protocol("incomplete request head".into()));
        }
    }
}

pub(crate) fn request<'a>(head: Head, reader: &'a mut dyn BufRead) -> Request<'a> {
    let body = match head.framing {
        Framing::Empty => Body::Empty,
        Framing::Length(n) => Body::Length(reader.take(n.min(MAX_BODY))),
        Framing::Chunked => Body::Chunked(Chunked::new(reader)),
    };
    Request { head, body }
}

/// Chunked transfer decoding, size line capped and trailers discarded.
struct Chunked<'a> {
    reader: &'a mut dyn BufRead,
    left: u64,
    taken: u64,
    done: bool,
}

impl<'a> Chunked<'a> {
    fn new(reader: &'a mut dyn BufRead) -> Chunked<'a> {
        Chunked {
            reader,
            left: 0,
            taken: 0,
            done: false,
        }
    }

    fn line(&mut self) -> std::io::Result<String> {
        let mut raw = Vec::new();
        let n = (&mut *self.reader)
            .take(MAX_CHUNK_LINE as u64)
            .read_until(b'\n', &mut raw)?;
        if n == 0 {
            return Err(std::io::Error::other("chunked body ended early"));
        }
        if raw.len() > MAX_CHUNK_LINE || !raw.ends_with(b"\n") {
            return Err(std::io::Error::other("chunk line too long"));
        }
        String::from_utf8(raw)
            .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
            .map_err(|_| std::io::Error::other("chunk line is not UTF-8"))
    }

    /// Size, then its data, then the CRLF that closes it.
    fn next_size(&mut self) -> std::io::Result<u64> {
        let line = self.line()?;
        let digits = line.split(';').next().unwrap_or("").trim();
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(std::io::Error::other("invalid chunk size"));
        }
        u64::from_str_radix(digits, 16).map_err(|_| std::io::Error::other("invalid chunk size"))
    }

    fn finish(&mut self) -> std::io::Result<()> {
        while !self.line()?.is_empty() {}
        self.done = true;
        Ok(())
    }
}

impl Read for Chunked<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.done || out.is_empty() || self.taken >= MAX_BODY {
            return Ok(0);
        }
        if self.left == 0 {
            let size = self.next_size()?;
            if size == 0 {
                self.finish()?;
                return Ok(0);
            }
            self.left = size;
        }
        let room = MAX_BODY - self.taken;
        let want = out.len().min(self.left.min(room) as usize);
        let n = self.reader.read(&mut out[..want])?;
        if n == 0 {
            return Err(std::io::Error::other("chunked body ended early"));
        }
        self.left -= n as u64;
        self.taken += n as u64;
        if self.left == 0 && !self.line()?.is_empty() {
            return Err(std::io::Error::other("chunk not terminated by CRLF"));
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    fn head(raw: &str) -> Result<Option<Head>, Error> {
        read_head(&mut BufReader::new(raw.as_bytes()))
    }

    fn body(raw: &str) -> Result<String, String> {
        let bytes = raw.as_bytes().to_vec();
        let mut reader = BufReader::new(&bytes[..]);
        let h = read_head(&mut reader).map_err(|e| e.to_string())?.unwrap();
        let mut req = request(h, &mut reader);
        let mut out = String::new();
        req.as_reader()
            .read_to_string(&mut out)
            .map_err(|e| e.to_string())?;
        Ok(out)
    }

    #[test]
    fn a_plain_get_parses_method_url_and_headers() {
        let h = head("GET /a/b?c=1 HTTP/1.1\r\nHost: t\r\nX-A: v\r\n\r\n")
            .unwrap()
            .unwrap();
        assert_eq!((h.method.as_str(), h.url.as_str()), ("GET", "/a/b?c=1"));
        assert_eq!(h.framing, Framing::Empty);
        assert_eq!(h.headers.len(), 2);
    }

    #[test]
    fn a_clean_close_before_any_byte_is_not_an_error() {
        assert!(head("").unwrap().is_none());
    }

    #[test]
    fn a_truncated_head_is_a_protocol_error() {
        let e = head("GET / HTTP/1.1\r\nHost: t\r\n").unwrap_err();
        assert!(matches!(e, Error::Protocol(_)), "{e:?}");
    }

    #[test]
    fn an_oversized_head_is_refused_rather_than_buffered() {
        let filler = "x".repeat(MAX_HEAD);
        let e = head(&format!("GET / HTTP/1.1\r\nX-B: {filler}\r\n\r\n")).unwrap_err();
        assert!(
            e.to_string().contains("exceeds"),
            "{e}"
        );
    }

    #[test]
    fn a_header_value_cannot_smuggle_a_newline() {
        for raw in [
            "GET / HTTP/1.1\r\nX-A: a\rb\r\n\r\n",
            "GET / HTTP/1.1\r\nX-A: a\nb\r\n\r\n",
        ] {
            assert!(head(raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn transfer_encoding_other_than_chunked_is_refused() {
        for te in ["identity", "gzip", "chunked, gzip", "x", ""] {
            let raw = format!("POST / HTTP/1.1\r\nTransfer-Encoding: {te}\r\n\r\n");
            let e = head(&raw).unwrap_err();
            assert!(
                e.to_string().contains("unsupported Transfer-Encoding"),
                "{te:?} gave {e}"
            );
        }
    }

    #[test]
    fn transfer_encoding_beside_content_length_is_refused() {
        let e = head("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n")
            .unwrap_err();
        assert!(e.to_string().contains("both Transfer-Encoding"), "{e}");
    }

    #[test]
    fn content_length_takes_digits_only() {
        for len in ["+3", "-3", "3.0", "0x3", "three", "", " "] {
            let raw = format!("POST / HTTP/1.1\r\nContent-Length: {len}\r\n\r\n");
            let e = head(&raw).unwrap_err();
            assert!(e.to_string().contains("Content-Length"), "{len:?} gave {e}");
        }
        let h = head("POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\n")
            .unwrap()
            .unwrap();
        assert_eq!(h.framing, Framing::Length(3));
    }

    #[test]
    fn conflicting_content_lengths_are_refused_and_equal_ones_are_not() {
        let e = head("POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n")
            .unwrap_err();
        assert!(e.to_string().contains("conflicting"), "{e}");
        let h = head("POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\n")
            .unwrap()
            .unwrap();
        assert_eq!(h.framing, Framing::Length(3));
    }

    #[test]
    fn a_length_body_reads_exactly_its_bytes() {
        assert_eq!(
            body("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nabcdeIGNORED").as_deref(),
            Ok("abcde")
        );
        assert_eq!(
            body("GET / HTTP/1.1\r\nHost: t\r\n\r\nnotabody").as_deref(),
            Ok("")
        );
    }

    #[test]
    fn a_chunked_body_decodes_and_drops_trailers() {
        let raw = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
                   3\r\nabc\r\n2\r\nde\r\n0\r\nX-T: v\r\n\r\n";
        assert_eq!(body(raw).as_deref(), Ok("abcde"));
    }

    #[test]
    fn a_chunk_extension_is_ignored_and_a_bad_size_refused() {
        let ok = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3;a=b\r\nabc\r\n0\r\n\r\n";
        assert_eq!(body(ok).as_deref(), Ok("abc"));
        let bad = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n0\r\n\r\n";
        assert!(body(bad).unwrap_err().contains("invalid chunk size"));
    }

    #[test]
    fn a_chunked_body_that_ends_early_is_an_error() {
        let raw = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab";
        assert!(body(raw).is_err());
    }

    #[test]
    fn an_absurd_content_length_reads_what_arrived_and_reserves_no_more_than_the_backstop() {
        // Before the backstop the Take limit was the claimed length, so
        // read_to_end sized itself from a number the peer chose.
        const { assert!(MAX_BODY > 32 << 20, "must clear designer's own cap") };
        let raw = format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\nshort", u64::MAX);
        assert_eq!(body(&raw).as_deref(), Ok("short"));
    }

    #[test]
    fn read_from_yields_the_head_and_body_and_none_on_a_clean_close() {
        let raw = b"POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\n\r\nhi";
        let mut reader = BufReader::new(&raw[..]);
        let mut request = Request::read_from(&mut reader).unwrap().expect("a request");
        assert_eq!((request.method(), request.url()), ("POST", "/p"));
        assert_eq!(request.header("host"), Some("t"));
        let mut body = String::new();
        request.as_reader().read_to_string(&mut body).unwrap();
        assert_eq!(body, "hi");

        let empty: &[u8] = b"";
        let mut reader = BufReader::new(empty);
        assert!(Request::read_from(&mut reader).unwrap().is_none());
    }

    #[test]
    fn header_lookup_is_case_insensitive_and_takes_the_first() {
        let bytes = b"GET / HTTP/1.1\r\nAuthorization: Bearer t\r\nauthorization: second\r\n\r\n";
        let mut reader = BufReader::new(&bytes[..]);
        let h = read_head(&mut reader).unwrap().unwrap();
        let req = request(h, &mut reader);
        assert_eq!(req.header("AUTHORIZATION"), Some("Bearer t"));
        assert_eq!(req.header("x-missing"), None);
    }

    proptest::proptest! {
        #[test]
        fn parse_head_never_panics(raw in "[A-Za-z0-9 :/\r\n\\.\\-]{0,200}") {
            let _ = parse_head(raw.as_bytes());
        }

        #[test]
        fn read_head_never_panics(raw in proptest::collection::vec(proptest::num::u8::ANY, 0..300)) {
            let _ = read_head(&mut BufReader::new(&raw[..]));
        }
    }
}
