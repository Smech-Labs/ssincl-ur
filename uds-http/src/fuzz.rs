//! The request and response parsers over byte slices instead of a
//! socket, for the test-fuzz harnesses. Same code paths as
//! [`Client`](crate::Client) and [`serve_unix`](crate::serve_unix).

use std::ops::ControlFlow;

use std::io::{BufReader, Read};

use crate::client::read_response_head;
use crate::{Error, Response};

/// What [`Client::request`](crate::Client::request) returns for a
/// server that sent `input`.
pub fn response(input: &[u8], max_body: usize) -> Result<Response, Error> {
    read_response_head(input, max_body, false)?.into_response(max_body)
}

/// Every event [`Client::sse`](crate::Client::sse) would deliver for a
/// server that sent `input`, whatever its status.
pub fn sse_events(input: &[u8], max_body: usize) -> Result<Vec<String>, Error> {
    let mut events = Vec::new();
    read_response_head(input, max_body, true)?.stream_sse(max_body, |e| {
        events.push(e.to_string());
        ControlFlow::Continue(())
    })?;
    Ok(events)
}

/// Method, url and headers, as a served connection would see them.
pub type RequestHead = (String, String, Vec<(String, String)>);

/// Method, url and headers a served connection would see for `input`,
/// or `None` while the head is still incomplete.
pub fn request_head(input: &[u8]) -> Result<Option<RequestHead>, Error> {
    Ok(crate::request::parse_head(input)?.map(|h| (h.method, h.url, h.headers)))
}

/// The body a handler would read for the whole request in `input`,
/// exercising Content-Length and chunked framing.
pub fn request_body(input: &[u8], max_body: usize) -> Result<Vec<u8>, Error> {
    let mut reader = BufReader::new(input);
    let Some(head) = crate::request::read_head(&mut reader)? else {
        return Ok(Vec::new());
    };
    let mut request = crate::request::request(head, &mut reader);
    let mut out = Vec::new();
    request
        .as_reader()
        .take(max_body as u64)
        .read_to_end(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chunked_response_parses_from_bytes() {
        let resp = response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
            16,
        )
        .unwrap();
        assert_eq!((resp.status, resp.body), (200, b"abc".to_vec()));
    }

    #[test]
    fn an_sse_stream_parses_from_bytes() {
        let events = sse_events(b"HTTP/1.1 200 OK\r\n\r\ndata: a\n\ndata: b", 16).unwrap();
        assert_eq!(events, vec!["a", "b"]);
    }

    #[test]
    fn a_request_head_and_chunked_body_parse_from_bytes() {
        let (method, url, headers) =
            request_head(b"GET /x?y=1 HTTP/1.1\r\nHost: t\r\n\r\n").unwrap().unwrap();
        assert_eq!((method.as_str(), url.as_str()), ("GET", "/x?y=1"));
        assert_eq!(headers, vec![("Host".to_string(), "t".to_string())]);
        assert!(request_head(b"GET / HTT").unwrap().is_none());
        let raw = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        assert_eq!(request_body(raw, 16).unwrap(), b"abc".to_vec());
    }

    #[test]
    fn the_body_cap_holds_from_bytes() {
        let err = response(b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n", 16).unwrap_err();
        assert!(matches!(err, Error::BodyTooLarge { limit: 16 }), "{err:?}");
    }
}
