//! The response parser over a byte slice instead of a socket, for the
//! test-fuzz harnesses. Same code path as [`Client`](crate::Client).

use std::ops::ControlFlow;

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
    fn the_body_cap_holds_from_bytes() {
        let err = response(b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n", 16).unwrap_err();
        assert!(matches!(err, Error::BodyTooLarge { limit: 16 }), "{err:?}");
    }
}
