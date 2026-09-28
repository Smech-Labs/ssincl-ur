// Fuzz target: the SSE line/event parser behind uds_http::fuzz::sse_events.
//
// Input: one byte choosing a split point, then the event-stream payload.
// The payload is delivered twice, once as a single Content-Length frame and
// once as two chunks split at that point; framing must not change the
// events. Both runs must hold every event under the cap.

const MAX: usize = 4096;

fn content_length(body: &[u8]) -> Vec<u8> {
    let mut r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}

fn chunked(parts: &[&[u8]]) -> Vec<u8> {
    let mut r = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for p in parts.iter().filter(|p| !p.is_empty()) {
        r.extend_from_slice(format!("{:x}\r\n", p.len()).as_bytes());
        r.extend_from_slice(p);
        r.extend_from_slice(b"\r\n");
    }
    r.extend_from_slice(b"0\r\n\r\n");
    r
}

#[test]
fn sse_parse() {
    bolero::check!().for_each(|input: &[u8]| {
        let Some((&split, body)) = input.split_first() else {
            return;
        };
        if body.len() > MAX {
            return;
        }
        let at = usize::from(split) * body.len() / 255;
        let whole = uds_http::fuzz::sse_events(&content_length(body), MAX);
        let split = uds_http::fuzz::sse_events(&chunked(&[&body[..at], &body[at..]]), MAX);
        for events in [&whole, &split].into_iter().flatten() {
            assert!(events.iter().all(|e| e.len() <= MAX));
        }
        match (&whole, &split) {
            (Ok(a), Ok(b)) => assert_eq!(a, b),
            (a, b) => assert_eq!(a.is_ok(), b.is_ok(), "{a:?} vs {b:?}"),
        }
    });
}
