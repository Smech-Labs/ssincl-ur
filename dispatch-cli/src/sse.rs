//! Minimal Server-Sent Events parser.
//!
//! Reads the WHATWG eventsource format just well enough to pull out
//! `data:` fields. Other fields (`event:`, `id:`, `retry:`, comments
//! starting with `:`) are recognised and dropped. Multiple `data:`
//! lines within a single event are joined with `\n`, matching the
//! eventsource concatenation rule.
//!
//! [`Parser`] is incremental: feed it bytes as they arrive, get
//! complete events out one at a time. Right for streaming consumers
//! that want to print events as they're received rather than wait
//! for the whole response.
//!
//! [`parse`] is a one-shot wrapper that consumes whole bodies. Kept
//! for tests and for whatever non-streaming callers want.

/// Incremental SSE parser. Bytes go in via [`feed`], complete event
/// payloads come out as `String`s.
///
/// Holds at most one partial line and one partial event of state.
/// Bytes that haven't yet been followed by `\n` stay in `line_buf`
/// for the next `feed` call. `data:` content for the in-progress
/// event accumulates in `event_buf` until a blank line completes it.
#[derive(Default)]
pub struct Parser {
    /// Bytes read since the last newline. Held until we see `\n`.
    line_buf: Vec<u8>,
    /// `data:` content accumulated for the in-progress event,
    /// `None` if no `data:` has been seen since the last completed
    /// event.
    event_buf: Option<String>,
}

impl Parser {
    pub fn new() -> Parser {
        Parser::default()
    }

    /// Feed more bytes; return any events that completed.
    ///
    /// A "complete event" is one terminated by a blank line. The
    /// parser yields the concatenated `data:` content of that event
    /// (joined with `\n` if multiple `data:` lines were seen).
    /// Events without any `data:` field are dropped silently.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        for &b in bytes {
            if b == b'\n' {
                self.consume_line(&mut out);
                self.line_buf.clear();
            } else {
                self.line_buf.push(b);
            }
        }
        out
    }

    /// Flush any partial event held by the parser. Use this when
    /// the connection has closed and the last event was not
    /// terminated by a blank line (e.g. the server cut off
    /// mid-frame).
    pub fn flush(&mut self) -> Vec<String> {
        // Pretend there's a final newline + blank line so the
        // accumulator's last data: lines surface.
        let mut out = Vec::new();
        if !self.line_buf.is_empty() {
            self.consume_line(&mut out);
            self.line_buf.clear();
        }
        if let Some(payload) = self.event_buf.take() {
            if !payload.is_empty() {
                out.push(payload);
            }
        }
        out
    }

    fn consume_line(&mut self, out: &mut Vec<String>) {
        // Strip an optional trailing CR (line was actually CRLF).
        let line_bytes = match self.line_buf.last() {
            Some(b'\r') => &self.line_buf[..self.line_buf.len() - 1],
            _ => &self.line_buf[..],
        };
        let line = std::str::from_utf8(line_bytes).unwrap_or("");
        if line.is_empty() {
            if let Some(payload) = self.event_buf.take() {
                if !payload.is_empty() {
                    out.push(payload);
                }
            }
            return;
        }
        if line.starts_with(':') {
            return;
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        if field == "data" {
            let buf = self.event_buf.get_or_insert_with(String::new);
            if !buf.is_empty() {
                buf.push('\n');
            }
            buf.push_str(value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One-shot helper: consume the whole body, return every event
    /// (including a flushed trailing one). Used only by tests; the
    /// streaming consumers in main.rs go through `Parser` directly.
    fn parse(bytes: &[u8]) -> Vec<String> {
        let mut p = Parser::new();
        let mut out = p.feed(bytes);
        out.extend(p.flush());
        out
    }

    #[test]
    fn single_event_single_data() {
        let bytes = b"data: hello\n\n";
        assert_eq!(parse(bytes), vec!["hello"]);
    }

    #[test]
    fn multiple_events_separated_by_blank_lines() {
        let bytes = b"data: one\n\ndata: two\n\ndata: three\n\n";
        assert_eq!(parse(bytes), vec!["one", "two", "three"]);
    }

    #[test]
    fn data_lines_within_one_event_join_with_newline() {
        let bytes = b"data: line1\ndata: line2\n\n";
        assert_eq!(parse(bytes), vec!["line1\nline2"]);
    }

    #[test]
    fn comment_lines_starting_with_colon_dropped() {
        let bytes = b":\n\ndata: real\n\n";
        assert_eq!(parse(bytes), vec!["real"]);
    }

    #[test]
    fn event_and_id_fields_ignored() {
        let bytes = b"event: state-change\nid: 7\ndata: payload\n\n";
        assert_eq!(parse(bytes), vec!["payload"]);
    }

    #[test]
    fn data_without_leading_space_accepted() {
        let bytes = b"data:nospaces\n\n";
        assert_eq!(parse(bytes), vec!["nospaces"]);
    }

    #[test]
    fn crlf_line_endings_supported() {
        let bytes = b"data: a\r\ndata: b\r\n\r\n";
        assert_eq!(parse(bytes), vec!["a\nb"]);
    }

    #[test]
    fn empty_input_yields_no_events() {
        assert!(parse(b"").is_empty());
    }

    #[test]
    fn final_event_without_trailing_blank_line_still_emitted() {
        let bytes = b"data: trailing";
        assert_eq!(parse(bytes), vec!["trailing"]);
    }

    #[test]
    fn incremental_feed_emits_events_as_they_complete() {
        let mut p = Parser::new();
        assert!(p.feed(b"data: one\n").is_empty(), "data: line alone not enough");
        let got = p.feed(b"\n");
        assert_eq!(got, vec!["one"], "blank line should complete the event");
        assert!(p.feed(b"data: tw").is_empty());
        assert!(p.feed(b"o\n").is_empty());
        assert_eq!(p.feed(b"\n"), vec!["two"]);
    }

    #[test]
    fn incremental_feed_handles_split_across_byte_boundaries() {
        // Each feed call is a single byte. Parser should still
        // recover the event correctly.
        let bytes = b"data: hi\n\n";
        let mut p = Parser::new();
        let mut events = Vec::new();
        for b in bytes {
            events.extend(p.feed(std::slice::from_ref(b)));
        }
        events.extend(p.flush());
        assert_eq!(events, vec!["hi"]);
    }
}
