//! Incremental Server-Sent Events parser: feed bytes, get complete
//! `data:` payloads out. Other fields (`event:`, `id:`, `retry:`,
//! `:` comments) are recognised and dropped. Multiple `data:` lines
//! in one event join with `\n` per the eventsource rule.

#[derive(Default)]
pub struct Parser {
    line_buf: Vec<u8>,
    event_buf: Option<String>,
}

impl Parser {
    pub fn new() -> Parser {
        Parser::default()
    }

    /// Feed more bytes; return any events that completed (terminated
    /// by a blank line). Events without a `data:` field are dropped.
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

    /// Flush a partial event after the connection closed without a
    /// terminating blank line.
    pub fn flush(&mut self) -> Vec<String> {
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

    fn parse(bytes: &[u8]) -> Vec<String> {
        let mut p = Parser::new();
        let mut out = p.feed(bytes);
        out.extend(p.flush());
        out
    }

    #[test]
    fn single_event_single_data() {
        assert_eq!(parse(b"data: hello\n\n"), vec!["hello"]);
    }

    #[test]
    fn multiple_events_separated_by_blank_lines() {
        assert_eq!(
            parse(b"data: one\n\ndata: two\n\ndata: three\n\n"),
            vec!["one", "two", "three"]
        );
    }

    #[test]
    fn data_lines_within_one_event_join_with_newline() {
        assert_eq!(parse(b"data: line1\ndata: line2\n\n"), vec!["line1\nline2"]);
    }

    #[test]
    fn comments_and_non_data_fields_dropped() {
        assert_eq!(
            parse(b": ping\n\nevent: state\nid: 7\ndata: payload\n\n"),
            vec!["payload"]
        );
    }

    #[test]
    fn crlf_line_endings_supported() {
        assert_eq!(parse(b"data: a\r\ndata: b\r\n\r\n"), vec!["a\nb"]);
    }

    #[test]
    fn data_without_leading_space_accepted() {
        assert_eq!(parse(b"data:nospaces\n\n"), vec!["nospaces"]);
    }

    #[test]
    fn final_event_without_trailing_blank_line_flushed() {
        assert_eq!(parse(b"data: trailing"), vec!["trailing"]);
    }

    #[test]
    fn empty_input_yields_no_events() {
        assert!(parse(b"").is_empty());
    }

    #[test]
    fn incremental_feed_emits_events_as_they_complete() {
        let mut p = Parser::new();
        assert!(p.feed(b"data: one\n").is_empty());
        assert_eq!(p.feed(b"\n"), vec!["one"]);
        assert!(p.feed(b"data: tw").is_empty());
        assert!(p.feed(b"o\n").is_empty());
        assert_eq!(p.feed(b"\n"), vec!["two"]);
    }

    #[test]
    fn byte_at_a_time_feed_recovers_event() {
        let mut p = Parser::new();
        let mut events = Vec::new();
        for b in b"data: hi\n\n" {
            events.extend(p.feed(std::slice::from_ref(b)));
        }
        events.extend(p.flush());
        assert_eq!(events, vec!["hi"]);
    }
}
