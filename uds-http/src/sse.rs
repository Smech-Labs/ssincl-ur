use crate::error::Error;

/// Default bound on one unterminated line, and on one event's
/// accumulated `data:` payload, for a [`Parser`] built with
/// [`Parser::new`]. [`Client::sse`](crate::Client::sse) overrides both
/// with its own `max_body`.
pub const DEFAULT_MAX_LINE: usize = 1024 * 1024;
pub const DEFAULT_MAX_EVENT: usize = 8 * 1024 * 1024;

pub struct Parser {
    line_buf: Vec<u8>,
    event_buf: Option<String>,
    max_line: usize,
    max_event: usize,
}

impl Default for Parser {
    fn default() -> Parser {
        Parser::new()
    }
}

impl Parser {
    pub fn new() -> Parser {
        Parser::with_limits(DEFAULT_MAX_LINE, DEFAULT_MAX_EVENT)
    }

    /// A parser that refuses a line longer than `max_line` bytes, or an
    /// event whose joined `data:` payload exceeds `max_event`.
    ///
    /// Both are needed. An SSE stream is framed only by newlines and
    /// blank lines, so a peer that sends neither -- one endless line,
    /// or endless `data:` lines with no blank line after them -- would
    /// otherwise grow a buffer here for as long as it keeps talking.
    pub fn with_limits(max_line: usize, max_event: usize) -> Parser {
        Parser {
            line_buf: Vec::new(),
            event_buf: None,
            max_line,
            max_event,
        }
    }

    /// Feed more bytes; return any events that completed (terminated
    /// by a blank line). Events without a `data:` field are dropped.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<String>, Error> {
        let mut out = Vec::new();
        for &b in bytes {
            if b == b'\n' {
                self.consume_line(&mut out)?;
                self.line_buf.clear();
            } else {
                if self.line_buf.len() >= self.max_line {
                    return Err(Error::Protocol(format!(
                        "sse line exceeds {} bytes",
                        self.max_line
                    )));
                }
                self.line_buf.push(b);
            }
        }
        Ok(out)
    }

    /// Flush a partial event after the connection closed without a
    /// terminating blank line.
    pub fn flush(&mut self) -> Result<Vec<String>, Error> {
        let mut out = Vec::new();
        if !self.line_buf.is_empty() {
            self.consume_line(&mut out)?;
            self.line_buf.clear();
        }
        if let Some(payload) = self.event_buf.take() {
            if !payload.is_empty() {
                out.push(payload);
            }
        }
        Ok(out)
    }

    fn consume_line(&mut self, out: &mut Vec<String>) -> Result<(), Error> {
        let line_bytes = match self.line_buf.last() {
            Some(b'\r') => &self.line_buf[..self.line_buf.len() - 1],
            _ => &self.line_buf[..],
        };
        if line_bytes.is_empty() {
            if let Some(payload) = self.event_buf.take() {
                if !payload.is_empty() {
                    out.push(payload);
                }
            }
            return Ok(());
        }
        let line = String::from_utf8_lossy(line_bytes);
        let line = &*line;
        if line.starts_with(':') {
            return Ok(());
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        if field == "data" {
            let max_event = self.max_event;
            let buf = self.event_buf.get_or_insert_with(String::new);
            // The joining newline counts against the cap too, so the
            // bound holds for a stream of many short data lines, not
            // just one long one.
            let joiner = usize::from(!buf.is_empty());
            if buf.len() + joiner + value.len() > max_event {
                return Err(Error::Protocol(format!("sse event exceeds {max_event} bytes")));
            }
            if joiner == 1 {
                buf.push('\n');
            }
            buf.push_str(value);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(bytes: &[u8]) -> Vec<String> {
        let mut p = Parser::new();
        let mut out = p.feed(bytes).unwrap();
        out.extend(p.flush().unwrap());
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
        assert!(p.feed(b"data: one\n").unwrap().is_empty());
        assert_eq!(p.feed(b"\n").unwrap(), vec!["one"]);
        assert!(p.feed(b"data: tw").unwrap().is_empty());
        assert!(p.feed(b"o\n").unwrap().is_empty());
        assert_eq!(p.feed(b"\n").unwrap(), vec!["two"]);
    }

    #[test]
    fn byte_at_a_time_feed_recovers_event() {
        let mut p = Parser::new();
        let mut events = Vec::new();
        for b in b"data: hi\n\n" {
            events.extend(p.feed(std::slice::from_ref(b)).unwrap());
        }
        events.extend(p.flush().unwrap());
        assert_eq!(events, vec!["hi"]);
    }

    #[test]
    fn the_line_limit_counts_a_trailing_cr() {
        assert!(Parser::with_limits(4, 100).feed(b"abc\r\n").is_ok());
        assert!(Parser::with_limits(4, 100).feed(b"abcd\r\n").is_err());
    }

    #[test]
    fn the_event_limit_counts_the_joining_newline() {
        let mut p = Parser::with_limits(100, 7);
        assert_eq!(p.feed(b"data: abc\ndata: def\n\n").unwrap(), vec!["abc\ndef"]);
        assert!(p.feed(b"data: abc\ndata: defg\n\n").is_err());
    }

    #[test]
    fn a_non_utf8_line_is_decoded_lossily_not_taken_as_blank() {
        let stream = b"data: {\"a\":\ndata: \xff\ndata: 1}\n\n";
        let want = vec!["{\"a\":\n\u{FFFD}\n1}".to_string()];
        assert_eq!(parse(stream), want);
        for split in 0..=stream.len() {
            let mut p = Parser::new();
            let mut out = p.feed(&stream[..split]).unwrap();
            out.extend(p.feed(&stream[split..]).unwrap());
            out.extend(p.flush().unwrap());
            assert_eq!(out, want, "split at {split}");
        }
    }
}
