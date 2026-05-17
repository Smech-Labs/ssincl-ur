//! Minimal Server-Sent Events parser.
//!
//! Reads the WHATWG eventsource format just well enough to pull out
//! `data:` fields. Other fields (`event:`, `id:`, `retry:`, comments
//! starting with `:`) are recognised and dropped. Multiple `data:`
//! lines within a single event are joined with `\n`, matching the
//! eventsource concatenation rule.
//!
//! Input is the decoded HTTP body bytes (chunked-decoding already
//! applied by `http::read_chunked`). Output is one entry per SSE
//! event in arrival order.

/// Parse a complete SSE response body into a list of event payloads.
///
/// Each entry is the concatenated `data:` content of a single event,
/// with the inter-line separator normalised to `\n`. Events without
/// any `data:` field are skipped.
pub fn parse(bytes: &[u8]) -> Vec<String> {
    let text = std::str::from_utf8(bytes).unwrap_or("");
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for raw in text.split_inclusive('\n') {
        let line = raw.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            if let Some(payload) = current.take() {
                if !payload.is_empty() {
                    out.push(payload);
                }
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        if field == "data" {
            let buf = current.get_or_insert_with(String::new);
            if !buf.is_empty() {
                buf.push('\n');
            }
            buf.push_str(value);
        }
    }
    if let Some(payload) = current {
        if !payload.is_empty() {
            out.push(payload);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // Keepalive heartbeats look like `:\n\n`.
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
        // The space after `data:` is optional per the spec.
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
        // Connections that close mid-frame still flush whatever
        // data: lines we have.
        let bytes = b"data: trailing";
        assert_eq!(parse(bytes), vec!["trailing"]);
    }
}
