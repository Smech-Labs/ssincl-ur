//! Tiny segment-based glob matcher with `<L>` locale capture.
//!
//! Supported pattern alphabet:
//!   `*`   -- matches zero or more characters within a single segment.
//!   `**`  -- when it forms an entire segment, matches zero or more whole segments.
//!   `<L>` -- when it forms an entire segment, matches exactly one (non-empty)
//!            segment and captures it.
//!
//! A `**` mixed with other characters in the same segment is treated as a
//! plain `*` (segment-local). At most one `<L>` is meaningful per pattern; if
//! the spec ever needs more, the capture path returns the *last* `<L>` match.

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Wildcard(String),
    DoubleStar,
    Locale,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    segments: Vec<Segment>,
    /// The normalized source glob, kept so diagnostics can quote what the
    /// recipe wrote instead of the compiled segment list.
    source: String,
}

impl Pattern {
    /// Compile a glob string into a `Pattern`. Leading `/` is normalized away.
    pub fn compile(s: &str) -> Self {
        let s = s.strip_prefix('/').unwrap_or(s);
        let mut segments = Vec::new();
        for raw in s.split('/') {
            if raw.is_empty() {
                continue;
            }
            if raw == "**" {
                segments.push(Segment::DoubleStar);
            } else if raw == "<L>" {
                segments.push(Segment::Locale);
            } else if raw.contains('*') {
                segments.push(Segment::Wildcard(raw.to_string()));
            } else {
                segments.push(Segment::Literal(raw.to_string()));
            }
        }
        Pattern { segments, source: s.to_string() }
    }

    /// The glob as written, minus any leading `/`.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Attempt to match `path`.
    ///
    /// Returns:
    ///   * `None` on no match.
    ///   * `Some(None)` on a match with no `<L>` capture.
    ///   * `Some(Some(s))` on a match with `<L>` capturing `s`.
    pub fn matches(&self, path: &str) -> Option<Option<String>> {
        let path = path.strip_prefix('/').unwrap_or(path);
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        match_segments(&self.segments, &segs)
    }
}

fn match_segments(pat: &[Segment], path: &[&str]) -> Option<Option<String>> {
    match pat.split_first() {
        None => {
            if path.is_empty() {
                Some(None)
            } else {
                None
            }
        }
        Some((Segment::DoubleStar, rest_pat)) => {
            for i in 0..=path.len() {
                if let Some(cap) = match_segments(rest_pat, &path[i..]) {
                    return Some(cap);
                }
            }
            None
        }
        Some((seg, rest_pat)) => match path.split_first() {
            None => None,
            Some((first, rest_path)) => match seg {
                Segment::Literal(want) => {
                    if want == first {
                        match_segments(rest_pat, rest_path)
                    } else {
                        None
                    }
                }
                Segment::Wildcard(g) => {
                    if glob_segment_match(g.as_bytes(), first.as_bytes()) {
                        match_segments(rest_pat, rest_path)
                    } else {
                        None
                    }
                }
                Segment::Locale => {
                    if first.is_empty() {
                        return None;
                    }
                    match_segments(rest_pat, rest_path).map(|inner| inner.or_else(|| Some((*first).to_string())))
                }
                Segment::DoubleStar => unreachable!("handled above"),
            },
        },
    }
}

fn glob_segment_match(pat: &[u8], text: &[u8]) -> bool {
    match pat.first() {
        None => text.is_empty(),
        Some(&b'*') => {
            let rest = &pat[1..];
            for i in 0..=text.len() {
                if glob_segment_match(rest, &text[i..]) {
                    return true;
                }
            }
            false
        }
        Some(&c) => match text.first() {
            Some(&tc) if tc == c => glob_segment_match(&pat[1..], &text[1..]),
            _ => false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pat: &str, path: &str) -> Option<Option<String>> {
        Pattern::compile(pat).matches(path)
    }

    #[test]
    fn literal_match() {
        assert_eq!(m("/usr/bin", "/usr/bin"), Some(None));
        assert_eq!(m("/usr/bin", "/usr/sbin"), None);
        assert_eq!(m("/usr/bin", "/usr/bin/ls"), None);
    }

    #[test]
    fn intra_segment_star() {
        assert_eq!(m("/usr/lib*/foo", "/usr/lib64/foo"), Some(None));
        assert_eq!(m("/usr/lib*/foo", "/usr/lib/foo"), Some(None));
        assert_eq!(m("/usr/lib*/foo", "/usr/sbin/foo"), None);
    }

    #[test]
    fn double_star_tail() {
        assert_eq!(m("/usr/include/**", "/usr/include/foo.h"), Some(None));
        assert_eq!(
            m("/usr/include/**", "/usr/include/sys/types.h"),
            Some(None)
        );
        assert_eq!(m("/usr/include/**", "/usr/include"), Some(None));
        assert_eq!(m("/usr/include/**", "/usr/lib64/foo"), None);
    }

    #[test]
    fn double_star_catchall() {
        assert_eq!(m("**", "/anything/at/all"), Some(None));
        assert_eq!(m("**", ""), Some(None));
        assert_eq!(m("**", "/"), Some(None));
    }

    #[test]
    fn versioned_so_match() {
        let p = "/usr/lib*/lib*.so.*";
        assert_eq!(m(p, "/usr/lib64/libfoo.so.1"), Some(None));
        assert_eq!(m(p, "/usr/lib64/libfoo.so.1.2.3"), Some(None));
        assert_eq!(m(p, "/usr/lib/libssl.so.3"), Some(None));
        assert_eq!(m(p, "/usr/bin/ls"), None);
    }

    #[test]
    fn locale_capture() {
        let cap = m("/usr/share/locale/<L>/**", "/usr/share/locale/en_US/LC_MESSAGES/foo.mo");
        assert_eq!(cap, Some(Some("en_US".to_string())));

        let cap = m("/usr/share/locale/<L>/**", "/usr/share/locale/de");
        assert_eq!(cap, Some(Some("de".to_string())));

        assert_eq!(m("/usr/share/locale/<L>/**", "/usr/share/locale"), None);
    }

    #[test]
    fn pkgconfig_devel() {
        let p = "/usr/lib*/pkgconfig/**";
        assert_eq!(m(p, "/usr/lib64/pkgconfig/foo.pc"), Some(None));
        assert_eq!(m(p, "/usr/lib64/pkgconfig"), Some(None));
        assert_eq!(m(p, "/usr/lib64/python3/foo.pc"), None);
    }

    #[test]
    fn man_doc_paths() {
        assert_eq!(m("/usr/share/man/**", "/usr/share/man/man1/ls.1"), Some(None));
        assert_eq!(m("/usr/share/doc/**", "/usr/share/doc/foo/README"), Some(None));
        assert_eq!(m("/usr/share/man/**", "/usr/share/info/foo"), None);
    }

    #[test]
    fn glob_segment_zero_or_more() {
        assert!(glob_segment_match(b"*", b""));
        assert!(glob_segment_match(b"a*b", b"ab"));
        assert!(glob_segment_match(b"a*b", b"axxb"));
        assert!(!glob_segment_match(b"a*b", b"axxc"));
    }

    #[test]
    fn empty_pattern_matches_empty_path() {
        assert_eq!(m("", ""), Some(None));
        assert_eq!(m("/", "/"), Some(None));
        assert_eq!(m("", "/usr"), None);
    }
}
