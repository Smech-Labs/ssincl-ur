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

fn segment_matches(seg: &Segment, text: &str) -> bool {
    match seg {
        Segment::Literal(want) => want == text,
        Segment::Wildcard(g) => glob_segment_match(g.as_bytes(), text.as_bytes()),
        Segment::Locale => !text.is_empty(),
        Segment::DoubleStar => false,
    }
}

// Stars split the pattern into chunks: the first and last are anchored, each
// middle one takes its leftmost fit. No backtracking on recipe-supplied globs.
fn place_chunks<P, T>(
    pat: &[P],
    text: &[T],
    is_star: impl Fn(&P) -> bool,
    fits: impl Fn(&P, &T) -> bool,
) -> Option<Vec<usize>> {
    let fits_at = |chunk: &[P], at: usize| {
        text.get(at..at + chunk.len())
            .is_some_and(|t| chunk.iter().zip(t).all(|(p, t)| fits(p, t)))
    };
    let chunks: Vec<&[P]> = pat.split(is_star).collect();
    let (first, rest) = chunks.split_first()?;
    let Some((last, middle)) = rest.split_last() else {
        return (first.len() == text.len() && fits_at(first, 0)).then(|| vec![0]);
    };
    if !fits_at(first, 0) {
        return None;
    }
    let mut starts = vec![0];
    let mut pos = first.len();
    for chunk in middle {
        let at = (pos..=text.len()).find(|&at| fits_at(chunk, at))?;
        starts.push(at);
        pos = at + chunk.len();
    }
    let at = text.len().checked_sub(last.len()).filter(|&at| at >= pos)?;
    fits_at(last, at).then(|| {
        starts.push(at);
        starts
    })
}

fn match_segments(pat: &[Segment], path: &[&str]) -> Option<Option<String>> {
    let is_star = |s: &Segment| *s == Segment::DoubleStar;
    let starts = place_chunks(pat, path, is_star, |s, t| segment_matches(s, t))?;
    let capture = pat
        .split(is_star)
        .zip(starts)
        .filter_map(|(chunk, at)| {
            let j = chunk.iter().rposition(|s| *s == Segment::Locale)?;
            Some(path[at + j].to_string())
        })
        .last();
    Some(capture)
}

fn glob_segment_match(pat: &[u8], text: &[u8]) -> bool {
    place_chunks(pat, text, |&c| c == b'*', |p, t| p == t).is_some()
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

    fn reference_segments(pat: &[Segment], path: &[&str]) -> Option<Option<String>> {
        match pat.split_first() {
            None => path.is_empty().then_some(None),
            Some((Segment::DoubleStar, rest)) => {
                (0..=path.len()).find_map(|i| reference_segments(rest, &path[i..]))
            }
            Some((seg, rest)) => {
                let (first, rest_path) = path.split_first()?;
                if !segment_matches(seg, first) {
                    return None;
                }
                let inner = reference_segments(rest, rest_path)?;
                Some(match seg {
                    Segment::Locale => inner.or_else(|| Some((*first).to_string())),
                    _ => inner,
                })
            }
        }
    }

    fn reference_segment_glob(pat: &[u8], text: &[u8]) -> bool {
        match pat.first() {
            None => text.is_empty(),
            Some(b'*') => (0..=text.len()).any(|i| reference_segment_glob(&pat[1..], &text[i..])),
            Some(&c) => text.first() == Some(&c) && reference_segment_glob(&pat[1..], &text[1..]),
        }
    }

    proptest::proptest! {
        #[test]
        fn matches_agrees_with_backtracking_reference(
            pat in "(/(\\*\\*|<L>|[ab*]{1,3})){0,6}",
            path in "(/[ab]{1,3}){0,6}",
        ) {
            let p = Pattern::compile(&pat);
            let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
            proptest::prop_assert_eq!(p.matches(&path), reference_segments(&p.segments, &segs));
        }

        #[test]
        fn segment_glob_agrees_with_backtracking_reference(
            pat in "[ab*]{0,8}",
            text in "[ab]{0,10}",
        ) {
            proptest::prop_assert_eq!(
                glob_segment_match(pat.as_bytes(), text.as_bytes()),
                reference_segment_glob(pat.as_bytes(), text.as_bytes())
            );
        }
    }

    #[test]
    fn pathological_double_star_pattern_terminates() {
        let path = format!("/usr{}", "/d".repeat(200));
        assert_eq!(m("/usr/**/**/**/**/x", &path), None);
        assert_eq!(m("/usr/**/**/**/**/x", &format!("{path}/x")), Some(None));
    }

    #[test]
    fn pathological_star_segment_terminates() {
        let text = "a".repeat(10_000);
        assert!(!glob_segment_match(b"a*a*a*a*a*b", text.as_bytes()));
        assert!(glob_segment_match(b"a*a*a*a*a*b", format!("{text}b").as_bytes()));
    }

    #[test]
    fn embedded_double_star_is_segment_local() {
        assert_eq!(m("/a**b", "/axxb"), Some(None));
        assert_eq!(m("/a**b", "/ab"), Some(None));
        assert_eq!(m("/a**b", "/a/b"), None);
    }

    #[test]
    fn last_locale_capture_wins() {
        assert_eq!(m("/<L>/x/<L>", "/de/x/fr"), Some(Some("fr".to_string())));
    }

    #[test]
    fn repeated_slashes_are_skipped() {
        assert_eq!(m("//usr//bin", "/usr/bin"), Some(None));
        assert_eq!(m("/usr/bin", "//usr//bin/"), Some(None));
    }

    #[test]
    fn embedded_locale_token_is_literal() {
        assert_eq!(m("/x<L>y", "/x<L>y"), Some(None));
        assert_eq!(m("/x<L>y", "/xdey"), None);
    }

    #[test]
    fn double_star_matches_zero_segments_mid_pattern() {
        assert_eq!(m("/usr/lib*/**/lib*.a", "/usr/lib64/libfoo.a"), Some(None));
        assert_eq!(m("/usr/lib*/**/lib*.a", "/usr/lib64/gcc/x/libgcc.a"), Some(None));
    }

    #[test]
    fn source_strips_leading_slash() {
        assert_eq!(Pattern::compile("/usr/**").source(), "usr/**");
        assert_eq!(Pattern::compile("usr/**").source(), "usr/**");
    }

    #[test]
    fn empty_pattern_matches_empty_path() {
        assert_eq!(m("", ""), Some(None));
        assert_eq!(m("/", "/"), Some(None));
        assert_eq!(m("", "/usr"), None);
    }
}
