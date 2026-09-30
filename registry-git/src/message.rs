//! Commit message rendering and trailer parsing.
//!
//! Kept free of any promotion vocabulary: callers decide what the
//! trailers say, this decides how they are written and read back. That
//! split is what lets the message be tested without a journal.

use crate::Error;

/// A commit message: one subject line, an optional prose body, and a
/// trailer block.
///
/// Trailer keys repeat deliberately -- a batch promotion emits one
/// `Member:` per recipe -- so this is an ordered list, not a map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    pub subject: String,
    pub body: Vec<String>,
    pub trailers: Vec<(String, String)>,
}

impl Message {
    pub fn new(subject: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            ..Default::default()
        }
    }

    pub fn body_line(mut self, line: impl Into<String>) -> Self {
        self.body.push(line.into());
        self
    }

    pub fn trailer(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.trailers.push((key.into(), value.into()));
        self
    }

    /// Add a trailer only when the value is present and non-empty, so
    /// an absent journal column simply omits its line.
    pub fn trailer_opt(self, key: &str, value: Option<&str>) -> Self {
        match value.map(str::trim).filter(|v| !v.is_empty()) {
            Some(v) => self.trailer(key, v),
            None => self,
        }
    }

    /// Render to the bytes handed to `commit-tree`.
    ///
    /// Values are folded to a single line before they are written. A
    /// trailer value is operator-supplied text (a decision note), and a
    /// newline inside one would otherwise let it forge further trailers
    /// -- `parse_trailers` would read them back as if this crate had
    /// written them.
    pub fn render(&self) -> Result<String, Error> {
        let subject = fold(&self.subject);
        if subject.is_empty() {
            return Err(Error::Message("subject is empty".into()));
        }
        let mut out = subject;
        out.push('\n');

        if !self.body.is_empty() {
            out.push('\n');
            for line in &self.body {
                out.push_str(&fold_keep_indent(line));
                out.push('\n');
            }
        }

        if !self.trailers.is_empty() {
            out.push('\n');
            for (key, value) in &self.trailers {
                if !is_trailer_key(key) {
                    return Err(Error::Message(format!(
                        "trailer key {key:?} must be a letter followed by letters, digits or -"
                    )));
                }
                let value = fold(value);
                if value.is_empty() {
                    return Err(Error::Message(format!("trailer {key} has an empty value")));
                }
                out.push_str(key);
                out.push_str(": ");
                out.push_str(&value);
                out.push('\n');
            }
        }
        Ok(out)
    }
}

/// The trailer block of a commit message: the last paragraph, when
/// every one of its lines is a `Key: value` pair.
///
/// Used by the crash-recovery path, which asks whether a commit that
/// exists carries the promotion this journal was in the middle of.
pub fn parse_trailers(message: &str) -> Vec<(String, String)> {
    let trimmed = message.trim_end_matches('\n');
    let last = trimmed.rsplit("\n\n").next().unwrap_or(trimmed);
    if last.trim().is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for line in last.lines() {
        let Some((key, value)) = line.split_once(": ") else {
            return Vec::new();
        };
        if !is_trailer_key(key) {
            return Vec::new();
        }
        out.push((key.to_string(), value.trim().to_string()));
    }
    out
}

fn is_trailer_key(key: &str) -> bool {
    let mut chars = key.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// One line, ASCII only, no control characters, collapsed whitespace.
fn fold(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_ascii() && !c.is_ascii_control() { c } else { ' ' })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// As [`fold`], but a body line keeps its leading indentation: the
/// per-member table in a batch commit is aligned on purpose.
fn fold_keep_indent(s: &str) -> String {
    let folded = fold(s);
    if folded.is_empty() {
        return String::new();
    }
    let indent: String = s.chars().take_while(|c| *c == ' ').collect();
    format!("{indent}{folded}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_body_and_trailers_render_in_order() {
        let m = Message::new("zlib: 1.3.1-2")
            .body_line("Routine upstream bump, 1.3.0 -> 1.3.1.")
            .trailer("Recipe", "zlib")
            .trailer("Origin", "upstream-watcher");
        assert_eq!(
            m.render().unwrap(),
            "zlib: 1.3.1-2\n\
             \n\
             Routine upstream bump, 1.3.0 -> 1.3.1.\n\
             \n\
             Recipe: zlib\n\
             Origin: upstream-watcher\n"
        );
    }

    #[test]
    fn a_repeated_key_is_kept_repeated() {
        let m = Message::new("flush 2 members")
            .trailer("Member", "name=a")
            .trailer("Member", "name=b");
        let rendered = m.render().unwrap();
        assert_eq!(
            parse_trailers(&rendered),
            vec![
                ("Member".into(), "name=a".into()),
                ("Member".into(), "name=b".into()),
            ]
        );
    }

    #[test]
    fn a_note_cannot_forge_a_trailer_or_smuggle_non_ascii() {
        let m = Message::new("zlib: 1.3.1-2").trailer(
            "Decision-Note",
            "looks fine\nApproved-By: Someone Else <e@x>\tand a \u{2014} dash",
        );
        let rendered = m.render().unwrap();
        assert!(rendered.is_ascii(), "{rendered}");
        let trailers = parse_trailers(&rendered);
        assert_eq!(trailers.len(), 1, "{rendered}");
        assert_eq!(trailers[0].0, "Decision-Note");
        assert_eq!(
            trailers[0].1,
            "looks fine Approved-By: Someone Else <e@x> and a dash",
            "the forged line survives as text on the one trailer, not as a trailer",
        );
    }

    #[test]
    fn an_indented_body_line_keeps_its_column() {
        let m = Message::new("s").body_line("  ripgrep  14.1.1-1  attempt 01JB");
        assert!(
            m.render().unwrap().contains("\n  ripgrep 14.1.1-1 attempt 01JB\n"),
            "{}",
            m.render().unwrap()
        );
    }

    #[test]
    fn an_empty_subject_or_trailer_value_is_refused() {
        assert!(Message::new("   ").render().is_err());
        assert!(Message::new("s").trailer("Recipe", "  ").render().is_err());
        assert!(Message::new("s").trailer("Not A Key", "v").render().is_err());
    }

    #[test]
    fn trailer_opt_drops_absent_and_blank_values() {
        let m = Message::new("s")
            .trailer_opt("A", Some("1"))
            .trailer_opt("B", None)
            .trailer_opt("C", Some("   "));
        assert_eq!(m.trailers, vec![("A".to_string(), "1".to_string())]);
    }

    #[test]
    fn a_message_whose_last_paragraph_is_prose_has_no_trailers() {
        assert!(parse_trailers("subject\n\nRecipe: zlib\n\njust prose\n").is_empty());
        assert!(parse_trailers("subject\n").is_empty());
    }

    proptest::proptest! {
        #[test]
        fn rendered_trailers_parse_back_exactly(
            subject in "[ -~]*[!-~][ -~]*",
            body in proptest::collection::vec("[ -~\t\n\u{e9}]{0,30}", 0..4),
            trailers in proptest::collection::vec(
                ("[A-Za-z][A-Za-z0-9-]{0,12}", "[ -~\t\n\r\u{2014}]{0,30}[!-~][ -~\n]{0,10}"),
                1..6,
            ),
        ) {
            let mut m = Message::new(subject);
            for line in &body {
                m = m.body_line(line.clone());
            }
            for (k, v) in &trailers {
                m = m.trailer(k.clone(), v.clone());
            }
            let rendered = m.render().unwrap();
            let want: Vec<(String, String)> =
                trailers.iter().map(|(k, v)| (k.clone(), fold(v))).collect();
            proptest::prop_assert_eq!(parse_trailers(&rendered), want);
        }

        #[test]
        fn parse_trailers_never_panics(s in "\\PC*") {
            let _ = parse_trailers(&s);
        }
    }

    #[test]
    fn a_trailerless_message_round_trips_its_body() {
        let m = Message::new("s").body_line("line one").body_line("line two");
        assert_eq!(m.render().unwrap(), "s\n\nline one\nline two\n");
    }
}
