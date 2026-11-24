//! Minimal deb822 reader and writer (Debian control-file syntax).
//!
//! `Field: value`, continuation lines start with a space or tab, a blank line
//! ends a paragraph, and a line starting with `#` is a comment. Field names are
//! case-insensitive, as in Debian.

use crate::{Error, Result};

#[derive(Debug, Clone)]
pub(crate) struct Field {
    pub name: String,
    /// Value on the field line itself, trimmed.
    pub first: String,
    /// Continuation lines, with the single leading space or tab removed.
    pub cont: Vec<String>,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct Paragraph {
    pub fields: Vec<Field>,
    pub line: usize,
}

impl Paragraph {
    pub fn get(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name.eq_ignore_ascii_case(name))
    }
}

pub(crate) fn parse(text: &str, file: &str) -> Result<Vec<Paragraph>> {
    let mut out = Vec::new();
    let mut cur: Option<Paragraph> = None;
    for (i, raw) in text.split('\n').enumerate() {
        let n = i + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.trim().is_empty() {
            if let Some(p) = cur.take() {
                out.push(p);
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            let field = cur
                .as_mut()
                .and_then(|p| p.fields.last_mut())
                .ok_or_else(|| Error::syntax(file, n, "continuation line without a field"))?;
            field.cont.push(line[1..].to_string());
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| Error::syntax(file, n, "expected `Field: value`"))?;
        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(Error::syntax(file, n, &format!("invalid field name `{name}`")));
        }
        let p = cur.get_or_insert_with(|| Paragraph { fields: Vec::new(), line: n });
        if p.get(name).is_some() {
            return Err(Error::syntax(file, n, &format!("duplicate field `{name}`")));
        }
        p.fields.push(Field {
            name: name.to_string(),
            first: value.trim().to_string(),
            cont: Vec::new(),
            line: n,
        });
    }
    if let Some(p) = cur {
        out.push(p);
    }
    Ok(out)
}

/// Items of a one-item-per-line list field: the field-line value (if any)
/// followed by every non-blank continuation line, each trimmed.
pub(crate) fn line_items(f: &Field) -> Vec<String> {
    let mut v = Vec::new();
    if !f.first.is_empty() {
        v.push(f.first.clone());
    }
    for c in &f.cont {
        let s = c.trim();
        if !s.is_empty() {
            v.push(s.to_string());
        }
    }
    v
}

/// Items of a Debian comma-separated relationship field (`Build-Depends`,
/// `Depends`, `Conflicts`); a trailing comma is allowed.
pub(crate) fn comma_items(f: &Field, file: &str) -> Result<Vec<String>> {
    let mut joined = f.first.clone();
    for c in &f.cont {
        joined.push('\n');
        joined.push_str(c);
    }
    let mut v = Vec::new();
    for item in joined.split(',') {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        if s.contains('\n') {
            return Err(Error::syntax(file, f.line, &format!("`{}`: missing comma between entries", f.name)));
        }
        v.push(s.to_string());
    }
    Ok(v)
}

#[derive(Default)]
pub(crate) struct Writer {
    out: String,
}

impl Writer {
    /// Start a new paragraph (a blank line separates paragraphs).
    pub fn paragraph(&mut self) {
        if !self.out.is_empty() {
            self.out.push('\n');
        }
    }

    pub fn field(&mut self, name: &str, value: &str) {
        self.out.push_str(name);
        self.out.push(':');
        if !value.is_empty() {
            self.out.push(' ');
            self.out.push_str(value);
        }
        self.out.push('\n');
    }

    /// One item per continuation line.
    pub fn list(&mut self, name: &str, items: &[String]) {
        self.field(name, "");
        for i in items {
            self.out.push(' ');
            self.out.push_str(i);
            self.out.push('\n');
        }
    }

    /// Debian relationship style: one entry per line, comma-separated.
    pub fn comma_list(&mut self, name: &str, items: &[String]) {
        self.field(name, "");
        for (n, i) in items.iter().enumerate() {
            self.out.push(' ');
            self.out.push_str(i);
            if n + 1 < items.len() {
                self.out.push(',');
            }
            self.out.push('\n');
        }
    }

    /// Raw continuation line (caller supplies the text after the leading space).
    pub fn cont(&mut self, text: &str) {
        self.out.push(' ');
        self.out.push_str(text);
        self.out.push('\n');
    }

    pub fn is_empty(&self) -> bool {
        self.out.is_empty()
    }

    pub fn finish(self) -> String {
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paragraphs_fields_continuations_and_comments() {
        let t = "# comment\nSource: foo\nBuild-Depends:\n glib,\n zlib\n\n\nPackage: foo\n# inner comment\nDepends: bar\n";
        let p = parse(t, "control").unwrap();
        assert_eq!(p.len(), 2);
        let bd = p[0].get("build-depends").unwrap();
        assert_eq!(comma_items(bd, "control").unwrap(), ["glib", "zlib"]);
        assert_eq!(p[1].get("DEPENDS").unwrap().first, "bar");
    }

    #[test]
    fn rejects_duplicates_orphans_and_missing_commas() {
        assert!(parse("A: 1\na: 2\n", "f").is_err());
        assert!(parse(" orphan\n", "f").is_err());
        assert!(parse("no colon here\n", "f").is_err());
        let p = parse("Depends:\n a\n b\n", "f").unwrap();
        assert!(comma_items(p[0].get("Depends").unwrap(), "f").is_err());
    }

    #[test]
    fn writer_output_parses_back() {
        let mut w = Writer::default();
        w.paragraph();
        w.field("Source", "foo");
        w.comma_list("Build-Depends", &["a".into(), "b:native".into()]);
        w.paragraph();
        w.list("Exclude", &["x/*".into(), "y,{z}".into()]);
        let p = parse(&w.finish(), "f").unwrap();
        assert_eq!(comma_items(p[0].get("Build-Depends").unwrap(), "f").unwrap(), ["a", "b:native"]);
        assert_eq!(line_items(p[1].get("Exclude").unwrap()), ["x/*", "y,{z}"]);
    }
}
