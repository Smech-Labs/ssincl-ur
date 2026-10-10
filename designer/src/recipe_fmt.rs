//! Comment-preserving canonical formatter for `recipe.toml`.
//!
//! Implements the F1-F7 lexical rules in docs/design/recipes.md on top
//! of the R1-R4 section-order rules:
//!   F1  per-section key order (recipe/source/patch prefixes)
//!   F2  one space around `=`
//!   F3  flush keys, 4-space-indented nesting
//!   F4  string arrays one-per-line (empty stays inline)
//!   F5  exactly one blank line between sections
//!   F6  comments preserved
//!   F7  keys at their loader default are dropped
//!
//! [`format_recipe`] rewrites a recipe into canonical form;
//! [`lint_recipe`] reports whether it already is and, if not, a unified
//! diff against the canonical form. The linter is "format and compare,"
//! so lint and fmt cannot drift.

use std::cmp::Ordering;

use toml_edit::{Array, Decor, DocumentMut, Item, Key, Table, Value};

use crate::error::Error;

/// Section order (R1). Unknown tables sort alphabetically after these.
const SECTION_ORDER: &[&str] = &[
    "recipe",
    "source",
    "patch",
    "build_deps",
    "rust",
    "deps",
    "probes",
    "probe_args",
    "build",
    "check",
    "classify",
    "permissions",
    "package",
    "env",
];

/// Per-section key-order prefixes (F1). Remaining keys keep their
/// authored relative order after the prefix.
const RECIPE_KEYS: &[&str] = &[
    "name",
    "version",
    "release",
    "description",
    "homepage",
    "license_hint",
    "summary",
];
const SOURCE_KEYS: &[&str] = &["name", "url", "sha256"];
const PATCH_KEYS: &[&str] = &["file", "strip", "stage"];
const PERMISSION_KEYS: &[&str] = &["path", "mode"];

const INDENT: &str = "    ";

/// Set (or overwrite) the human-facing metadata keys in a recipe's
/// `[recipe]` section: `description` (one line of end-user text:
/// what does this package do -- never provenance or build notes, see
/// docs/design/recipes.md L10/L11), `homepage` (absolute http(s)
/// URL), and `summary` (multi-line prose, emitted as a triple-quoted
/// TOML string). Any may be `None` to leave the existing value
/// untouched. Returns the recipe in canonical F1-F7 form, so the new
/// keys land in their pinned positions (description before homepage,
/// summary last in the prefix). Validation mirrors the pkg-meta
/// `[meta]` rules in docs/design/format.md so a candidate never
/// carries a value the wire format would reject.
pub fn set_recipe_meta(
    input: &str,
    description: Option<&str>,
    homepage: Option<&str>,
    summary: Option<&str>,
) -> Result<String, Error> {
    if let Some(d) = description {
        if d.trim().is_empty() {
            return Err(Error::ConfigInvalid {
                field: "description",
                reason: "must not be empty (one line of end-user text)".to_string(),
            });
        }
        if let Some(c) = d.chars().find(|c| !c.is_ascii() || c.is_ascii_control()) {
            return Err(Error::ConfigInvalid {
                field: "description",
                reason: format!("must be one line of printable ASCII; got {c:?}"),
            });
        }
    }
    if let Some(h) = homepage {
        let ok = (h.strip_prefix("https://").or_else(|| h.strip_prefix("http://")))
            .is_some_and(|rest| !rest.is_empty())
            && h.chars().all(|c| c.is_ascii_graphic());
        if !ok {
            return Err(Error::ConfigInvalid {
                field: "homepage",
                reason: format!(
                    "{h:?} must be an absolute http(s) URL in printable ASCII with no whitespace"
                ),
            });
        }
    }
    if let Some(s) = summary {
        if s.contains("\"\"\"") {
            return Err(Error::ConfigInvalid {
                field: "summary",
                reason: "must not contain a triple-quote sequence".to_string(),
            });
        }
        if let Some(c) = s
            .chars()
            .find(|c| !c.is_ascii() || (c.is_ascii_control() && *c != '\n'))
        {
            return Err(Error::ConfigInvalid {
                field: "summary",
                reason: format!("must be ASCII prose (newline only); got {c:?}"),
            });
        }
    }

    let mut doc = input.parse::<DocumentMut>().map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("parse: {e}"),
    })?;
    let recipe = doc
        .get_mut("recipe")
        .and_then(Item::as_table_mut)
        .ok_or(Error::ConfigInvalid {
            field: "recipe.toml",
            reason: "[recipe] section missing".to_string(),
        })?;
    if let Some(d) = description {
        recipe["description"] = toml_edit::value(d);
    }
    if let Some(h) = homepage {
        recipe["homepage"] = toml_edit::value(h);
    }
    if let Some(s) = summary {
        // Author the triple-quoted repr directly so the candidate
        // reads like a hand-written recipe; toml_edit preserves the
        // parsed repr through the format pass.
        let raw = format!(
            "\"\"\"\n{}\n\"\"\"",
            s.trim_end_matches('\n').replace('\\', "\\\\")
        );
        let val = raw.parse::<Value>().map_err(|e| Error::ConfigInvalid {
            field: "summary",
            reason: format!("not representable as a TOML string: {e}"),
        })?;
        recipe["summary"] = Item::Value(val);
    }
    format_recipe(&doc.to_string())
}

/// Rewrite `input` (a `recipe.toml`) into canonical F1-F7 form.
pub fn format_recipe(input: &str) -> Result<String, Error> {
    let mut doc = input.parse::<DocumentMut>().map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("parse: {e}"),
    })?;

    let root = doc.as_table_mut();
    drop_defaults(root);
    root.sort_values_by(|k1, _, k2, _| cmp_sections(k1, k2));

    // toml_edit renders top-level tables by their stored document
    // position, not by map order, so the sort above must be made
    // load-bearing by reassigning positions in the new order.
    let mut pos = 0usize;
    let mut first = true;
    for (key, item) in root.iter_mut() {
        let section = key.get().to_string();
        match item {
            Item::Table(t) => {
                t.set_position(pos);
                pos += 1;
                normalize_header(t.decor_mut(), first);
                first = false;
                normalize_table(t, &section);
                place_nested(t, &mut pos);
            }
            Item::ArrayOfTables(aot) => {
                for t in aot.iter_mut() {
                    t.set_position(pos);
                    pos += 1;
                    normalize_header(t.decor_mut(), first);
                    first = false;
                    normalize_table(t, &section);
                    place_nested(t, &mut pos);
                }
            }
            _ => {}
        }
    }

    let rendered = doc.to_string();
    Ok(format!("{}\n", rendered.trim_matches('\n')))
}

/// F7: keys whose value is the loader's default, as (section, key, default).
/// A plain-table section listed here also goes once it is left empty.
const DEFAULTS: &[(&str, &str, LoaderDefault)] = &[
    ("source", "unpack_to", LoaderDefault::Str(".")),
    ("patch", "strip", LoaderDefault::Int(1)),
    ("patch", "stage", LoaderDefault::Str("build")),
    ("build_deps", "needed", LoaderDefault::EmptyArray),
    ("build_deps", "host_only", LoaderDefault::EmptyArray),
    ("rust", "features", LoaderDefault::EmptyArray),
    ("deps", "extra_requires", LoaderDefault::EmptyArray),
    ("deps", "extra_conflicts", LoaderDefault::EmptyArray),
    ("check", "enabled", LoaderDefault::Bool(true)),
];

enum LoaderDefault {
    EmptyArray,
    Str(&'static str),
    Int(i64),
    Bool(bool),
}

impl LoaderDefault {
    fn matches(&self, v: &Value) -> bool {
        match (self, v) {
            (LoaderDefault::EmptyArray, Value::Array(a)) => a.is_empty(),
            (LoaderDefault::Str(d), Value::String(s)) => s.value() == d,
            (LoaderDefault::Int(d), Value::Integer(i)) => i.value() == d,
            (LoaderDefault::Bool(d), Value::Boolean(b)) => b.value() == d,
            _ => false,
        }
    }
}

/// F7: drop what the loader would default back in. A comment on the key,
/// or on a table being dropped, keeps it (F6).
fn drop_defaults(root: &mut Table) {
    for (section, key, default) in DEFAULTS {
        match root.get_mut(section) {
            Some(Item::Table(t)) => drop_default(t, key, default),
            Some(Item::ArrayOfTables(aot)) => {
                for t in aot.iter_mut() {
                    drop_default(t, key, default);
                }
            }
            _ => {}
        }
    }
    for (section, _, _) in DEFAULTS {
        let silent_empty = match root.get(section) {
            Some(Item::Table(t)) => {
                t.is_empty() && !has_comment(t.decor().prefix()) && !has_comment(t.decor().suffix())
            }
            _ => false,
        };
        if silent_empty {
            root.remove(section);
        }
    }
}

fn drop_default(t: &mut Table, key: &str, default: &LoaderDefault) {
    let silent_default = match t.get_key_value(key) {
        Some((k, Item::Value(v))) => {
            default.matches(v)
                && !has_comment(k.leaf_decor().prefix())
                && !has_comment(v.decor().suffix())
                && !v.as_array().is_some_and(|a| has_comment(Some(a.trailing())))
        }
        _ => false,
    };
    if silent_default {
        t.remove(key);
    }
}

fn has_comment(raw: Option<&toml_edit::RawString>) -> bool {
    raw.and_then(|r| r.as_str()).is_some_and(|s| s.contains('#'))
}

/// Give a section's sub-tables (`[deps.subpackage_requires]`,
/// `[[classify.prepend]]`) the positions right after their parent, in
/// authored order. Without this they keep their parsed positions, and
/// every section sorted after them lands inside their run.
fn place_nested(t: &mut Table, pos: &mut usize) {
    for (_, item) in t.iter_mut() {
        match item {
            Item::Table(sub) => {
                sub.set_position(*pos);
                *pos += 1;
                place_nested(sub, pos);
            }
            Item::ArrayOfTables(aot) => {
                for sub in aot.iter_mut() {
                    sub.set_position(*pos);
                    *pos += 1;
                    place_nested(sub, pos);
                }
            }
            _ => {}
        }
    }
}

/// Result of a lint pass.
#[derive(Debug, Clone)]
pub struct LintReport {
    /// True when the input already equals its canonical form.
    pub clean: bool,
    /// Unified diff (input -> canonical) when not clean; empty when clean.
    pub diff: String,
}

/// Check whether `input` is already canonical. When it is not, the
/// report carries a unified diff from the input to the canonical form.
pub fn lint_recipe(input: &str) -> Result<LintReport, Error> {
    let canonical = format_recipe(input)?;
    if canonical == input {
        return Ok(LintReport {
            clean: true,
            diff: String::new(),
        });
    }
    Ok(LintReport {
        clean: false,
        diff: unified_diff(input, &canonical),
    })
}

fn unified_diff(before: &str, after: &str) -> String {
    use std::fmt::Write as _;
    let diff = similar::TextDiff::from_lines(before, after);
    let mut out = String::new();
    for change in diff.iter_all_changes() {
        let sign = match change.tag() {
            similar::ChangeTag::Delete => '-',
            similar::ChangeTag::Insert => '+',
            similar::ChangeTag::Equal => ' ',
        };
        let _ = write!(out, "{sign}{}", change);
    }
    out
}

fn cmp_sections(k1: &Key, k2: &Key) -> Ordering {
    let (n1, n2) = (k1.get(), k2.get());
    let (r1, r2) = (rank(n1, SECTION_ORDER), rank(n2, SECTION_ORDER));
    r1.cmp(&r2).then_with(|| {
        if r1 == SECTION_ORDER.len() {
            n1.cmp(n2)
        } else {
            Ordering::Equal
        }
    })
}

fn rank(key: &str, order: &[&str]) -> usize {
    order.iter().position(|k| *k == key).unwrap_or(order.len())
}

fn normalize_table(t: &mut Table, section: &str) {
    match section {
        "recipe" => t.sort_values_by(|k1, _, k2, _| cmp_keys(RECIPE_KEYS, k1, k2)),
        "source" => t.sort_values_by(|k1, _, k2, _| cmp_keys(SOURCE_KEYS, k1, k2)),
        "patch" => t.sort_values_by(|k1, _, k2, _| cmp_keys(PATCH_KEYS, k1, k2)),
        "permissions" => t.sort_values_by(|k1, _, k2, _| cmp_keys(PERMISSION_KEYS, k1, k2)),
        _ => {}
    }

    for (mut key, item) in t.iter_mut() {
        // Keys heading nested tables / arrays-of-tables render inside a
        // [...] / [[...]] header; the key-value suffix decor (" ") would
        // leak a stray space before the closing bracket.
        let Item::Value(v) = item else { continue };

        let existing = decor_prefix(key.leaf_decor_mut());
        let comments = extract_comments(&existing, "");
        key.leaf_decor_mut().set_prefix(comments);
        key.leaf_decor_mut().set_suffix(" ");

        if let Some(arr) = v.as_array_mut() {
            reformat_string_array(arr);
        }
        let trailing = trailing_comment(&decor_suffix(v.decor_mut()));
        let d = v.decor_mut();
        d.set_prefix(" ");
        d.set_suffix(trailing);
    }
}

fn cmp_keys(order: &[&str], k1: &Key, k2: &Key) -> Ordering {
    rank(k1.get(), order).cmp(&rank(k2.get(), order))
}

/// Canonicalize the prefix decor of a section header: one blank line
/// before it (none for the first section), preceded comments kept flush.
fn normalize_header(decor: &mut Decor, first: bool) {
    let existing = decor_prefix(decor);
    let lead = if first { "" } else { "\n" };
    let comments = extract_comments(&existing, "");
    decor.set_prefix(format!("{lead}{comments}"));
}

fn decor_prefix(decor: &mut Decor) -> String {
    decor
        .prefix()
        .and_then(|r| r.as_str())
        .unwrap_or("")
        .to_string()
}

fn decor_suffix(decor: &mut Decor) -> String {
    decor
        .suffix()
        .and_then(|r| r.as_str())
        .unwrap_or("")
        .to_string()
}

/// Pull comment lines out of a decor prefix, re-emitting each at the
/// given indent with a trailing newline. Blank lines are dropped.
fn extract_comments(raw: &str, indent: &str) -> String {
    let mut out = String::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            out.push_str(indent);
            out.push_str(trimmed);
            out.push('\n');
        }
    }
    out
}

/// Extract a same-line trailing comment from a value's suffix decor,
/// re-emitted as " # ...". Returns "" when there is none.
fn trailing_comment(raw: &str) -> String {
    match raw.find('#') {
        Some(pos) => format!(" {}", raw[pos..].trim_end()),
        None => String::new(),
    }
}

/// Split a decor blob into the comment that closes the line it opens
/// on (if any) and the comments that follow on lines of their own.
fn split_decor_comments(raw: &str) -> (Option<String>, Vec<String>) {
    let mut lines = raw.split('\n');
    let first = lines.next().unwrap_or("").trim();
    let same_line = first.starts_with('#').then(|| first.to_string());
    let own = lines
        .map(str::trim)
        .filter(|l| l.starts_with('#'))
        .map(str::to_string)
        .collect();
    (same_line, own)
}

fn comment_lines(comments: &[String]) -> String {
    comments.iter().map(|c| format!("\n{INDENT}{c}")).collect()
}

/// Rewrite a string array per F4: one entry per line, 4-space indented,
/// trailing comma; empty stays inline `[]`. Non-string arrays are left
/// untouched.
///
/// Comments inside the brackets are preserved (F6). TOML parks them
/// between items, not on them: an entry's own-line comments land in its
/// prefix decor, while the comment *trailing* entry i parses as the
/// first line of entry i+1's prefix -- or, for the last entry, of the
/// array's trailing decor. Re-deriving that split is what lets the
/// rewrite put each comment back where its author wrote it.
fn reformat_string_array(arr: &mut Array) {
    let strings: Vec<String> = arr
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    if strings.len() != arr.len() {
        return;
    }

    let mut own: Vec<Vec<String>> = Vec::with_capacity(strings.len());
    let mut trailing_of: Vec<Option<String>> = vec![None; strings.len()];
    for (i, v) in arr.iter().enumerate() {
        let raw = v.decor().prefix().and_then(|r| r.as_str()).unwrap_or("");
        let (same_line, mut lines) = split_decor_comments(raw);
        match (i, same_line) {
            // Nothing precedes the first entry, so a comment on the
            // `key = [` line is re-emitted above it rather than lost.
            (0, Some(c)) => lines.insert(0, c),
            (_, Some(c)) => trailing_of[i - 1] = Some(c),
            (_, None) => {}
        }
        own.push(lines);
    }
    let (last_trailing, mut dangling) = split_decor_comments(arr.trailing().as_str().unwrap_or(""));
    match trailing_of.last_mut() {
        Some(slot) => *slot = last_trailing,
        None => {
            if let Some(c) = last_trailing {
                dangling.insert(0, c);
            }
        }
    }

    arr.clear();
    if strings.is_empty() {
        arr.set_trailing_comma(false);
        if dangling.is_empty() {
            arr.set_trailing("");
        } else {
            arr.set_trailing(format!("{}\n", comment_lines(&dangling)));
        }
        return;
    }

    for (i, s) in strings.into_iter().enumerate() {
        let mut prefix = String::new();
        if let Some(c) = i.checked_sub(1).and_then(|p| trailing_of[p].as_ref()) {
            prefix.push(' ');
            prefix.push_str(c);
        }
        prefix.push_str(&comment_lines(&own[i]));
        prefix.push('\n');
        prefix.push_str(INDENT);

        let mut val = Value::from(s);
        val.decor_mut().set_prefix(prefix);
        val.decor_mut().set_suffix("");
        arr.push_formatted(val);
    }

    let mut trailing = String::new();
    if let Some(c) = trailing_of.last().and_then(Option::as_ref) {
        trailing.push(' ');
        trailing.push_str(c);
    }
    trailing.push_str(&comment_lines(&dangling));
    trailing.push('\n');
    arr.set_trailing_comma(true);
    arr.set_trailing(trailing);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fmt(s: &str) -> String {
        format_recipe(s).unwrap()
    }

    /// Header lines (`[recipe]`, `[[source]]`, ...) in document order.
    fn headers(s: &str) -> Vec<String> {
        s.lines()
            .filter(|l| l.starts_with('['))
            .map(str::to_string)
            .collect()
    }

    /// Key lines (`key = ...`) under the first occurrence of a section,
    /// in order. Stops at the next header.
    fn keys_after(s: &str, header: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut in_sec = false;
        for line in s.lines() {
            if line == header {
                in_sec = true;
                continue;
            }
            if in_sec {
                if line.starts_with('[') {
                    break;
                }
                if let Some((k, _)) = line.split_once('=') {
                    if !k.trim_start().starts_with('#') && !k.trim().is_empty() {
                        out.push(k.trim().to_string());
                    }
                }
            }
        }
        out
    }

    const REAL: &str = r#"[recipe]
name        = "m4"
version     = "1.4.19"
release     = 5
description = "GNU m4 macro processor"
license_hint = "GPL-3.0-or-later"

# Patch series for m4.
[[patch]]
file  = "0001-config.patch"
stage = "build"
strip = 1

[[source]]
name      = "bin"
url       = "https://ftp.gnu.org/gnu/m4/m4-1.4.19.tar.gz"
sha256    = "abc"
unpack_to = "."

[build_deps]
# only filesystem needs declaring
needed = ["filesystem", "gcc"]
host_only = []
"#;

    #[test]
    fn idempotent() {
        for src in [REAL, "[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n"] {
            let once = fmt(src);
            assert_eq!(fmt(&once), once, "not idempotent for:\n{src}");
        }
    }

    const PREPEND_RUN: &str = "[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n\n\
        [[classify.prepend]]\npattern = \"/usr/lib/a/**\"\ntarget = \"lib\"\n\n\
        [[classify.prepend]]\npattern = \"/usr/lib/b/**\"\ntarget = \"lib\"\n\n\
        [package]\nexclude = [\"/usr/bin/x\"]\n\n\
        [env]\nA = \"1\"\n";

    #[test]
    fn package_and_env_follow_a_classify_prepend_run() {
        let out = fmt(PREPEND_RUN);
        assert_eq!(
            headers(&out),
            vec![
                "[recipe]",
                "[[classify.prepend]]",
                "[[classify.prepend]]",
                "[package]",
                "[env]",
            ],
            "{out}"
        );
        assert_eq!(fmt(&out), out, "not idempotent");
    }

    #[test]
    fn a_section_authored_before_the_run_moves_after_it() {
        let src = PREPEND_RUN.replace("\n\n[package]\nexclude = [\"/usr/bin/x\"]", "");
        let src = src.replace(
            "[[classify.prepend]]\npattern = \"/usr/lib/a/**\"",
            "[package]\nexclude = [\"/usr/bin/x\"]\n\n[[classify.prepend]]\npattern = \"/usr/lib/a/**\"",
        );
        let out = fmt(&src);
        assert_eq!(
            headers(&out),
            vec!["[recipe]", "[[classify.prepend]]", "[[classify.prepend]]", "[package]", "[env]"],
            "{out}"
        );
        assert_eq!(fmt(&out), out, "not idempotent");
    }

    #[test]
    fn every_documented_section_has_its_place() {
        let src = "[env]\nA = \"1\"\n\n[package]\nexclude = []\n\n[check]\nskip = true\n\n\
            [deps.subpackage_requires]\nlib = [\"data\"]\n\n[rust]\ncrate_type = \"bin\"\n\n\
            [deps]\nextra_requires = []\n\n[build]\nserial = true\n\n\
            [recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n";
        let out = fmt(src);
        assert_eq!(
            headers(&out),
            vec![
                "[recipe]",
                "[rust]",
                "[deps]",
                "[deps.subpackage_requires]",
                "[build]",
                "[check]",
                "[package]",
                "[env]",
            ],
            "{out}"
        );
        assert_eq!(fmt(&out), out, "not idempotent");
    }

    const HEAD: &str = "[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n\n";

    #[test]
    fn empty_build_deps_table_is_dropped() {
        let src = format!("{HEAD}[build_deps]\nneeded = []\nhost_only = []\n\n[build]\nserial = true\n");
        let out = fmt(&src);
        assert_eq!(headers(&out), vec!["[recipe]", "[build]"], "{out}");
        assert!(out.contains("license_hint = \"L\"\n\n[build]\n"), "{out}");
        assert_eq!(fmt(&out), out, "not idempotent");
    }

    #[test]
    fn one_empty_build_deps_array_is_dropped() {
        let out = fmt(&format!("{HEAD}[build_deps]\nneeded = [\"gcc\"]\nhost_only = []\n"));
        assert_eq!(keys_after(&out, "[build_deps]"), vec!["needed"], "{out}");
        let out = fmt(&format!("{HEAD}[build_deps]\nneeded = []\nhost_only = [\"bison\"]\n"));
        assert_eq!(keys_after(&out, "[build_deps]"), vec!["host_only"], "{out}");
    }

    #[test]
    fn a_commented_empty_build_deps_entry_stays() {
        for src in [
            format!("{HEAD}[build_deps]\n# floor carries everything\nneeded = []\n"),
            format!("{HEAD}[build_deps]\nneeded = [] # floor carries everything\n"),
            format!("{HEAD}[build_deps]\nneeded = [\n    # floor carries everything\n]\n"),
        ] {
            let out = fmt(&src);
            assert_eq!(keys_after(&out, "[build_deps]"), vec!["needed"], "{out}");
            assert!(out.contains("# floor carries everything"), "{out}");
        }
        let out = fmt(&format!("{HEAD}# no deps on purpose\n[build_deps]\nneeded = []\n"));
        assert!(out.contains("# no deps on purpose\n[build_deps]\n"), "{out}");
        assert!(keys_after(&out, "[build_deps]").is_empty(), "{out}");
        assert_eq!(fmt(&out), out, "not idempotent");
    }

    #[test]
    fn loader_defaults_are_dropped() {
        let src = format!(
            "{HEAD}[[source]]\nname = \"main\"\nurl = \"u\"\nsha256 = \"a\"\nunpack_to = \".\"\n\n\
             [[source]]\nname = \"units\"\nurl = \"v\"\nsha256 = \"b\"\nunpack_to = \"systemd\"\n\n\
             [[patch]]\nfile = \"0001-a.patch\"\nstrip = 1\nstage = \"build\"\n\n\
             [[patch]]\nfile = \"0002-b.patch\"\nstrip = 2\nstage = \"pre-probe\"\n\n\
             [rust]\ndefault_features = false\nfeatures = []\n\n\
             [deps]\nextra_requires = []\nextra_conflicts = [\"x\"]\n\n\
             [check]\nenabled = true\n"
        );
        let out = fmt(&src);
        assert_eq!(
            out,
            format!(
                "{HEAD}[[source]]\nname = \"main\"\nurl = \"u\"\nsha256 = \"a\"\n\n\
                 [[source]]\nname = \"units\"\nurl = \"v\"\nsha256 = \"b\"\nunpack_to = \"systemd\"\n\n\
                 [[patch]]\nfile = \"0001-a.patch\"\n\n\
                 [[patch]]\nfile = \"0002-b.patch\"\nstrip = 2\nstage = \"pre-probe\"\n\n\
                 [rust]\ndefault_features = false\n\n\
                 [deps]\nextra_conflicts = [\n    \"x\",\n]\n"
            )
        );
    }

    #[test]
    fn non_default_values_stay() {
        let src = format!("{HEAD}[probe_args]\nmeson = []\n\n[check]\nenabled = false\n");
        assert_eq!(fmt(&src), src);
    }

    #[test]
    fn strips_alignment_no_padding() {
        let out = fmt(REAL);
        assert!(out.contains("name = \"m4\""), "{out}");
        assert!(!out.contains("name        = "), "{out}");
        assert!(!out.contains("name      = "), "{out}");
    }

    #[test]
    fn recipe_key_order_is_pinned() {
        let src = "[recipe]\nlicense_hint = \"X\"\narch = \"x86_64\"\ndescription = \"d\"\nrelease = 1\nversion = \"1\"\nname = \"n\"\n";
        let out = fmt(src);
        assert_eq!(
            keys_after(&out, "[recipe]"),
            vec!["name", "version", "release", "description", "license_hint", "arch"],
        );
    }

    #[test]
    fn recipe_key_order_pins_homepage_and_summary() {
        // F1 full prefix: summary pins last in the prefix (the only
        // multi-line value), arch trails as an unpinned remainder.
        let src = "[recipe]\nsummary = \"\"\"\nlong prose\n\"\"\"\narch = \"x86_64\"\nlicense_hint = \"X\"\nhomepage = \"https://x/\"\ndescription = \"d\"\nrelease = 1\nversion = \"1\"\nname = \"n\"\n";
        let out = fmt(src);
        assert_eq!(
            keys_after(&out, "[recipe]"),
            vec![
                "name",
                "version",
                "release",
                "description",
                "homepage",
                "license_hint",
                "summary",
                "arch"
            ],
        );
    }

    #[test]
    fn set_recipe_meta_inserts_keys_in_pinned_positions() {
        let src = "[recipe]\nname = \"m4\"\nversion = \"1.4.19\"\nrelease = 2\ndescription = \"d\"\nlicense_hint = \"GPL-3.0-or-later\"\n\n[[source]]\nname = \"main\"\nurl = \"u\"\nsha256 = \"a\"\n";
        let out = set_recipe_meta(
            src,
            None,
            Some("https://www.gnu.org/software/m4/"),
            Some("GNU M4 is an implementation of the traditional\nUnix macro processor.\n"),
        )
        .unwrap();
        assert_eq!(
            keys_after(&out, "[recipe]"),
            vec![
                "name",
                "version",
                "release",
                "description",
                "homepage",
                "license_hint",
                "summary"
            ],
        );
        assert!(
            out.contains("summary = \"\"\"\nGNU M4 is an implementation of the traditional\nUnix macro processor.\n\"\"\""),
            "summary must be triple-quoted: {out}"
        );
        assert_eq!(fmt(&out), out, "result must be canonical already");
    }

    #[test]
    fn set_recipe_meta_overwrites_existing_values() {
        let src = "[recipe]\nname = \"m4\"\nversion = \"1\"\nrelease = 1\nhomepage = \"https://old/\"\nlicense_hint = \"L\"\n";
        let out = set_recipe_meta(src, None, Some("https://new.example.org/"), None).unwrap();
        assert!(out.contains("homepage = \"https://new.example.org/\""), "{out}");
        assert!(!out.contains("https://old/"), "{out}");
    }

    #[test]
    fn set_recipe_meta_overwrites_description() {
        let src = "[recipe]\nname = \"bash\"\nversion = \"5.3\"\nrelease = 1\ndescription = \"canonical GNU release of bash\"\nhomepage = \"https://x/\"\nlicense_hint = \"L\"\n";
        let out = set_recipe_meta(src, Some("GNU Bourne Again shell"), None, None).unwrap();
        assert!(out.contains("description = \"GNU Bourne Again shell\""), "{out}");
        assert!(!out.contains("canonical GNU release"), "{out}");
        assert_eq!(fmt(&out), out, "result must be canonical already");
    }

    #[test]
    fn set_recipe_meta_rejects_bad_description() {
        let src = "[recipe]\nname = \"m4\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n";
        for bad in ["", "  ", "two\nlines", "tab\there", "smart \u{2019} quote"] {
            assert!(
                set_recipe_meta(src, Some(bad), None, None).is_err(),
                "description {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn set_recipe_meta_none_is_identity_modulo_fmt() {
        let src = "[recipe]\nname = \"m4\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n";
        let out = set_recipe_meta(src, None, None, None).unwrap();
        assert_eq!(out, fmt(src));
        assert!(!out.contains("homepage"));
        assert!(!out.contains("summary"));
    }

    #[test]
    fn set_recipe_meta_rejects_bad_homepage() {
        let src = "[recipe]\nname = \"m4\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n";
        for bad in ["ftp://x/", "https://", "http://", "https://a b", "x"] {
            assert!(
                set_recipe_meta(src, None, Some(bad), None).is_err(),
                "homepage {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn set_recipe_meta_rejects_bad_summary() {
        let src = "[recipe]\nname = \"m4\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n";
        for bad in ["smart \u{2019} quote", "tab\there", "tri \"\"\" ple"] {
            assert!(
                set_recipe_meta(src, None, None, Some(bad)).is_err(),
                "summary {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn set_recipe_meta_keeps_backslashes_in_a_summary_literal() {
        let src = "[recipe]\nname = \"m4\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n";
        for summary in ["use \\n to break lines", "ends in a backslash \\", "C:\\dir"] {
            let out = set_recipe_meta(src, None, None, Some(summary)).unwrap();
            let doc: toml::Value = toml::from_str(&out).unwrap();
            assert_eq!(
                doc["recipe"]["summary"].as_str().unwrap().trim_end_matches('\n'),
                summary,
                "{out}"
            );
        }
    }

    #[test]
    fn multi_line_summary_survives_formatting() {
        let src = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\ndescription = \"d\"\nhomepage = \"https://x/\"\nlicense_hint = \"L\"\nsummary = \"\"\"\nGNU M4 is an implementation of the traditional Unix macro\nprocessor.\n\"\"\"\n";
        let out = fmt(src);
        assert!(
            out.contains("summary = \"\"\"\nGNU M4 is an implementation of the traditional Unix macro\nprocessor.\n\"\"\""),
            "triple-quoted summary must survive verbatim: {out}"
        );
        assert_eq!(fmt(&out), out, "not idempotent:\n{out}");
    }

    #[test]
    fn source_key_order_is_pinned() {
        let src = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n\n[[source]]\nunpack_to = \"src\"\nsha256 = \"a\"\nname = \"main\"\nurl = \"u\"\n";
        let out = fmt(src);
        assert_eq!(
            keys_after(&out, "[[source]]"),
            vec!["name", "url", "sha256", "unpack_to"],
        );
    }

    #[test]
    fn patch_key_order_is_file_strip_stage() {
        let src = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n\n[[patch]]\nstage = \"pre-probe\"\nstrip = 2\nfile = \"0001-a.patch\"\n";
        let out = fmt(src);
        assert_eq!(keys_after(&out, "[[patch]]"), vec!["file", "strip", "stage"]);
    }

    #[test]
    fn sections_reordered_to_canonical() {
        let src = "[env]\nX = \"1\"\n\n[build_deps]\nneeded = [\"a\"]\n\n[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n";
        let out = fmt(src);
        assert_eq!(
            headers(&out),
            vec!["[recipe]", "[build_deps]", "[env]"],
        );
    }

    #[test]
    fn unknown_sections_sort_alphabetically_after_known() {
        let src = "[zzz]\na = 1\n\n[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n\n[aaa]\nb = 2\n";
        let out = fmt(src);
        assert_eq!(headers(&out), vec!["[recipe]", "[aaa]", "[zzz]"]);
    }

    #[test]
    fn deps_arrays_one_per_line_empty_inline() {
        let out = fmt(REAL);
        assert!(out.contains("needed = [\n    \"filesystem\",\n    \"gcc\",\n]"), "{out}");
        assert!(!out.contains("host_only"), "{out}");
    }

    #[test]
    fn deps_table_also_expands() {
        let src = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n\n[deps]\nextra_requires = [\"libfoo\"]\nextra_conflicts = []\n";
        let out = fmt(src);
        assert!(out.contains("extra_requires = [\n    \"libfoo\",\n]"), "{out}");
        assert!(!out.contains("extra_conflicts"), "{out}");
    }

    #[test]
    fn non_deps_string_arrays_also_expand() {
        let src = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n\n[probe_args]\nautotools = [\"--a\", \"--b\"]\nempty = []\n";
        let out = fmt(src);
        assert!(out.contains("autotools = [\n    \"--a\",\n    \"--b\",\n]"), "{out}");
        assert!(out.contains("empty = []"), "{out}");
        assert_eq!(fmt(&out), out, "not idempotent:\n{out}");
    }

    #[test]
    fn single_element_string_array_expands() {
        let src = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n\n[probe_args]\nmake = [\"lib-release\"]\n";
        let out = fmt(src);
        assert!(out.contains("make = [\n    \"lib-release\",\n]"), "{out}");
    }

    #[test]
    fn non_string_arrays_left_inline() {
        let src = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n\n[probes]\nnums = [1, 2, 3]\n";
        let out = fmt(src);
        assert!(out.contains("nums = [1, 2, 3]"), "{out}");
    }

    #[test]
    fn comments_preserved_header_key_and_trailing() {
        let src = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1  # bumped\nlicense_hint = \"L\"\n\n# section note\n[build_deps]\n# key note\nneeded = [\"a\"]\n";
        let out = fmt(src);
        assert!(out.contains("release = 1 # bumped"), "{out}");
        assert!(out.contains("# section note\n[build_deps]"), "{out}");
        assert!(out.contains("# key note\nneeded = ["), "{out}");
    }

    #[test]
    fn array_entry_comments_survive() {
        let src = "[build_deps]\nneeded = [\n    # atk is shadowed\n    \"gtk3\", # pulls it in\n    \"glib\",\n]\n";
        let out = fmt(src);
        assert!(out.contains("    # atk is shadowed\n"), "{out}");
        assert!(out.contains("\"gtk3\", # pulls it in\n"), "{out}");
    }

    #[test]
    fn array_comments_are_idempotent() {
        let src = "[build_deps]\nneeded = [ # why\n    # own line\n    \"a\", # trailing a\n    \"b\",\n    # dangling\n]\n";
        let once = fmt(src);
        assert_eq!(once, fmt(&once), "{once}");
        for want in ["# why", "# own line", "# trailing a", "# dangling"] {
            assert!(once.contains(want), "{want} lost in {once}");
        }
    }

    #[test]
    fn comment_on_open_bracket_moves_above_first_entry() {
        let src = "[build_deps]\nneeded = [ # note\n    \"a\",\n]\n";
        let want = "[build_deps]\nneeded = [\n    # note\n    \"a\",\n]\n";
        assert_eq!(fmt(src), want);
    }

    #[test]
    fn comment_in_empty_array_expands_it() {
        let src = "[build_deps]\nhost_only = [\n    # nothing yet\n]\n";
        assert_eq!(fmt(src), src);
    }

    #[test]
    fn comments_stay_with_their_entry_when_keys_reorder() {
        let src = "[source]\nsha256 = \"ab\"\nurl = \"u\"\nname = \"n\"\n\n[build_deps]\nneeded = [\n    \"z\", # keep z\n    # about y\n    \"y\",\n]\n";
        let out = fmt(src);
        let arr = out.split("needed = [").nth(1).unwrap();
        let want = "\n    \"z\", # keep z\n    # about y\n    \"y\",\n]\n";
        assert_eq!(arr, want);
    }

    #[test]
    fn lint_does_not_flag_array_comments() {
        let src = "[build_deps]\nneeded = [\n    # why\n    \"a\", # inline\n]\n";
        assert!(lint_recipe(src).unwrap().clean, "{src}");
    }

    #[test]
    fn one_blank_line_between_sections() {
        let src = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n\n\n\n[build_deps]\nneeded = [\"a\"]\n";
        let out = fmt(src);
        assert!(out.contains("license_hint = \"L\"\n\n[build_deps]"), "{out}");
        assert!(!out.contains("\n\n\n"), "{out}");
    }

    #[test]
    fn in_tree_source_path_keeps_position_after_prefix() {
        let src = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n\n[[source]]\nunpack_to = \"sub\"\npath = \"source\"\nname = \"main\"\n";
        // Only name/url/sha256 are pinned; path and unpack_to keep their
        // authored relative order (here: unpack_to before path).
        let out = fmt(src);
        assert_eq!(keys_after(&out, "[[source]]"), vec!["name", "unpack_to", "path"]);
    }

    #[test]
    fn dotted_aot_header_has_no_trailing_space() {
        let src = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n\n[[classify.prepend]]\npattern = \"^/usr/share/terminfo/\"\nsubpackage = \"data\"\n";
        let out = fmt(src);
        assert!(out.contains("[[classify.prepend]]"), "{out}");
        assert!(!out.contains("[[classify.prepend ]]"), "{out}");
        assert_eq!(fmt(&out), out, "not idempotent:\n{out}");
    }

    #[test]
    fn trailing_newline_normalized() {
        let src = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"";
        let out = fmt(src);
        assert!(out.ends_with("license_hint = \"L\"\n"));
        assert!(!out.ends_with("\n\n"));
    }

    #[test]
    fn lint_clean_on_canonical_input() {
        let canonical = fmt(REAL);
        let report = lint_recipe(&canonical).unwrap();
        assert!(report.clean, "diff:\n{}", report.diff);
        assert!(report.diff.is_empty());
    }

    #[test]
    fn lint_reports_diff_on_drift() {
        let report = lint_recipe(REAL).unwrap();
        assert!(!report.clean);
        assert!(report.diff.contains("-name        = \"m4\""), "{}", report.diff);
        assert!(report.diff.contains("+name = \"m4\""), "{}", report.diff);
    }

    #[test]
    fn parse_error_is_config_invalid() {
        let err = format_recipe("[recipe\nname = ").unwrap_err();
        match err {
            Error::ConfigInvalid { field, .. } => assert_eq!(field, "recipe.toml"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    fn recipe_like() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        let value = prop_oneof![
            any::<i32>().prop_map(|i| i.to_string()),
            any::<bool>().prop_map(|b| b.to_string()),
            "\\PC{0,12}".prop_map(|s| toml::Value::String(s).to_string()),
            proptest::collection::vec("[a-z0-9/=<> .-]{0,8}", 0..4)
                .prop_map(|v| toml::Value::from(v).to_string()),
        ];
        let header = prop_oneof![
            Just("[recipe]"),
            Just("[[source]]"),
            Just("[[patch]]"),
            Just("[build_deps]"),
            Just("[deps]"),
            Just("[build]"),
            Just("[package]"),
            Just("[probe_args]"),
            Just("[license]"),
        ];
        let key = prop_oneof![
            Just("name".to_string()),
            Just("version".to_string()),
            Just("release".to_string()),
            Just("summary".to_string()),
            Just("needed".to_string()),
            Just("url".to_string()),
            Just("sha256".to_string()),
            Just("file".to_string()),
            "[a-z_]{1,8}",
        ];
        proptest::collection::vec(
            (header, proptest::collection::btree_map(key, value, 0..5)),
            0..6,
        )
        .prop_map(|sections| {
            let mut out = String::new();
            for (h, kv) in sections {
                out.push_str(h);
                out.push('\n');
                for (k, v) in kv {
                    out.push_str(&format!("{k} = {v}\n"));
                }
                out.push('\n');
            }
            out
        })
    }

    /// The value as the loader reads it: F7 drops only what defaults back in.
    fn loader_view(mut v: toml::Value) -> toml::Value {
        let is_default = |d: &LoaderDefault, v: &toml::Value| match (d, v) {
            (LoaderDefault::EmptyArray, toml::Value::Array(a)) => a.is_empty(),
            (LoaderDefault::Str(d), toml::Value::String(s)) => s == d,
            (LoaderDefault::Int(d), toml::Value::Integer(i)) => i == d,
            (LoaderDefault::Bool(d), toml::Value::Boolean(b)) => b == d,
            _ => false,
        };
        let root = v.as_table_mut().unwrap();
        for (section, key, default) in DEFAULTS {
            let tables: Vec<&mut toml::Table> = match root.get_mut(*section) {
                Some(toml::Value::Table(t)) => vec![t],
                Some(toml::Value::Array(a)) => a.iter_mut().filter_map(toml::Value::as_table_mut).collect(),
                _ => continue,
            };
            for t in tables {
                if t.get(*key).is_some_and(|v| is_default(default, v)) {
                    t.remove(*key);
                }
            }
        }
        for (section, _, _) in DEFAULTS {
            if root.get(*section).and_then(toml::Value::as_table).is_some_and(toml::Table::is_empty) {
                root.remove(*section);
            }
        }
        v
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(256))]

        #[test]
        fn format_never_panics_on_arbitrary_text(text in ".{0,400}") {
            let _ = format_recipe(&text);
            let _ = lint_recipe(&text);
        }

        #[test]
        fn format_is_idempotent_and_keeps_the_values(text in recipe_like()) {
            if let Ok(once) = format_recipe(&text) {
                proptest::prop_assert_eq!(format_recipe(&once).unwrap(), once.clone());
                let before = loader_view(toml::from_str(&text).unwrap());
                let after = loader_view(toml::from_str(&once).unwrap());
                proptest::prop_assert_eq!(before, after);
                let _ = lint_recipe(&text);
            }
        }
    }
}
