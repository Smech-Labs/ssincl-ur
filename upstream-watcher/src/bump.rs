//! recipe.toml bump rewriter.
//!
//! Given an observed [`NewVersion`], rewrites the `[recipe]`
//! `version` + `release` and the primary `[[source]]` `url` +
//! `sha256` -- targeted line edits that leave every other byte of
//! the file untouched, so the review diff the designer shows is
//! exactly the four churn lines. The primary source is the first `[[source]]` table
//! carrying a `url`; the new url is derived by substituting the old
//! tag and version strings inside the old url (recipes pin a
//! specific artifact style -- tag tarball, release asset, ... --
//! which substitution preserves and a backend-reported artifact URL
//! would not).
//!
//! Two-step API: [`plan`] is read-only analysis (idempotent: a
//! recipe already at the observed version plans to `None`); [`apply`]
//! performs the rewrite and verifies it by reparsing. [`bump_recipe`]
//! wires both to the `recipe.toml` at a directory's root with an
//! atomic write -- point it at a watcher-owned working copy, never
//! at the canonical recipe tree (promotion is the designer's job).
//!
//! Keeps a deliberately minimal local schema (just enough to locate
//! the four fields) rather than depending on autobuilder-core, per
//! the crate's no-coupling invariant. The `sha256` of the new
//! artifact is an input here; downloading and hashing it is the
//! caller's concern.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::Error;
use crate::version::{NewVersion, TagTemplate, normalize};

#[derive(Deserialize)]
struct RecipeDoc {
    recipe: RecipeHeader,
    #[serde(default, rename = "source")]
    sources: Vec<SourceEntry>,
}

#[derive(Deserialize)]
struct RecipeHeader {
    version: String,
    release: u32,
}

#[derive(Deserialize)]
struct SourceEntry {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
}

/// The analysis result of [`plan`]: everything [`apply`] needs to
/// rewrite a recipe, plus context a submission note wants to mention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BumpPlan {
    pub old_version: String,
    pub new_version: String,
    pub old_release: u32,
    pub old_url: String,
    pub new_url: String,
    /// Position of the primary source among the `[[source]]` tables,
    /// in file order (0-based).
    pub source_ordinal: usize,
}

/// Analyse `recipe_text` against an observed upstream tag
/// (`observed_raw`, as reported -- the dotted version is extracted
/// via [`TagTemplate`]: `v1.2.3`, `openssl-4.0.0`, `R_2_8_1`,
/// `libnl3_12_0` all normalize). Returns `Ok(None)` when the recipe
/// is already at that version: polling twice for the same version
/// must not produce two bumps. `path` is error context only;
/// nothing is read or written.
pub fn plan(recipe_text: &str, path: &Path, observed_raw: &str) -> Result<Option<BumpPlan>, Error> {
    let doc: RecipeDoc = toml::from_str(recipe_text).map_err(|source| Error::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    let new_version = normalize(observed_raw);
    if new_version.is_empty() {
        return Err(bump_err(path, "observed version is empty"));
    }
    if !observed_raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
    {
        return Err(bump_err(
            path,
            format!("observed tag {observed_raw:?} contains unexpected characters"),
        ));
    }
    if doc.recipe.version == new_version {
        return Ok(None);
    }
    let (source_ordinal, source) = doc
        .sources
        .iter()
        .enumerate()
        .find(|(_, s)| s.url.is_some())
        .ok_or_else(|| bump_err(path, "no [[source]] with a url"))?;
    let old_url = source.url.clone().expect("found by url presence");
    if source.sha256.is_none() {
        return Err(bump_err(path, "primary [[source]] has no sha256"));
    }
    // Single-pass substitution over the url, trying the old TAG
    // before the bare old version at every position (urls embed the
    // tag in release-asset path components like /download/
    // libnl3_11_0/ and the bare version in filenames like
    // libnl-3.11.0.tar.gz). One left-to-right pass that never
    // rescans replaced text: a sequential replace() pair re-replaced
    // inside its own output whenever the old version was a prefix of
    // the new one (readline 8.2 -> 8.2.13 derived
    // readline-8.2.13.13.tar.gz in the Anitya back-test).
    let old_tag =
        TagTemplate::parse(observed_raw).map(|(template, _)| template.render(&doc.recipe.version));
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    if let Some(tag) = old_tag.as_deref() {
        if tag != doc.recipe.version {
            pairs.push((tag, observed_raw));
        }
    }
    pairs.push((&doc.recipe.version, &new_version));
    let new_url = substitute_all(&old_url, &pairs);
    if new_url == old_url {
        return Err(bump_err(
            path,
            format!(
                "version {:?} not found in primary source url {old_url:?} (tag form also absent)",
                doc.recipe.version
            ),
        ));
    }
    Ok(Some(BumpPlan {
        old_version: doc.recipe.version,
        new_version,
        old_release: doc.recipe.release,
        old_url,
        new_url,
        source_ordinal,
    }))
}

#[derive(Clone, Copy, PartialEq)]
enum Section {
    Recipe,
    Source(usize),
    Other,
}

/// Rewrite `recipe_text` per `plan`, stamping `new_sha256` on the
/// primary source. Only value text changes: leading whitespace and
/// anything after the value (inline comments) survive on all four
/// lines. Lines inside multiline strings are never interpreted, so
/// a `version = ...` line in a `summary = """..."""` block stays
/// untouched. The rewrite is verified by reparsing before it is
/// returned.
pub fn apply(
    recipe_text: &str,
    path: &Path,
    plan: &BumpPlan,
    new_sha256: &str,
) -> Result<String, Error> {
    if new_sha256.len() != 64 || !new_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bump_err(path, "new sha256 is not 64 hex characters"));
    }
    let mut out: Vec<String> = Vec::new();
    let mut section = Section::Other;
    let mut sources_seen = 0usize;
    let mut multiline: Option<&'static str> = None;
    let mut wrote = Rewrites::default();
    for line in recipe_text.lines() {
        if let Some(delim) = multiline {
            if line.matches(delim).count() % 2 == 1 {
                multiline = None;
            }
            out.push(line.to_string());
            continue;
        }
        let trimmed = line.trim_start();
        let mut emitted = line.to_string();
        if trimmed.starts_with('[') {
            section = header_section(trimmed, &mut sources_seen);
        } else if let Some(key) = key_of(line) {
            match (section, key) {
                (Section::Recipe, "version") => {
                    emitted = replace_string_value(line, &plan.new_version)
                        .ok_or_else(|| bump_err(path, "could not rewrite [recipe] version"))?;
                    wrote.version = true;
                }
                (Section::Recipe, "release") => {
                    emitted = replace_int_value(line, 1)
                        .ok_or_else(|| bump_err(path, "could not rewrite [recipe] release"))?;
                    wrote.release = true;
                }
                (Section::Source(n), "url") if n == plan.source_ordinal => {
                    emitted = replace_string_value(line, &plan.new_url)
                        .ok_or_else(|| bump_err(path, "could not rewrite primary source url"))?;
                    wrote.url = true;
                }
                (Section::Source(n), "sha256") if n == plan.source_ordinal => {
                    emitted = replace_string_value(line, new_sha256)
                        .ok_or_else(|| bump_err(path, "could not rewrite primary source sha256"))?;
                    wrote.sha256 = true;
                }
                _ => {}
            }
        }
        for delim in ["\"\"\"", "'''"] {
            if line.matches(delim).count() % 2 == 1 {
                multiline = Some(delim);
                break;
            }
        }
        out.push(emitted);
    }
    for (hit, what) in [
        (wrote.version, "[recipe] version"),
        (wrote.release, "[recipe] release"),
        (wrote.url, "primary [[source]] url"),
        (wrote.sha256, "primary [[source]] sha256"),
    ] {
        if !hit {
            return Err(bump_err(path, format!("no {what} line found")));
        }
    }
    let mut text = out.join("\n");
    if recipe_text.ends_with('\n') {
        text.push('\n');
    }
    verify(&text, path, plan, new_sha256)?;
    Ok(text)
}

/// Path of the recipe inside a per-upstream directory.
pub fn recipe_path(recipe_dir: &Path) -> PathBuf {
    recipe_dir.join("recipe.toml")
}

/// Plan and apply a bump against the `recipe.toml` at the root of
/// `recipe_dir`, writing the result back via atomic rename. Returns
/// the plan that was applied, or `Ok(None)` (file untouched) when
/// the recipe is already at the observed version.
pub fn bump_recipe(
    recipe_dir: &Path,
    observed: &NewVersion,
    new_sha256: &str,
) -> Result<Option<BumpPlan>, Error> {
    let path = recipe_path(recipe_dir);
    let text = fs::read_to_string(&path).map_err(|source| Error::Read {
        path: path.clone(),
        source,
    })?;
    let Some(p) = plan(&text, &path, &observed.raw)? else {
        return Ok(None);
    };
    let rewritten = apply(&text, &path, &p, new_sha256)?;
    repo_layout::atomic_write(&path, rewritten.as_bytes())
        .map_err(|source| Error::Write { path, source })?;
    Ok(Some(p))
}

#[derive(Default)]
struct Rewrites {
    version: bool,
    release: bool,
    url: bool,
    sha256: bool,
}

fn substitute_all(input: &str, pairs: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    'outer: while !rest.is_empty() {
        for (pat, rep) in pairs {
            if let Some(tail) = rest.strip_prefix(pat) {
                out.push_str(rep);
                rest = tail;
                continue 'outer;
            }
        }
        let c = rest.chars().next().expect("non-empty");
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

fn bump_err(path: &Path, message: impl Into<String>) -> Error {
    Error::Bump {
        path: path.to_path_buf(),
        message: message.into(),
    }
}

fn header_section(trimmed: &str, sources_seen: &mut usize) -> Section {
    let header = trimmed.split('#').next().unwrap_or("").trim_end();
    match header {
        "[recipe]" => Section::Recipe,
        "[[source]]" => {
            let s = Section::Source(*sources_seen);
            *sources_seen += 1;
            s
        }
        _ => Section::Other,
    }
}

fn key_of(line: &str) -> Option<&str> {
    let t = line.trim_start();
    if t.starts_with('#') {
        return None;
    }
    let key = t[..t.find('=')?].trim_end();
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return None;
    }
    Some(key)
}

fn replace_string_value(line: &str, new_value: &str) -> Option<String> {
    let eq = line.find('=')?;
    let open = eq + 1 + line[eq + 1..].find('"')?;
    let close = open + 1 + line[open + 1..].find('"')?;
    Some(format!("{}{}{}", &line[..=open], new_value, &line[close..]))
}

fn replace_int_value(line: &str, new_value: u32) -> Option<String> {
    let eq = line.find('=')?;
    let start = eq + 1 + line[eq + 1..].find(|c: char| !c.is_whitespace())?;
    let digits = line[start..]
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if digits == 0 {
        return None;
    }
    Some(format!(
        "{}{}{}",
        &line[..start],
        new_value,
        &line[start + digits..]
    ))
}

fn verify(text: &str, path: &Path, plan: &BumpPlan, new_sha256: &str) -> Result<(), Error> {
    let doc: RecipeDoc = toml::from_str(text)
        .map_err(|e| bump_err(path, format!("rewrite produced invalid TOML: {e}")))?;
    let source = doc.sources.get(plan.source_ordinal);
    for (took, what) in [
        (doc.recipe.version == plan.new_version, "version"),
        (doc.recipe.release == 1, "release"),
        (
            source.and_then(|s| s.url.as_deref()) == Some(&plan.new_url),
            "url",
        ),
        (
            source.and_then(|s| s.sha256.as_deref()) == Some(new_sha256),
            "sha256",
        ),
    ] {
        if !took {
            return Err(bump_err(path, format!("rewrite of {what} did not take")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const SHA_NEW: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    const RHASH: &str = r#"[recipe]
name = "rhash"
version = "1.4.6"
release = 2
description = "Console hash calculation and verification utility"
license_hint = "0BSD"
summary = """
Calculates a wide range of hash sums.
version = "9.9" must never be rewritten in here.
"""

# sha256 TOFU 2026-06-05
[[source]]
name = "rhash"
url = "https://github.com/rhash/RHash/archive/refs/tags/v1.4.6.tar.gz"
sha256 = "9f6019cfeeae8ace7067ad22da4e4f857bb2cfa6c2deaa2258f55b2227ec937a"
unpack_to = "."

[build_deps]
needed = [
    "filesystem",
]
"#;

    fn fields_of(b: &BumpPlan) -> (&str, &str, u32, &str, usize) {
        (
            &b.old_version,
            &b.new_version,
            b.old_release,
            &b.new_url,
            b.source_ordinal,
        )
    }

    #[test]
    fn plan_extracts_and_substitutes_version_in_url() {
        let p = plan(RHASH, Path::new("r"), "v1.4.7").unwrap().unwrap();
        assert_eq!(
            fields_of(&p),
            (
                "1.4.6",
                "1.4.7",
                2,
                "https://github.com/rhash/RHash/archive/refs/tags/v1.4.7.tar.gz",
                0,
            )
        );
    }

    #[test]
    fn plan_is_idempotent_at_current_version() {
        assert_eq!(plan(RHASH, Path::new("r"), "v1.4.6").unwrap(), None);
        assert_eq!(plan(RHASH, Path::new("r"), "1.4.6").unwrap(), None);
    }

    #[test]
    fn plan_rejects_empty_version() {
        let err = plan(RHASH, Path::new("r"), "").unwrap_err();
        assert!(matches!(err, Error::Bump { .. }), "{err:?}");
    }

    #[test]
    fn plan_rejects_version_with_unsafe_characters() {
        let err = plan(RHASH, Path::new("r"), "1.0\"]").unwrap_err();
        match err {
            Error::Bump { message, .. } => {
                assert!(message.contains("unexpected characters"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    // Corpus regressions: each of the following reproduces a failure
    // from the 2026-06-07 live sweep (upstream-sweep-2026-06-07.md).

    fn corpus_recipe(version: &str, release: u32, url: &str) -> String {
        format!(
            "[recipe]\nname = \"x\"\nversion = \"{version}\"\nrelease = {release}\n\n[[source]]\nurl = \"{url}\"\nsha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"
        )
    }

    #[test]
    fn plan_name_prefixed_tag_when_current_is_idempotent() {
        // libpwquality 1.4.5 vs tag libpwquality-1.4.5: was a false
        // positive (and openssl/pcre2 share the shape).
        let text = corpus_recipe(
            "1.4.5",
            2,
            "https://github.com/libpwquality/libpwquality/releases/download/libpwquality-1.4.5/libpwquality-1.4.5.tar.bz2",
        );
        assert_eq!(
            plan(&text, Path::new("r"), "libpwquality-1.4.5").unwrap(),
            None
        );
    }

    #[test]
    fn plan_underscore_tag_when_current_is_idempotent() {
        // expat 2.8.1 vs tag R_2_8_1: was a false positive.
        let text = corpus_recipe(
            "2.8.1",
            3,
            "https://github.com/libexpat/libexpat/releases/download/R_2_8_1/expat-2.8.1.tar.xz",
        );
        assert_eq!(plan(&text, Path::new("r"), "R_2_8_1").unwrap(), None);
    }

    #[test]
    fn plan_name_prefixed_tag_substitutes_whole_tag_in_url() {
        // openssl 3.5.6 -> openssl-4.0.0: the derived url doubled the
        // prefix (openssl-openssl-4.0.0) before tag templates.
        let text = corpus_recipe(
            "3.5.6",
            5,
            "https://github.com/openssl/openssl/releases/download/openssl-3.5.6/openssl-3.5.6.tar.gz",
        );
        let p = plan(&text, Path::new("r"), "openssl-4.0.0")
            .unwrap()
            .unwrap();
        assert_eq!(p.new_version, "4.0.0");
        assert_eq!(
            p.new_url,
            "https://github.com/openssl/openssl/releases/download/openssl-4.0.0/openssl-4.0.0.tar.gz"
        );
    }

    #[test]
    fn plan_embedded_underscore_tag_rewrites_path_and_filename() {
        // libnl 3.11.0 -> libnl3_12_0: the derived url kept the old
        // /download/libnl3_11_0/ path component before tag templates.
        let text = corpus_recipe(
            "3.11.0",
            2,
            "https://github.com/thom311/libnl/releases/download/libnl3_11_0/libnl-3.11.0.tar.gz",
        );
        let p = plan(&text, Path::new("r"), "libnl3_12_0").unwrap().unwrap();
        assert_eq!(p.new_version, "3.12.0");
        assert_eq!(
            p.new_url,
            "https://github.com/thom311/libnl/releases/download/libnl3_12_0/libnl-3.12.0.tar.gz"
        );
    }

    #[test]
    fn plan_underscore_tag_rewrites_stale_recipe() {
        // expat-style bump: tag and dotted version both appear.
        let text = corpus_recipe(
            "2.8.0",
            1,
            "https://github.com/libexpat/libexpat/releases/download/R_2_8_0/expat-2.8.0.tar.xz",
        );
        let p = plan(&text, Path::new("r"), "R_2_8_1").unwrap().unwrap();
        assert_eq!(p.new_version, "2.8.1");
        assert_eq!(
            p.new_url,
            "https://github.com/libexpat/libexpat/releases/download/R_2_8_1/expat-2.8.1.tar.xz"
        );
    }

    #[test]
    fn plan_version_prefix_extension_does_not_double_substitute() {
        // readline 8.2 -> 8.2.13 (found by the Anitya back-test):
        // the old version is a prefix of the new one; sequential
        // replace() derived readline-8.2.13.13.tar.gz.
        let text = corpus_recipe(
            "8.2",
            1,
            "https://ftp.gnu.org/gnu/readline/readline-8.2.tar.gz",
        );
        let p = plan(&text, Path::new("r"), "8.2.13").unwrap().unwrap();
        assert_eq!(
            p.new_url,
            "https://ftp.gnu.org/gnu/readline/readline-8.2.13.tar.gz"
        );
        // Same shape with a v-prefixed tag: the tag pair must also
        // substitute exactly once.
        let text = corpus_recipe("8.2", 1, "https://x/dl/v8.2/readline-8.2.tar.gz");
        let p = plan(&text, Path::new("r"), "v8.2.13").unwrap().unwrap();
        assert_eq!(p.new_url, "https://x/dl/v8.2.13/readline-8.2.13.tar.gz");
    }

    #[test]
    fn plan_date_stamped_tag_still_works() {
        // iana-etc: the one shape that was already correct.
        let text = corpus_recipe(
            "20260511",
            5,
            "https://github.com/Mic92/iana-etc/releases/download/20260511/iana-etc-20260511.tar.gz",
        );
        let p = plan(&text, Path::new("r"), "20260529").unwrap().unwrap();
        assert_eq!(p.new_version, "20260529");
        assert_eq!(
            p.new_url,
            "https://github.com/Mic92/iana-etc/releases/download/20260529/iana-etc-20260529.tar.gz"
        );
    }

    #[test]
    fn plan_rejects_recipe_without_url_source() {
        let text = "[recipe]\nname = \"x\"\nversion = \"1.0\"\nrelease = 1\n\n[[source]]\npath = \"source\"\n";
        let err = plan(text, Path::new("r"), "2.0").unwrap_err();
        match err {
            Error::Bump { message, .. } => {
                assert!(message.contains("no [[source]] with a url"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn plan_rejects_source_without_sha256() {
        let text = "[recipe]\nname = \"x\"\nversion = \"1.0\"\nrelease = 1\n\n[[source]]\nurl = \"https://x/foo-1.0.tar.gz\"\n";
        let err = plan(text, Path::new("r"), "2.0").unwrap_err();
        match err {
            Error::Bump { message, .. } => {
                assert!(message.contains("no sha256"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn plan_rejects_version_absent_from_url() {
        let text = "[recipe]\nname = \"x\"\nversion = \"1.0\"\nrelease = 1\n\n[[source]]\nurl = \"https://x/foo-1_0.tar.gz\"\nsha256 = \"abc\"\n";
        let err = plan(text, Path::new("r"), "2.0").unwrap_err();
        match err {
            Error::Bump { message, .. } => {
                assert!(
                    message.contains("not found in primary source url"),
                    "{message}"
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn plan_surfaces_missing_release_as_parse_error() {
        let text = "[recipe]\nname = \"x\"\nversion = \"1.0\"\n";
        let err = plan(text, Path::new("r"), "2.0").unwrap_err();
        assert!(matches!(err, Error::Parse { .. }), "{err:?}");
    }

    #[test]
    fn apply_changes_exactly_four_lines() {
        let p = plan(RHASH, Path::new("r"), "v1.4.7").unwrap().unwrap();
        let out = apply(RHASH, Path::new("r"), &p, SHA_NEW).unwrap();
        let changed: Vec<(&str, &str)> = RHASH
            .lines()
            .zip(out.lines())
            .filter(|(a, b)| a != b)
            .collect();
        assert_eq!(
            changed,
            vec![
                ("version = \"1.4.6\"", "version = \"1.4.7\""),
                ("release = 2", "release = 1"),
                (
                    "url = \"https://github.com/rhash/RHash/archive/refs/tags/v1.4.6.tar.gz\"",
                    "url = \"https://github.com/rhash/RHash/archive/refs/tags/v1.4.7.tar.gz\"",
                ),
                (
                    "sha256 = \"9f6019cfeeae8ace7067ad22da4e4f857bb2cfa6c2deaa2258f55b2227ec937a\"",
                    &format!("sha256 = \"{SHA_NEW}\""),
                ),
            ]
        );
        assert!(out.ends_with("]\n"), "trailing newline preserved");
    }

    #[test]
    fn apply_ignores_keys_inside_multiline_strings() {
        let p = plan(RHASH, Path::new("r"), "v1.4.7").unwrap().unwrap();
        let out = apply(RHASH, Path::new("r"), &p, SHA_NEW).unwrap();
        assert!(
            out.contains("version = \"9.9\" must never be rewritten in here."),
            "summary trap line was rewritten:\n{out}"
        );
    }

    #[test]
    fn apply_preserves_inline_comments() {
        let text = "[recipe]\nname = \"x\"\nversion = \"1.0\"\nrelease = 12 # r12: + gmp\n\n[[source]]\nurl = \"https://x/foo-1.0.tar.gz\"\nsha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" # TOFU 2026-06-05\n";
        let p = plan(text, Path::new("r"), "2.0").unwrap().unwrap();
        let out = apply(text, Path::new("r"), &p, SHA_NEW).unwrap();
        assert!(out.contains("release = 1 # r12: + gmp"), "{out}");
        assert!(
            out.contains(&format!("sha256 = \"{SHA_NEW}\" # TOFU 2026-06-05")),
            "{out}"
        );
    }

    #[test]
    fn apply_touches_only_the_primary_source() {
        let text = "[recipe]\nname = \"x\"\nversion = \"1.0\"\nrelease = 1\n\n[[source]]\npath = \"source\"\n\n[[source]]\nname = \"main\"\nurl = \"https://x/foo-1.0.tar.gz\"\nsha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n\n[[source]]\nurl = \"https://x/extra-1.0.tar.gz\"\nsha256 = \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\n";
        let p = plan(text, Path::new("r"), "2.0").unwrap().unwrap();
        assert_eq!(p.source_ordinal, 1);
        let out = apply(text, Path::new("r"), &p, SHA_NEW).unwrap();
        assert!(out.contains("url = \"https://x/foo-2.0.tar.gz\""), "{out}");
        assert!(
            out.contains("url = \"https://x/extra-1.0.tar.gz\""),
            "{out}"
        );
        assert!(
            out.contains("\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\""),
            "{out}"
        );
    }

    #[test]
    fn apply_rejects_bad_sha256() {
        let p = plan(RHASH, Path::new("r"), "v1.4.7").unwrap().unwrap();
        for bad in ["", "xyz", &SHA_NEW[..63], &format!("{}g", &SHA_NEW[..63])] {
            let err = apply(RHASH, Path::new("r"), &p, bad).unwrap_err();
            assert!(matches!(err, Error::Bump { .. }), "{bad:?}: {err:?}");
        }
    }

    #[test]
    fn apply_errors_when_a_field_line_is_missing() {
        // Plan pointed at a source that has no url line: the walk
        // completes without rewriting it, and apply must say so.
        let text = "[recipe]\nname = \"x\"\nversion = \"1.0\"\nrelease = 1\n\n[[source]]\npath = \"source\"\nsha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n";
        let p = BumpPlan {
            old_version: "1.0".into(),
            new_version: "2.0".into(),
            old_release: 1,
            old_url: "https://x/foo-1.0.tar.gz".into(),
            new_url: "https://x/foo-2.0.tar.gz".into(),
            source_ordinal: 0,
        };
        let err = apply(text, Path::new("r"), &p, SHA_NEW).unwrap_err();
        match err {
            Error::Bump { message, .. } => {
                assert!(message.contains("url"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn bump_recipe_rewrites_file_and_is_idempotent() {
        let dir = tempdir().unwrap();
        fs::write(recipe_path(dir.path()), RHASH).unwrap();
        let observed = NewVersion {
            raw: "v1.4.7".into(),
            artifact_url: "ignored".into(),
        };
        let p = bump_recipe(dir.path(), &observed, SHA_NEW)
            .unwrap()
            .unwrap();
        assert_eq!(p.new_version, "1.4.7");
        let on_disk = fs::read_to_string(recipe_path(dir.path())).unwrap();
        assert!(on_disk.contains("version = \"1.4.7\""));
        assert!(on_disk.contains("release = 1"));
        // Second poll observing the same version: no-op, file untouched.
        assert_eq!(bump_recipe(dir.path(), &observed, SHA_NEW).unwrap(), None);
        assert_eq!(
            fs::read_to_string(recipe_path(dir.path())).unwrap(),
            on_disk
        );
    }

    #[test]
    fn bump_recipe_surfaces_missing_file_as_read_error() {
        let dir = tempdir().unwrap();
        let observed = NewVersion {
            raw: "v1.0".into(),
            artifact_url: "u".into(),
        };
        let err = bump_recipe(dir.path(), &observed, SHA_NEW).unwrap_err();
        assert!(matches!(err, Error::Read { .. }), "{err:?}");
    }

    #[test]
    fn rewritten_recipe_reparses_with_new_values() {
        let p = plan(RHASH, Path::new("r"), "v1.4.7").unwrap().unwrap();
        let out = apply(RHASH, Path::new("r"), &p, SHA_NEW).unwrap();
        let doc: RecipeDoc = toml::from_str(&out).unwrap();
        assert_eq!(doc.recipe.version, "1.4.7");
        assert_eq!(doc.recipe.release, 1);
        assert_eq!(doc.sources[0].url.as_deref(), Some(p.new_url.as_str()));
        assert_eq!(doc.sources[0].sha256.as_deref(), Some(SHA_NEW));
    }
}
