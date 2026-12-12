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
use sha2::{Digest, Sha256};

use crate::error::Error;
use crate::version::{NewVersion, TagTemplate, normalize};

#[derive(Deserialize)]
struct RecipeDoc {
    recipe: RecipeHeader,
    #[serde(default, rename = "source")]
    sources: Vec<SourceEntry>,
    #[serde(default)]
    probes: Probes,
}

#[derive(Deserialize, Default)]
struct Probes {
    #[serde(default)]
    preferred: Option<String>,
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

/// The primary source url, if the recipe has one. `Ok(None)` for a
/// source-less recipe (synthetic packages) -- the seeding generator
/// uses this to classify a recipe as unwatchable rather than failing.
pub(crate) fn primary_source_url(
    recipe_text: &str,
    path: &Path,
) -> Result<Option<String>, Error> {
    let doc: RecipeDoc = toml::from_str(recipe_text).map_err(|source| Error::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(doc.sources.iter().find_map(|s| s.url.clone()))
}

/// Whether `recipe_text` forces the `rustcrate` probe
/// (`[probes] preferred = "rustcrate"`). A rust *root* application sets
/// this; combined with a non-`rust-*` name it distinguishes a root (whose
/// releases drive rust_plan) from an interior crate. `path` is error
/// context only.
pub(crate) fn prefers_rustcrate(recipe_text: &str, path: &Path) -> Result<bool, Error> {
    let doc: RecipeDoc = toml::from_str(recipe_text).map_err(|source| Error::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(doc.probes.preferred.as_deref() == Some("rustcrate"))
}

/// The recipe's current version (`[recipe] version`), read from
/// `<recipe_dir>/recipe.toml`. The on-demand `bump` path uses it to
/// derive a default major-pin track so a bump never crosses a major
/// series silently (the openssl 3.x -> 4.x ABI overshoot).
pub fn current_version(recipe_dir: &Path) -> Result<String, Error> {
    let path = recipe_path(recipe_dir);
    let text = read_recipe_text(recipe_dir).map_err(|source| Error::Read {
        path: path.clone(),
        source,
    })?;
    let doc: RecipeDoc = toml::from_str(&text).map_err(|source| Error::Parse {
        path,
        source,
    })?;
    Ok(doc.recipe.version)
}

/// The recipe's current `[recipe].release`. Read off a designer
/// candidate dir to learn the release an in-flight bump is stamped with,
/// so a regenerate can re-emit at the next one up.
pub fn current_release(recipe_dir: &Path) -> Result<u32, Error> {
    let path = recipe_path(recipe_dir);
    let text = read_recipe_text(recipe_dir).map_err(|source| Error::Read {
        path: path.clone(),
        source,
    })?;
    let doc: RecipeDoc = toml::from_str(&text).map_err(|source| Error::Parse { path, source })?;
    Ok(doc.recipe.release)
}

/// The primary source's filename and the recipe's current version --
/// the inputs the directory-index backend needs to auto-derive a
/// version_regex when the watch-config omits an explicit pattern.
pub(crate) fn primary_filename_and_version(
    recipe_text: &str,
    path: &Path,
) -> Result<(String, String), Error> {
    let doc: RecipeDoc = toml::from_str(recipe_text).map_err(|source| Error::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    let url = doc
        .sources
        .iter()
        .find_map(|s| s.url.clone())
        .ok_or_else(|| bump_err(path, "no [[source]] with a url"))?;
    let filename = url.rsplit('/').next().unwrap_or(&url).to_string();
    Ok((filename, doc.recipe.version))
}

/// Analyse `recipe_text` against an observed upstream tag
/// (`observed_raw`, as reported -- the dotted version is extracted
/// via [`TagTemplate`]: `v1.2.3`, `openssl-4.0.0`, `R_2_8_1`,
/// `libnl3_12_0` all normalize). Returns `Ok(None)` when the recipe
/// is already at that version: polling twice for the same version
/// must not produce two bumps. `path` is error context only;
/// nothing is read or written.
pub fn plan(recipe_text: &str, path: &Path, observed_raw: &str) -> Result<Option<BumpPlan>, Error> {
    plan_inner(recipe_text, path, observed_raw, None)
}

/// [`plan`] with the per-recipe version `pack` snippet applied. The
/// submit pipeline plans twice -- once to assess the version transition,
/// once inside `bump_recipe` to rewrite the file -- and both must carry
/// the pack so a packed-url recipe (sqlite) plans without erroring.
pub fn plan_with_pack(
    recipe_text: &str,
    path: &Path,
    observed_raw: &str,
    pack: Option<&str>,
) -> Result<Option<BumpPlan>, Error> {
    plan_inner(recipe_text, path, observed_raw, pack)
}

/// [`plan`] with an optional per-recipe version `pack` transform: a Lua
/// snippet that repacks a dotted version into the form the download url
/// spells it (sqlite's `3.53.2` -> `3530200`). When set, the packed
/// old->new pair is added to the url substitution so a bump whose url
/// carries neither the dotted nor the underscore form still rewrites.
fn plan_inner(
    recipe_text: &str,
    path: &Path,
    observed_raw: &str,
    pack: Option<&str>,
) -> Result<Option<BumpPlan>, Error> {
    let doc: RecipeDoc = toml::from_str(recipe_text).map_err(|source| Error::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    if doc.recipe.version.is_empty() {
        return Err(bump_err(path, "recipe version is empty"));
    }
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
    // normalize() hands back the tag untouched when it cannot find a
    // version it trusts (`xkbcommon-1.12.0-rc1`), rather than reading the
    // trailing ordinal as the version the way it used to. Catch that here
    // so the row says so, instead of stamping a tag prefix into
    // `version =` and failing later on a 404 from the derived url.
    if !new_version.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(bump_err(
            path,
            format!("observed tag {observed_raw:?} has no version to bump to"),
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
    // An underscore-separated embedding of the version, for urls that
    // spell it with `_` rather than `.` -- e.g. NSS's release directory
    // `NSS_3_119_RTM` alongside the dotted `nss-3.119.tar.gz` filename.
    // substitute_all matches exact bytes, so the dotted pair alone leaves
    // the `_` form untouched (a 404 on the bumped url).
    let old_us = doc.recipe.version.replace('.', "_");
    let new_us = new_version.replace('.', "_");
    // Per-recipe version pack: run the Lua snippet on the old and new
    // dotted versions to get the url-encoded form (sqlite `3.53.2` ->
    // `3530200`). A snippet error is a bump failure, not a silent skip.
    let (old_packed, new_packed) = match pack {
        Some(src) => {
            let o = version_line::eval_transform(src, &doc.recipe.version)
                .map_err(|e| bump_err(path, format!("version pack on {}: {e}", doc.recipe.version)))?;
            let n = version_line::eval_transform(src, &new_version)
                .map_err(|e| bump_err(path, format!("version pack on {new_version}: {e}")))?;
            (Some(o), Some(n))
        }
        None => (None, None),
    };
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    if let Some(tag) = old_tag.as_deref() {
        if tag != doc.recipe.version {
            pairs.push((tag, observed_raw));
        }
    }
    pairs.push((&doc.recipe.version, &new_version));
    if old_us != doc.recipe.version {
        pairs.push((&old_us, &new_us));
    }
    if let (Some(o), Some(n)) = (&old_packed, &new_packed) {
        if o != n {
            pairs.push((o, n));
        }
    }
    let new_url = derive_url(&old_url, &pairs, &doc.recipe.version, &new_version);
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
    let mut wrote = Rewrites::default();
    let joined = walk_recipe(recipe_text, |section, key, line| {
        Ok(match (section, key) {
            (Section::Recipe, "version") => {
                wrote.version = true;
                Some(
                    replace_string_value(line, &plan.new_version)
                        .ok_or_else(|| bump_err(path, "could not rewrite [recipe] version"))?,
                )
            }
            (Section::Recipe, "release") => {
                wrote.release = true;
                Some(
                    replace_int_value(line, 1)
                        .ok_or_else(|| bump_err(path, "could not rewrite [recipe] release"))?,
                )
            }
            (Section::Source(n), "url") if n == plan.source_ordinal => {
                wrote.url = true;
                Some(
                    replace_string_value(line, &plan.new_url)
                        .ok_or_else(|| bump_err(path, "could not rewrite primary source url"))?,
                )
            }
            (Section::Source(n), "sha256") if n == plan.source_ordinal => {
                wrote.sha256 = true;
                Some(
                    replace_string_value(line, new_sha256)
                        .ok_or_else(|| bump_err(path, "could not rewrite primary source sha256"))?,
                )
            }
            _ => None,
        })
    })?;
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
    let mut text = joined;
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

/// A Debian-shaped recipe (SPK-DIR.md): `spk/` and no `recipe.toml`.
fn is_spk_recipe(recipe_dir: &Path) -> bool {
    recipe_dir.join("spk").is_dir() && !recipe_dir.join("recipe.toml").exists()
}

/// The recipe's text in the `recipe.toml` shape every planner here walks:
/// the file itself, or, for a Debian-shaped recipe, its `spk/` directory read
/// into the same document and printed as TOML. Callers keep using
/// [`recipe_path`] for error messages.
pub fn read_recipe_text(recipe_dir: &Path) -> std::io::Result<String> {
    if !is_spk_recipe(recipe_dir) {
        return fs::read_to_string(recipe_path(recipe_dir));
    }
    let table = spk_dir::read(&recipe_dir.join("spk")).map_err(std::io::Error::other)?;
    toml::to_string(&table).map_err(std::io::Error::other)
}

/// Write a rewritten recipe back: atomically over `recipe.toml`, or into
/// `spk/` as a new changelog entry (or a replaced one when version-release
/// did not move), keeping the history. The maintainer comes from
/// `SPK_MAINTAINER`; the default is the placeholder
/// `Example <noreply@example.com>`.
fn write_recipe_text(recipe_dir: &Path, text: &str, message: &str) -> std::io::Result<()> {
    if !is_spk_recipe(recipe_dir) {
        return repo_layout::atomic_write(&recipe_path(recipe_dir), text.as_bytes());
    }
    let table: toml::Table = text.parse().map_err(std::io::Error::other)?;
    let opts = spk_dir::WriteOptions {
        maintainer: std::env::var("SPK_MAINTAINER")
            .ok()
            .filter(|m| !m.trim().is_empty())
            .unwrap_or_else(|| "Example <noreply@example.com>".to_string()),
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
        distribution: "rolling".to_string(),
        changelog_message: message.to_string(),
    };
    spk_dir::update(&table, &recipe_dir.join("spk"), &opts).map_err(std::io::Error::other)
}

/// Plan and apply a bump against the `recipe.toml` at the root of
/// `recipe_dir`, writing the result back via atomic rename. Returns
/// the plan that was applied, or `Ok(None)` (file untouched) when
/// the recipe is already at the observed version.
pub fn bump_recipe(
    recipe_dir: &Path,
    observed: &NewVersion,
    new_sha256: &str,
    pack: Option<&str>,
) -> Result<Option<BumpPlan>, Error> {
    let path = recipe_path(recipe_dir);
    let text = read_recipe_text(recipe_dir).map_err(|source| Error::Read {
        path: path.clone(),
        source,
    })?;
    let Some(p) = plan_inner(&text, &path, &observed.raw, pack)? else {
        return Ok(None);
    };
    apply_plan(recipe_dir, &p, new_sha256)?;
    Ok(Some(p))
}

/// Apply an already-computed `plan` to `recipe_dir`'s `recipe.toml`.
/// The submit pipeline plans once and rewrites once; going through the
/// caller's plan (rather than re-deriving) is what lets a corrected
/// `new_url` -- one the caller repaired after the derived url 404'd --
/// reach the recipe instead of being silently re-derived back to the
/// broken form.
pub fn apply_plan(recipe_dir: &Path, plan: &BumpPlan, new_sha256: &str) -> Result<(), Error> {
    let path = recipe_path(recipe_dir);
    let text = read_recipe_text(recipe_dir).map_err(|source| Error::Read {
        path: path.clone(),
        source,
    })?;
    let rewritten = apply(&text, &path, plan, new_sha256)?;
    write_recipe_text(recipe_dir, &rewritten, "New upstream release.")
        .map_err(|source| Error::Write { path, source })
}

#[derive(Default)]
struct Rewrites {
    version: bool,
    release: bool,
    url: bool,
    sha256: bool,
}

/// Hash of the canonical recipe BODY -- the content a version bump
/// carries forward unchanged (`build_deps`, `[[patch]]`, `probe_args`,
/// `[build]`, `classify`, ...). The fields a bump rewrites
/// (`[recipe].version`, `[recipe].release`, and every `[[source]]`
/// `url`/`sha256`) are blanked to a fixed placeholder, so the hash is
/// version-independent: two releases of the same body hash equal, and an
/// edit to any carried field flips it. Patch blobs are folded in (sorted
/// by name) so a patch content edit also counts. Used to detect when an
/// in-flight bump candidate has gone stale against a canonical recipe
/// that moved under it.
///
/// Note: every source's `url`/`sha256` is blanked (the doc's stated
/// exclusion set), so a *secondary* source's url/sha changing in
/// isolation is not seen; in practice such a change rides along with a
/// release bump or other body edit the hash does catch.
pub fn recipe_body_hash(recipe_dir: &Path) -> Result<String, Error> {
    let path = recipe_path(recipe_dir);
    let text = read_recipe_text(recipe_dir).map_err(|source| Error::Read {
        path: path.clone(),
        source,
    })?;
    let mut hasher = Sha256::new();
    hasher.update(normalize_recipe_body(&text).as_bytes());
    let patch_dir = if is_spk_recipe(recipe_dir) {
        recipe_dir.join("spk").join("patches")
    } else {
        recipe_dir.join("patches")
    };
    if let Ok(entries) = fs::read_dir(&patch_dir) {
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for f in files {
            let name = f.file_name().unwrap_or_default().to_string_lossy().into_owned();
            hasher.update(b"\0patch\0");
            hasher.update(name.as_bytes());
            hasher.update(b"\0");
            let blob = fs::read(&f).map_err(|source| Error::Read { path: f.clone(), source })?;
            hasher.update(blob);
        }
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Stamp `[recipe].release` to `release` on the recipe at the root of
/// `recipe_dir`, writing back via atomic rename. Used by a regenerate to
/// push the re-forked candidate past the designer's N-V-R dedup. Mirrors
/// `apply`'s section + multiline walk so only the real release line is
/// touched.
pub fn set_release(recipe_dir: &Path, release: u32) -> Result<(), Error> {
    let path = recipe_path(recipe_dir);
    let text = read_recipe_text(recipe_dir).map_err(|source| Error::Read {
        path: path.clone(),
        source,
    })?;
    let mut wrote = false;
    let mut result = walk_recipe(&text, |section, key, line| {
        if section == Section::Recipe && key == "release" {
            wrote = true;
            return Ok(Some(
                replace_int_value(line, release)
                    .ok_or_else(|| bump_err(&path, "could not rewrite [recipe] release"))?,
            ));
        }
        Ok(None)
    })?;
    if !wrote {
        return Err(bump_err(&path, "no [recipe] release line found"));
    }
    if text.ends_with('\n') {
        result.push('\n');
    }
    write_recipe_text(recipe_dir, &result, "Release stamped by the regenerate.")
        .map_err(|source| Error::Write { path, source })
}

/// Blank the bump-rewritten field values (`[recipe]` version/release,
/// every `[[source]]` url/sha256) to a fixed placeholder, leaving every
/// other line verbatim. Mirrors `apply`'s line walk -- same section
/// tracking and multiline-string handling -- so a `version =` inside a
/// `summary = """..."""` block is never touched.
fn normalize_recipe_body(recipe_text: &str) -> String {
    const BLANK: &str = "<bump>";
    let blank = |section, key: &str, line: &str| -> Result<Option<String>, Error> {
        Ok(match (section, key) {
            (Section::Recipe, "version") => replace_string_value(line, BLANK),
            (Section::Recipe, "release") => replace_int_value(line, 0),
            (Section::Source(_), "url") => replace_string_value(line, BLANK),
            (Section::Source(_), "sha256") => replace_string_value(line, BLANK),
            _ => None,
        })
    };
    walk_recipe(recipe_text, blank).expect("the blanking visitor never errors")
}

/// The shared recipe.toml line walk: tracks the section and skips lines
/// inside multiline strings, calling `visit(section, key, line)` on every
/// `key = value` line. `Some(text)` replaces the line. Lines are joined
/// with `\n`, no trailing newline.
fn walk_recipe(
    text: &str,
    mut visit: impl FnMut(Section, &str, &str) -> Result<Option<String>, Error>,
) -> Result<String, Error> {
    let mut out: Vec<String> = Vec::new();
    let mut section = Section::Other;
    let mut sources_seen = 0usize;
    let mut multiline: Option<&'static str> = None;
    for line in text.lines() {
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
            if let Some(replaced) = visit(section, key, line)? {
                emitted = replaced;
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
    Ok(out.join("\n"))
}

/// Derive the new url segment-wise.
///
/// A DIRECTORY segment equal to the old version's major.minor
/// truncation (`MM` or `vMM`) tracks that truncation, not the full
/// version: kernel.org holds util-linux-2.42.1 under `/v2.42/`,
/// download.gnome.org keys libxml2 dirs by bare `2.13`. Such
/// segments get the NEW major.minor and are shielded from the pair
/// substitution -- on a patch bump (2.42 -> 2.42.1) the version
/// pair would otherwise rewrite `/v2.42/` to `/v2.42.1/`, and on a
/// minor bump the tag pair (v2.41 -> v2.42.1) would consume the dir
/// before any truncation logic saw it.
///
/// The one place a `vMM`-shaped dir must NOT be truncated is a
/// release-asset dir, which carries the full tag and is string-
/// identical to an mm dir for a major.minor-only version (GitHub
/// `/releases/download/v8.2/` holding readline-8.2 must become
/// `/v8.2.13/`). Those are recognized by context: the segment sits
/// directly behind a `download` segment. Every other segment (the
/// filename especially) gets the plain tag/version substitution.
/// Patterns never contain `/`, so per-segment substitution loses
/// nothing.
fn derive_url(url: &str, pairs: &[(&str, &str)], old_version: &str, new_version: &str) -> String {
    let mm = match (major_minor(old_version), major_minor(new_version)) {
        (Some(o), Some(n)) => Some((format!("v{o}"), format!("v{n}"), o, n)),
        _ => None,
    };
    // Same idea one component shorter, for the layouts that key a
    // series directory by the BARE major: download.gnome.org holds
    // gnome-shell 48.8 under `/48/`, and 48.8's major.minor truncation
    // is "48.8", which never matches. Only armed when the major
    // actually changes, so a within-series bump (48.1 -> 48.8) cannot
    // reach it and every currently-correct derivation is untouched.
    let mj = match (major_of(old_version), major_of(new_version)) {
        (Some(o), Some(n)) if o != n => Some((format!("v{o}"), format!("v{n}"), o, n)),
        _ => None,
    };
    let Some((dirs, file)) = url.rsplit_once('/') else {
        return substitute_all(url, pairs);
    };
    let mut prev = "";
    let rewritten: Vec<String> = dirs
        .split('/')
        .map(|seg| {
            let release_asset_dir = prev == "download";
            prev = seg;
            if !release_asset_dir {
                if let Some((v_old, v_new, old_mm, new_mm)) = &mm {
                    if seg == old_mm {
                        return new_mm.clone();
                    }
                    if seg == v_old {
                        return v_new.clone();
                    }
                }
                if let Some((v_old, v_new, old_mj, new_mj)) = &mj {
                    if seg == old_mj {
                        return new_mj.clone();
                    }
                    if seg == v_old {
                        return v_new.clone();
                    }
                }
            }
            substitute_all(seg, pairs)
        })
        .collect();
    format!("{}/{}", rewritten.join("/"), substitute_all(file, pairs))
}

/// First dot-separated component when it is pure digits ("48.8" ->
/// "48"); `None` when the version does not open on a number.
fn major_of(version: &str) -> Option<String> {
    let major = version.split('.').next()?;
    if major.is_empty() || !major.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(major.to_string())
}

/// First two dot-separated components when both are pure digits
/// ("2.42.1" -> "2.42"); `None` for versions without a numeric
/// major.minor shape (date stamps, single-component).
fn major_minor(version: &str) -> Option<String> {
    let mut parts = version.split('.');
    let (major, minor) = (parts.next()?, parts.next()?);
    if major.is_empty()
        || minor.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(format!("{major}.{minor}"))
}

fn substitute_all(input: &str, pairs: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    'outer: while !rest.is_empty() {
        for (pat, rep) in pairs {
            if pat.is_empty() {
                continue;
            }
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

    #[test]
    fn major_minor_requires_two_nonempty_numeric_components() {
        // The four-way `|| -> &&` reject chain: each input trips exactly
        // one disjunct, so loosening any `||` to `&&` lets a bad shape
        // through as Some.
        assert_eq!(major_minor("2.42").as_deref(), Some("2.42"));
        assert_eq!(major_minor(".5"), None); // empty major
        assert_eq!(major_minor("1."), None); // empty minor
        assert_eq!(major_minor("1.x"), None); // non-numeric minor
        assert_eq!(major_minor("x.1"), None); // non-numeric major
    }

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

    /// A recipe directory holding only `spk/`, written from RHASH.
    fn spk_rhash_dir() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let table: toml::Table = RHASH.parse().unwrap();
        let opts = spk_dir::WriteOptions {
            maintainer: "Smech <smech@smech.xyz>".into(),
            timestamp: 951_782_400,
            distribution: "rolling".into(),
            changelog_message: "Initial.".into(),
        };
        spk_dir::write(&table, d.path(), &d.path().join("spk"), &opts).unwrap();
        d
    }

    #[test]
    fn bump_of_an_spk_recipe_adds_a_changelog_entry() {
        let d = spk_rhash_dir();
        assert_eq!(current_version(d.path()).unwrap(), "1.4.6");
        assert_eq!(current_release(d.path()).unwrap(), 2);
        let before = recipe_body_hash(d.path()).unwrap();

        let text = read_recipe_text(d.path()).unwrap();
        let p = plan(&text, &recipe_path(d.path()), "v1.4.7").unwrap().unwrap();
        apply_plan(d.path(), &p, &"b".repeat(64)).unwrap();

        assert!(!d.path().join("recipe.toml").exists(), "an spk/ recipe stays an spk/ recipe");
        let doc = spk_dir::read(&d.path().join("spk")).unwrap();
        assert_eq!(doc["recipe"]["version"].as_str(), Some("1.4.7"));
        assert_eq!(doc["recipe"]["release"].as_integer(), Some(1));
        let src = &doc["source"].as_array().unwrap()[0];
        assert!(src["url"].as_str().unwrap().ends_with("v1.4.7.tar.gz"));
        assert_eq!(src["sha256"].as_str(), Some("b".repeat(64).as_str()));
        let log = std::fs::read_to_string(d.path().join("spk/changelog")).unwrap();
        assert!(log.starts_with("rhash (1.4.7-1) rolling; urgency=medium"), "{log}");
        assert!(log.contains("rhash (1.4.6-2)"), "history lost:\n{log}");
        assert_eq!(recipe_body_hash(d.path()).unwrap(), before, "a bump carries the body forward");
    }

    #[test]
    fn set_release_on_an_spk_recipe_keeps_the_version() {
        let d = spk_rhash_dir();
        set_release(d.path(), 5).unwrap();
        assert_eq!(current_release(d.path()).unwrap(), 5);
        assert_eq!(current_version(d.path()).unwrap(), "1.4.6");
        let log = std::fs::read_to_string(d.path().join("spk/changelog")).unwrap();
        assert!(log.starts_with("rhash (1.4.6-5) "), "{log}");
        assert!(log.contains("rhash (1.4.6-2)"), "history lost:\n{log}");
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
    fn plan_rewrites_underscore_version_in_release_dir() {
        // NSS embeds the version twice: '_' in the dir (NSS_3_119_RTM),
        // '.' in the filename (nss-3.119.tar.gz). Both must update.
        let recipe = "[recipe]\nname = \"ca-certs\"\nversion = \"3.119\"\nrelease = 2\n\n[[source]]\nname = \"nss\"\nurl = \"https://ftp.mozilla.org/pub/security/nss/releases/NSS_3_119_RTM/src/nss-3.119.tar.gz\"\nsha256 = \"00\"\n";
        let p = plan(recipe, Path::new("r.toml"), "3.125").unwrap().unwrap();
        assert_eq!(p.new_version, "3.125");
        assert_eq!(
            p.new_url,
            "https://ftp.mozilla.org/pub/security/nss/releases/NSS_3_125_RTM/src/nss-3.125.tar.gz"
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

    #[test]
    fn plan_refuses_a_tag_whose_trailing_ordinal_is_not_the_version() {
        // These normalized to their last digit run, and the downgrade guard
        // let them through -- Version::parse reads a suffixed tag as
        // unorderable and judges nothing -- so the recipe bumped to version
        // "1". The first two are live 2026-09-02 rows: libfyaml derived
        // libfyaml-1.tar.gz off v1.0.0-beta1, libxkbcommon xkbcommon-1.tar.gz
        // off xkbcommon-1.14.0-beta1, and both sat on a 404.
        for tag in [
            "v1.0.0-beta1",
            "xkbcommon-1.14.0-beta1",
            "v1.4.7-rc1",
            "RHash-1.4.7-alpha3",
            "v0.9-1",
        ] {
            let msg = match plan(RHASH, Path::new("r"), tag) {
                Err(Error::Bump { message, .. }) => message,
                other => panic!("{tag}: {other:?}"),
            };
            assert!(msg.contains("no version to bump to"), "{tag}: {msg}");
        }
    }

    #[test]
    fn plan_carries_a_bare_prerelease_tag_through_verbatim() {
        // Nothing to strip, so the tag is the version: filed as-is rather
        // than truncated to "1". Whether the watcher should file
        // pre-releases at all is policy, not normalization -- the registry
        // does carry versions like `1.0pre4` and `1.52.1-0`.
        let p = plan(RHASH, Path::new("r"), "1.4.7-rc1").unwrap().unwrap();
        assert_eq!(p.new_version, "1.4.7-rc1");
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
        // Same shape with a v-prefixed tag in a release-asset dir:
        // the tag pair must substitute exactly once, and the
        // /download/ context exempts the dir from major.minor
        // truncation (it carries the full tag).
        let text = corpus_recipe(
            "8.2",
            1,
            "https://github.com/o/readline/releases/download/v8.2/readline-8.2.tar.gz",
        );
        let p = plan(&text, Path::new("r"), "v8.2.13").unwrap().unwrap();
        assert_eq!(
            p.new_url,
            "https://github.com/o/readline/releases/download/v8.2.13/readline-8.2.13.tar.gz"
        );
    }

    #[test]
    fn plan_major_minor_dir_tracks_truncation_kernel_org() {
        // util-linux 2.41 -> 2.42.1 (Anitya back-test HEAD miss):
        // the /v2.41/ dir component tracks major.minor, not the full
        // version -- 2.42.1 lives under /v2.42/.
        let text = corpus_recipe(
            "2.41",
            1,
            "https://www.kernel.org/pub/linux/utils/util-linux/v2.41/util-linux-2.41.tar.xz",
        );
        let p = plan(&text, Path::new("r"), "v2.42.1").unwrap().unwrap();
        assert_eq!(p.new_version, "2.42.1");
        assert_eq!(
            p.new_url,
            "https://www.kernel.org/pub/linux/utils/util-linux/v2.42/util-linux-2.42.1.tar.xz"
        );
    }

    #[test]
    fn plan_major_minor_dir_tracks_truncation_gnome() {
        // libxml2 2.13.8 -> 2.15.3 (Anitya back-test HEAD miss):
        // download.gnome.org keys the dir by bare major.minor.
        let text = corpus_recipe(
            "2.13.8",
            1,
            "https://download.gnome.org/sources/libxml2/2.13/libxml2-2.13.8.tar.xz",
        );
        let p = plan(&text, Path::new("r"), "2.15.3").unwrap().unwrap();
        assert_eq!(
            p.new_url,
            "https://download.gnome.org/sources/libxml2/2.15/libxml2-2.15.3.tar.xz"
        );
    }

    #[test]
    fn plan_bare_major_dir_tracks_gnome_series() {
        // gnome-shell 48.8 -> 50.4: download.gnome.org keys the modern
        // module dirs by the BARE major, which the major.minor pass
        // cannot see ("48.8" never equals the "48" segment). Left
        // unhandled this derived /48/gnome-shell-50.4.tar.xz, a 404,
        // and the whole GNOME desktop sat on 48 reporting "unchanged".
        let text = corpus_recipe(
            "48.8",
            1,
            "https://download.gnome.org/sources/gnome-shell/48/gnome-shell-48.8.tar.xz",
        );
        let p = plan(&text, Path::new("r"), "50.4").unwrap().unwrap();
        assert_eq!(
            p.new_url,
            "https://download.gnome.org/sources/gnome-shell/50/gnome-shell-50.4.tar.xz"
        );
    }

    #[test]
    fn plan_bare_major_dir_inert_within_one_series() {
        // The bare-major pass is armed only when the major changes, so
        // a within-series bump leaves the dir exactly as it was.
        let text = corpus_recipe(
            "48.1",
            1,
            "https://download.gnome.org/sources/gnome-shell/48/gnome-shell-48.1.tar.xz",
        );
        let p = plan(&text, Path::new("r"), "48.8").unwrap().unwrap();
        assert_eq!(
            p.new_url,
            "https://download.gnome.org/sources/gnome-shell/48/gnome-shell-48.8.tar.xz"
        );
    }

    #[test]
    fn plan_bare_major_dir_tracks_a_year_keyed_series() {
        // gweather-locations keys its dir by the year component.
        let text = corpus_recipe(
            "2025.1",
            1,
            "https://download.gnome.org/sources/gweather-locations/2025/gweather-locations-2025.1.tar.xz",
        );
        let p = plan(&text, Path::new("r"), "2026.2").unwrap().unwrap();
        assert_eq!(
            p.new_url,
            "https://download.gnome.org/sources/gweather-locations/2026/gweather-locations-2026.2.tar.xz"
        );
    }

    #[test]
    fn plan_bare_major_dir_still_shielded_behind_download() {
        // A release-asset dir carries the tag, not a truncation; the
        // `download` guard must keep the bare-major pass out of it too.
        let text = corpus_recipe(
            "48.8",
            1,
            "https://github.com/o/r/releases/download/48/r-48.8.tar.gz",
        );
        let p = plan(&text, Path::new("r"), "50.4").unwrap().unwrap();
        assert_eq!(
            p.new_url,
            "https://github.com/o/r/releases/download/48/r-50.4.tar.gz"
        );
    }

    #[test]
    fn major_of_requires_a_numeric_leading_component() {
        assert_eq!(major_of("48.8").as_deref(), Some("48"));
        assert_eq!(major_of("48").as_deref(), Some("48"));
        assert_eq!(major_of("2025.1").as_deref(), Some("2025"));
        assert_eq!(major_of(".5"), None);
        assert_eq!(major_of("v48.8"), None);
        assert_eq!(major_of("x"), None);
    }

    #[test]
    fn plan_major_minor_dir_unchanged_on_patch_bump() {
        // Patch-level bump within one major.minor: the dir stays.
        let text = corpus_recipe(
            "2.13.8",
            1,
            "https://download.gnome.org/sources/libxml2/2.13/libxml2-2.13.8.tar.xz",
        );
        let p = plan(&text, Path::new("r"), "2.13.9").unwrap().unwrap();
        assert_eq!(
            p.new_url,
            "https://download.gnome.org/sources/libxml2/2.13/libxml2-2.13.9.tar.xz"
        );
    }

    #[test]
    fn plan_major_minor_dir_protected_on_patch_bump() {
        // util-linux 2.42 -> 2.42.1 (Anitya back-test HEAD miss,
        // second round): the version pair must not rewrite the
        // /v2.42/ dir to /v2.42.1/ -- it tracks major.minor and the
        // truncations are equal here.
        let text = corpus_recipe(
            "2.42",
            1,
            "https://www.kernel.org/pub/linux/utils/util-linux/v2.42/util-linux-2.42.tar.xz",
        );
        let p = plan(&text, Path::new("r"), "v2.42.1").unwrap().unwrap();
        assert_eq!(
            p.new_url,
            "https://www.kernel.org/pub/linux/utils/util-linux/v2.42/util-linux-2.42.1.tar.xz"
        );
    }

    #[test]
    fn plan_major_minor_leaves_full_version_dirs_alone() {
        // gcc-style full-version dir (gcc-15.1.0/): no segment equals
        // the bare major.minor, so the pass must not fire and the
        // full-version pair rewrites both occurrences.
        let text = corpus_recipe(
            "15.1.0",
            1,
            "https://ftp.gnu.org/gnu/gcc/gcc-15.1.0/gcc-15.1.0.tar.xz",
        );
        let p = plan(&text, Path::new("r"), "16.1.0").unwrap().unwrap();
        assert_eq!(
            p.new_url,
            "https://ftp.gnu.org/gnu/gcc/gcc-16.1.0/gcc-16.1.0.tar.xz"
        );
    }

    #[test]
    fn plan_major_minor_never_rewrites_the_filename() {
        // A two-component version everywhere: outside a /download/
        // release-asset context the dir is read as a major.minor
        // dir (kernel.org convention); the filename always gets the
        // FULL new version.
        let text = corpus_recipe("1.2", 1, "https://x/pub/1.2/foo-1.2.tar.gz");
        let p = plan(&text, Path::new("r"), "1.3.4").unwrap().unwrap();
        assert_eq!(p.new_url, "https://x/pub/1.3/foo-1.3.4.tar.gz");
    }

    #[test]
    fn plan_major_minor_skips_non_dotted_versions() {
        // Date-stamped versions have no major.minor shape; the pass
        // must not invent one (a /20260511/ dir is the full version
        // and the plain pair handles it).
        let text = corpus_recipe(
            "20260511",
            1,
            "https://x/dl/20260511/iana-etc-20260511.tar.gz",
        );
        let p = plan(&text, Path::new("r"), "20260529").unwrap().unwrap();
        assert_eq!(p.new_url, "https://x/dl/20260529/iana-etc-20260529.tar.gz");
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
        // The version is in neither dotted nor underscore form here -- a
        // genuinely version-less url, which cannot be bumped. (An
        // underscore embedding like foo-1_0 *is* rewritten now; see
        // plan_rewrites_underscore_version_in_release_dir.)
        let text = "[recipe]\nname = \"x\"\nversion = \"1.0\"\nrelease = 1\n\n[[source]]\nurl = \"https://x/foo-latest.tar.gz\"\nsha256 = \"abc\"\n";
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
    fn an_empty_version_or_packed_form_terminates() {
        let text = "[recipe]\nname = \"x\"\nversion = \"\"\nrelease = 1\n\n[[source]]\nurl = \"https://h/x-1.0.tar.gz\"\nsha256 = \"0\"\n";
        let err = plan(text, Path::new("r"), "2.0").unwrap_err();
        assert!(matches!(err, Error::Bump { ref message, .. } if message.contains("version is empty")), "{err:?}");
        assert_eq!(substitute_all("abc", &[("", "z"), ("b", "B")]), "aBc");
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
        let p = bump_recipe(dir.path(), &observed, SHA_NEW, None)
            .unwrap()
            .unwrap();
        assert_eq!(p.new_version, "1.4.7");
        let on_disk = fs::read_to_string(recipe_path(dir.path())).unwrap();
        assert!(on_disk.contains("version = \"1.4.7\""));
        assert!(on_disk.contains("release = 1"));
        // Second poll observing the same version: no-op, file untouched.
        assert_eq!(bump_recipe(dir.path(), &observed, SHA_NEW, None).unwrap(), None);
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
        let err = bump_recipe(dir.path(), &observed, SHA_NEW, None).unwrap_err();
        assert!(matches!(err, Error::Read { .. }), "{err:?}");
    }

    #[test]
    fn per_recipe_pack_rewrites_the_packed_url() {
        // sqlite spells the version packed (3.53.2 -> 3530200); the
        // dotted/underscore forms never appear in the url. A per-recipe
        // Lua pack derives the packed pair so the bump rewrites.
        let recipe = "[recipe]\nname = \"sqlite\"\nversion = \"3.53.2\"\nrelease = 3\n\n\
             [[source]]\nurl = \"https://www.sqlite.org/2026/sqlite-autoconf-3530200.tar.gz\"\n\
             sha256 = \"0\"\n";
        let pack = "return string.format('%d%02d%02d00', v.major, v.minor, v.patch)";
        let p = plan_inner(recipe, Path::new("r"), "3.53.3", Some(pack))
            .unwrap()
            .unwrap();
        assert_eq!(p.new_version, "3.53.3");
        assert_eq!(
            p.new_url,
            "https://www.sqlite.org/2026/sqlite-autoconf-3530300.tar.gz"
        );
        // Without the pack the dotted substitution finds nothing to
        // rewrite and the bump fails -- the pre-hook behavior.
        let err = plan_inner(recipe, Path::new("r"), "3.53.3", None).unwrap_err();
        assert!(
            matches!(&err, Error::Bump { message, .. } if message.contains("not found in primary source url")),
            "{err:?}"
        );
    }

    #[test]
    fn a_digit_ending_tag_prefix_is_rewritten_as_one_tag() {
        let recipe = "[recipe]\nname = \"pcre\"\nversion = \"2\"\nrelease = 1\n\n\
             [[source]]\nurl = \"https://h/pcre2-2.tar.gz\"\nsha256 = \"0\"\n";
        let p = plan(recipe, Path::new("r"), "pcre2-3").unwrap().unwrap();
        assert_eq!(p.new_url, "https://h/pcre2-3.tar.gz");
    }

    #[test]
    fn a_bare_tag_dir_follows_a_same_major_bump() {
        let recipe = "[recipe]\nname = \"efivar\"\nversion = \"39\"\nrelease = 1\n\n\
             [[source]]\nurl = \"https://github.com/rhboot/efivar/archive/refs/tags/39/efivar-39.tar.gz\"\n\
             sha256 = \"0\"\n";
        let p = plan(recipe, Path::new("r"), "39.1").unwrap().unwrap();
        assert_eq!(
            p.new_url,
            "https://github.com/rhboot/efivar/archive/refs/tags/39.1/efivar-39.1.tar.gz"
        );
    }

    #[test]
    fn key_of_wants_a_bare_key_before_the_equals() {
        assert_eq!(key_of("  release = 3"), Some("release"));
        assert_eq!(key_of("sha-256_x=\"a\""), Some("sha-256_x"));
        assert_eq!(key_of(" = 3"), None);
        assert_eq!(key_of("a b = 3"), None);
        assert_eq!(key_of("\"q\" = 3"), None);
        assert_eq!(key_of("# release = 3"), None);
        assert_eq!(key_of("release"), None);
    }

    #[test]
    fn replace_int_value_finds_the_digits_after_any_spacing() {
        assert_eq!(replace_int_value("release = 3", 1).as_deref(), Some("release = 1"));
        assert_eq!(replace_int_value("release= 3", 1).as_deref(), Some("release= 1"));
        assert_eq!(replace_int_value("release =  12 # c", 1).as_deref(), Some("release =  1 # c"));
        assert_eq!(replace_int_value("release=3", 10).as_deref(), Some("release=10"));
        assert_eq!(replace_int_value("release = x", 1), None);
    }

    #[test]
    fn verify_names_the_field_that_did_not_take() {
        let plan = BumpPlan {
            old_version: "1.0".into(),
            new_version: "1.1".into(),
            old_release: 2,
            old_url: "https://h/x-1.0.tar.gz".into(),
            new_url: "https://h/x-1.1.tar.gz".into(),
            source_ordinal: 0,
        };
        let text = |version: &str, release: u32, url: &str, sha: &str| {
            format!(
                "[recipe]\nname = \"x\"\nversion = \"{version}\"\nrelease = {release}\n\n\
                 [[source]]\nurl = \"{url}\"\nsha256 = \"{sha}\"\n"
            )
        };
        let ok = text("1.1", 1, "https://h/x-1.1.tar.gz", SHA_NEW);
        verify(&ok, Path::new("r"), &plan, SHA_NEW).unwrap();
        for (bad, what) in [
            (text("1.0", 1, "https://h/x-1.1.tar.gz", SHA_NEW), "version"),
            (text("1.1", 2, "https://h/x-1.1.tar.gz", SHA_NEW), "release"),
            (text("1.1", 1, "https://h/x-1.0.tar.gz", SHA_NEW), "url"),
            (text("1.1", 1, "https://h/x-1.1.tar.gz", "0"), "sha256"),
        ] {
            let err = verify(&bad, Path::new("r"), &plan, SHA_NEW).unwrap_err();
            assert!(
                matches!(&err, Error::Bump { message, .. } if message == &format!("rewrite of {what} did not take")),
                "{err:?}"
            );
        }
    }

    #[test]
    fn per_recipe_pack_error_surfaces_as_a_bump_error() {
        let recipe = "[recipe]\nname = \"x\"\nversion = \"1.2.3\"\nrelease = 1\n\n\
             [[source]]\nurl = \"https://h/x-1.2.3.tar.gz\"\nsha256 = \"0\"\n";
        // A pack that raises (calling a sealed global) must fail the bump.
        let err = plan_inner(recipe, Path::new("r"), "1.2.4", Some("return os.nope()")).unwrap_err();
        assert!(
            matches!(&err, Error::Bump { message, .. } if message.contains("version pack")),
            "{err:?}"
        );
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

    fn write_recipe(dir: &Path, text: &str) -> String {
        std::fs::write(dir.join("recipe.toml"), text).unwrap();
        recipe_body_hash(dir).unwrap()
    }

    #[test]
    fn body_hash_is_invariant_to_version_release_url_sha() {
        let a = tempdir().unwrap();
        let h1 = write_recipe(a.path(), RHASH);
        // Same body, different version/release/url/sha (incl. the literal
        // `version = "9.9"` line living inside the summary block, which
        // must not be blanked) -> identical hash.
        let bumped = RHASH
            .replace("version = \"1.4.6\"", "version = \"1.4.7\"")
            .replace("release = 2", "release = 5")
            .replace("v1.4.6.tar.gz", "v1.4.7.tar.gz")
            .replace(
                "9f6019cfeeae8ace7067ad22da4e4f857bb2cfa6c2deaa2258f55b2227ec937a",
                SHA_NEW,
            );
        let b = tempdir().unwrap();
        let h2 = write_recipe(b.path(), &bumped);
        assert_eq!(h1, h2);
    }

    #[test]
    fn body_hash_changes_when_a_carried_field_changes() {
        let a = tempdir().unwrap();
        let h1 = write_recipe(a.path(), RHASH);
        // Add a build dep -- a carried-forward body change.
        let with_dep = RHASH.replace(
            "    \"filesystem\",\n",
            "    \"filesystem\",\n    \"libffi\",\n",
        );
        let b = tempdir().unwrap();
        let h2 = write_recipe(b.path(), &with_dep);
        assert_ne!(h1, h2);
    }

    #[test]
    fn body_hash_folds_in_patch_blobs() {
        let a = tempdir().unwrap();
        std::fs::write(a.path().join("recipe.toml"), RHASH).unwrap();
        let bare = recipe_body_hash(a.path()).unwrap();
        // Adding a patch blob changes the hash...
        std::fs::create_dir(a.path().join("patches")).unwrap();
        std::fs::write(a.path().join("patches/0001-x.patch"), "hunk\n").unwrap();
        let with_patch = recipe_body_hash(a.path()).unwrap();
        assert_ne!(bare, with_patch);
        // ...and editing its content changes it again.
        std::fs::write(a.path().join("patches/0001-x.patch"), "different\n").unwrap();
        let edited = recipe_body_hash(a.path()).unwrap();
        assert_ne!(with_patch, edited);
    }

    #[test]
    fn a_double_quote_triple_inside_a_literal_block_stays_inert_on_every_walk() {
        let text = "[recipe]\nname = \"x\"\nsummary = '''\nhas \"\"\" inside\nversion = \"9.9\"\nrelease = 99\n'''\nversion = \"1.0\"\nrelease = 3\n\n[[source]]\nurl = \"https://h/x-1.0.tar.gz\"\nsha256 = \"0\"\n";
        let p = plan(text, Path::new("r"), "1.1").unwrap().unwrap();
        let out = apply(text, Path::new("r"), &p, SHA_NEW).unwrap();
        assert!(out.contains("version = \"9.9\"\nrelease = 99\n"), "{out}");
        assert!(out.contains("version = \"1.1\"\nrelease = 1\n"), "{out}");
        let norm = normalize_recipe_body(text);
        assert!(norm.contains("version = \"9.9\"\nrelease = 99\n"), "{norm}");
        assert!(norm.contains("version = \"<bump>\"\nrelease = 0\n"), "{norm}");
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("recipe.toml"), text).unwrap();
        set_release(dir.path(), 7).unwrap();
        let out = std::fs::read_to_string(dir.path().join("recipe.toml")).unwrap();
        assert!(out.contains("release = 99\n") && out.contains("version = \"1.0\"\nrelease = 7\n"), "{out}");
    }

    #[test]
    fn body_hash_surfaces_an_unreadable_patch() {
        use std::os::unix::fs::PermissionsExt;
        let a = tempdir().unwrap();
        std::fs::write(a.path().join("recipe.toml"), RHASH).unwrap();
        std::fs::create_dir(a.path().join("patches")).unwrap();
        let patch = a.path().join("patches/0001-x.patch");
        std::fs::write(&patch, "hunk\n").unwrap();
        std::fs::set_permissions(&patch, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&patch).is_ok() {
            return;
        }
        let err = recipe_body_hash(a.path()).unwrap_err();
        assert!(matches!(err, Error::Read { ref path, .. } if path == &patch), "{err:?}");
    }

    #[test]
    fn set_release_rewrites_only_the_recipe_release() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("recipe.toml"), RHASH).unwrap();
        set_release(dir.path(), 7).unwrap();
        let out = std::fs::read_to_string(dir.path().join("recipe.toml")).unwrap();
        let doc: RecipeDoc = toml::from_str(&out).unwrap();
        assert_eq!(doc.recipe.release, 7);
        // Version and the body are untouched.
        assert_eq!(doc.recipe.version, "1.4.6");
        assert!(out.contains("version = \"9.9\" must never be rewritten"));
    }

    #[test]
    fn set_release_errors_when_no_release_line() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("recipe.toml"),
            "[recipe]\nname = \"x\"\nversion = \"1\"\n",
        )
        .unwrap();
        assert!(set_release(dir.path(), 2).is_err());
    }

    #[test]
    fn body_hash_is_deterministic_across_calls() {
        let a = tempdir().unwrap();
        std::fs::write(a.path().join("recipe.toml"), RHASH).unwrap();
        assert_eq!(
            recipe_body_hash(a.path()).unwrap(),
            recipe_body_hash(a.path()).unwrap()
        );
    }

    #[test]
    fn prefers_rustcrate_reads_the_probe_preference() {
        let p = Path::new("recipe.toml");
        let root =
            "[recipe]\nname=\"ca-trust\"\nversion=\"1\"\nrelease=1\n\n[probes]\npreferred=\"rustcrate\"\n";
        assert!(prefers_rustcrate(root, p).unwrap());
        // A different preferred probe is not a rust root.
        let other =
            "[recipe]\nname=\"x\"\nversion=\"1\"\nrelease=1\n\n[probes]\npreferred=\"autotools\"\n";
        assert!(!prefers_rustcrate(other, p).unwrap());
        // No [probes] table at all.
        let bare = "[recipe]\nname=\"x\"\nversion=\"1\"\nrelease=1\n";
        assert!(!prefers_rustcrate(bare, p).unwrap());
    }
}
