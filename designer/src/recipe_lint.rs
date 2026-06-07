//! Semantic + cross-file lint for a recipe directory.
//!
//! This is the diagnostic layer that sits next to the lexical
//! formatter in [`crate::recipe_fmt`]. Where `recipe_fmt` rewrites a
//! `recipe.toml` into canonical form (auto-fixable, byte-canonical),
//! the checks here report problems that *cannot* be auto-fixed and
//! that the `autobuilder-core` loader does not catch -- either
//! because they span the recipe and its sidecar blobs (the loader
//! only ever sees `recipe.toml`) or because the loader treats the
//! field as free-form.
//!
//! Three severities (errors block, warnings advise, infos note):
//!   L1  patch-missing    ERROR  -- [[patch]].file has no blob in patches/
//!   L2  patch-orphan     WARN   -- a patches/ blob no [[patch]] references
//!   L3  stage-unknown    ERROR  -- [stage].min/max not stage0..native
//!   L4  stage-order      ERROR  -- [stage].min ranks above [stage].max
//!   L5  version-drift    WARN   -- [recipe].version not in any source url
//!   L6  placeholder      WARN   -- a source still carries a "TODO" url/sha256
//!   L7  key-armor        WARN   -- upstream-key.asc is not a PGP pubkey block
//!   L8  key-orphan       WARN   -- upstream-key.asc but no remote source
//!   L9  homepage-missing WARN   -- [recipe].homepage absent or empty
//!                                   (silent when every source is in-tree)
//!
//! L9 was born at info severity during the 2026-06 metadata seeding
//! transition and graduated to a warning once the wave landed. It is
//! silent for in-tree-only recipes (same shape as L5/L8): a
//! urlinux-own packaging construct has no upstream project to point
//! at. Missing `summary` is deliberately not linted -- genuinely
//! optional.
//!
//! The loader's own hard rejections (empty name, bad sha256 shape,
//! url+path ambiguity, reserved env keys, ...) are deliberately not
//! duplicated here: they already fail the build, so re-checking adds
//! no signal.

use std::fmt;
use std::fs;
use std::path::Path;

use crate::error::Error;

/// Diagnostic severity. Errors gate (`designer lint` exits non-zero,
/// promote refuses); warnings are advisory; infos note an improvable
/// gap without implying a mistake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warn,
    Info,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warn => "warn",
            Severity::Info => "info",
        }
    }
}

/// One lint finding against a recipe directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    /// Stable short code (e.g. `"patch-missing"`) for grep/suppress.
    pub code: &'static str,
    pub message: String,
}

impl Diagnostic {
    fn error(code: &'static str, message: String) -> Self {
        Diagnostic { severity: Severity::Error, code, message }
    }
    fn warn(code: &'static str, message: String) -> Self {
        Diagnostic { severity: Severity::Warn, code, message }
    }
    pub fn is_error(&self) -> bool {
        self.severity == Severity::Error
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: [{}] {}", self.severity.as_str(), self.code, self.message)
    }
}

const STAGES: &[&str] = &["stage0", "stage1", "stage2", "native"];

/// Run every semantic + cross-file check against the recipe in `dir`
/// (which must contain a `recipe.toml`). Returns the findings in a
/// stable order; an empty vec means clean. A parse or read failure of
/// `recipe.toml` is an `Err`, not a diagnostic -- the formatter layer
/// surfaces malformed TOML.
pub fn lint_recipe_dir(dir: &Path) -> Result<Vec<Diagnostic>, Error> {
    let recipe_path = dir.join("recipe.toml");
    let text = fs::read_to_string(&recipe_path).map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("read {}: {e}", recipe_path.display()),
    })?;
    let doc: toml::Value = toml::from_str(&text).map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("parse: {e}"),
    })?;

    let mut out = Vec::new();
    check_patches(dir, &doc, &mut out);
    check_stage(&doc, &mut out);
    check_version_drift(&doc, &mut out);
    check_placeholders(&doc, &mut out);
    check_upstream_key(dir, &doc, &mut out);
    check_homepage(&doc, &mut out);
    Ok(out)
}

fn sources(doc: &toml::Value) -> Vec<&toml::Value> {
    doc.get("source")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

fn str_field<'a>(tbl: &'a toml::Value, key: &str) -> Option<&'a str> {
    tbl.get(key).and_then(|v| v.as_str())
}

fn source_label(src: &toml::Value) -> String {
    str_field(src, "name").unwrap_or("bin").to_string()
}

/// L1 / L2: every `[[patch]].file` must resolve to a blob under
/// `patches/`, and every blob under `patches/` should be referenced.
fn check_patches(dir: &Path, doc: &toml::Value, out: &mut Vec<Diagnostic>) {
    let patches_dir = dir.join("patches");
    let referenced: Vec<String> = doc
        .get("patch")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|p| str_field(p, "file").map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    for file in &referenced {
        if !patches_dir.join(file).is_file() {
            out.push(Diagnostic::error(
                "patch-missing",
                format!("[[patch]] file = {file:?} has no blob at patches/{file}"),
            ));
        }
    }

    // Orphan blobs: any *.patch on disk no [[patch]] names. A patches/
    // dir with non-patch files is left alone (it may hold a series
    // note or similar); only `.patch` blobs are series members.
    if let Ok(entries) = fs::read_dir(&patches_dir) {
        let mut orphans: Vec<String> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".patch") && !referenced.contains(&name) {
                orphans.push(name);
            }
        }
        orphans.sort();
        for name in orphans {
            out.push(Diagnostic::warn(
                "patch-orphan",
                format!("patches/{name} is not referenced by any [[patch]]"),
            ));
        }
    }
}

/// L3 / L4: `[stage].min` / `max` must be one of the known stage
/// names, and min must not rank above max.
fn check_stage(doc: &toml::Value, out: &mut Vec<Diagnostic>) {
    let Some(stage) = doc.get("stage") else { return };
    let rank = |key: &str| -> Option<Result<usize, ()>> {
        str_field(stage, key).map(|v| STAGES.iter().position(|s| *s == v).ok_or(()))
    };

    let mut bad = false;
    for key in ["min", "max"] {
        if let Some(Err(())) = rank(key) {
            bad = true;
            let v = str_field(stage, key).unwrap_or("");
            out.push(Diagnostic::error(
                "stage-unknown",
                format!(
                    "[stage].{key} = {v:?} is not a known stage (expected one of {})",
                    STAGES.join(", ")
                ),
            ));
        }
    }
    if bad {
        return;
    }
    if let (Some(Ok(mn)), Some(Ok(mx))) = (rank("min"), rank("max")) {
        if mn > mx {
            out.push(Diagnostic::error(
                "stage-order",
                format!(
                    "[stage].min = {:?} ranks above max = {:?}",
                    str_field(stage, "min").unwrap_or(""),
                    str_field(stage, "max").unwrap_or("")
                ),
            ));
        }
    }
}

/// L5: the recipe version should appear in a remote source url -- the
/// classic half-done bump (version field changed, tarball url not, or
/// vice versa). Only fires when there is at least one remote source
/// and none of their urls contain the version string.
fn check_version_drift(doc: &toml::Value, out: &mut Vec<Diagnostic>) {
    let version = doc
        .get("recipe")
        .and_then(|r| str_field(r, "version"))
        .unwrap_or("");
    if version.is_empty() {
        return;
    }
    // Skip placeholder urls -- the `placeholder` check owns those, and
    // a "TODO" url would always (uselessly) trip drift too.
    let remote_urls: Vec<&str> = sources(doc)
        .iter()
        .filter_map(|s| str_field(s, "url"))
        .filter(|u| !u.trim().eq_ignore_ascii_case("todo"))
        .collect();
    if remote_urls.is_empty() {
        return;
    }
    if !remote_urls.iter().any(|u| u.contains(version)) {
        out.push(Diagnostic::warn(
            "version-drift",
            format!(
                "[recipe].version = {version:?} does not appear in any [[source]].url; \
                 a version bump may have missed the source"
            ),
        ));
    }
}

/// L6: a source left with a `"TODO"` url or sha256 (the skeleton's
/// placeholders) -- a half-filled recipe committed by accident.
fn check_placeholders(doc: &toml::Value, out: &mut Vec<Diagnostic>) {
    for src in sources(doc) {
        for key in ["url", "sha256"] {
            if let Some(v) = str_field(src, key) {
                if v.trim().eq_ignore_ascii_case("todo") {
                    out.push(Diagnostic::warn(
                        "placeholder",
                        format!(
                            "[[source]] {:?} still has a placeholder {key} = {v:?}",
                            source_label(src)
                        ),
                    ));
                }
            }
        }
    }
}

/// L7 / L8: if an `upstream-key.asc` sidecar is present it must be a
/// PGP public-key block, and there must be a remote source for it to
/// verify (an all-in-tree recipe never fetches, so a pubkey is dead).
fn check_upstream_key(dir: &Path, doc: &toml::Value, out: &mut Vec<Diagnostic>) {
    let key_path = dir.join("upstream-key.asc");
    if !key_path.is_file() {
        return;
    }
    match fs::read_to_string(&key_path) {
        Ok(body) if !body.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----") => {
            out.push(Diagnostic::warn(
                "key-armor",
                "upstream-key.asc is not an armored PGP public-key block".to_string(),
            ));
        }
        Ok(_) => {}
        Err(e) => {
            out.push(Diagnostic::warn(
                "key-armor",
                format!("upstream-key.asc could not be read: {e}"),
            ));
        }
    }
    let has_remote = sources(doc).iter().any(|s| s.get("url").is_some());
    if !has_remote {
        out.push(Diagnostic::warn(
            "key-orphan",
            "upstream-key.asc is present but no [[source]] is remote (nothing to verify)"
                .to_string(),
        ));
    }
}

/// L9: `[recipe].homepage` absent or empty. Silent when every source
/// is in-tree -- a urlinux-own packaging construct has no upstream
/// project to point at (the L5/L8 in-tree-silence shape).
fn check_homepage(doc: &toml::Value, out: &mut Vec<Diagnostic>) {
    let has_remote = sources(doc).iter().any(|s| s.get("url").is_some());
    if !has_remote {
        return;
    }
    let homepage = doc
        .get("recipe")
        .and_then(|r| str_field(r, "homepage"))
        .unwrap_or("");
    if homepage.trim().is_empty() {
        out.push(Diagnostic::warn(
            "homepage-missing",
            "[recipe] has no homepage; add the project landing page (https://...)".to_string(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write_recipe(dir: &Path, body: &str) {
        fs::write(dir.join("recipe.toml"), body).unwrap();
    }

    fn codes(diags: &[Diagnostic]) -> Vec<&str> {
        diags.iter().map(|d| d.code).collect()
    }

    const HEADER: &str = "[recipe]\nname = \"m4\"\nversion = \"1.4.19\"\nrelease = 1\nhomepage = \"https://www.gnu.org/software/m4/\"\nlicense_hint = \"GPL-3.0-or-later\"\n";

    #[test]
    fn clean_recipe_has_no_diagnostics() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            &format!(
                "{HEADER}\n[[source]]\nname = \"main\"\nurl = \"https://x/m4-1.4.19.tar.gz\"\nsha256 = \"abc\"\n"
            ),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert!(diags.is_empty(), "{diags:?}");
    }

    #[test]
    fn patch_missing_is_error() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            &format!("{HEADER}\n[[source]]\npath = \"source\"\n\n[[patch]]\nfile = \"0001-x.patch\"\nstrip = 1\nstage = \"build\"\n"),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["patch-missing"]);
        assert!(diags[0].is_error());
    }

    #[test]
    fn patch_present_is_clean_orphan_is_warn() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("patches")).unwrap();
        fs::write(dir.path().join("patches/0001-x.patch"), "diff").unwrap();
        fs::write(dir.path().join("patches/0002-orphan.patch"), "diff").unwrap();
        write_recipe(
            dir.path(),
            &format!("{HEADER}\n[[source]]\npath = \"source\"\n\n[[patch]]\nfile = \"0001-x.patch\"\nstrip = 1\nstage = \"build\"\n"),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["patch-orphan"]);
        assert_eq!(diags[0].severity, Severity::Warn);
        assert!(diags[0].message.contains("0002-orphan.patch"));
    }

    #[test]
    fn stage_unknown_value_is_error() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            &format!("{HEADER}\n[[source]]\npath = \"source\"\n\n[stage]\nmin = \"satge1\"\nmax = \"native\"\n"),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["stage-unknown"]);
        assert!(diags[0].is_error());
    }

    #[test]
    fn stage_min_above_max_is_error() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            &format!("{HEADER}\n[[source]]\npath = \"source\"\n\n[stage]\nmin = \"stage2\"\nmax = \"stage0\"\n"),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["stage-order"]);
    }

    #[test]
    fn stage_valid_range_is_clean() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            &format!("{HEADER}\n[[source]]\npath = \"source\"\n\n[stage]\nmin = \"stage0\"\nmax = \"stage2\"\n"),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert!(diags.is_empty(), "{diags:?}");
    }

    #[test]
    fn version_drift_warns_when_url_lacks_version() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            &format!("{HEADER}\n[[source]]\nname = \"main\"\nurl = \"https://x/m4-9.9.9.tar.gz\"\nsha256 = \"abc\"\n"),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["version-drift"]);
    }

    #[test]
    fn version_drift_silent_for_intree_only() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(dir.path(), &format!("{HEADER}\n[[source]]\npath = \"source\"\n"));
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert!(diags.is_empty(), "{diags:?}");
    }

    #[test]
    fn placeholder_todo_warns() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            &format!("{HEADER}\n[[source]]\nname = \"main\"\nurl = \"TODO\"\nsha256 = \"TODO\"\n"),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["placeholder", "placeholder"]);
        assert!(diags.iter().all(|d| d.severity == Severity::Warn));
    }

    #[test]
    fn upstream_key_malformed_and_orphan() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("upstream-key.asc"), "not a key").unwrap();
        write_recipe(dir.path(), &format!("{HEADER}\n[[source]]\npath = \"source\"\n"));
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["key-armor", "key-orphan"]);
    }

    #[test]
    fn upstream_key_valid_with_remote_is_clean() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("upstream-key.asc"),
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n",
        )
        .unwrap();
        write_recipe(
            dir.path(),
            &format!("{HEADER}\n[[source]]\nname = \"main\"\nurl = \"https://x/m4-1.4.19.tar.gz\"\nsha256 = \"abc\"\n"),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert!(diags.is_empty(), "{diags:?}");
    }

    #[test]
    fn homepage_missing_is_warn() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            "[recipe]\nname = \"m4\"\nversion = \"1.4.19\"\nrelease = 1\nlicense_hint = \"GPL-3.0-or-later\"\n\n[[source]]\nname = \"main\"\nurl = \"https://x/m4-1.4.19.tar.gz\"\nsha256 = \"abc\"\n",
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["homepage-missing"]);
        assert_eq!(diags[0].severity, Severity::Warn);
        assert!(!diags[0].is_error());
    }

    #[test]
    fn homepage_empty_is_warn() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            "[recipe]\nname = \"m4\"\nversion = \"9.9.9\"\nrelease = 1\nhomepage = \"\"\nlicense_hint = \"GPL-3.0-or-later\"\n\n[[source]]\nname = \"main\"\nurl = \"https://x/m4-9.9.9.tar.gz\"\nsha256 = \"abc\"\n",
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["homepage-missing"]);
        assert_eq!(diags[0].severity, Severity::Warn);
    }

    #[test]
    fn homepage_missing_silent_for_intree_only() {
        // urlinux-own packaging constructs (filesystem, os-release,
        // sysusers) fetch nothing; no upstream means no homepage nag.
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            "[recipe]\nname = \"os-release\"\nversion = \"0.1.0\"\nrelease = 1\nlicense_hint = \"Apache-2.0\"\n\n[[source]]\npath = \"source\"\n",
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert!(diags.is_empty(), "{diags:?}");
    }

    #[test]
    fn missing_summary_is_not_linted() {
        // HEADER has homepage but no summary: clean. summary is
        // genuinely optional, only homepage gets the L9 nudge.
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            &format!(
                "{HEADER}\n[[source]]\nname = \"main\"\nurl = \"https://x/m4-1.4.19.tar.gz\"\nsha256 = \"abc\"\n"
            ),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert!(diags.is_empty(), "{diags:?}");
    }

    #[test]
    fn missing_recipe_is_err() {
        let dir = tempfile::tempdir().unwrap();
        assert!(lint_recipe_dir(dir.path()).is_err());
    }

    #[test]
    fn display_format_is_stable() {
        let d = Diagnostic::error("patch-missing", "x".to_string());
        assert_eq!(d.to_string(), "error: [patch-missing] x");
    }
}
