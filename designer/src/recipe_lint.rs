//! Semantic and cross-file recipe checks the formatter and the autobuilder-core loader do not make.
//! Rule table (L1-L16) and rationale: "Recipe lint" in docs/components/designer.md.

use std::fmt;
use std::fs;
use std::path::Path;

use crate::error::Error;

/// Errors gate (`designer lint` exits non-zero, promote refuses); warnings are advisory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warn,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warn => "warn",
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

/// Findings in a stable order; an unreadable or unparsable `recipe.toml` is an `Err`, not a diagnostic.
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
    check_version_drift(&doc, &mut out);
    check_placeholders(&doc, &mut out);
    check_upstream_key(dir, &doc, &mut out);
    check_homepage(&doc, &mut out);
    check_description(&doc, &mut out);
    check_license(&doc, &mut out);
    check_deps_coordinates(&doc, &mut out);
    check_rust_name(&doc, &mut out);
    check_source_names(&doc, &mut out);
    Ok(out)
}

/// L14: a warning, since a crates.io crate may be an exempt binary tool; the build enforces the exact rule.
fn check_rust_name(doc: &toml::Value, out: &mut Vec<Diagnostic>) {
    let Some(name) = doc.get("recipe").and_then(|r| str_field(r, "name")) else {
        return;
    };
    if name.starts_with("rust-") {
        return;
    }
    let from_crates_io = sources(doc)
        .filter_map(|s| str_field(s, "url"))
        .any(|u| u.contains("crates.io/crates/"));
    if from_crates_io {
        out.push(Diagnostic::warn(
            "rust-name",
            format!(
                "recipe {name:?} packages a crates.io crate but is not named `rust-{name}`; a compiled crate library package must carry the `rust-` prefix (a binary tool is exempt -- the build enforces the exact rule)"
            ),
        ));
    }
}

fn sources(doc: &toml::Value) -> impl Iterator<Item = &toml::Value> {
    doc.get("source").and_then(|v| v.as_array()).into_iter().flatten()
}

fn has_remote_source(doc: &toml::Value) -> bool {
    sources(doc).any(|s| s.get("url").is_some())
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
        let p = Path::new(file);
        if p.is_absolute() || p.components().any(|c| c == std::path::Component::ParentDir) {
            out.push(Diagnostic::error(
                "patch-missing",
                format!("[[patch]] file = {file:?} must name a blob inside patches/"),
            ));
        } else if !patches_dir.join(file).is_file() {
            out.push(Diagnostic::error(
                "patch-missing",
                format!("[[patch]] file = {file:?} has no blob at patches/{file}"),
            ));
        }
    }

    // Only `.patch` blobs are series members; other files in patches/ may be notes.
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

/// L5: no remote source url contains the version -- the half-done bump.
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

/// L7 / L8: `upstream-key.asc` must be a PGP pubkey block and have a remote source to verify.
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
    if !has_remote_source(doc) {
        out.push(Diagnostic::warn(
            "key-orphan",
            "upstream-key.asc is present but no [[source]] is remote (nothing to verify)"
                .to_string(),
        ));
    }
}

/// L9: silent when every source is in-tree: an own packaging construct has no upstream to point at.
fn check_homepage(doc: &toml::Value, out: &mut Vec<Diagnostic>) {
    if !has_remote_source(doc) {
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

/// L10 / L11: the markers are the misfile shapes the 2026-06 tree audit observed.
fn check_description(doc: &toml::Value, out: &mut Vec<Diagnostic>) {
    let description = doc
        .get("recipe")
        .and_then(|r| str_field(r, "description"))
        .unwrap_or("")
        .trim();
    if description.is_empty() {
        out.push(Diagnostic::warn(
            "description-missing",
            "[recipe] has no description; add one line of end-user text \
             (what does this package do)"
                .to_string(),
        ));
        return;
    }
    if let Some(marker) = provenance_marker(description) {
        out.push(Diagnostic::warn(
            "description-provenance",
            format!(
                "[recipe].description contains {marker}; description is end-user \
                 text (what does this package do) -- provenance and build notes \
                 belong in [[source]] comments or the commit message"
            ),
        ));
    }
}

/// L12: only a non-empty hint is checked; the loader already rejects a missing one.
fn check_license(doc: &toml::Value, out: &mut Vec<Diagnostic>) {
    let hint = doc
        .get("recipe")
        .and_then(|r| str_field(r, "license_hint"))
        .unwrap_or("")
        .trim();
    if hint.is_empty() {
        return;
    }
    if let Err(e) = spdx::Expression::parse(hint) {
        out.push(Diagnostic::error(
            "license-invalid-spdx",
            format!(
                "[recipe].license_hint {hint:?} is not a valid SPDX expression \
                 ({}); use an SPDX id/expression or the LicenseRef-<id> escape \
                 hatch for a custom license",
                e.reason
            ),
        ));
    }
}

/// L15: a bare name is redundant only when the floor stages every build-relevant subpackage of it;
/// the recipe's own name (a self-bootstrapping `host_only`) is never a restatement.
pub fn check_floor(toml_text: &str, floor: &crate::dispatcher::BuildFloor) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    if floor.wholesale {
        return out;
    }
    let Ok(doc) = toml::from_str::<toml::Value>(toml_text) else {
        return out;
    };
    let Some(deps) = doc.get("build_deps") else {
        return out;
    };
    let own = doc.get("recipe").and_then(|r| str_field(r, "name"));
    for field in ["needed", "host_only"] {
        let Some(arr) = deps.get(field).and_then(|v| v.as_array()) else {
            continue;
        };
        for tok in arr.iter().filter_map(|t| t.as_str()) {
            let (name, sub) = match tok.split_once('/') {
                Some((n, s)) => (n, Some(s)),
                None => (tok, None),
            };
            if Some(name) == own {
                continue;
            }
            let redundant = match sub {
                Some(sub) => floor.stages(name, sub),
                None => floor.restating_adds(name).is_some_and(|adds| adds.is_empty()),
            };
            if redundant {
                out.push(Diagnostic::warn(
                    "deps-restates-floor",
                    format!(
                        "[build_deps].{field} `{tok}` adds nothing: the build floor already \
                         stages everything it would; drop it"
                    ),
                ));
            }
        }
    }
    out
}

/// L16: the loader rejects this too, but only once a build parses the recipe.
fn check_source_names(doc: &toml::Value, out: &mut Vec<Diagnostic>) {
    let mut seen = std::collections::BTreeMap::<&str, usize>::new();
    for src in sources(doc) {
        *seen.entry(str_field(src, "name").unwrap_or("main")).or_default() += 1;
    }
    for (name, n) in seen.into_iter().filter(|(_, n)| *n > 1) {
        out.push(Diagnostic::error(
            "source-name-duplicate",
            format!(
                "{n} [[source]] entries are named {name:?} (an unnamed source is \"main\"); \
                 source names must be unique"
            ),
        ));
    }
}

/// L13: a bare token lowers to a `package:` capability nothing provides, silently unsatisfiable.
fn check_deps_coordinates(doc: &toml::Value, out: &mut Vec<Diagnostic>) {
    let Some(deps) = doc.get("deps") else { return };
    for field in ["extra_requires", "extra_conflicts"] {
        let Some(arr) = deps.get(field).and_then(|v| v.as_array()) else {
            continue;
        };
        for tok in arr {
            let Some(s) = tok.as_str() else { continue };
            let is_coordinate = s
                .split_once('/')
                .is_some_and(|(name, sub)| !name.is_empty() && !sub.is_empty());
            if !is_coordinate {
                out.push(Diagnostic::error(
                    "deps-bare-package",
                    format!(
                        "[deps].{field} entry {s:?} is a bare package name; a \
                         package capability must be a name/subpkg coordinate \
                         (e.g. \"{s}/bin\" for the primary runnable). {field} \
                         applies to every subpackage; to scope the edge to one \
                         subpackage, use [deps.subpackage_requires] instead \
                         (e.g. bin = [\"{s}/bin\"])"
                    ),
                ));
            }
        }
    }
}

/// Returns what kind of provenance/build-note content the
/// description carries, or `None` when it reads clean.
fn provenance_marker(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    for needle in ["gpg-verified", "pgp-verified", "gpg verified", "goodsig"] {
        if lower.contains(needle) {
            return Some("a signature-verification note");
        }
    }
    for needle in ["sha256", "sha512", "sha-256", "sha-512"] {
        if lower.contains(needle) {
            return Some("a checksum note");
        }
    }
    if has_word(&lower, "tofu") {
        return Some("a trust-on-first-use note");
    }
    if has_hex_fingerprint(text) {
        return Some("a key fingerprint");
    }
    if has_wave_label(text) {
        return Some("a build-wave label");
    }
    if lower.contains(" release of ") || lower.contains("release tarball") {
        return Some("a \"release of\" tautology (where the tarball came from, not what it does)");
    }
    if has_word(&lower, "dep") || has_word(&lower, "deps") {
        return Some("dependency rationale");
    }
    None
}

/// Word match with non-alphanumeric boundaries on both sides.
fn has_word(lower: &str, word: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut from = 0;
    while let Some(pos) = lower[from..].find(word) {
        let start = from + pos;
        let end = start + word.len();
        let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

/// A >= 8 char hex run mixing digits and letters (a key id or hash); "deadline" and "20260605" do not count.
fn has_hex_fingerprint(text: &str) -> bool {
    for token in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.len() >= 8
            && token.bytes().all(|b| b.is_ascii_hexdigit())
            && token.bytes().any(|b| b.is_ascii_digit())
            && token.bytes().any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'))
        {
            return true;
        }
    }
    false
}

/// The seeding waves' internal labels: the word "wave" followed by a
/// single capital letter ("Wave D", "Wave E; ...").
fn has_wave_label(text: &str) -> bool {
    let bytes = text.as_bytes();
    let lower = text.to_ascii_lowercase();
    let mut from = 0;
    while let Some(pos) = lower[from..].find("wave ") {
        let start = from + pos;
        let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let letter = start + 5;
        if left_ok
            && letter < bytes.len()
            && bytes[letter].is_ascii_uppercase()
            && (letter + 1 == bytes.len() || !bytes[letter + 1].is_ascii_alphanumeric())
        {
            return true;
        }
        from = start + 1;
    }
    false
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

    const HEADER: &str = "[recipe]\nname = \"m4\"\nversion = \"1.4.19\"\nrelease = 1\ndescription = \"GNU m4 macro processor\"\nhomepage = \"https://www.gnu.org/software/m4/\"\nlicense_hint = \"GPL-3.0-or-later\"\n";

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
    fn duplicate_source_names_are_an_error() {
        let src = |name: &str| format!("\n[[source]]\n{name}url = \"https://x/m4-1.4.19.tar.gz\"\nsha256 = \"abc\"\n");
        for (a, b) in [("", ""), ("", "name = \"main\"\n"), ("name = \"gl\"\n", "name = \"gl\"\n")] {
            let dir = tempfile::tempdir().unwrap();
            write_recipe(dir.path(), &format!("{HEADER}{}{}", src(a), src(b)));
            let diags = lint_recipe_dir(dir.path()).unwrap();
            assert_eq!(codes(&diags), vec!["source-name-duplicate"], "{a:?} {b:?}");
            assert!(diags[0].is_error());
        }
        let dir = tempfile::tempdir().unwrap();
        write_recipe(dir.path(), &format!("{HEADER}{}{}", src(""), src("name = \"gl\"\n")));
        assert!(lint_recipe_dir(dir.path()).unwrap().is_empty());
    }

    #[test]
    fn crates_io_recipe_without_rust_prefix_warns() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            "[recipe]\nname = \"sha2\"\nversion = \"0.10.9\"\nrelease = 1\ndescription = \"SHA-2 hash functions\"\nhomepage = \"https://github.com/RustCrypto/hashes\"\nlicense_hint = \"MIT OR Apache-2.0\"\n\n[[source]]\nname = \"main\"\nurl = \"https://static.crates.io/crates/sha2/sha2-0.10.9.crate\"\nsha256 = \"abc\"\n",
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert!(codes(&diags).contains(&"rust-name"), "{diags:?}");
        assert_eq!(diags.iter().find(|d| d.code == "rust-name").unwrap().severity, Severity::Warn);
    }

    #[test]
    fn rust_prefixed_crate_and_non_crate_tool_do_not_warn() {
        // rust- prefixed crate library: clean.
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            "[recipe]\nname = \"rust-sha2\"\nversion = \"0.10.9\"\nrelease = 1\ndescription = \"SHA-2 hash functions\"\nhomepage = \"https://github.com/RustCrypto/hashes\"\nlicense_hint = \"MIT OR Apache-2.0\"\n\n[[source]]\nname = \"main\"\nurl = \"https://static.crates.io/crates/sha2/sha2-0.10.9.crate\"\nsha256 = \"abc\"\n",
        );
        assert!(!codes(&lint_recipe_dir(dir.path()).unwrap()).contains(&"rust-name"));

        // A tool from a non-crates.io source (github archive) is exempt.
        let dir2 = tempfile::tempdir().unwrap();
        write_recipe(
            dir2.path(),
            "[recipe]\nname = \"ca-trust\"\nversion = \"1.0.0\"\nrelease = 1\ndescription = \"TLS trust store tool\"\nhomepage = \"https://github.com/sofar/ca-trust\"\nlicense_hint = \"GPL-3.0-or-later\"\n\n[[source]]\nname = \"main\"\nurl = \"https://github.com/sofar/ca-trust/archive/refs/tags/v1.0.0.tar.gz\"\nsha256 = \"abc\"\n",
        );
        assert!(!codes(&lint_recipe_dir(dir2.path()).unwrap()).contains(&"rust-name"));
    }

    #[test]
    fn bare_extra_requires_token_is_error() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            &format!(
                "{HEADER}\n[[source]]\npath = \"source\"\n\n[deps]\nextra_requires = [\n    \"expect\",\n]\n"
            ),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["deps-bare-package"]);
        assert_eq!(diags[0].severity, Severity::Error);
        assert!(diags[0].message.contains("expect/bin"), "{}", diags[0].message);
        // The message steers toward subpackage_requires for scoping.
        assert!(
            diags[0].message.contains("subpackage_requires"),
            "{}",
            diags[0].message
        );
    }

    #[test]
    fn bare_extra_conflicts_token_is_error() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            &format!(
                "{HEADER}\n[[source]]\npath = \"source\"\n\n[deps]\nextra_conflicts = [\n    \"oldpkg\",\n]\n"
            ),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["deps-bare-package"]);
    }

    #[test]
    fn coordinate_extra_requires_token_is_clean() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            &format!(
                "{HEADER}\n[[source]]\npath = \"source\"\n\n[deps]\nextra_requires = [\n    \"expect/bin\",\n    \"other/lib\",\n]\n"
            ),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert!(diags.is_empty(), "{diags:?}");
    }

    #[test]
    fn nested_subpkg_coordinate_is_clean() {
        // A nested subpkg name (lang/bg) is a valid coordinate: the split
        // is on the FIRST slash, name=pkg, sub=lang/bg.
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            &format!(
                "{HEADER}\n[[source]]\npath = \"source\"\n\n[deps]\nextra_requires = [\n    \"gettext/lang/bg\",\n]\n"
            ),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert!(diags.is_empty(), "{diags:?}");
    }

    #[test]
    fn license_invalid_spdx_is_error() {
        // An invalid SPDX license_hint (here the crates.io slash shorthand's
        // wrong-cased cousin) must GATE: it lowers verbatim into the manifest
        // aggregate, and pkg-format's parser rejects it -- an artifact whose
        // pkg-meta cannot be re-parsed reads as "absent" and silently strands
        // every dependent. Caught at author time as an error, not a warning.
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            "[recipe]\nname = \"m4\"\nversion = \"1.4.19\"\nrelease = 1\ndescription = \"GNU m4 macro processor\"\nlicense_hint = \"mit\"\n\n[[source]]\npath = \"source\"\n",
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["license-invalid-spdx"]);
        assert_eq!(diags[0].severity, Severity::Error);
    }

    #[test]
    fn license_slash_shorthand_is_error() {
        // The exact form that stranded rust-version_check et al.: crates.io's
        // legacy `A/B` shorthand for `A OR B` is not valid SPDX.
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            "[recipe]\nname = \"m4\"\nversion = \"1.4.19\"\nrelease = 1\ndescription = \"GNU m4 macro processor\"\nlicense_hint = \"MIT/Apache-2.0\"\n\n[[source]]\npath = \"source\"\n",
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["license-invalid-spdx"]);
        assert_eq!(diags[0].severity, Severity::Error);
    }

    #[test]
    fn license_deprecated_id_is_error() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            "[recipe]\nname = \"m4\"\nversion = \"1.4.19\"\nrelease = 1\ndescription = \"GNU m4 macro processor\"\nlicense_hint = \"GPL-3.0\"\n\n[[source]]\npath = \"source\"\n",
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["license-invalid-spdx"]);
        assert_eq!(diags[0].severity, Severity::Error);
    }

    #[test]
    fn license_ref_escape_hatch_is_clean() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            "[recipe]\nname = \"vendorthing\"\nversion = \"1.0\"\nrelease = 1\ndescription = \"A vendored component\"\nlicense_hint = \"LicenseRef-Vendor-EULA\"\n\n[[source]]\npath = \"source\"\n",
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert!(diags.is_empty(), "{diags:?}");
    }

    #[test]
    fn license_valid_expression_is_clean() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            &format!("{HEADER}\n[[source]]\npath = \"source\"\n"),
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
    fn patch_outside_patches_dir_is_error() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("patches")).unwrap();
        fs::write(dir.path().join("x.patch"), "diff").unwrap();
        let outside = dir.path().join("x.patch").display().to_string();
        for file in ["../x.patch", outside.as_str()] {
            write_recipe(
                dir.path(),
                &format!("{HEADER}\n[[source]]\npath = \"source\"\n\n[[patch]]\nfile = {file:?}\nstrip = 1\nstage = \"build\"\n"),
            );
            let diags = lint_recipe_dir(dir.path()).unwrap();
            assert_eq!(codes(&diags), vec!["patch-missing"], "{file}");
            assert!(diags[0].message.contains("inside patches/"), "{file}: {diags:?}");
        }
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
    fn upstream_key_that_cannot_be_read_warns() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("upstream-key.asc"), [0xff, 0xfe]).unwrap();
        write_recipe(
            dir.path(),
            &format!("{HEADER}\n[[source]]\nname = \"main\"\nurl = \"https://x/m4-1.4.19.tar.gz\"\nsha256 = \"abc\"\n"),
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["key-armor"]);
        assert!(diags[0].message.contains("could not be read"), "{diags:?}");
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
            "[recipe]\nname = \"m4\"\nversion = \"1.4.19\"\nrelease = 1\ndescription = \"GNU m4 macro processor\"\nlicense_hint = \"GPL-3.0-or-later\"\n\n[[source]]\nname = \"main\"\nurl = \"https://x/m4-1.4.19.tar.gz\"\nsha256 = \"abc\"\n",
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
            "[recipe]\nname = \"m4\"\nversion = \"9.9.9\"\nrelease = 1\ndescription = \"GNU m4 macro processor\"\nhomepage = \"\"\nlicense_hint = \"GPL-3.0-or-later\"\n\n[[source]]\nname = \"main\"\nurl = \"https://x/m4-9.9.9.tar.gz\"\nsha256 = \"abc\"\n",
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["homepage-missing"]);
        assert_eq!(diags[0].severity, Severity::Warn);
    }

    #[test]
    fn homepage_missing_silent_for_intree_only() {
        // Ur Project-own packaging constructs (filesystem, os-release,
        // sysusers) fetch nothing; no upstream means no homepage nag.
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            "[recipe]\nname = \"os-release\"\nversion = \"0.1.0\"\nrelease = 1\ndescription = \"Distro identity strings (os-release(5))\"\nlicense_hint = \"Apache-2.0\"\n\n[[source]]\npath = \"source\"\n",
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

    fn lint_description(desc: &str) -> Vec<Diagnostic> {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            &format!(
                "[recipe]\nname = \"m4\"\nversion = \"1.4.19\"\nrelease = 1\ndescription = \"{desc}\"\nhomepage = \"https://x\"\nlicense_hint = \"GPL-3.0-or-later\"\n\n[[source]]\nname = \"main\"\nurl = \"https://x/m4-1.4.19.tar.gz\"\nsha256 = \"abc\"\n"
            ),
        );
        lint_recipe_dir(dir.path()).unwrap()
    }

    #[test]
    fn description_missing_is_warn() {
        let dir = tempfile::tempdir().unwrap();
        write_recipe(
            dir.path(),
            "[recipe]\nname = \"m4\"\nversion = \"1.4.19\"\nrelease = 1\nhomepage = \"https://x\"\nlicense_hint = \"GPL-3.0-or-later\"\n\n[[source]]\nname = \"main\"\nurl = \"https://x/m4-1.4.19.tar.gz\"\nsha256 = \"abc\"\n",
        );
        let diags = lint_recipe_dir(dir.path()).unwrap();
        assert_eq!(codes(&diags), vec!["description-missing"]);
        assert_eq!(diags[0].severity, Severity::Warn);
    }

    #[test]
    fn description_empty_is_warn() {
        let diags = lint_description("  ");
        assert_eq!(codes(&diags), vec!["description-missing"]);
    }

    #[test]
    fn description_provenance_markers_warn() {
        // One probe per marker class, all lifted from the 2026-06
        // tree audit's real misfiles.
        for (desc, marker) in [
            ("GPG-verified Werner Koch dist key", "signature-verification"),
            ("signed tarball, GOODSIG from upstream", "signature-verification"),
            ("sha512 matches fc43 sources, github archive", "checksum"),
            ("sha256 cross-checked against maintainer signature", "checksum"),
            ("pinned via TOFU off python.org TLS", "trust-on-first-use"),
            ("verified against key 325B54E4 of the maintainer", "key fingerprint"),
            ("subkey 022166C0FF3C84E3 of the release manager", "key fingerprint"),
            ("Wave E; latest stable tag", "build-wave"),
            ("canonical GNU release of bash", "tautology"),
            ("release tarball from upstream besser82", "tautology"),
            ("cmake dep; fast hashing for cmake's self-test", "dependency rationale"),
            ("kernel build dep", "dependency rationale"),
        ] {
            let diags = lint_description(desc);
            assert_eq!(codes(&diags), vec!["description-provenance"], "{desc:?}");
            assert_eq!(diags[0].severity, Severity::Warn, "{desc:?}");
            assert!(diags[0].message.contains(marker), "{desc:?} -> {}", diags[0].message);
        }
    }

    #[test]
    fn description_functional_text_is_clean() {
        // Real descriptions from the tree that must NOT trip L11:
        // tool lists ("depmod" is not the word "dep"), hash-library
        // wording, version-ish tokens, pure-numeric dates.
        for desc in [
            "Linux kernel module loading utilities (modprobe, insmod, rmmod, depmod, lsmod)",
            "message digest functions (MD5/SHA/etc.) split out of the BSD source tree",
            "GNU C Library -- C runtime + dynamic linker, the foundation of every userland binary",
            "Perl-compatible regular expressions v2 (libpcre2)",
            "general-purpose data compression with the LZMA / LZMA2 algorithm",
            "Distro identity strings (os-release(5))",
            "IANA registered services and protocols, snapshot 20260605",
        ] {
            let diags = lint_description(desc);
            assert!(diags.is_empty(), "{desc:?} -> {diags:?}");
        }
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

    fn floor() -> crate::dispatcher::BuildFloor {
        let host = || vec!["bin".to_string(), "data".into(), "lib".into(), "main".into()];
        let entry = |e: &str, p: &str, subs: Vec<String>| crate::dispatcher::FloorEntry {
            entry: e.into(),
            package: p.into(),
            subpkgs: subs,
        };
        crate::dispatcher::BuildFloor {
            base: vec![
                entry("bison", "bison", host()),
                entry("zlib", "zlib", host()),
                entry("glibc", "glibc", host()),
                entry("glibc/dev", "glibc", vec!["dev".into()]),
                entry("m4", "m4", host()),
            ],
            chain_subpkgs: [
                ("bison", vec!["bin", "data"]),
                ("zlib", vec!["dev", "lib"]),
                ("glibc", vec!["bin", "dev", "lib"]),
                ("m4", vec!["bin"]),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.into_iter().map(String::from).collect()))
            .collect(),
            ..Default::default()
        }
    }

    fn floor_codes(deps: &str) -> Vec<String> {
        let text = format!("{HEADER}\n[build_deps]\n{deps}");
        check_floor(&text, &floor()).iter().map(|d| format!("{}", d)).collect()
    }

    #[test]
    fn floor_tools_and_fully_staged_libraries_are_restatements() {
        let got = floor_codes("needed = [\"glibc\"]\nhost_only = [\"bison\", \"glibc/dev\"]\n");
        assert_eq!(got.len(), 3, "{got:?}");
        assert!(got[0].contains("needed `glibc`"), "{got:?}");
        assert!(got[1].contains("host_only `bison`"), "{got:?}");
        assert!(got[2].contains("host_only `glibc/dev`"), "{got:?}");
        assert!(got.iter().all(|d| d.starts_with("warn: [deps-restates-floor]")), "{got:?}");
    }

    #[test]
    fn a_floor_library_named_for_its_headers_is_not_a_restatement() {
        assert!(floor_codes("needed = [\"zlib\", \"zlib/dev\", \"openssl\"]\n").is_empty());
    }

    #[test]
    fn the_recipes_own_name_and_a_wholesale_floor_are_exempt() {
        // HEADER names the recipe m4.
        assert!(floor_codes("host_only = [\"m4\"]\n").is_empty());
        let wholesale = crate::dispatcher::BuildFloor { wholesale: true, ..floor() };
        let text = format!("{HEADER}\n[build_deps]\nhost_only = [\"bison\"]\n");
        assert!(check_floor(&text, &wholesale).is_empty());
    }

    #[test]
    fn a_package_the_floor_chain_does_not_carry_is_skipped() {
        let mut f = floor();
        f.chain_subpkgs.remove("bison");
        let text = format!("{HEADER}\n[build_deps]\nhost_only = [\"bison\"]\n");
        assert!(check_floor(&text, &f).is_empty());
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(128))]

        #[test]
        fn lint_never_panics_on_arbitrary_recipe_text(
            text in ".{0,300}",
            patch in "[\\PC]{0,20}",
            key in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..40),
        ) {
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir(dir.path().join("patches")).unwrap();
            fs::write(dir.path().join("upstream-key.asc"), &key).unwrap();
            fs::write(dir.path().join("recipe.toml"), &text).unwrap();
            let _ = lint_recipe_dir(dir.path());
            let shaped = format!(
                "{HEADER}\n[[source]]\nurl = {patch:?}\n\n[[patch]]\nfile = {patch:?}\n"
            );
            fs::write(dir.path().join("recipe.toml"), shaped).unwrap();
            let _ = lint_recipe_dir(dir.path());
        }
    }
}
