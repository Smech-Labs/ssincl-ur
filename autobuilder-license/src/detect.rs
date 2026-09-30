//! Source-tree license discovery.
//!
//! Walks a tree, identifies plausible license-text candidates by filename,
//! reads each one, and matches it against the bundled template store.
//! Files that score above [`HIGH_CONFIDENCE`] populate `per_file`; files
//! between [`LOW_CONFIDENCE`] and [`HIGH_CONFIDENCE`] go on `low_confidence`;
//! anything below is treated as not-a-license-file.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use askalono::{ScanMode, ScanStrategy, TextData};
use walkdir::WalkDir;

use crate::aggregate::{aggregate_spdx, find_conflicts};
use crate::store::{Store, builtin_store};
use crate::{Error, LicenseReport, SpdxExpression};

pub const HIGH_CONFIDENCE: f32 = 0.9;

/// Below which the file is treated as unrelated to licensing.
pub const LOW_CONFIDENCE: f32 = 0.5;

/// License texts are well under this in practice.
pub const MAX_FILE_BYTES: u64 = 1 << 20; // 1 MiB

/// Outcome of fuzzy-matching a single file's bytes against a [`Store`],
/// classified against the confidence thresholds. Intentionally not a
/// `Result`: a low-confidence match is a *state* a caller propagates
/// (e.g. "surface this file for review"), not an error.
///
/// This is the one shared matcher both this crate's tree walk
/// ([`detect_with_store`]) and `license-mcp`'s per-file scan consume, so
/// the askalono `analyze` + score-classification ladder lives in exactly
/// one place.
#[derive(Debug, Clone, PartialEq)]
pub enum MatchOutcome {
    /// Store empty, input not UTF-8, or best score below the low
    /// threshold. The caller falls through to its next detection step.
    None,
    /// Best score in `[low, high)`: surfaced for review, not auto-accepted.
    LowConfidence { spdx: String, score: f32 },
    /// Best score at or above `high`: treated as the file's verdict.
    Found { spdx: String, score: f32 },
}

pub fn match_text(store: &Store, bytes: &[u8]) -> MatchOutcome {
    match_text_with_thresholds(store, bytes, LOW_CONFIDENCE, HIGH_CONFIDENCE)
}

/// Like [`match_text`] but with caller-supplied thresholds. Header-snippet
/// matching (license-mcp's tier 3) may want a lower bar than whole-file
/// matching without re-implementing the askalono machinery.
pub fn match_text_with_thresholds(store: &Store, bytes: &[u8], low: f32, high: f32) -> MatchOutcome {
    if store.is_empty() {
        return MatchOutcome::None;
    }
    match PreparedText::from_bytes(bytes) {
        Some(prepared) => match_prepared_with_thresholds(store, &prepared, low, high),
        None => MatchOutcome::None,
    }
}

/// A file's bytes tokenized once into askalono's internal form. The
/// tokenization is store-independent and is the dominant per-file cost,
/// so build this once and reuse it across every store comparison (the
/// two-store ladder) and the containment scan instead of re-tokenizing
/// the same bytes on each call. Pure CPU dedup -- verdicts are identical
/// to the byte-taking entry points.
pub struct PreparedText(TextData);

impl PreparedText {
    /// Tokenize `bytes`. Returns `None` for non-UTF-8 input -- the same
    /// fall-through the byte-taking matchers apply.
    pub fn from_bytes(bytes: &[u8]) -> Option<PreparedText> {
        let text = std::str::from_utf8(bytes).ok()?;
        Some(PreparedText(TextData::from(text)))
    }
}

pub fn match_prepared(store: &Store, prepared: &PreparedText) -> MatchOutcome {
    match_prepared_with_thresholds(store, prepared, LOW_CONFIDENCE, HIGH_CONFIDENCE)
}

/// This is where the askalono `analyze` happens; the byte-taking variant
/// just builds the [`PreparedText`] and delegates.
pub fn match_prepared_with_thresholds(
    store: &Store,
    prepared: &PreparedText,
    low: f32,
    high: f32,
) -> MatchOutcome {
    if store.is_empty() {
        return MatchOutcome::None;
    }
    let m = store.inner().analyze(&prepared.0);
    if m.score >= high {
        MatchOutcome::Found { spdx: m.name.to_string(), score: m.score }
    } else if m.score >= low {
        MatchOutcome::LowConfidence { spdx: m.name.to_string(), score: m.score }
    } else {
        MatchOutcome::None
    }
}

/// Score `prepared` against EVERY template in `store` and return the
/// `limit` best as `(name, score)`, highest first.
///
/// This is `askalono::Store::analyze` with the argmax replaced by a
/// top-`limit` cut: same per-template n-gram Dice score, no threshold,
/// no early exit. The caller is a human-facing reference picker that
/// wants a shortlist of "closest bodies in the whole corpus" for a
/// snippet that by construction matched nothing -- a confidence floor
/// would hand back an empty list precisely when the reviewer needs
/// help. Callers that want a *verdict* want [`match_prepared`].
///
/// Cost is one Dice comparison per template (n-gram set intersection,
/// no text alignment), so it scales with corpus size, not with the
/// square of the input -- ranking the full ~800-entry SPDX list runs
/// in single-digit milliseconds. `store` iteration order is a HashMap's,
/// so ties break on the id to keep the result deterministic.
pub fn rank_prepared(store: &Store, prepared: &PreparedText, limit: usize) -> Vec<(String, f32)> {
    if store.is_empty() || limit == 0 {
        return Vec::new();
    }
    let inner = store.inner();
    let mut scored: Vec<(String, f32)> = inner
        .licenses()
        .filter_map(|name| {
            let data = inner.get_original(name)?;
            Some((name.clone(), data.match_score(&prepared.0)))
        })
        .collect();
    scored.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    scored.truncate(limit);
    scored
}

/// Find every license CONTAINED in `bytes` -- the concatenated-file
/// case (a NOTICE that is a custom preamble plus one or more full
/// license texts appended). Whole-text `analyze` scores such files
/// near zero against every single template because the regions
/// dilute each other; askalono's Elimination strategy with
/// `optimize` instead iteratively locates the highest-scoring
/// region, subtracts it, and repeats. Returns the deduped
/// `(name, score)` per contained license at or above `confidence`;
/// empty on no hits / non-UTF-8 / empty store. Markedly more
/// expensive than `analyze` -- callers should gate it (e.g. only
/// run on license-shaped text that fell through direct matching).
pub fn scan_contained(store: &Store, bytes: &[u8], confidence: f32) -> Vec<(String, f32)> {
    if store.is_empty() {
        return Vec::new();
    }
    match PreparedText::from_bytes(bytes) {
        Some(prepared) => scan_contained_prepared(store, &prepared, confidence),
        None => Vec::new(),
    }
}

/// Like [`scan_contained`] but tokenizes only once; a caller running the
/// full ladder avoids re-tokenizing the same bytes.
pub fn scan_contained_prepared(
    store: &Store,
    prepared: &PreparedText,
    confidence: f32,
) -> Vec<(String, f32)> {
    let strategy = ScanStrategy::new(store.inner())
        .mode(ScanMode::Elimination)
        .confidence_threshold(confidence)
        .optimize(true)
        .max_passes(10);
    contained_with(store, strategy, prepared, confidence)
}

/// Like [`scan_contained_prepared`] with askalono's TopDown strategy,
/// which walks the text with a window and names each license text it
/// finds on its own -- askalono's mode "for attribution documents, or
/// text files containing multiple licenses". Elimination starts from
/// the best whole-document candidate, and against a store of ~800
/// near-variants that is often a sibling (X11-swapped for a file of
/// three MIT texts) whose refined score falls short, ending the scan.
/// Markedly slower than Elimination: callers run it only on files
/// named as license documents, and only when Elimination found nothing.
pub fn scan_contained_topdown_prepared(
    store: &Store,
    prepared: &PreparedText,
    confidence: f32,
) -> Vec<(String, f32)> {
    let strategy = ScanStrategy::new(store.inner())
        .mode(ScanMode::TopDown)
        .confidence_threshold(confidence)
        .optimize(true);
    contained_with(store, strategy, prepared, confidence)
}

fn contained_with(
    store: &Store,
    strategy: ScanStrategy<'_>,
    prepared: &PreparedText,
    confidence: f32,
) -> Vec<(String, f32)> {
    if store.is_empty() {
        return Vec::new();
    }
    let Ok(result) = strategy.scan(&prepared.0) else {
        return Vec::new();
    };
    let mut out: Vec<(String, f32)> = Vec::new();
    for c in result.containing {
        if c.score >= confidence
            && !out.iter().any(|(name, _)| name == c.license.name)
        {
            out.push((c.license.name.to_string(), c.score));
        }
    }
    // A plain single-license file may report only the overall match
    // with nothing in `containing`.
    if out.is_empty() {
        if let Some(license) = result.license {
            if result.score >= confidence {
                out.push((license.name.to_string(), result.score));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

pub fn detect(source_tree: &Path) -> Result<LicenseReport, Error> {
    detect_with_store(source_tree, &builtin_store())
}

/// Exposed for tests and for downstream tools that want to inject a custom corpus.
pub fn detect_with_store(source_tree: &Path, store: &Store) -> Result<LicenseReport, Error> {
    detect_with_store_filtered(source_tree, store, None)
}

/// Detect licenses, restricting the walk to a caller-supplied allowlist of
/// source-relative paths. `allow` is the set of paths that existed in the
/// pristine source tree (post-unpack, post-patch, pre-build); any candidate
/// not in it is build-generated output -- an in-tree build directory, a
/// staging install tree -- and is skipped. `None` scans every candidate (the
/// historic behaviour; correct for a tree that holds no build output).
///
/// Without this filter a build system that replicates license files into an
/// in-source build tree (rust's `./x.py dist` stages a per-component tarball
/// tree, each carrying `LICENSE-APACHE`/`LICENSE-MIT` plus a REUSE `LICENSES/`
/// dir) floods `per_file` with thousands of derived copies that then ship in
/// the package.
pub fn detect_with_store_filtered(
    source_tree: &Path,
    store: &Store,
    allow: Option<&BTreeSet<PathBuf>>,
) -> Result<LicenseReport, Error> {
    let mut per_file: BTreeMap<PathBuf, SpdxExpression> = BTreeMap::new();
    let mut low_confidence: Vec<PathBuf> = Vec::new();

    let walker = WalkDir::new(source_tree)
        .follow_links(false)
        .sort_by_file_name();

    for entry in walker {
        let entry = entry.map_err(|e| Error::Io {
            path: e.path().map(Path::to_path_buf).unwrap_or_default(),
            source: e.into(),
        })?;
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(source_tree)
            .unwrap_or(entry.path())
            .to_path_buf();
        let candidate = if rel.as_os_str().is_empty() { entry.path() } else { &rel };
        if !is_license_candidate(candidate) {
            continue;
        }
        if let Some(allow) = allow {
            if !allow.contains(&rel) {
                continue;
            }
        }
        let meta = entry.metadata().map_err(|e| Error::Io {
            path: entry.path().to_path_buf(),
            source: e.into(),
        })?;
        if meta.len() > MAX_FILE_BYTES {
            continue;
        }
        let text = match std::fs::read_to_string(entry.path()) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => continue,
            Err(e) => {
                return Err(Error::Io {
                    path: entry.path().to_path_buf(),
                    source: e,
                });
            }
        };

        match match_text(store, text.as_bytes()) {
            // A match whose id is not a valid standalone license
            // expression (an SPDX exception that slipped into the
            // store, or a license id this `spdx` build does not know)
            // is surfaced for review rather than aborting the build:
            // one stray template must not kill a whole package.
            MatchOutcome::Found { spdx, .. } => match SpdxExpression::parse(&spdx) {
                Ok(expr) => {
                    per_file.insert(rel, expr);
                }
                Err(_) => low_confidence.push(rel),
            },
            MatchOutcome::LowConfidence { .. } => low_confidence.push(rel),
            MatchOutcome::None => {}
        }
    }

    low_confidence.sort();

    let aggregate = aggregate_spdx(per_file.values())?;
    let conflicts = find_conflicts(per_file.values());

    Ok(LicenseReport {
        aggregate,
        per_file: per_file.into_iter().collect(),
        conflicts,
        low_confidence,
    })
}

/// Filename extensions we reject outright: archives, executables, images,
/// and structured-data formats that occasionally use a `license` filename
/// stem but aren't license text.
const BINARY_EXTS: &[&str] = &[
    "gz", "bz2", "xz", "zst", "zip", "tar", "7z", "rar", "lz", "tgz", "tbz2", "txz", "exe", "dll",
    "so", "dylib", "bin", "o", "a", "png", "jpg", "jpeg", "gif", "ico", "pdf", "svg", "json",
    "yaml", "yml", "toml",
];

/// Words that name a license file. `unlicense` is the Unlicense's own
/// filename, not a negation of `license`.
const LICENSE_WORDS: &[&str] = &[
    "license",
    "licence",
    "licenses",
    "licences",
    "copying",
    "copyright",
    "notice",
    "unlicense",
];

/// One `.`/`-`/`_`-separated piece of a filename, named as a license.
///
/// The digit trim catches a version welded onto the word rather than
/// separated from it -- `COPYING3`, which is how GNU ships the GPLv3
/// text alongside a GPLv2 `COPYING`. It requires a non-empty remainder
/// and an actual trim, so a bare `3` from `GPL-3` matches nothing.
fn is_license_word(token: &str) -> bool {
    if LICENSE_WORDS.contains(&token) {
        return true;
    }
    let base = token.trim_end_matches(|c: char| c.is_ascii_digit());
    base.len() != token.len() && LICENSE_WORDS.contains(&base)
}

/// Filename-based recognition of license-candidate files.
///
/// A path qualifies as a candidate if either:
///
/// - any path component (case-insensitively) is `licenses` -- the REUSE-style
///   `LICENSES/<spdx-id>.txt` layout -- and the file is not a known binary
///   extension; or
/// - any `.`/`-`/`_`-separated piece of the filename is a license word (see
///   [`LICENSE_WORDS`], [`is_license_word`]), and no extension is in
///   `BINARY_EXTS`.
///
/// Matching *any* piece rather than only the first is what admits
/// `MIT-LICENSE.txt` (standard across the JS and Ruby ecosystems),
/// `BSD-LICENSE` and `APACHE-LICENSE-2.0`; splitting on `_` as well admits
/// Boost's `LICENSE_1_0.txt`. Keying on the leading piece alone silently
/// dropped every one of them.
///
/// This deliberately trades a little precision for recall. `license_check.rs`
/// is now a candidate and was not before. That costs one content analysis
/// which matches nothing, leaving at worst a `low_confidence` entry a human
/// can dismiss -- whereas the miss it replaces is a package shipping with a
/// license file nobody recorded, which nothing surfaces at all.
fn is_license_candidate(path: &Path) -> bool {
    let name = match path.file_name().and_then(|s| s.to_str()) {
        Some(n) => n.to_lowercase(),
        None => return false,
    };

    if has_binary_extension(&name) {
        return false;
    }

    if path
        .components()
        .any(|c| c.as_os_str().eq_ignore_ascii_case("licenses"))
    {
        return true;
    }

    name.split(['.', '-', '_']).any(is_license_word)
}

fn has_binary_extension(lowercase_name: &str) -> bool {
    lowercase_name
        .split('.')
        .skip(1)
        .any(|part| BINARY_EXTS.contains(&part))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> &Path {
        Path::new(s)
    }

    #[test]
    fn scan_contained_finds_licenses_in_a_concatenated_notice() {
        // The e2fsprogs-NOTICE shape: a custom multi-license notice
        // paragraph followed by one or more full license texts.
        // Whole-text analyze dilutes below every threshold; the
        // containment scan must still identify the appended bodies.
        let store = crate::builtin_store();
        let mit = crate::CORPUS
            .iter()
            .find(|(n, _)| *n == "MIT")
            .map(|(_, t)| *t)
            .unwrap();
        let notice = "This package is made available under the GNU Public \
License version 2, except for the lib/foo library which is under an \
MIT-style license. Please see COPYING for details. Contact the \
maintainer before shipping alpha versions.\n\n\
----------------------------------------------------------------------\n\n";
        let combined = format!("{notice}{mit}");

        // The direct whole-text match must NOT already solve this
        // (otherwise the containment rung is pointless here).
        let direct = match_text(&store, combined.as_bytes());
        assert!(
            !matches!(direct, MatchOutcome::Found { .. }),
            "expected the concatenated text to defeat whole-text matching, got {direct:?}"
        );

        let contained = scan_contained(&store, combined.as_bytes(), HIGH_CONFIDENCE);
        assert!(
            contained.iter().any(|(name, _)| name == "MIT"),
            "expected MIT among contained licenses, got {contained:?}"
        );
    }

    #[test]
    fn scan_contained_empty_store_and_binary_are_empty() {
        let empty = Store::empty();
        assert!(scan_contained(&empty, b"text", HIGH_CONFIDENCE).is_empty());
        let store = crate::builtin_store();
        assert!(scan_contained(&store, &[0xff, 0xfe, 0x00], HIGH_CONFIDENCE).is_empty());
    }

    fn corpus_text(id: &str) -> &'static str {
        crate::CORPUS
            .iter()
            .find(|(n, _)| *n == id)
            .map(|(_, t)| *t)
            .unwrap()
    }

    #[test]
    fn scan_contained_dedupes_a_repeated_license() {
        // Two copies of the same body in one file must collapse to a
        // single entry: the dedup guard (score-gate AND not-already-seen)
        // is what keeps a doubled license from being reported twice.
        let store = crate::builtin_store();
        let mit = corpus_text("MIT");
        let combined = format!("{mit}\n\n----------------------------------------\n\n{mit}");
        let out = scan_contained(&store, combined.as_bytes(), HIGH_CONFIDENCE);
        let mit_hits = out.iter().filter(|(n, _)| n == "MIT").count();
        assert_eq!(mit_hits, 1, "repeated MIT must dedup to one entry, got {out:?}");
    }

    #[test]
    fn scan_contained_keeps_two_distinct_licenses() {
        // Distinct bodies must both survive the dedup loop, in sorted
        // order -- guards the name comparison in the not-already-seen test.
        let store = crate::builtin_store();
        let combined = format!("{}\n\n=====\n\n{}", corpus_text("MIT"), corpus_text("0BSD"));
        let out = scan_contained(&store, combined.as_bytes(), HIGH_CONFIDENCE);
        assert!(out.iter().any(|(n, _)| n == "MIT"), "expected MIT, got {out:?}");
        assert!(out.iter().any(|(n, _)| n == "0BSD"), "expected 0BSD, got {out:?}");
    }

    /// An attribution document: several full license texts for ported
    /// code, each under its own heading. TopDown names each text on its
    /// own; distinct licenses both come back, a repeated one once.
    #[test]
    fn topdown_reads_each_text_of_an_attribution_document() {
        let s = crate::builtin_store();
        let doc = format!(
            "# Attribution\n\nThis crate contains code ported from the following projects.\n\n\
             ## First\n\n{mit}\n\n## Second\n\n{mit}\n\n## Third\n\n{zlib}\n",
            mit = corpus_text("MIT"),
            zlib = corpus_text("Zlib"),
        );
        let prepared = PreparedText::from_bytes(doc.as_bytes()).unwrap();
        let found = scan_contained_topdown_prepared(&s, &prepared, 0.8);
        let names: Vec<&str> = found.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["MIT", "Zlib"], "{found:?}");
        assert!(scan_contained_topdown_prepared(&Store::empty(), &prepared, 0.8).is_empty());
    }

    #[test]
    fn scan_contained_plain_single_license_meets_threshold() {
        // A clean single-license body: whichever rung askalono reports it
        // on, the result must clear HIGH_CONFIDENCE and come back.
        let store = crate::builtin_store();
        let out = scan_contained(&store, corpus_text("MIT").as_bytes(), HIGH_CONFIDENCE);
        assert_eq!(out.len(), 1, "expected exactly MIT, got {out:?}");
        assert_eq!(out[0].0, "MIT");
        assert!(out[0].1 >= HIGH_CONFIDENCE, "score below threshold: {out:?}");
    }

    #[test]
    fn candidates_root_names() {
        assert!(is_license_candidate(p("LICENSE")));
        assert!(is_license_candidate(p("LICENCE")));
        assert!(is_license_candidate(p("COPYING")));
        assert!(is_license_candidate(p("COPYRIGHT")));
        assert!(is_license_candidate(p("NOTICE")));
    }

    #[test]
    fn candidates_with_extensions() {
        assert!(is_license_candidate(p("LICENSE.txt")));
        assert!(is_license_candidate(p("LICENSE.md")));
        assert!(is_license_candidate(p("LICENSE.rst")));
        assert!(is_license_candidate(p("COPYING.txt")));
    }

    #[test]
    fn candidates_with_suffixes() {
        assert!(is_license_candidate(p("LICENSE-MIT")));
        assert!(is_license_candidate(p("LICENSE-APACHE")));
        assert!(is_license_candidate(p("COPYING.LIB")));
        assert!(is_license_candidate(p("COPYING.LESSER")));
        assert!(is_license_candidate(p("LICENSE-MIT.txt")));
    }

    #[test]
    fn candidates_in_licenses_directory() {
        assert!(is_license_candidate(p("LICENSES/MIT.txt")));
        assert!(is_license_candidate(p("licenses/Apache-2.0.txt")));
        assert!(is_license_candidate(p("project/LICENSES/GPL-3.0-only.txt")));
    }

    /// The `<PREFIX>-LICENSE` family and the welded-digit form, every one
    /// of which the leading-piece rule dropped silently.
    #[test]
    fn candidates_with_the_license_word_not_leading() {
        assert!(is_license_candidate(p("MIT-LICENSE.txt")));
        assert!(is_license_candidate(p("BSD-LICENSE")));
        assert!(is_license_candidate(p("APACHE-LICENSE-2.0")));
        assert!(is_license_candidate(p("LICENSE_1_0.txt")));
        assert!(is_license_candidate(p("UNLICENSE")));
        assert!(is_license_candidate(p("COPYING3")));
        assert!(is_license_candidate(p("LICENSES.txt")));
    }

    #[test]
    fn digit_trim_does_not_admit_bare_version_pieces() {
        // `3` trims to nothing and `gpl` is not a license word, so this
        // is only a candidate via a real license word -- it has none.
        assert!(!is_license_candidate(p("GPL-3")));
        assert!(!is_license_candidate(p("v2.0")));
    }

    #[test]
    fn non_candidates_rejected() {
        assert!(!is_license_candidate(p("README.md")));
        assert!(!is_license_candidate(p("src/main.rs")));
        assert!(!is_license_candidate(p("Cargo.toml")));
        assert!(!is_license_candidate(p("LICENSE.tar.gz")));
        assert!(!is_license_candidate(p("license.json")));
    }

    #[test]
    fn match_text_empty_store_is_none() {
        assert_eq!(match_text(&Store::empty(), b"anything"), MatchOutcome::None);
    }

    #[test]
    fn match_text_non_utf8_is_none() {
        let store = builtin_store();
        assert_eq!(match_text(&store, &[0xff, 0xfe, 0x00]), MatchOutcome::None);
    }

    #[test]
    fn match_text_self_match_is_found() {
        let (spdx, text) = crate::CORPUS[0];
        let store = builtin_store();
        match match_text(&store, text.as_bytes()) {
            MatchOutcome::Found { spdx: got, score } => {
                assert_eq!(got, spdx);
                assert!(score >= 0.99, "self-match scored {score}");
            }
            other => panic!("expected Found({spdx}), got {other:?}"),
        }
    }

    #[test]
    fn match_text_with_thresholds_honors_bounds() {
        let (_, text) = crate::CORPUS[0];
        let store = builtin_store();
        // A ~1.0 self-match drops to LowConfidence when `high` is absurd.
        match match_text_with_thresholds(&store, text.as_bytes(), 0.5, 1.1) {
            MatchOutcome::LowConfidence { .. } => {}
            other => panic!("expected LowConfidence with high=1.1, got {other:?}"),
        }
        // Both thresholds above the score -> None.
        assert_eq!(
            match_text_with_thresholds(&store, text.as_bytes(), 1.1, 1.2),
            MatchOutcome::None
        );
    }
}
