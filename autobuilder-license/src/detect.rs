//! Source-tree license discovery: filename candidates matched against a template store.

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

/// One file's match classified against the thresholds; shared by the tree walk and license-mcp.
/// Not a `Result`: low confidence is a state to surface, not an error.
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

/// A file's bytes tokenized once (the dominant per-file cost) for reuse across stores and scans.
/// Verdicts are identical to the byte-taking entry points.
pub struct PreparedText(TextData);

impl PreparedText {
    /// `None` for non-UTF-8 input, the same fall-through the byte-taking matchers apply.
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

/// The `limit` best `(name, score)` over every template, highest first, with no confidence floor:
/// a reviewer shortlist, not a verdict. Ties break on the id for determinism.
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

/// Every license contained in a concatenated text (askalono Elimination), deduped and sorted.
/// Much costlier than `analyze`: run it only on text that fell through direct matching.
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

/// [`scan_contained_prepared`] with askalono TopDown, for attribution documents where Elimination
/// stalls on a near-variant sibling. Slower: run it only after Elimination found nothing.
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

/// `allow` is the pristine (pre-build) set of source-relative paths; candidates outside it are
/// build output and skipped. `None` scans every candidate. Fails closed: an unreadable directory or
/// candidate aborts with `Error::Io`; symlinks are not followed and non-UTF-8 files are skipped.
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

/// One filename piece named as a license; a welded version (`COPYING3`) is trimmed,
/// but a bare `3` is not a match.
fn is_license_word(token: &str) -> bool {
    if LICENSE_WORDS.contains(&token) {
        return true;
    }
    let base = token.trim_end_matches(|c: char| c.is_ascii_digit());
    base.len() != token.len() && LICENSE_WORDS.contains(&base)
}

/// Not a binary extension, and either under a `licenses` component (REUSE) or any
/// `.`/`-`/`_` piece of the name is a license word: recall over precision.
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
    fn match_prepared_agrees_with_match_text() {
        let store = builtin_store();
        let mit = corpus_text("MIT");
        let half = &mit[..mit.len() / 2];
        let cases: [&[u8]; 3] = [mit.as_bytes(), half.as_bytes(), b"fn main() {}\n"];
        let mut outcomes = Vec::new();
        for bytes in cases {
            let prepared = PreparedText::from_bytes(bytes).unwrap();
            let got = match_prepared(&store, &prepared);
            assert_eq!(got, match_text(&store, bytes));
            assert_eq!(match_prepared(&Store::empty(), &prepared), MatchOutcome::None);
            outcomes.push(std::mem::discriminant(&got));
        }
        outcomes.dedup();
        assert_eq!(outcomes.len(), 3, "cases must cover Found, LowConfidence and None");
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
