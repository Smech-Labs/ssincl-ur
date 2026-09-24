//! Aggregation policy: turn the exhaustive per-file
//! [`crate::ScanReport`] into a single headline SPDX
//! expression -- the value designer writes into
//! `recipe.toml`'s `license_hint`.
//!
//! Per `docs/components/license-mcp.md`:
//!
//! - The scanner walks every file (no skip-list at the scan
//!   layer; surprises hide in files we'd be tempted to skip).
//! - Aggregation is a **separate policy** layer on top of the
//!   exhaustive report. The default policy ignores vendored
//!   trees, autotools-generated files, generated parser
//!   outputs, common test fixtures, etc. -- the noise that
//!   doesn't represent the project's own license.
//! - Distinct licenses combine with the conservative `<A>
//!   AND <B>` join rule -- never silently the bare majority,
//!   so the consumer sees the compatibility question.
//! - Per-recipe `[license_scan]` blocks override the
//!   defaults: `extra_skip` adds patterns to ignore,
//!   `extra_include` undoes a default skip for specific
//!   paths, `override_aggregate` is a last-resort manual
//!   override for the rare case the operator wants to
//!   overrule the computed value.
//!
//! Pattern matching is intentionally tiny:
//!
//! - A pattern starting with `*.` is a **suffix** match
//!   (file extension): `*.pb.go` matches anything ending
//!   in `.pb.go`.
//! - A pattern starting with `/` is an **exact basename**
//!   match against the file's final path component:
//!   `/configure` matches `pkg-1.0/configure` and
//!   `pkg-1.0/sub/configure` but not `reconfigure` or
//!   `configure.ac`. Use it for common short script names
//!   (`configure`, `compile`, `missing`) that a substring
//!   rule would over-skip (`compiler.c`, `lib/missing.h`).
//! - Anything else is a **substring** match against the
//!   file's label: `vendor/` matches any path containing
//!   `vendor/` anywhere; `aclocal.m4` matches that exact
//!   filename component. Coarse but covers the documented
//!   defaults without a glob dep; per-recipe overrides
//!   handle the edge cases.

use std::collections::BTreeSet;

use autobuilder_license::{SpdxExpression, aggregate_spdx};
use serde::{Deserialize, Serialize};

use crate::scan::{DetectionSource, ScanReport};

/// One pattern rule. Held as the original string so the
/// `kind()` decision happens at match time -- patterns come
/// from caller-supplied JSON and re-parsing them per file is
/// O(1) work.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pattern(String);

impl Pattern {
    fn matches(&self, label: &str) -> bool {
        if self.0.starts_with("*.") {
            // `*.pb.go` -- suffix match on the dot-prefixed
            // extension, e.g. "src/foo.pb.go" ends with ".pb.go".
            // Slicing past the `*` is the needle; building it with
            // `format!` allocated once per (file x pattern), which on
            // a gcc-class tree is millions of throwaway Strings.
            label.ends_with(&self.0[1..])
        } else if let Some(base) = self.0.strip_prefix('/') {
            // `/configure` -- exact final-path-component match, so
            // the autotools `configure`/`compile`/`missing` scripts
            // are skipped wherever they sit without a substring rule
            // catching `compiler.c` or `lib/missing.h`.
            label.rsplit('/').next() == Some(base)
        } else {
            label.contains(&self.0)
        }
    }
}

/// Caller-supplied aggregation policy. Lands on the wire as
/// the optional `policy` arg on the MCP `scan` tool.
///
/// - `extra_skip`: append these patterns to the default skip
///   list.
/// - `extra_include`: undo the default skip for these patterns;
///   a file is included if its label matches anything in
///   `extra_include`, even if it would otherwise be skipped.
/// - `override_aggregate`: manual override for the final SPDX
///   value. The full per-file report still appears for
///   auditability; only the headline aggregate changes. The
///   value is validated as an SPDX expression before being
///   accepted.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AggregationPolicy {
    #[serde(default)]
    pub extra_skip: Vec<String>,
    #[serde(default)]
    pub extra_include: Vec<String>,
    #[serde(default)]
    pub override_aggregate: Option<String>,
}

/// Result of running [`aggregate`] over a [`ScanReport`].
#[derive(Debug, Clone, Serialize)]
pub struct AggregateResult {
    /// Final headline SPDX expression. May be the literal
    /// string `"NOASSERTION"` when no usable per-file
    /// verdict survived the policy (everything was skipped,
    /// all unknowns, etc.). Callers should treat
    /// `NOASSERTION` as "I cannot tell" -- not as a license.
    pub spdx: String,
    /// Number of per-file rows that contributed to the
    /// aggregate (post-policy).
    pub included_count: usize,
    /// Number of per-file rows skipped by the policy.
    pub excluded_count: usize,
    /// Number of per-file rows that had no SPDX to contribute
    /// (NoMatch or LowConfidence; included by the policy but
    /// the aggregator can't use them).
    pub no_signal_count: usize,
    /// Of the policy-included rows, how many were low-confidence
    /// fuzzy matches. This is the review-gate signal: the raw
    /// `stats.low_confidence` counts boilerplate the policy
    /// already skips (autotools/libtool headers), which should
    /// not force human review. The caller's gate keys on this.
    pub low_confidence_included: usize,
    /// Up to `EXCLUDED_SAMPLE_MAX` labels of files the policy
    /// skipped, surfaced for spot-check / debugging. Capped to
    /// avoid blowing up the response on large trees; full
    /// detail is in the per-file report.
    pub excluded_sample: Vec<String>,
    /// `true` when the result came from
    /// `override_aggregate`; the per-file report's
    /// computed aggregate (`computed_spdx_before_override`)
    /// is also surfaced so a reviewer can see what was
    /// overruled.
    pub used_override: bool,
    /// What the aggregator would have produced WITHOUT the
    /// override. None when no override was supplied (in which
    /// case `spdx` is already this value).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub computed_spdx_before_override: Option<String>,
}

/// Cap on how many excluded labels we surface in the
/// `excluded_sample` field. The full detail lives in the
/// per-file report; the sample is for cheap human spot-check.
pub const EXCLUDED_SAMPLE_MAX: usize = 8;

/// The default skip-list patterns. Lifted from the spec text
/// at `docs/components/license-mcp.md#aggregation-policy-separate-layer`.
/// Per-recipe `extra_skip` extends this; per-recipe
/// `extra_include` undoes it for specific paths.
pub const DEFAULT_SKIP_PATTERNS: &[&str] = &[
    // Vendored third-party trees.
    "vendor/",
    "third_party/",
    "3rdparty/",
    "external/",
    "deps/",
    "node_modules/",
    "Godeps/",
    "subprojects/",
    // Autotools-generated files. The autotools license itself
    // (GPL with autoconf-exception) is about the *build tool*,
    // not the project's license -- including it would taint the
    // aggregate.
    "/configure",
    "configure.ac",
    "Makefile.am",
    "Makefile.in",
    // The top-level `aclocal.m4` plus the whole `m4/` macro
    // family (libtool.m4, ltoptions.m4, gettext.m4, ...). All
    // autotools/gnulib macros; never where a project states its
    // own license.
    "*.m4",
    "config.guess",
    "config.sub",
    "config.h.in",
    "/compile",
    "depcomp",
    "install-sh",
    "ltmain.sh",
    "/missing",
    "mkinstalldirs",
    "ylwrap",
    "autom4te.cache/",
    // Generated parser / protobuf / translation output.
    "*.pb.c",
    "*.pb.h",
    "*.pb.go",
    "*.pb.py",
    "*.tab.c",
    "*.tab.h",
    "*.lex.c",
    "*.lex.h",
    "*.po",
    "*.gmo",
    "*.mo",
    // Common test-fixture locations. Fixtures often ship
    // license-shaped text that isn't the project's license.
    "tests/data/",
    "test/fixtures/",
    "testdata/",
];

/// Apply `policy` to `report` and produce an
/// [`AggregateResult`]. The per-file report is not mutated.
///
/// The decision flow:
///
/// 1. If `policy.override_aggregate` is set, validate it as
///    SPDX. If valid, that string becomes the headline `spdx`
///    and `used_override = true`; we still compute what the
///    natural aggregate would have been so the reviewer can
///    see what was overruled.
/// 2. Otherwise, walk `per_file`. For each entry:
///    - if its label matches any `extra_include`: include it.
///    - else if its label matches any default-skip or
///      `extra_skip` pattern: exclude it.
///    - else: include it.
///      For included entries, collect their SPDX strings.
/// 3. The aggregate is the conservative AND-join of the
///    distinct collected SPDX strings, sorted lexicographically
///    for byte-stable output, via the shared
///    `autobuilder_license::aggregate_spdx`. Zero distinct
///    values -> `NOASSERTION`. One value -> that value.
///    Multiple -> the bare `A AND B [AND C]` form (already a
///    valid SPDX expression; no parentheses).
pub fn aggregate(report: &ScanReport, policy: &AggregationPolicy) -> AggregateResult {
    let default_patterns: Vec<Pattern> = DEFAULT_SKIP_PATTERNS
        .iter()
        .map(|s| Pattern(s.to_string()))
        .collect();
    let extra_skip: Vec<Pattern> = policy
        .extra_skip
        .iter()
        .map(|s| Pattern(s.clone()))
        .collect();
    let extra_include: Vec<Pattern> = policy
        .extra_include
        .iter()
        .map(|s| Pattern(s.clone()))
        .collect();

    let mut included_count = 0usize;
    let mut excluded_count = 0usize;
    let mut no_signal_count = 0usize;
    let mut low_confidence_included = 0usize;
    let mut excluded_sample: Vec<String> = Vec::new();
    let mut collected: BTreeSet<String> = BTreeSet::new();
    // For the declared-license rule: what the manifests declare, which
    // expressions came from a license document's own text, and which
    // were stated by anything else.
    let mut declared: BTreeSet<String> = BTreeSet::new();
    let mut license_text: BTreeSet<String> = BTreeSet::new();
    let mut stated: BTreeSet<String> = BTreeSet::new();

    for pf in &report.per_file {
        let label = pf.label.as_str();
        let policy_include = label_included(label, &default_patterns, &extra_skip, &extra_include);
        if !policy_include {
            excluded_count += 1;
            if excluded_sample.len() < EXCLUDED_SAMPLE_MAX {
                excluded_sample.push(label.to_string());
            }
            continue;
        }
        included_count += 1;
        match pf.source {
            DetectionSource::SpdxTag
            | DetectionSource::SpdxTagConflict
            | DetectionSource::GnuNotice
            | DetectionSource::StandardNotice
            | DetectionSource::AskalonoHeader
            | DetectionSource::Manifest
            | DetectionSource::AskalonoBuiltin
            | DetectionSource::AskalonoCustom
            | DetectionSource::AskalonoContained => {
                let bucket = match pf.source {
                    DetectionSource::Manifest => &mut declared,
                    DetectionSource::AskalonoBuiltin | DetectionSource::AskalonoContained
                        if is_license_document(label) =>
                    {
                        &mut license_text
                    }
                    _ => &mut stated,
                };
                for s in &pf.spdx {
                    // Distinct values number a handful; files number
                    // six figures. Look before cloning.
                    if !collected.contains(s.as_str()) {
                        collected.insert(s.clone());
                    }
                    if !bucket.contains(s.as_str()) {
                        bucket.insert(s.clone());
                    }
                }
            }
            DetectionSource::LowConfidence => {
                no_signal_count += 1;
                low_confidence_included += 1;
            }
            // NoMatch residue and curator-Excluded "no license"
            // files contribute no SPDX. Neither puts a NONE /
            // NOASSERTION into the aggregate expression.
            DetectionSource::NoMatch | DetectionSource::Excluded => {
                no_signal_count += 1;
            }
        }
    }

    absorb_declared_alternatives(&mut collected, &declared, &license_text, &stated);
    let computed = join_distinct(&collected);

    // An override that does not parse falls through to the computed
    // value -- callers should fix the override; we don't silently
    // accept junk.
    let (spdx, used_override, computed_spdx_before_override) = match &policy.override_aggregate {
        Some(ovr) if spdx::Expression::parse_mode(ovr, spdx::ParseMode::LAX).is_ok() => {
            (ovr.clone(), true, Some(computed))
        }
        _ => (computed, false, None),
    };

    AggregateResult {
        spdx,
        included_count,
        excluded_count,
        no_signal_count,
        low_confidence_included,
        excluded_sample,
        used_override,
        computed_spdx_before_override,
    }
}

/// Whether the default policy leaves `label` out of the aggregate
/// (vendored, autotools-generated, generated parser output, fixtures).
pub fn default_policy_skips(label: &str) -> bool {
    DEFAULT_SKIP_PATTERNS.iter().any(|p| Pattern(p.to_string()).matches(label))
}

/// Apply the include/skip decision for one file label.
///
/// `extra_include` takes precedence over BOTH the default skip
/// list AND `extra_skip` -- the override hatch.
fn label_included(
    label: &str,
    default_skip: &[Pattern],
    extra_skip: &[Pattern],
    extra_include: &[Pattern],
) -> bool {
    if extra_include.iter().any(|p| p.matches(label)) {
        return true;
    }
    if default_skip.iter().any(|p| p.matches(label)) {
        return false;
    }
    if extra_skip.iter().any(|p| p.matches(label)) {
        return false;
    }
    true
}

/// A crate declaring `MIT OR Apache-2.0` ships LICENSE-MIT and
/// LICENSE-APACHE: the texts of the two alternatives, not two licenses
/// that both apply. Drop a collected expression when it came only from
/// a license document and every license it names is one the manifest
/// declaration already offers. A source file stating a license on its
/// own (a tag, a notice) is never absorbed -- it may narrow the choice.
fn absorb_declared_alternatives(
    collected: &mut BTreeSet<String>,
    declared: &BTreeSet<String>,
    license_text: &BTreeSet<String>,
    stated: &BTreeSet<String>,
) {
    if declared.is_empty() {
        return;
    }
    let offered: BTreeSet<String> = declared.iter().flat_map(|d| license_names(d)).collect();
    collected.retain(|c| {
        declared.contains(c)
            || stated.contains(c)
            || !license_text.contains(c)
            || !license_names(c).iter().all(|n| offered.contains(n))
    });
}

/// The license ids an expression names, or the whole string when it
/// does not parse (so it can never be absorbed).
fn license_names(expr: &str) -> Vec<String> {
    match spdx::Expression::parse_mode(expr, spdx::ParseMode::LAX) {
        Ok(e) => e
            .requirements()
            .map(|r| match r.req.license.id() {
                Some(id) => id.name.to_string(),
                None => r.req.license.to_string(),
            })
            .collect(),
        Err(_) => vec![expr.to_string()],
    }
}

/// LICENSE, LICENSE-MIT, COPYING.LIB, NOTICE, ...: a file that is a
/// license's text rather than a statement about some other file.
fn is_license_document(label: &str) -> bool {
    let base = label.rsplit('/').next().unwrap_or(label).to_ascii_lowercase();
    ["license", "licence", "copying", "copyright", "notice", "unlicense"]
        .iter()
        .any(|p| base.starts_with(p))
}

/// AND-join the distinct collected SPDX strings via the shared
/// `autobuilder_license::aggregate_spdx` (bare `A AND B` form).
///
/// The collected strings were LAX-validated upstream (SPDX tags
/// and resolve_unknown both parse with `ParseMode::LAX`), but
/// `SpdxExpression::parse` is strict; a LAX-only value (lowercase
/// operators, imprecise names) falls back to the same bare join
/// so no signal is dropped.
fn join_distinct(s: &BTreeSet<String>) -> String {
    // An OR inside an AND chain binds wrong without parentheses:
    // `A AND MIT OR Apache-2.0` reads as `(A AND MIT) OR Apache-2.0`.
    let s: BTreeSet<String> = if s.len() > 1 {
        s.iter().map(|x| parenthesize_or(x)).collect()
    } else {
        s.clone()
    };
    match s
        .iter()
        .map(|x| SpdxExpression::parse(x))
        .collect::<Result<Vec<_>, _>>()
        .and_then(|exprs| aggregate_spdx(&exprs))
    {
        Ok(agg) => agg.as_str().to_string(),
        Err(_) => s
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" AND "),
    }
}

/// `x` wrapped in parentheses when it has a top-level OR.
fn parenthesize_or(x: &str) -> String {
    let mut depth = 0i32;
    let mut top_or = false;
    for w in x.split_whitespace() {
        let opens = w.matches('(').count() as i32;
        depth += opens;
        if depth == 0 && w.eq_ignore_ascii_case("or") {
            top_or = true;
        }
        depth -= w.matches(')').count() as i32;
    }
    if top_or { format!("({x})") } else { x.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{LowConfidenceHit, PerFile, ScanStats};

    #[test]
    fn or_terms_are_parenthesized_inside_the_and_chain() {
        let r = report(vec![
            pf("a.c", DetectionSource::SpdxTag, &["MIT or Apache-2.0"]),
            pf("b.c", DetectionSource::SpdxTag, &["Zlib"]),
            pf("c.c", DetectionSource::SpdxTag, &["(MIT OR CC0-1.0)"]),
            pf("d.c", DetectionSource::SpdxTag, &["GPL-2.0-only WITH Linux-syscall-note"]),
        ]);
        assert_eq!(
            aggregate(&r, &empty_policy()).spdx,
            "(MIT OR CC0-1.0) AND (MIT or Apache-2.0) AND GPL-2.0-only WITH Linux-syscall-note AND Zlib"
        );
        let one = report(vec![pf("a.c", DetectionSource::SpdxTag, &["MIT OR Apache-2.0"])]);
        assert_eq!(aggregate(&one, &empty_policy()).spdx, "MIT OR Apache-2.0");
    }

    #[test]
    fn a_crate_declaration_absorbs_the_texts_of_its_alternatives() {
        let r = report(vec![
            pf("glam-0.29/Cargo.toml", DetectionSource::Manifest, &["MIT OR Apache-2.0"]),
            pf("glam-0.29/LICENSE-MIT", DetectionSource::AskalonoBuiltin, &["MIT"]),
            pf("glam-0.29/LICENSE-APACHE", DetectionSource::AskalonoBuiltin, &["Apache-2.0"]),
        ]);
        assert_eq!(aggregate(&r, &empty_policy()).spdx, "MIT OR Apache-2.0");
    }

    #[test]
    fn a_declaration_never_absorbs_what_it_does_not_offer_or_a_file_statement() {
        let r = report(vec![
            pf("x/Cargo.toml", DetectionSource::Manifest, &["MIT OR Apache-2.0"]),
            pf("x/LICENSE-MIT", DetectionSource::AskalonoBuiltin, &["MIT"]),
            pf("x/COPYING", DetectionSource::AskalonoBuiltin, &["GPL-2.0-only"]),
            pf("x/src/lib.rs", DetectionSource::SpdxTag, &["Apache-2.0"]),
        ]);
        assert_eq!(
            aggregate(&r, &empty_policy()).spdx,
            "(MIT OR Apache-2.0) AND Apache-2.0 AND GPL-2.0-only"
        );
    }

    fn pf(label: &str, source: DetectionSource, spdx: &[&str]) -> PerFile {
        PerFile {
            label: label.to_string(),
            source,
            spdx: spdx.iter().map(|s| s.to_string()).collect(),
            score: None,
            low_confidence: None,
            template_name: None,
        }
    }

    fn report(per_file: Vec<PerFile>) -> ScanReport {
        let stats = ScanStats {
            submitted: per_file.len(),
            ..ScanStats::default()
        };
        ScanReport {
            per_file,
            unknowns: Vec::new(),
            stats,
        }
    }

    fn empty_policy() -> AggregationPolicy {
        AggregationPolicy::default()
    }

    #[test]
    fn empty_report_aggregates_to_noassertion() {
        let r = report(vec![]);
        let a = aggregate(&r, &empty_policy());
        assert_eq!(a.spdx, "NOASSERTION");
        assert_eq!(a.included_count, 0);
        assert_eq!(a.excluded_count, 0);
    }

    #[test]
    fn single_mit_file_aggregates_to_mit() {
        let r = report(vec![pf(
            "LICENSE",
            DetectionSource::AskalonoBuiltin,
            &["MIT"],
        )]);
        let a = aggregate(&r, &empty_policy());
        assert_eq!(a.spdx, "MIT");
        assert_eq!(a.included_count, 1);
        assert!(!a.used_override);
    }

    #[test]
    fn distinct_licenses_combine_with_conservative_and_join() {
        let r = report(vec![
            pf("LICENSE", DetectionSource::AskalonoBuiltin, &["MIT"]),
            pf("src/foo.c", DetectionSource::SpdxTag, &["Apache-2.0"]),
            pf("src/bar.c", DetectionSource::SpdxTag, &["GPL-3.0-or-later"]),
        ]);
        let a = aggregate(&r, &empty_policy());
        // Sorted alphabetically for byte-stable output; bare
        // AND-join per autobuilder_license::aggregate_spdx.
        assert_eq!(a.spdx, "Apache-2.0 AND GPL-3.0-or-later AND MIT");
        assert_eq!(a.included_count, 3);
    }

    #[test]
    fn duplicate_licenses_dedupe_in_aggregate() {
        let r = report(vec![
            pf("a.c", DetectionSource::SpdxTag, &["MIT"]),
            pf("b.c", DetectionSource::SpdxTag, &["MIT"]),
            pf("c.c", DetectionSource::SpdxTag, &["MIT"]),
        ]);
        let a = aggregate(&r, &empty_policy());
        assert_eq!(a.spdx, "MIT");
        assert_eq!(a.included_count, 3);
    }

    #[test]
    fn default_skip_excludes_vendor_paths() {
        let r = report(vec![
            pf("src/main.c", DetectionSource::SpdxTag, &["MIT"]),
            pf("vendor/sdl2/SDL.c", DetectionSource::SpdxTag, &["Zlib"]),
            pf(
                "third_party/lib/foo.c",
                DetectionSource::SpdxTag,
                &["GPL-2.0"],
            ),
        ]);
        let a = aggregate(&r, &empty_policy());
        assert_eq!(a.spdx, "MIT");
        assert_eq!(a.included_count, 1);
        assert_eq!(a.excluded_count, 2);
        assert!(a.excluded_sample.iter().any(|l| l.contains("vendor/sdl2")));
        assert!(a.excluded_sample.iter().any(|l| l.contains("third_party")));
    }

    #[test]
    fn default_skip_excludes_autotools_generated() {
        let r = report(vec![
            pf("configure.ac", DetectionSource::SpdxTag, &["GPL-3.0"]),
            pf("Makefile.in", DetectionSource::SpdxTag, &["GPL-3.0"]),
            pf("aclocal.m4", DetectionSource::SpdxTag, &["GPL-3.0"]),
            pf("src/main.c", DetectionSource::SpdxTag, &["MIT"]),
        ]);
        let a = aggregate(&r, &empty_policy());
        assert_eq!(a.spdx, "MIT");
        assert_eq!(a.included_count, 1);
        assert_eq!(a.excluded_count, 3);
    }

    #[test]
    fn default_skip_excludes_the_whole_m4_macro_family() {
        // Not just the top-level aclocal.m4: the m4/ macro dir is
        // the same autotools/libtool boilerplate.
        let r = report(vec![
            pf("aclocal.m4", DetectionSource::SpdxTag, &["FSFAP"]),
            pf("m4/libtool.m4", DetectionSource::SpdxTag, &["GPL-2.0-or-later"]),
            pf("m4/ltoptions.m4", DetectionSource::SpdxTag, &["FSFULLR"]),
            pf("m4/gettext.m4", DetectionSource::SpdxTag, &["FSFAP"]),
            pf("src/main.c", DetectionSource::SpdxTag, &["MIT"]),
        ]);
        let a = aggregate(&r, &empty_policy());
        assert_eq!(a.spdx, "MIT");
        assert_eq!(a.included_count, 1);
        assert_eq!(a.excluded_count, 4);
    }

    #[test]
    fn default_skip_excludes_generated_parsers_by_suffix() {
        let r = report(vec![
            pf("api/foo.pb.go", DetectionSource::SpdxTag, &["Apache-2.0"]),
            pf("api/bar.pb.h", DetectionSource::SpdxTag, &["Apache-2.0"]),
            pf("parser.tab.c", DetectionSource::SpdxTag, &["GPL-2.0"]),
            pf("lexer.lex.h", DetectionSource::SpdxTag, &["GPL-2.0"]),
            pf("po/de.po", DetectionSource::SpdxTag, &["GPL-2.0"]),
            pf("src/main.c", DetectionSource::SpdxTag, &["MIT"]),
        ]);
        let a = aggregate(&r, &empty_policy());
        assert_eq!(a.spdx, "MIT");
        assert_eq!(a.included_count, 1);
        assert_eq!(a.excluded_count, 5);
    }

    #[test]
    fn extra_skip_extends_the_default_list() {
        let r = report(vec![
            pf("src/main.c", DetectionSource::SpdxTag, &["MIT"]),
            pf("docs/example.c", DetectionSource::SpdxTag, &["GPL-3.0"]),
        ]);
        let mut p = empty_policy();
        p.extra_skip = vec!["docs/".into()];
        let a = aggregate(&r, &p);
        assert_eq!(a.spdx, "MIT");
        assert_eq!(a.excluded_count, 1);
    }

    #[test]
    fn extra_include_undoes_default_skip_for_specific_path() {
        // Bundled SDL2 ships under vendor/ but the operator
        // wants its license reflected in the aggregate. Use
        // extra_include to undo the default skip.
        let r = report(vec![
            pf("src/main.c", DetectionSource::SpdxTag, &["MIT"]),
            pf("vendor/sdl2/SDL.c", DetectionSource::SpdxTag, &["Zlib"]),
            pf(
                "vendor/openssl/ssl.c",
                DetectionSource::SpdxTag,
                &["Apache-2.0"],
            ),
        ]);
        let mut p = empty_policy();
        p.extra_include = vec!["vendor/sdl2/".into()];
        let a = aggregate(&r, &p);
        // SDL2 included (Zlib); openssl still excluded.
        assert_eq!(a.spdx, "MIT AND Zlib");
        assert_eq!(a.included_count, 2);
        assert_eq!(a.excluded_count, 1);
    }

    #[test]
    fn override_aggregate_replaces_computed_value() {
        let r = report(vec![
            pf("a.c", DetectionSource::SpdxTag, &["MIT"]),
            pf("b.c", DetectionSource::SpdxTag, &["Apache-2.0"]),
        ]);
        let mut p = empty_policy();
        p.override_aggregate = Some("MIT".to_string());
        let a = aggregate(&r, &p);
        assert_eq!(a.spdx, "MIT");
        assert!(a.used_override);
        assert_eq!(
            a.computed_spdx_before_override.as_deref(),
            Some("Apache-2.0 AND MIT"),
            "the computed value must still be surfaced so a reviewer can audit the override"
        );
    }

    #[test]
    fn invalid_override_falls_through_to_computed() {
        let r = report(vec![pf("a.c", DetectionSource::SpdxTag, &["MIT"])]);
        let mut p = empty_policy();
        p.override_aggregate = Some("GPL-99.0 not even close".into());
        let a = aggregate(&r, &p);
        // Override rejected -> computed used; used_override = false.
        assert_eq!(a.spdx, "MIT");
        assert!(!a.used_override);
        assert!(a.computed_spdx_before_override.is_none());
    }

    #[test]
    fn low_confidence_and_no_match_count_as_no_signal_not_aggregated() {
        let r = report(vec![
            pf("LICENSE", DetectionSource::AskalonoBuiltin, &["MIT"]),
            PerFile {
                label: "src/weird.c".into(),
                source: DetectionSource::LowConfidence,
                spdx: vec![],
                score: None,
                low_confidence: Some(LowConfidenceHit {
                    spdx: "MIT".into(),
                    score: 0.6,
                }),
                template_name: None,
            },
            pf("src/random.c", DetectionSource::NoMatch, &[]),
        ]);
        let a = aggregate(&r, &empty_policy());
        assert_eq!(a.spdx, "MIT");
        assert_eq!(a.included_count, 3);
        assert_eq!(
            a.no_signal_count, 2,
            "LowConfidence + NoMatch are included by the policy but contribute no SPDX"
        );
        assert_eq!(
            a.low_confidence_included, 1,
            "only the LowConfidence file counts toward the review gate, not NoMatch"
        );
    }

    fn low_conf(label: &str) -> PerFile {
        PerFile {
            label: label.into(),
            source: DetectionSource::LowConfidence,
            spdx: vec![],
            score: None,
            low_confidence: Some(LowConfidenceHit {
                spdx: "GPL-3.0-or-later".into(),
                score: 0.6,
            }),
            template_name: None,
        }
    }

    #[test]
    fn low_confidence_in_skipped_boilerplate_does_not_count_toward_gate() {
        // A fuzzy autotools/libtool header match must not drive
        // the review gate: those files are already policy-skipped.
        let r = report(vec![
            pf("LICENSE", DetectionSource::AskalonoBuiltin, &["MIT"]),
            low_conf("pkg-1.0/ltmain.sh"),
            low_conf("pkg-1.0/configure"),
            low_conf("pkg-1.0/build-aux/missing"),
            low_conf("pkg-1.0/build-aux/compile"),
        ]);
        let a = aggregate(&r, &empty_policy());
        assert_eq!(a.spdx, "MIT");
        assert_eq!(a.included_count, 1);
        assert_eq!(a.excluded_count, 4);
        assert_eq!(
            a.low_confidence_included, 0,
            "boilerplate the policy skips must not force human review"
        );
    }

    #[test]
    fn low_confidence_in_real_source_still_counts_toward_gate() {
        let r = report(vec![
            pf("LICENSE", DetectionSource::AskalonoBuiltin, &["MIT"]),
            low_conf("src/main.c"),
        ]);
        let a = aggregate(&r, &empty_policy());
        assert_eq!(a.low_confidence_included, 1);
    }

    #[test]
    fn basename_pattern_skips_script_without_catching_lookalikes() {
        // `/configure`, `/compile`, `/missing` match the exact
        // final path component anywhere in the tree, but must NOT
        // catch real source like `compiler.c` or `lib/missing.h`.
        let r = report(vec![
            pf("pkg/configure", DetectionSource::SpdxTag, &["GPL-3.0-or-later"]),
            pf("pkg/sub/configure", DetectionSource::SpdxTag, &["GPL-3.0-or-later"]),
            pf("pkg/build-aux/compile", DetectionSource::SpdxTag, &["GPL-2.0-or-later"]),
            pf("pkg/build-aux/missing", DetectionSource::SpdxTag, &["GPL-2.0-or-later"]),
            pf("pkg/src/compiler.c", DetectionSource::SpdxTag, &["MIT"]),
            pf("pkg/lib/missing.h", DetectionSource::SpdxTag, &["MIT"]),
            pf("pkg/reconfigure.sh", DetectionSource::SpdxTag, &["MIT"]),
        ]);
        let a = aggregate(&r, &empty_policy());
        assert_eq!(a.spdx, "MIT");
        assert_eq!(a.excluded_count, 4);
        assert_eq!(a.included_count, 3);
    }

    #[test]
    fn basename_pattern_matcher_anchors_final_component() {
        assert!(Pattern("/configure".into()).matches("pkg-1.0/configure"));
        assert!(Pattern("/configure".into()).matches("configure"));
        assert!(Pattern("/missing".into()).matches("a/b/c/missing"));
        assert!(!Pattern("/missing".into()).matches("a/missing.h"));
        assert!(!Pattern("/compile".into()).matches("src/compiler.c"));
        assert!(!Pattern("/configure".into()).matches("configure.ac"));
    }

    #[test]
    fn spdx_tag_conflict_files_contribute_all_listed_licenses() {
        // A file with `(MIT, GPL-3.0-or-later)` conflicting
        // tags is genuinely both licenses; both go into the
        // aggregate.
        let r = report(vec![pf(
            "src/conflict.c",
            DetectionSource::SpdxTagConflict,
            &["MIT", "GPL-3.0-or-later"],
        )]);
        let a = aggregate(&r, &empty_policy());
        assert_eq!(a.spdx, "GPL-3.0-or-later AND MIT");
    }

    #[test]
    fn excluded_sample_is_capped() {
        // Submit 20 vendored files; excluded_sample should
        // hold the first EXCLUDED_SAMPLE_MAX and stop.
        let pfs: Vec<PerFile> = (0..20)
            .map(|i| {
                pf(
                    &format!("vendor/lib/file-{i:02}.c"),
                    DetectionSource::SpdxTag,
                    &["BSD-3-Clause"],
                )
            })
            .collect();
        let r = report(pfs);
        let a = aggregate(&r, &empty_policy());
        assert_eq!(a.excluded_count, 20);
        assert_eq!(a.excluded_sample.len(), EXCLUDED_SAMPLE_MAX);
    }

    #[test]
    fn aggregate_output_is_byte_stable_for_same_input() {
        // The aggregator's output is part of the determinism
        // story; same report + same policy must produce
        // byte-identical AggregateResult.spdx. BTreeSet +
        // sorted join makes this trivially true; pin it.
        let r = report(vec![
            pf("a.c", DetectionSource::SpdxTag, &["GPL-2.0"]),
            pf("b.c", DetectionSource::SpdxTag, &["MIT"]),
            pf("c.c", DetectionSource::SpdxTag, &["Apache-2.0"]),
        ]);
        let a1 = aggregate(&r, &empty_policy());
        let a2 = aggregate(&r, &empty_policy());
        let a3 = aggregate(&r, &empty_policy());
        assert_eq!(a1.spdx, a2.spdx);
        assert_eq!(a2.spdx, a3.spdx);
        // And the order is deterministic (alpha).
        assert_eq!(a1.spdx, "Apache-2.0 AND GPL-2.0 AND MIT");
    }

    #[test]
    fn lax_only_spdx_still_joins_bare() {
        // SPDX tags are LAX-validated upstream, so a value the
        // strict aggregate_spdx parse rejects (lowercase
        // operator) can reach the aggregator. It must survive
        // via the bare-join fallback, not get dropped -- and its OR
        // stays bound inside parentheses.
        let r = report(vec![
            pf("a.c", DetectionSource::SpdxTag, &["MIT or Apache-2.0"]),
            pf("b.c", DetectionSource::SpdxTag, &["Zlib"]),
        ]);
        let a = aggregate(&r, &empty_policy());
        assert_eq!(a.spdx, "(MIT or Apache-2.0) AND Zlib");
        assert_eq!(a.included_count, 2);
    }

    #[test]
    fn pattern_substring_match() {
        assert!(Pattern("vendor/".into()).matches("vendor/sdl2/SDL.c"));
        assert!(Pattern("vendor/".into()).matches("path/to/vendor/x.c"));
        assert!(!Pattern("vendor/".into()).matches("src/main.c"));
    }

    #[test]
    fn pattern_suffix_match() {
        assert!(Pattern("*.pb.go".into()).matches("api/foo.pb.go"));
        assert!(!Pattern("*.pb.go".into()).matches("api/foo.go"));
        assert!(!Pattern("*.pb.go".into()).matches("pb.go"));
    }
}
