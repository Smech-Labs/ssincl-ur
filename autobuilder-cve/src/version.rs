//! Branch-aware CVE applicability, over the shared `version-line` primitive.
//!
//! The comparator (`compare`/`in_range`) and the line/branch projection
//! (`line_key`) live in `version-line`; this module owns only the CVE tier
//! decision -- given our version and one OSV record's ranges, is the record
//! already fixed on our release line, still applicable, or only fixed on a
//! higher line?

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::HashMap;

use version_line::{LineKey, compare, in_range, line_key};

use crate::model::Applicability;

thread_local! {
    // Line-key evaluation runs Lua; a scan tiers the same versions many
    // times over, so memoize per (line-src, version). Pure: a version's
    // line is deterministic, so the cache never changes an answer.
    static LINE_CACHE: RefCell<HashMap<(String, String), Option<LineKey>>> =
        RefCell::new(HashMap::new());
}

/// Memoized line key for `version` under the Lua projection `src`; `None`
/// when the version has no determinable line (unparseable / empty), which
/// callers treat conservatively as "not on our line".
fn line_of(version: &str, src: &str) -> Option<LineKey> {
    let key = (src.to_string(), version.to_string());
    LINE_CACHE.with(|c| {
        if let Some(k) = c.borrow().get(&key) {
            return k.clone();
        }
        let k = line_key(version, src).ok();
        c.borrow_mut().insert(key, k.clone());
        k
    })
}

/// Whether `a` and `b` project to the same release line under `src`. An
/// undeterminable line is on no line.
pub(crate) fn same_line(a: &str, b: &str, src: &str) -> bool {
    match (line_of(a, src), line_of(b, src)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Suffixes after which a trailing text component really does mean "before
/// the bare version". `version-line` ranks any trailing text below the
/// numeric it follows, which is exactly right for these.
const PRERELEASE_MARKERS: &[&str] = &["rc", "alpha", "beta", "pre", "dev", "snapshot"];

/// Whether `fixed` names a version we do not yet carry.
///
/// Normally that is just `version < fixed`. The exception is a distro
/// tracker naming a rebuild of a version we ship verbatim -- `2.0.21-stable`,
/// `1.5.2-r2`, `1.4-p6`. `version-line` reads a trailing text component as a
/// pre-release and ranks it *below* the bare version, so
/// `compare("2.0.21", "2.0.21-stable")` is `Greater` and we would conclude we
/// already carry a fix that exists only in the rebuild. That is a false
/// negative, which this crate does not accept; a false positive is fine, it
/// surfaces as `NeedsReview` and a human waives it.
///
/// Genuine pre-release markers are carved out, since there the ranking is
/// correct: 2.6.1 really is after 2.6.1-rc1.
pub(crate) fn fix_is_ahead(version: &str, fixed: &str) -> bool {
    if compare(version, fixed) == Ordering::Less {
        return true;
    }
    let Some(suffix) = fixed.strip_prefix(version).and_then(|s| s.strip_prefix('-')) else {
        return false;
    };
    let marker: String = suffix
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect::<String>()
        .to_ascii_lowercase();
    !marker.is_empty() && !PRERELEASE_MARKERS.contains(&marker.as_str())
}

/// `in_range`, but with [`fix_is_ahead`]'s reading of the upper bound.
pub(crate) fn range_matches(version: &str, introduced: Option<&str>, fixed: Option<&str>) -> bool {
    if !in_range(version, introduced, None) {
        return false;
    }
    match fixed.filter(|f| !f.is_empty()) {
        Some(f) => fix_is_ahead(version, f),
        None => true,
    }
}

/// Tier a matched CVE by where its fixes land relative to our version's
/// release line, projected by the Lua snippet `line_src` (pass
/// [`version_line::DEFAULT_LINE`] for major.minor). `ranges` is every
/// `[introduced, fixed)` the OSV record carries for this package.
///
/// Precondition: the record already matched (some range is `in_range`).
///
/// - an open (unfixed) matched range -> `Applicable` (never suppressed);
/// - a same-line `fixed <= version` -> `AlreadyFixedOnBranch`;
/// - a same-line `fixed > version` (fix ahead of us) -> `Applicable`;
/// - no same-line range at all -> `HigherBranchOnly`.
pub fn applicability(
    version: &str,
    ranges: &[(Option<String>, Option<String>)],
    line_src: &str,
) -> (Applicability, Option<String>) {
    // Guardrail: a matched open range means "no fix exists on some line we
    // fall in" -- always live, never line-suppressed.
    let matched_open = ranges.iter().any(|(intro, fixed)| {
        range_matches(version, intro.as_deref(), fixed.as_deref())
            && fixed.as_deref().is_none_or(str::is_empty)
    });
    if matched_open {
        return (Applicability::Applicable, None);
    }

    let vline = line_of(version, line_src);
    let mut fix_le: Option<String> = None; // greatest same-line fix at/below us
    let mut fix_gt: Option<String> = None; // least same-line fix ahead of us
    for (_intro, fixed) in ranges {
        let Some(f) = fixed.as_deref() else { continue };
        if f.is_empty() {
            continue;
        }
        let same_line = vline.is_some() && line_of(f, line_src) == vline;
        if !same_line {
            continue;
        }
        if fix_is_ahead(version, f) {
            fix_gt = Some(match fix_gt {
                Some(cur) if compare(&cur, f) == Ordering::Less => cur,
                _ => f.to_string(),
            });
        } else {
            fix_le = Some(match fix_le {
                Some(cur) if compare(&cur, f) == Ordering::Greater => cur,
                _ => f.to_string(),
            });
        }
    }

    if let Some(bf) = fix_le {
        (Applicability::AlreadyFixedOnBranch, Some(bf))
    } else if fix_gt.is_some() {
        (Applicability::Applicable, fix_gt)
    } else {
        (Applicability::HigherBranchOnly, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Applicability::*;
    use version_line::DEFAULT_LINE;

    fn ranges(pairs: &[(&str, &str)]) -> Vec<(Option<String>, Option<String>)> {
        pairs
            .iter()
            .map(|(i, f)| {
                let intro = (!i.is_empty()).then(|| i.to_string());
                let fixed = (!f.is_empty()).then(|| f.to_string());
                (intro, fixed)
            })
            .collect()
    }

    // A distro tracker's `fixed` naming a rebuild of a version we ship
    // verbatim. version-line ranks the trailing text below the bare
    // number, so the raw comparator says we are already past the fix --
    // a false negative. Shapes taken from live osv_vuln rows.
    #[test]
    fn a_distro_rebuild_suffix_does_not_read_as_already_fixed() {
        for (ours, fixed) in [
            ("2.0.21", "2.0.21-stable"),
            ("1.4.13", "1.4.13-stable"),
            ("1.5.2", "1.5.2-r2"),
            ("1.4", "1.4-p6"),
            ("9.3.2", "9.3.2-P1"),
        ] {
            assert!(
                fix_is_ahead(ours, fixed),
                "{ours} must still count as missing the fix in {fixed}"
            );
            assert!(
                range_matches(ours, Some("0"), Some(fixed)),
                "{ours} must stay in range [0, {fixed})"
            );
        }
    }

    // The carve-out: for a genuine pre-release the ranking is correct --
    // 2.6.1 really is after 2.6.1-rc1, so we do carry that fix.
    #[test]
    fn a_prerelease_suffix_still_ranks_below_the_bare_version() {
        for (ours, fixed) in [
            ("2.6.1", "2.6.1-rc1"),
            ("4.3.4", "4.3.4-dev-3"),
            ("1.0.0", "1.0.0-beta2"),
            ("1.0.0", "1.0.0-alpha"),
        ] {
            assert!(!fix_is_ahead(ours, fixed), "{ours} already has {fixed}");
            assert!(!range_matches(ours, Some("0"), Some(fixed)));
        }
    }

    // The shape the component doc used to claim was stripped. Stripping it
    // would flip these to "not vulnerable"; the comparator already reads
    // them the conservative way.
    #[test]
    fn an_rpm_release_suffix_already_ranks_above_the_bare_version() {
        for (ours, fixed) in [
            ("1.5.2", "1.5.2-1.fc43"),
            ("1.5.2", "1.5.2-1"),
            ("3.5-17", "3.5-18"),
        ] {
            assert!(fix_is_ahead(ours, fixed), "{ours} is missing {fixed}");
        }
    }

    #[test]
    fn an_ordinary_fix_ahead_or_behind_is_unaffected() {
        assert!(fix_is_ahead("3.5.5", "3.5.7"));
        assert!(!fix_is_ahead("3.5.7", "3.5.5"));
        assert!(!fix_is_ahead("3.5.7", "3.5.7"));
        // A suffix on a version that is not ours decides nothing.
        assert!(!fix_is_ahead("4.8.33", "4.6.0-4.6.1-pre1"));
    }

    #[test]
    fn range_matches_still_honors_the_introduced_bound() {
        assert!(!range_matches("1.0.0", Some("2.0.0"), Some("2.0.0-r1")));
        assert!(range_matches("2.0.0", Some("2.0.0"), Some("2.0.0-r1")));
        // An open range stays open.
        assert!(range_matches("2.0.0", Some("0"), None));
        assert!(range_matches("2.0.0", Some("0"), Some("")));
    }

    // The tier decision uses the same predicate, so a rebuild-suffixed fix
    // must not suppress the CVE as AlreadyFixedOnBranch either.
    #[test]
    fn a_rebuild_suffixed_fix_is_applicable_not_suppressed() {
        let (tier, fix) = applicability("2.0.21", &ranges(&[("0", "2.0.21-stable")]), DEFAULT_LINE);
        assert_eq!(tier, Applicable);
        assert_eq!(fix.as_deref(), Some("2.0.21-stable"));
    }

    #[test]
    fn already_fixed_on_branch_when_same_branch_fix_is_below_us() {
        let (tier, fix) =
            applicability("3.5.7", &ranges(&[("0", "3.5.5"), ("0", "3.6.2")]), DEFAULT_LINE);
        assert_eq!(tier, AlreadyFixedOnBranch);
        assert_eq!(fix.as_deref(), Some("3.5.5"));
    }

    #[test]
    fn higher_branch_only_when_no_same_branch_range() {
        let (tier, fix) = applicability("3.5.7", &ranges(&[("0", "3.6.2")]), DEFAULT_LINE);
        assert_eq!(tier, HigherBranchOnly);
        assert_eq!(fix, None);
    }

    #[test]
    fn applicable_when_same_branch_fix_is_ahead() {
        let (tier, fix) =
            applicability("3.5.4", &ranges(&[("0", "3.5.6"), ("0", "3.6.3")]), DEFAULT_LINE);
        assert_eq!(tier, Applicable);
        assert_eq!(fix.as_deref(), Some("3.5.6"));
    }

    #[test]
    fn open_range_is_always_applicable() {
        let (tier, _) =
            applicability("3.5.7", &ranges(&[("0", ""), ("0", "3.5.5")]), DEFAULT_LINE);
        assert_eq!(tier, Applicable);
    }

    #[test]
    fn greatest_same_branch_fix_below_us_is_reported() {
        let (tier, fix) = applicability(
            "3.5.7",
            &ranges(&[("0", "3.5.1"), ("0", "3.5.6"), ("0", "3.6.2")]),
            DEFAULT_LINE,
        );
        assert_eq!(tier, AlreadyFixedOnBranch);
        assert_eq!(fix.as_deref(), Some("3.5.6"));
    }

    #[test]
    fn default_line_reproduces_major_minor_branching() {
        // The old branch() cases, now via the DEFAULT_LINE projection.
        // 1.1.1w and 3.5.7 are different lines; 3.5.7 and 3.5.5 are the same.
        assert_eq!(
            applicability("3.5.7", &ranges(&[("0", "3.5.5")]), DEFAULT_LINE).0,
            AlreadyFixedOnBranch
        );
        assert_eq!(
            applicability("1.1.1w", &ranges(&[("0", "3.5.5")]), DEFAULT_LINE).0,
            HigherBranchOnly
        );
    }

    #[test]
    fn single_track_line_makes_a_higher_point_release_applicable() {
        // curl: default major.minor wrongly makes 8.21.0's fix a higher
        // branch than 8.20.0...
        assert_eq!(
            applicability("8.20.0", &ranges(&[("8.11.1", "8.21.0")]), DEFAULT_LINE).0,
            HigherBranchOnly
        );
        // ...but a single-track line (return v.major) puts them on one line,
        // so 8.20.0 is genuinely Applicable (the fix is ahead of us).
        let (tier, fix) =
            applicability("8.20.0", &ranges(&[("8.11.1", "8.21.0")]), "return v.major");
        assert_eq!(tier, Applicable);
        assert_eq!(fix.as_deref(), Some("8.21.0"));
    }
}
