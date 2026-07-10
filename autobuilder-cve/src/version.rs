//! Version comparison for OSV range matching.
//!
//! urlinux ships upstream versions unmodified, so the match key is the
//! upstream version string against OSV `introduced`/`fixed` bounds. We do
//! not pull in a full semver crate: OSV ranges in practice are dotted
//! numeric versions, and the spec accepts false positives (they surface
//! as NeedsReview and a human Waives them) but not false negatives.
//!
//! The comparator splits each string into `.`/`-`/`_`-separated
//! components AND at every digit<->letter boundary within a component
//! (so a glued suffix like openssh's `10.3p1` decomposes to `10 . 3 . p
//! . 1`, the same as a separated `10.3_p1`), normalizes away an RPM-style
//! epoch prefix (`N:`), pads the shorter side with numeric zero, and
//! compares component-wise: numeric vs numeric numerically, text vs text
//! lexically, and numeric outranks text (so a release `1.0.0` outranks a
//! pre-release `1.0.0-alpha`, and `1.0.1 > 1.0`). This is intentionally
//! simple -- no per-package disassembly patterns -- and documented as such.

use std::cmp::Ordering;

use crate::model::Applicability;

#[derive(Debug, PartialEq, Eq)]
enum Comp {
    Num(u64),
    Text(String),
}

fn split_components(v: &str) -> Vec<Comp> {
    // Strip an RPM-style epoch prefix ("1:2.3" -> "2.3"). Only the first
    // ':' is treated as an epoch separator.
    let body = match v.split_once(':') {
        Some((epoch, rest)) if epoch.chars().all(|c| c.is_ascii_digit()) => rest,
        _ => v,
    };
    let mut out = Vec::new();
    for part in body.split(['.', '-', '_']).filter(|s| !s.is_empty()) {
        // A component may glue a numeric and an alphabetic run with no
        // separator -- openssh's portable suffix makes "10.3p1" carry "3p1"
        // as one token. Split each part at every digit<->letter boundary so
        // "3p1" decomposes to 3 . p . 1, exactly as the separator-delimited
        // form "3_p_1" would, and a numeric run never sinks below an opaque
        // text token (10.3p1 vs a fixed 10.0_p1 must compare numerically).
        let mut run = String::new();
        let mut run_is_digit = false;
        for c in part.chars() {
            let is_digit = c.is_ascii_digit();
            if !run.is_empty() && is_digit != run_is_digit {
                out.push(make_comp(&run, run_is_digit));
                run.clear();
            }
            run.push(c);
            run_is_digit = is_digit;
        }
        if !run.is_empty() {
            out.push(make_comp(&run, run_is_digit));
        }
    }
    out
}

fn make_comp(token: &str, is_digit: bool) -> Comp {
    match (is_digit, token.parse::<u64>()) {
        (true, Ok(n)) => Comp::Num(n),
        // A digit run too long for u64 (absurd in practice) falls back to text.
        _ => Comp::Text(token.to_string()),
    }
}

fn cmp_comp(a: &Comp, b: &Comp) -> Ordering {
    match (a, b) {
        (Comp::Num(x), Comp::Num(y)) => x.cmp(y),
        (Comp::Text(x), Comp::Text(y)) => x.cmp(y),
        // Numeric outranks text: a release component beats a pre-release tag.
        (Comp::Num(_), Comp::Text(_)) => Ordering::Greater,
        (Comp::Text(_), Comp::Num(_)) => Ordering::Less,
    }
}

pub fn compare(a: &str, b: &str) -> Ordering {
    let za = Comp::Num(0);
    let zb = Comp::Num(0);
    let ca = split_components(a);
    let cb = split_components(b);
    let n = ca.len().max(cb.len());
    for i in 0..n {
        let x = ca.get(i).unwrap_or(&za);
        let y = cb.get(i).unwrap_or(&zb);
        match cmp_comp(x, y) {
            Ordering::Equal => continue,
            other => return other,
        }
    }
    Ordering::Equal
}

/// Whether `version` falls in the OSV range `[introduced, fixed)`.
///
/// `introduced` of `None` or `"0"` means "from the beginning"; `fixed` of
/// `None` means an open range (still vulnerable). The range is
/// half-open: `introduced <= version < fixed`.
pub fn in_range(version: &str, introduced: Option<&str>, fixed: Option<&str>) -> bool {
    let after_intro = match introduced {
        None => true,
        Some(i) if i == "0" || i.is_empty() => true,
        Some(i) => compare(version, i) != Ordering::Less,
    };
    if !after_intro {
        return false;
    }
    match fixed {
        None => true,
        Some(f) if f.is_empty() => true,
        Some(f) => compare(version, f) == Ordering::Less,
    }
}

/// The release branch a version belongs to: its `major.minor` prefix.
/// `3.5.7 -> "3.5"`, `1.1.1w -> "1.1"`, `9 -> "9"`. An RPM epoch is
/// stripped first. This is the key that decides whether an OSV `fixed`
/// version lands on the same line as ours. It is intentionally coarse:
/// upstreams that do not branch on `major.minor` are handled by the
/// caller opting out (a single-track project never has two branches to
/// confuse).
pub fn branch(v: &str) -> String {
    let body = match v.split_once(':') {
        Some((epoch, rest)) if epoch.chars().all(|c| c.is_ascii_digit()) => rest,
        _ => v,
    };
    let parts: Vec<&str> = body.split(['.', '-', '_']).filter(|s| !s.is_empty()).collect();
    match parts.as_slice() {
        [] => String::new(),
        [only] => (*only).to_string(),
        [maj, min, ..] => format!("{maj}.{min}"),
    }
}

/// Tier a matched CVE by where its fixes land relative to our version's
/// release branch. `ranges` is every `[introduced, fixed)` the OSV record
/// carries for this package (matching or not) -- the full set is needed to
/// see a same-branch fix that a higher branch's `[0, fixed)` range masked.
///
/// Precondition: the record already matched (some range is `in_range`);
/// this only classifies *why*. Returns the tier and, when decidable, the
/// same-branch fix version that justifies it.
///
/// - an open (unfixed) matched range -> `Applicable` (never suppressed);
/// - a same-branch `fixed <= version` -> `AlreadyFixedOnBranch`;
/// - a same-branch `fixed > version` (fix ahead of us) -> `Applicable`;
/// - no same-branch range at all -> `HigherBranchOnly`.
pub fn applicability(
    version: &str,
    ranges: &[(Option<String>, Option<String>)],
) -> (Applicability, Option<String>) {
    // Guardrail: a matched open range means "no fix exists on some line we
    // fall in" -- always live, never branch-suppressed.
    let matched_open = ranges.iter().any(|(intro, fixed)| {
        in_range(version, intro.as_deref(), fixed.as_deref())
            && fixed.as_deref().map_or(true, str::is_empty)
    });
    if matched_open {
        return (Applicability::Applicable, None);
    }

    let vbranch = branch(version);
    let mut fix_le: Option<String> = None; // greatest same-branch fix at/below us
    let mut fix_gt: Option<String> = None; // least same-branch fix ahead of us
    for (_intro, fixed) in ranges {
        let Some(f) = fixed.as_deref() else { continue };
        if f.is_empty() || branch(f) != vbranch {
            continue;
        }
        if compare(version, f) == Ordering::Less {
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
    use std::cmp::Ordering::*;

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

    #[test]
    fn branch_is_major_minor() {
        assert_eq!(branch("3.5.7"), "3.5");
        assert_eq!(branch("3.6.2"), "3.6");
        assert_eq!(branch("1.1.1w"), "1.1");
        assert_eq!(branch("9"), "9");
        assert_eq!(branch("2:1.4.6"), "1.4");
        assert_eq!(branch(""), "");
    }

    #[test]
    fn already_fixed_on_branch_when_same_branch_fix_is_below_us() {
        // openssl 3.5.7 vs a Debian record: [0,3.5.5) and [0,3.6.2).
        // Matched via the 3.6.2 range, but 3.5.5 proves our branch is patched.
        let (tier, fix) = applicability("3.5.7", &ranges(&[("0", "3.5.5"), ("0", "3.6.2")]));
        assert_eq!(tier, AlreadyFixedOnBranch);
        assert_eq!(fix.as_deref(), Some("3.5.5"));
    }

    #[test]
    fn higher_branch_only_when_no_same_branch_range() {
        // CVE-2026-28386: only [0,3.6.2); 3.5.x never listed.
        let (tier, fix) = applicability("3.5.7", &ranges(&[("0", "3.6.2")]));
        assert_eq!(tier, HigherBranchOnly);
        assert_eq!(fix, None);
    }

    #[test]
    fn applicable_when_same_branch_fix_is_ahead() {
        // We are 3.5.4; our branch fixes at 3.5.6 -- genuinely exposed.
        let (tier, fix) = applicability("3.5.4", &ranges(&[("0", "3.5.6"), ("0", "3.6.3")]));
        assert_eq!(tier, Applicable);
        assert_eq!(fix.as_deref(), Some("3.5.6"));
    }

    #[test]
    fn open_range_is_always_applicable() {
        // An unfixed (open) range we fall in is never branch-suppressed,
        // even if a same-branch fix appears to sit below us.
        let (tier, _) = applicability("3.5.7", &ranges(&[("0", ""), ("0", "3.5.5")]));
        assert_eq!(tier, Applicable);
    }

    #[test]
    fn greatest_same_branch_fix_below_us_is_reported() {
        let (tier, fix) =
            applicability("3.5.7", &ranges(&[("0", "3.5.1"), ("0", "3.5.6"), ("0", "3.6.2")]));
        assert_eq!(tier, AlreadyFixedOnBranch);
        assert_eq!(fix.as_deref(), Some("3.5.6"));
    }

    #[test]
    fn numeric_components_compare_numerically() {
        assert_eq!(compare("1.2.10", "1.2.9"), Greater);
        assert_eq!(compare("1.2.9", "1.2.10"), Less);
        assert_eq!(compare("1.2.3", "1.2.3"), Equal);
    }

    #[test]
    fn shorter_pads_with_zero() {
        assert_eq!(compare("1.0", "1.0.1"), Less);
        assert_eq!(compare("1.0.1", "1.0"), Greater);
        assert_eq!(compare("1.0", "1.0.0"), Equal);
    }

    #[test]
    fn glued_alpha_suffix_compares_numerically() {
        // openssh: the portable suffix is glued to the minor ("10.3p1").
        // It must not sink below a fixed "10.0_p1".
        assert_eq!(compare("10.3p1", "10.0_p1"), Greater);
        assert_eq!(compare("10.3p1", "10.3_p1"), Equal); // separator irrelevant
        assert_eq!(compare("9.6p1", "10.0p1"), Less);
        assert_eq!(compare("10.3p2", "10.3p1"), Greater);
        // The reported false positive: 10.3p1 is NOT in [0, 10.0_p1).
        assert!(!in_range("10.3p1", Some("0"), Some("10.0_p1")));
        // A genuinely older portable release still matches.
        assert!(in_range("9.9p1", Some("0"), Some("10.0_p1")));
    }

    #[test]
    fn release_outranks_prerelease() {
        assert_eq!(compare("1.0.0", "1.0.0-alpha"), Greater);
        assert_eq!(compare("1.0.0-alpha", "1.0.0"), Less);
        assert_eq!(compare("1.0.0-alpha", "1.0.0-beta"), Less);
    }

    #[test]
    fn epoch_prefix_is_stripped() {
        assert_eq!(compare("1:2.3", "2.3"), Equal);
        // The epoch is stripped (ignored), so we compare 1.0 vs 9.0 = Less.
        assert_eq!(compare("2:1.0", "1:9.0"), Less);
        // A non-numeric "epoch" is not an epoch; the colon-bearing token
        // is treated as text.
        assert_eq!(compare("x:1.0", "x:1.0"), Equal);
    }

    #[test]
    fn open_introduced_means_from_origin() {
        assert!(in_range("0.0.1", None, Some("2.0")));
        assert!(in_range("0.0.1", Some("0"), Some("2.0")));
        assert!(in_range("0.0.1", Some(""), Some("2.0")));
    }

    #[test]
    fn open_fixed_means_still_vulnerable() {
        assert!(in_range("9.9.9", Some("1.0"), None));
        assert!(in_range("9.9.9", Some("1.0"), Some("")));
    }

    #[test]
    fn half_open_boundaries() {
        // introduced is inclusive
        assert!(in_range("1.0", Some("1.0"), Some("2.0")));
        // fixed is exclusive
        assert!(!in_range("2.0", Some("1.0"), Some("2.0")));
        // below introduced
        assert!(!in_range("0.9", Some("1.0"), Some("2.0")));
        // inside
        assert!(in_range("1.5", Some("1.0"), Some("2.0")));
    }

    #[test]
    fn fully_open_range_matches_everything() {
        assert!(in_range("1.2.3", None, None));
    }
}
