//! Total-order version comparison and OSV range matching.
//!
//! Upstream versions ship unmodified, so the match key is the upstream
//! version string against `introduced`/`fixed` bounds. We do not pull in a
//! full semver crate: OSV ranges in practice are dotted numeric versions,
//! and callers accept false positives (surfaced for review) but not false
//! negatives.
//!
//! The comparator splits each string into `.`/`-`/`_`-separated components
//! AND at every digit<->letter boundary within a component (so a glued
//! suffix like openssh's `10.3p1` decomposes to `10 . 3 . p . 1`, the same
//! as a separated `10.3_p1`), normalizes away an RPM-style epoch prefix
//! (`N:`), pads the shorter side with numeric zero, and compares
//! component-wise: numeric vs numeric numerically, text vs text lexically,
//! and numeric outranks text (so a release `1.0.0` outranks a pre-release
//! `1.0.0-alpha`, and `1.0.1 > 1.0`). Unlike [`crate::normalize`] this does
//! not strip a tag prefix -- CVE inputs are already dotted versions.

use std::cmp::Ordering;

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

/// Compare two version strings under the total order described above.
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
/// `None` means an open range (still vulnerable). The range is half-open:
/// `introduced <= version < fixed`. A text tail always ranks as a
/// pre-release, so a post-release `10.3p1` or `1.0.2a` sorts below its base
/// and falls outside a range introduced at that base; callers compensate.
pub fn in_range(version: &str, introduced: Option<&str>, fixed: Option<&str>) -> bool {
    let after_intro = match introduced {
        None => true,
        Some("0" | "") => true,
        Some(i) => compare(version, i) != Ordering::Less,
    };
    if !after_intro {
        return false;
    }
    match fixed {
        None => true,
        Some("") => true,
        Some(f) => compare(version, f) == Ordering::Less,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::cmp::Ordering::*;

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
        assert_eq!(compare("10.3p1", "10.0_p1"), Greater);
        assert_eq!(compare("10.3p1", "10.3_p1"), Equal); // separator irrelevant
        assert_eq!(compare("9.6p1", "10.0p1"), Less);
        assert_eq!(compare("10.3p2", "10.3p1"), Greater);
        assert!(!in_range("10.3p1", Some("0"), Some("10.0_p1")));
        assert!(in_range("9.9p1", Some("0"), Some("10.0_p1")));
    }

    #[test]
    fn release_outranks_prerelease() {
        assert_eq!(compare("1.0.0", "1.0.0-alpha"), Greater);
        assert_eq!(compare("1.0.0-alpha", "1.0.0"), Less);
        assert_eq!(compare("1.0.0-alpha", "1.0.0-beta"), Less);
        // The curl case: 8.21.0 (release) outranks 8.21.0-rc2.
        assert_eq!(compare("8.21.0", "8.21.0-rc2"), Greater);
        assert!(!in_range("8.21.0", Some("8.11.1"), Some("8.21.0")));
        assert!(in_range("8.20.0", Some("8.11.1"), Some("8.21.0")));
    }

    #[test]
    fn post_release_suffix_ranks_below_its_base() {
        assert_eq!(compare("10.3p1", "10.3"), Less);
        assert_eq!(compare("1.0.2a", "1.0.2"), Less);
        assert!(!in_range("10.3p1", Some("10.3"), Some("10.4")));
        assert!(!in_range("1.0.2a", Some("1.0.2"), Some("1.0.3")));
    }

    #[test]
    fn epoch_prefix_is_stripped() {
        assert_eq!(compare("1:2.3", "2.3"), Equal);
        assert_eq!(compare("2:1.0", "1:9.0"), Less);
        assert_eq!(compare("x:1.0", "x:1.0"), Equal);
        assert_eq!(compare("x:1.0", "1.0"), Less);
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
        assert!(in_range("1.0", Some("1.0"), Some("2.0")));
        assert!(!in_range("2.0", Some("1.0"), Some("2.0")));
        assert!(!in_range("0.9", Some("1.0"), Some("2.0")));
        assert!(in_range("1.5", Some("1.0"), Some("2.0")));
    }

    #[test]
    fn fully_open_range_matches_everything() {
        assert!(in_range("1.2.3", None, None));
    }

    fn version() -> impl Strategy<Value = String> {
        "[0-9a-z._-]{0,12}"
    }

    proptest! {
        #[test]
        fn compare_is_antisymmetric(a in version(), b in version()) {
            prop_assert_eq!(compare(&a, &b), compare(&b, &a).reverse());
            prop_assert_eq!(compare(&a, &a), Equal);
        }

        #[test]
        fn compare_is_transitive(a in version(), b in version(), c in version()) {
            if compare(&a, &b) != Greater && compare(&b, &c) != Greater {
                prop_assert_ne!(compare(&a, &c), Greater);
            }
        }

        #[test]
        fn in_range_is_the_half_open_compare(v in version(), i in version(), f in version()) {
            let intro = matches!(i.as_str(), "0" | "") || compare(&v, &i) != Less;
            let below = f.is_empty() || compare(&v, &f) == Less;
            prop_assert_eq!(in_range(&v, Some(&i), Some(&f)), intro && below);
        }
    }

    #[test]
    fn overflowing_digit_run_is_text_and_leading_zeros_are_equal() {
        assert_eq!(compare("1.99999999999999999999", "1.1"), Less);
        assert_eq!(compare("1.01", "1.1"), Equal);
    }
}
