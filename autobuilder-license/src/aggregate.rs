//! SPDX-expression aggregation and conflict surfacing.
//!
//! `aggregate_spdx` collapses a stream of per-file SPDX expressions into a
//! single conservative expression: distinct identifiers are joined with
//! `AND` so the consumer sees the compatibility question explicitly rather
//! than a majority-vote summary.
//!
//! `find_conflicts` returns pairs of detected licenses with known
//! incompatibility issues. The MVP rule set is intentionally narrow -- we
//! flag the canonical cases (GPL family vs permissive-with-advertising,
//! GPL-2.0 vs Apache-2.0) and leave the rest to maintainer judgement.

use std::collections::BTreeSet;

use crate::{Conflict, Error, SpdxExpression};

/// Aggregate a set of per-file SPDX expressions.
///
/// Output:
/// - Empty input -> `NOASSERTION`.
/// - One distinct id -> that id.
/// - Multiple distinct ids -> alphabetical `<A> AND <B> [AND ...]`.
///
/// Determinism: distinct ids are alphabetically sorted, so the same input
/// set always produces the same SPDX string.
pub fn aggregate_spdx<'a, I>(exprs: I) -> Result<SpdxExpression, Error>
where
    I: IntoIterator<Item = &'a SpdxExpression>,
{
    let distinct: BTreeSet<&str> = exprs.into_iter().map(SpdxExpression::as_str).collect();
    if distinct.is_empty() {
        return SpdxExpression::parse("NOASSERTION");
    }
    let wrap = distinct.len() > 1;
    let joined = distinct
        .iter()
        .map(|e| if wrap && has_top_level_or(e) { format!("({e})") } else { e.to_string() })
        .collect::<Vec<_>>()
        .join(" AND ");
    SpdxExpression::parse(&joined)
}

fn has_top_level_or(expr: &str) -> bool {
    let mut depth = 0i32;
    for w in expr.split_whitespace() {
        depth += w.matches('(').count() as i32;
        if depth == 0 && w.eq_ignore_ascii_case("OR") {
            return true;
        }
        depth -= w.matches(')').count() as i32;
    }
    false
}

/// Surface known-conflict pairs in a per-file expression stream.
///
/// Returns deterministic, deduplicated `Conflict` entries with `a < b`
/// alphabetically. The rule table is intentionally narrow; widen with care
/// since false positives here become maintainer-friction noise.
pub fn find_conflicts<'a, I>(exprs: I) -> Vec<Conflict>
where
    I: IntoIterator<Item = &'a SpdxExpression>,
{
    let distinct: BTreeSet<&str> = exprs.into_iter().map(SpdxExpression::as_str).collect();
    let mut out = Vec::new();
    for (a, b) in pairs(&distinct) {
        if let Some(reason) = conflict_reason(a, b) {
            out.push(Conflict {
                a: SpdxExpression(a.to_string()),
                b: SpdxExpression(b.to_string()),
                reason: reason.to_string(),
            });
        }
    }
    out
}

fn pairs<'a>(set: &'a BTreeSet<&'a str>) -> impl Iterator<Item = (&'a str, &'a str)> {
    set.iter()
        .enumerate()
        .flat_map(move |(i, a)| set.iter().skip(i + 1).map(move |b| (*a, *b)))
}

fn conflict_reason(a: &str, b: &str) -> Option<&'static str> {
    let (a, b) = if a <= b { (a, b) } else { (b, a) };
    match (a, b) {
        // Apache-2.0's patent-termination provision is widely held incompatible
        // with GPL-2.0-only. Documented by FSF and Apache Foundation both.
        ("Apache-2.0", "GPL-2.0-only") => Some(
            "Apache-2.0 patent-termination clause is incompatible with GPL-2.0-only \
            (Apache 2.0 is GPL-3.0 compatible only).",
        ),
        ("Apache-2.0", "GPL-2.0-or-later") => Some(
            "Apache-2.0 patent-termination clause is incompatible with GPL-2.0-only; \
            'or-later' allows upgrade to GPL-3.0 which resolves it, but bare \
            redistribution under GPL-2.0 is still problematic.",
        ),
        // LGPL upgraded by a GPL-only file in the same package forces the
        // package as a whole toward GPL, which is rarely what the LGPL author
        // intended. Worth surfacing.
        ("GPL-3.0-only", "LGPL-2.1-only") => Some(
            "GPL-3.0-only and LGPL-2.1-only mixed: linking forces GPL on the \
            resulting work; usually a mislabel.",
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expr(s: &str) -> SpdxExpression {
        SpdxExpression::parse(s).unwrap()
    }

    #[test]
    fn empty_yields_noassertion() {
        let got = aggregate_spdx(std::iter::empty()).unwrap();
        assert_eq!(got.as_str(), "NOASSERTION");
    }

    #[test]
    fn single_id_passes_through() {
        let mit = expr("MIT");
        let got = aggregate_spdx([&mit]).unwrap();
        assert_eq!(got.as_str(), "MIT");
    }

    #[test]
    fn duplicates_collapse() {
        let mit_a = expr("MIT");
        let mit_b = expr("MIT");
        let got = aggregate_spdx([&mit_a, &mit_b]).unwrap();
        assert_eq!(got.as_str(), "MIT");
    }

    #[test]
    fn distinct_ids_join_with_and_alphabetically() {
        let mit = expr("MIT");
        let apache = expr("Apache-2.0");
        let got = aggregate_spdx([&mit, &apache]).unwrap();
        assert_eq!(got.as_str(), "Apache-2.0 AND MIT");
        let got_rev = aggregate_spdx([&apache, &mit]).unwrap();
        assert_eq!(got_rev.as_str(), "Apache-2.0 AND MIT");
    }

    #[test]
    fn three_distinct_ids_join() {
        let mit = expr("MIT");
        let apache = expr("Apache-2.0");
        let bsd = expr("BSD-3-Clause");
        let got = aggregate_spdx([&mit, &apache, &bsd]).unwrap();
        assert_eq!(got.as_str(), "Apache-2.0 AND BSD-3-Clause AND MIT");
    }

    #[test]
    fn or_compound_is_parenthesized_inside_the_and_chain() {
        let dual = expr("MIT OR Apache-2.0");
        let gpl = expr("GPL-2.0-only");
        let got = aggregate_spdx([&dual, &gpl]).unwrap();
        assert_eq!(got.as_str(), "GPL-2.0-only AND (MIT OR Apache-2.0)");
    }

    #[test]
    fn single_or_compound_passes_through_unwrapped() {
        let dual = expr("MIT OR Apache-2.0");
        assert_eq!(aggregate_spdx([&dual]).unwrap().as_str(), "MIT OR Apache-2.0");
    }

    #[test]
    fn already_grouped_or_is_not_wrapped_again() {
        let grouped = expr("(MIT OR Apache-2.0) AND Zlib");
        let pre = expr("(BSD-2-Clause OR ISC)");
        let gpl = expr("GPL-2.0-only");
        let got = aggregate_spdx([&grouped, &pre, &gpl]).unwrap();
        assert_eq!(
            got.as_str(),
            "(BSD-2-Clause OR ISC) AND (MIT OR Apache-2.0) AND Zlib AND GPL-2.0-only"
        );
    }

    #[test]
    fn or_after_a_closed_group_is_still_top_level() {
        let tail_or = expr("(MIT OR Apache-2.0) OR Zlib");
        let gpl = expr("GPL-2.0-only");
        let got = aggregate_spdx([&tail_or, &gpl]).unwrap();
        assert_eq!(got.as_str(), "((MIT OR Apache-2.0) OR Zlib) AND GPL-2.0-only");
    }

    #[test]
    fn known_conflict_apache_gpl2() {
        let apache = expr("Apache-2.0");
        let gpl = expr("GPL-2.0-only");
        let got = find_conflicts([&apache, &gpl]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].a.as_str(), "Apache-2.0");
        assert_eq!(got[0].b.as_str(), "GPL-2.0-only");
    }

    #[test]
    fn known_conflict_apache_gpl2_or_later() {
        let apache = expr("Apache-2.0");
        let gpl = expr("GPL-2.0-or-later");
        let got = find_conflicts([&apache, &gpl]);
        assert_eq!(got.len(), 1, "conflicts: {got:?}");
        assert_eq!(got[0].a.as_str(), "Apache-2.0");
        assert_eq!(got[0].b.as_str(), "GPL-2.0-or-later");
        assert!(
            got[0].reason.contains("upgrade to GPL-3.0"),
            "reason: {}",
            got[0].reason
        );
    }

    #[test]
    fn known_conflict_gpl3_lgpl21() {
        let gpl = expr("GPL-3.0-only");
        let lgpl = expr("LGPL-2.1-only");
        let got = find_conflicts([&gpl, &lgpl]);
        assert_eq!(got.len(), 1, "conflicts: {got:?}");
        assert_eq!(got[0].a.as_str(), "GPL-3.0-only");
        assert_eq!(got[0].b.as_str(), "LGPL-2.1-only");
        assert!(
            got[0].reason.contains("linking forces GPL"),
            "reason: {}",
            got[0].reason
        );
    }

    #[test]
    fn no_conflict_mit_apache() {
        let mit = expr("MIT");
        let apache = expr("Apache-2.0");
        assert!(find_conflicts([&mit, &apache]).is_empty());
    }

    #[test]
    fn pairs_enumerates_only_distinct_unordered_pairs() {
        // Kills the `+ -> *` mutant on `(i + 1)..v.len()`. With three
        // items the correct pair-count is 3 (C(3,2)); with `*`, the
        // inner range starts at `i * 1 == i`, producing self-pairs
        // and a different count.
        let mut s = BTreeSet::new();
        s.insert("a");
        s.insert("b");
        s.insert("c");
        let collected: Vec<(&str, &str)> = pairs(&s).collect();
        assert_eq!(collected, vec![("a", "b"), ("a", "c"), ("b", "c")]);
    }
}
