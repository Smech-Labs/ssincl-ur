//! Property tests for applicability, evidence evaluation and tier combination
//! over untrusted version strings.

use std::cmp::Ordering;

use autobuilder_cve::{Applicability, applicability, compare, in_range};
use proptest::prelude::*;
use version_line::DEFAULT_LINE;

fn version() -> impl Strategy<Value = String> {
    prop_oneof![
        "[0-9]{1,3}(\\.[0-9]{1,3}){0,3}([a-z]{1,2}[0-9]?)?",
        "v?[0-9]:[0-9.]{0,8}(-[a-z0-9]{0,6})?",
        "[0-9.a-z+~_-]{0,12}",
        any::<String>(),
    ]
}

fn ranges() -> impl Strategy<Value = Vec<(Option<String>, Option<String>)>> {
    prop::collection::vec((prop::option::of(version()), prop::option::of(version())), 0..6)
}

proptest! {
    #[test]
    fn applicability_is_total(v in version(), rs in ranges()) {
        let _ = applicability(&v, &rs, DEFAULT_LINE);
    }

    #[test]
    fn a_matched_open_range_is_always_applicable(
        v in version(),
        intro in prop::option::of(version()),
        mut rs in ranges(),
        at in 0usize..6,
    ) {
        prop_assume!(in_range(&v, intro.as_deref(), None));
        rs.insert(at.min(rs.len()), (intro, None));
        prop_assert_eq!(applicability(&v, &rs, DEFAULT_LINE).0, Applicability::Applicable);
    }

    #[test]
    fn fixes_all_ahead_of_us_are_never_already_fixed(v in version(), rs in ranges()) {
        prop_assume!(rs.iter().all(|(_, f)| match f.as_deref() {
            Some(f) if !f.is_empty() => compare(&v, f) == Ordering::Less,
            _ => true,
        }));
        prop_assert_ne!(
            applicability(&v, &rs, DEFAULT_LINE).0,
            Applicability::AlreadyFixedOnBranch
        );
    }
}

fn statement() -> impl Strategy<Value = autobuilder_cve::Statement> {
    use autobuilder_cve::Statement::*;
    prop_oneof![Just(Affected), Just(Unaffected), Just(Unknown)]
}

fn source() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("nvd".to_string()),
        Just("cve5".to_string()),
        Just("cve5-adp:CISA-ADP".to_string()),
        Just("osv:crates.io".to_string()),
        Just("feed:curl".to_string()),
    ]
}

fn evidence_row() -> impl Strategy<Value = autobuilder_cve::EvidenceRow> {
    (
        source(),
        statement(),
        prop::option::of(version()),
        any::<bool>(),
        prop::option::of(prop_oneof![version(), Just("*".to_string()), Just("6.1.*".to_string())]),
        any::<bool>(),
        prop::option::of(statement()),
    )
        .prop_map(|(source, status, start, start_incl, end, end_incl, default_status)| {
            autobuilder_cve::EvidenceRow {
                source,
                kind: autobuilder_cve::IdKind::Cpe,
                key: "v:p".into(),
                status,
                start,
                start_incl,
                end,
                end_incl,
                default_status,
            }
        })
}

proptest! {
    #[test]
    fn evaluate_is_total(v in version(), rows in prop::collection::vec(evidence_row(), 0..8)) {
        let refs: Vec<_> = rows.iter().collect();
        let _ = autobuilder_cve::evaluate(&v, &refs, DEFAULT_LINE);
    }

    #[test]
    fn combine_ignores_source_order(
        sts in prop::collection::vec((source(), statement()), 0..8),
        seed in any::<u64>(),
    ) {
        let mut shuffled = sts.clone();
        let n = shuffled.len().max(1);
        shuffled.rotate_left((seed as usize) % n);
        shuffled.reverse();
        let tier = |v: &[(String, autobuilder_cve::Statement)]| {
            autobuilder_cve::combine(v.iter().map(|(s, st)| (s.as_str(), *st)))
        };
        prop_assert_eq!(tier(&sts), tier(&shuffled));
    }

    #[test]
    fn an_unknown_statement_never_changes_the_tier(
        sts in prop::collection::vec((source(), statement()), 0..8),
        extra in source(),
    ) {
        use autobuilder_cve::{Statement, combine};
        let before = combine(sts.iter().map(|(s, st)| (s.as_str(), *st)));
        let mut more = sts.clone();
        more.push((extra, Statement::Unknown));
        let after = combine(more.iter().map(|(s, st)| (s.as_str(), *st)));
        prop_assert_eq!(before, after);
    }
}

fn id_kind() -> impl Strategy<Value = autobuilder_cve::IdKind> {
    use autobuilder_cve::IdKind;
    prop_oneof![
        Just(IdKind::Cpe),
        Just(IdKind::Cna),
        Just(IdKind::Repo),
        Just(IdKind::Osv),
        Just(IdKind::Distro)
    ]
}

fn raw_key() -> impl Strategy<Value = String> {
    prop_oneof![
        "(cpe:2\\.3:[aoh]:)?[a-zA-Z0-9_.\\\\:*+-]{0,12}:[a-zA-Z0-9_.\\\\:*+-]{0,12}(:[0-9*.-]{0,4}){0,3}",
        "[ a-zA-Z/._-]{0,10}/[ a-zA-Z/._-]{0,10}",
        "(https?://|git@)?([a-z]{1,4}@)?(www\\.)?[a-zA-Z.]{1,10}[:/][a-zA-Z/._-]{0,16}(\\.git)?/?",
        "(PyPI|npm|crates\\.io| Go )/[ a-zA-Z0-9._-]{0,12}",
        any::<String>(),
    ]
}

proptest! {
    /// T1 (review 2026-10-28): a stored key renormalizes to itself, or one
    /// identity splits into two rows.
    #[test]
    fn a_normalized_key_is_a_fixed_point(kind in id_kind(), raw in raw_key()) {
        if let Some(k) = autobuilder_cve::normalize_key(kind, &raw) {
            prop_assert_eq!(k.trim(), k.as_str());
            prop_assert_eq!(autobuilder_cve::normalize_key(kind, &k), Some(k.clone()), "{:?} from {:?}", kind, raw);
        }
    }
}

fn url() -> impl Strategy<Value = String> {
    prop_oneof![
        "(https?|git)://([a-zA-Z:]{0,6}@)?(www\\.)?[a-zA-Z0-9.:\\[\\]-]{0,16}(/[a-zA-Z0-9@?#./_-]{0,20})?",
        any::<String>(),
    ]
}

proptest! {
    /// T2 (review 2026-11-01): recipe and CPE reference URLs are upstream
    /// text; host_path never panics and its host is a bare host.
    #[test]
    fn host_path_yields_a_bare_lowercase_host(u in url()) {
        if let Some((h, p)) = autobuilder_cve::host_path(&u) {
            prop_assert!(!h.is_empty());
            prop_assert!(!h.contains(['/', '?', '#', '@']), "{:?} from {:?}", h, u);
            prop_assert!(!h.chars().any(|c| c.is_ascii_uppercase()), "{:?} from {:?}", h, u);
            prop_assert!(!p.contains(['?', '#']), "{:?} from {:?}", p, u);
        }
    }
}
