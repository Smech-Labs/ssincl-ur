//! Property tests for applicability tiering over untrusted OSV version strings.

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
