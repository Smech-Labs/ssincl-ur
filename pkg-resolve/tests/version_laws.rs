// vercmp and cmp_nvr are sort_by comparators across the workspace; since
// Rust 1.81 sort_by may panic on an order that is not total. Review
// 2026-09-28 T-3.

use std::cmp::Ordering;

use pkg_resolve::{VersionConstraint, cmp_nvr, vercmp};
use proptest::prelude::*;

fn version() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => "[0-9a-z.~^_+-]{0,10}",
        1 => prop::sample::select(vec!["", ".", "~", "^", "1.001", "1.1", "1.01", "01", "1~", "1^"])
            .prop_map(str::to_string),
        1 => any::<String>(),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4096, .. ProptestConfig::default() })]

    #[test]
    fn vercmp_is_reflexive_and_antisymmetric(a in version(), b in version()) {
        prop_assert_eq!(vercmp(&a, &a), Ordering::Equal);
        prop_assert_eq!(vercmp(&a, &b), vercmp(&b, &a).reverse());
    }

    #[test]
    fn vercmp_is_transitive(mut v in proptest::collection::vec(version(), 3)) {
        v.sort_by(|a, b| vercmp(a, b));
        prop_assert_ne!(vercmp(&v[0], &v[1]), Ordering::Greater);
        prop_assert_ne!(vercmp(&v[1], &v[2]), Ordering::Greater);
        prop_assert_ne!(vercmp(&v[0], &v[2]), Ordering::Greater, "{:?}", v);
    }

    #[test]
    fn cmp_nvr_is_a_total_order(
        a in (version(), 0u64..4),
        b in (version(), 0u64..4),
        c in (version(), 0u64..4),
    ) {
        let cmp = |x: &(String, u64), y: &(String, u64)| cmp_nvr(&x.0, x.1, &y.0, y.1);
        prop_assert_eq!(cmp(&a, &a), Ordering::Equal);
        prop_assert_eq!(cmp(&a, &b), cmp(&b, &a).reverse());
        if cmp(&a, &b).is_le() && cmp(&b, &c).is_le() {
            prop_assert!(cmp(&a, &c).is_le(), "{a:?} {b:?} {c:?}");
        }
    }

    #[test]
    fn constraint_parse_never_panics_and_matches_consistently(s in any::<String>(), v in version()) {
        if let Ok(c) = VersionConstraint::parse(&s) {
            let _ = c.matches(&v);
            prop_assert_eq!(VersionConstraint::parse(&c.to_string()).map(|r| r.matches(&v)), Ok(c.matches(&v)));
        }
    }
}
