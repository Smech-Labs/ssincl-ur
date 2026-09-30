//! Property tests: aggregation order-independence and no-panic input robustness.

use autobuilder_license::{
    PreparedText, SpdxExpression, aggregate_spdx, builtin_store, grant_key, match_text,
    normalize_for_grouping, scan_contained,
};
use proptest::prelude::*;

const EXPRS: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "GPL-2.0-only",
    "BSD-3-Clause",
    "MIT OR Apache-2.0",
    "(MIT OR Apache-2.0) AND Zlib",
    "LGPL-2.1-only OR GPL-3.0-only",
    "GPL-2.0-only WITH Linux-syscall-note",
];

fn exprs_strategy() -> impl Strategy<Value = Vec<SpdxExpression>> {
    prop::collection::vec(prop::sample::select(EXPRS), 0..8)
        .prop_map(|v| v.into_iter().map(|s| SpdxExpression::parse(s).unwrap()).collect())
}

proptest! {
    #[test]
    fn aggregate_is_order_independent(
        (v, shuffled) in exprs_strategy().prop_flat_map(|v| (Just(v.clone()), Just(v).prop_shuffle()))
    ) {
        let a = aggregate_spdx(&v).unwrap();
        let b = aggregate_spdx(&shuffled).unwrap();
        prop_assert_eq!(a, b);
    }

    #[test]
    fn aggregate_is_idempotent(v in exprs_strategy()) {
        let once = aggregate_spdx(&v).unwrap();
        let twice = aggregate_spdx([&once]).unwrap();
        prop_assert_eq!(once, twice);
    }

    #[test]
    fn aggregate_with_duplicates_equals_aggregate_of_the_set(v in exprs_strategy()) {
        let doubled: Vec<SpdxExpression> = v.iter().chain(v.iter()).cloned().collect();
        prop_assert_eq!(aggregate_spdx(&v).unwrap(), aggregate_spdx(&doubled).unwrap());
    }

    #[test]
    fn normalizers_never_panic_and_emit_single_spaced_keys(s in any::<String>()) {
        for key in [normalize_for_grouping(&s), grant_key(&s)] {
            prop_assert!(!key.starts_with(' ') && !key.ends_with(' '), "{:?}", key);
            prop_assert!(!key.contains("  "), "{:?}", key);
        }
    }

    #[test]
    fn license_shaped_text_normalizers_never_panic(
        s in "([ \t\n*#/;!<>-]|rem|dnl|Copyright|\\(c\\)|20[0-9]{2}|Permission|licen[cs]e|[a-z]{1,6}|\u{00a9}|\u{2019}){0,64}"
    ) {
        let _ = normalize_for_grouping(&s);
        let _ = grant_key(&s);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn matchers_never_panic_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let store = builtin_store();
        let _ = match_text(&store, &bytes);
        let _ = scan_contained(&store, &bytes, 0.9);
        prop_assert_eq!(PreparedText::from_bytes(&bytes).is_some(), std::str::from_utf8(&bytes).is_ok());
    }
}
