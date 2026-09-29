// The spec's 10k random graphs (docs/components/pkg-resolve.md), on
// demand: `cargo test --release -p pkg-resolve --test proptest_10k -- --ignored`.

mod common;

use common::graph::{
    check_fresh_install, check_insertion_order, check_mixed_goals, check_remove, graph_case,
    shuffled_case,
};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig { cases: 10_000, .. ProptestConfig::default() })]

    #[test]
    #[ignore]
    fn a_fresh_install_is_sound_or_explained_10k(case in graph_case()) {
        check_fresh_install(&case)?;
    }

    #[test]
    #[ignore]
    fn mixed_goals_on_an_installed_system_never_break_it_10k(case in graph_case()) {
        check_mixed_goals(&case)?;
    }

    #[test]
    #[ignore]
    fn a_remove_is_sound_or_blames_a_dependent_10k(case in graph_case()) {
        check_remove(&case)?;
    }

    #[test]
    #[ignore]
    fn resolution_is_insertion_order_independent_10k((case, repo, installed) in shuffled_case()) {
        check_insertion_order(&case, &repo, &installed)?;
    }
}
