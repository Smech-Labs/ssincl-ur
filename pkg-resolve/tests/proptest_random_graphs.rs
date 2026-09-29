// Everyday run of the random-graph properties; tests/proptest_10k.rs runs
// the same ones at the spec's 10k cases.

mod common;

use common::graph::{
    check_fresh_install, check_insertion_order, check_mixed_goals, check_remove, graph_case,
    shuffled_case,
};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig { cases: 1024, .. ProptestConfig::default() })]

    #[test]
    fn a_fresh_install_is_sound_or_explained(case in graph_case()) {
        check_fresh_install(&case)?;
    }

    #[test]
    fn mixed_goals_on_an_installed_system_never_break_it(case in graph_case()) {
        check_mixed_goals(&case)?;
    }

    #[test]
    fn a_remove_is_sound_or_blames_a_dependent(case in graph_case()) {
        check_remove(&case)?;
    }

    #[test]
    fn resolution_is_insertion_order_independent((case, repo, installed) in shuffled_case()) {
        check_insertion_order(&case, &repo, &installed)?;
    }
}
