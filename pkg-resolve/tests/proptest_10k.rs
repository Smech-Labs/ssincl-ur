// MVP spec (docs/components/pkg-resolve.md) requires the proptest
// harness to exercise >=10000 random graphs. The everyday harness in
// tests/proptest_random_graphs.rs defaults to 1024 cases so dev cycles
// stay fast; this file repeats the same invariants at 10k cases and
// is #[ignore]'d so it only runs on demand via
//   `cargo test --release -- --ignored`.
// Build it in release for the time budget to stay reasonable -- the
// debug build of the resolver is dominated by unoptimized BTreeMap
// lookups.

mod common;

use common::{manifest, simple};
use pkg_resolve::{
    Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver, StateView,
};
use proptest::prelude::*;

fn name_strategy() -> impl Strategy<Value = String> {
    "[a-z]{1,4}".prop_map(|s| s.to_string())
}

fn version_strategy() -> impl Strategy<Value = String> {
    (0u32..5, 0u32..5, 0u32..5).prop_map(|(a, b, c)| format!("{a}.{b}.{c}"))
}

type GraphSpec = Vec<(String, String, Vec<(String, String)>)>;

fn graph_strategy() -> impl Strategy<Value = GraphSpec> {
    proptest::collection::vec(
        (
            name_strategy(),
            version_strategy(),
            proptest::collection::vec(
                (name_strategy(), version_strategy()).prop_map(|(n, v)| (format!("{n}/main"), format!(">={v}"))),
                0..3,
            ),
        ),
        1..12,
    )
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 10_000, .. ProptestConfig::default() })]

    #[test]
    #[ignore]
    fn random_install_either_succeeds_or_fails_explainably_10k(graph in graph_strategy()) {
        let mut repo = RepoIndex::new();
        let mut all_names: Vec<String> = graph.iter().map(|(n, _, _)| n.clone()).collect();
        all_names.sort();
        all_names.dedup();
        for name in &all_names {
            repo.insert(simple(name, "main", "0.0.1"));
        }
        for (name, version, requires) in &graph {
            let req_pairs: Vec<(&str, &str)> = requires
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            repo.insert(manifest(name, "main", version, &req_pairs, &[], &[], false));
        }
        let resolver = Resolver::from_repo(&repo);
        let target = &graph[0].0;
        let result = resolver.resolve(&[Goal::Install(PackageSpec::any(
            PackageId::new(target.clone(), "main"),
        ))]);
        match result {
            Ok(closure) => {
                prop_assert!(closure.install.iter().any(|s| &s.id.name == target));
                let mut sorted = closure.install.clone();
                sorted.sort();
                let mut dedup = sorted.clone();
                dedup.dedup();
                prop_assert_eq!(sorted, dedup);
            }
            Err(e) => {
                let msg = resolver.explain_failure(&e);
                prop_assert!(!msg.is_empty());
                prop_assert!(msg.contains("resolution failed"));
            }
        }
    }

    #[test]
    #[ignore]
    fn random_remove_either_succeeds_or_blames_a_dependent_10k(
        (graph, target_idx) in graph_strategy().prop_flat_map(|g| {
            let len = g.len();
            (Just(g), 0..len)
        })
    ) {
        let mut state = StateView::new();
        let mut all_names: Vec<String> = graph.iter().map(|(n, _, _)| n.clone()).collect();
        all_names.sort();
        all_names.dedup();
        for (name, version, requires) in &graph {
            let req_pairs: Vec<(&str, &str)> = requires
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            state.insert(manifest(name, "main", version, &req_pairs, &[], &[], false));
        }

        let target_name = graph[target_idx].0.clone();
        let target_id = PackageId::new(target_name.clone(), "main");
        let resolver = Resolver::from_state(&state);
        let result = resolver.resolve(&[Goal::Remove(target_id.clone())]);

        match result {
            Ok(closure) => {
                prop_assert!(closure.install.is_empty());
                prop_assert!(closure.upgrade.is_empty());
                prop_assert!(closure.remove.iter().any(|s| s.id == target_id));
            }
            Err(ResolutionError::DependentBlocksRemoval {
                being_removed,
                dependent,
                ..
            }) => {
                prop_assert_eq!(&being_removed, &target_id);
                prop_assert!(dependent != target_id);
            }
            Err(other) => {
                prop_assert!(false, "unexpected error: {other:?}");
            }
        }
    }

    #[test]
    #[ignore]
    fn resolution_is_deterministic_10k(graph in graph_strategy()) {
        let mut repo = RepoIndex::new();
        let mut all_names: Vec<String> = graph.iter().map(|(n, _, _)| n.clone()).collect();
        all_names.sort();
        all_names.dedup();
        for name in &all_names {
            repo.insert(simple(name, "main", "0.0.1"));
        }
        for (name, version, requires) in &graph {
            let req_pairs: Vec<(&str, &str)> = requires
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            repo.insert(manifest(name, "main", version, &req_pairs, &[], &[], false));
        }
        let resolver = Resolver::from_repo(&repo);
        let target = &graph[0].0;
        let goal = [Goal::Install(PackageSpec::any(
            PackageId::new(target.clone(), "main"),
        ))];
        let a = resolver.resolve(&goal);
        let b = resolver.resolve(&goal);
        match (a, b) {
            (Ok(a), Ok(b)) => prop_assert_eq!(a, b),
            (Err(_), Err(_)) => {}
            _ => prop_assert!(false, "non-deterministic outcome"),
        }
    }
}
