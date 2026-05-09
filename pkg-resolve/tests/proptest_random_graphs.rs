mod common;

use common::{manifest, simple};
use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, Resolver};
use proptest::prelude::*;

fn name_strategy() -> impl Strategy<Value = String> {
    "[a-z]{1,4}".prop_map(|s| s.to_string())
}

fn version_strategy() -> impl Strategy<Value = String> {
    (0u32..5, 0u32..5, 0u32..5).prop_map(|(a, b, c)| format!("{a}.{b}.{c}"))
}

fn graph_strategy() -> impl Strategy<Value = Vec<(String, String, Vec<(String, String)>)>> {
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
    #![proptest_config(ProptestConfig { cases: 256, .. ProptestConfig::default() })]

    #[test]
    fn random_install_either_succeeds_or_fails_explainably(graph in graph_strategy()) {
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
                prop_assert!(closure.install.iter().any(|id| &id.name == target));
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
    fn resolution_is_deterministic(graph in graph_strategy()) {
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
