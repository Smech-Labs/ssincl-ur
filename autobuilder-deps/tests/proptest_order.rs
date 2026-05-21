//! Property tests for `order()`.
//!
//! Generate random DAGs by laying nodes out on a topological "rank"
//! axis -- each node has a position 0..N, and every potential edge
//! is directed from a lower rank to a higher rank. By construction
//! the graph is acyclic, so order() must accept it. The properties
//! we then assert are the invariants the spec calls out:
//!
//!   1. Layering is consistent: every recipe in layer i has all of
//!      its build_deps in layers < i.
//!   2. Layering is total: the sum of layer widths equals the
//!      recipe count (no recipe dropped, none duplicated).
//!   3. Determinism: two runs on the same registry yield the
//!      byte-identical BuildOrder.

use std::collections::BTreeMap;
use std::path::PathBuf;

use autobuilder_core::{LuaScript, SourcesToml, UpstreamTree};
use autobuilder_deps::{
    RecipeName, RecipeRef, Registry, RegistryHeader, RegistryToml, Stage, order,
};
use autobuilder_patch::PatchSeries;
use proptest::collection::vec;
use proptest::prelude::*;

fn recipe(name: String, deps: Vec<String>) -> RecipeRef {
    RecipeRef {
        name: RecipeName::from(name.as_str()),
        version: "1.0".into(),
        release: 0,
        sha256: "0".repeat(64),
        tree: UpstreamTree {
            root: PathBuf::from(format!("/tmp/{name}")),
            sources: SourcesToml { sources: Vec::new() },
            overrides: Default::default(),
            patches: PatchSeries { patches: Vec::new() },
            lua: Option::<LuaScript>::None,
        },
        build_deps_needed: deps.iter().map(|s| RecipeName::from(s.as_str())).collect(),
        build_deps_host_only: Vec::new(),
        stage_min: Stage::MIN_DEFAULT,
        stage_max: Stage::MAX_DEFAULT,
        abi: Default::default(),
    }
}

/// Strategy: pick N in 1..=12, then for each node i pick a subset of
/// {0..i-1} as its incoming deps (uniform random over each potential
/// predecessor). This generates a uniform-ish random DAG with N
/// nodes, with the topological rank fixed in node-index order.
fn arb_dag() -> impl Strategy<Value = Vec<Vec<usize>>> {
    (1usize..=12).prop_flat_map(|n| {
        // For each i, generate a vec of bools of length i: whether i
        // depends on j for j in 0..i.
        let per_node: Vec<_> = (0..n)
            .map(|i| vec(any::<bool>(), i))
            .collect();
        per_node.prop_map(|edge_masks| {
            edge_masks
                .into_iter()
                .map(|mask| {
                    mask.into_iter()
                        .enumerate()
                        .filter_map(|(j, b)| if b { Some(j) } else { None })
                        .collect::<Vec<usize>>()
                })
                .collect::<Vec<Vec<usize>>>()
        })
    })
}

fn build_registry(edges: &[Vec<usize>]) -> Registry {
    // Pad names so lexicographic order matches numeric order; that
    // makes the determinism comparison meaningful.
    let names: Vec<String> = (0..edges.len()).map(|i| format!("n{:03}", i)).collect();
    let mut map: BTreeMap<RecipeName, RecipeRef> = BTreeMap::new();
    for (i, deps) in edges.iter().enumerate() {
        let dep_names: Vec<String> = deps.iter().map(|j| names[*j].clone()).collect();
        let r = recipe(names[i].clone(), dep_names);
        map.insert(r.name.clone(), r);
    }
    Registry {
        root: PathBuf::from("/tmp/reg"),
        manifest: RegistryToml {
            registry: RegistryHeader {
                name: "prop".into(),
                description: String::new(),
                seed: "stub".into(),
                stage_max: None,
                require_pins: false,
                required_in_closure: None,
            },
            recipes: Vec::new(),
        },
        recipes: map,
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        .. ProptestConfig::default()
    })]

    #[test]
    fn random_dag_is_layered_consistently(edges in arb_dag()) {
        let registry = build_registry(&edges);
        let order = order(&registry, Stage::Native).expect("acyclic by construction");

        // Build name -> layer index.
        let mut layer_of: BTreeMap<RecipeName, usize> = BTreeMap::new();
        for (i, layer) in order.layers.iter().enumerate() {
            for name in layer {
                let prior = layer_of.insert(name.clone(), i);
                prop_assert!(prior.is_none(), "recipe {name:?} appears in two layers");
            }
        }

        // Sum of widths = recipe count (no recipe dropped or duplicated).
        let total: usize = order.layers.iter().map(|l| l.len()).sum();
        prop_assert_eq!(total, registry.recipes.len());
        prop_assert_eq!(layer_of.len(), registry.recipes.len());

        // For each recipe, its layer index is strictly greater than
        // every one of its build_deps' layer indexes.
        for r in registry.recipes.values() {
            let my_layer = layer_of[&r.name];
            for d in &r.build_deps_needed {
                let dep_layer = layer_of[d];
                prop_assert!(
                    dep_layer < my_layer,
                    "recipe {:?} in layer {my_layer} but dep {:?} in layer {dep_layer}",
                    r.name, d
                );
            }
        }
    }

    #[test]
    fn random_dag_order_is_deterministic(edges in arb_dag()) {
        let registry = build_registry(&edges);
        let a = order(&registry, Stage::Native).unwrap();
        let b = order(&registry, Stage::Native).unwrap();
        prop_assert_eq!(a, b);
    }
}
