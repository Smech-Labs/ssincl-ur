//! DAG tests for `order()`: linear chains, diamonds, multi-source,
//! cycle detection, unknown deps, stage compat, deterministic layering.

use autobuilder_deps::{BuildOrder, Error, Stage, order};

mod common;
use common::{recipe, recipe_staged, registry};

fn layers(order: &BuildOrder) -> Vec<Vec<String>> {
    order
        .layers
        .iter()
        .map(|l| l.iter().map(|n| n.as_str().to_string()).collect())
        .collect()
}

#[test]
fn empty_registry_yields_empty_order() {
    let r = registry(Vec::new());
    let o = order(&r, Stage::Native).unwrap();
    assert!(o.layers.is_empty());
}

#[test]
fn linear_chain_lays_one_per_layer() {
    let r = registry(vec![
        recipe("a", &[], &[]),
        recipe("b", &["a"], &[]),
        recipe("c", &["b"], &[]),
    ]);
    let o = order(&r, Stage::Native).unwrap();
    assert_eq!(
        layers(&o),
        vec![vec!["a"], vec!["b"], vec!["c"]],
    );
}

#[test]
fn diamond_collapses_to_three_layers() {
    // a -> b, a -> c, b -> d, c -> d
    let r = registry(vec![
        recipe("a", &[], &[]),
        recipe("b", &["a"], &[]),
        recipe("c", &["a"], &[]),
        recipe("d", &["b", "c"], &[]),
    ]);
    let o = order(&r, Stage::Native).unwrap();
    assert_eq!(
        layers(&o),
        vec![vec!["a"], vec!["b", "c"], vec!["d"]],
    );
}

#[test]
fn multi_source_dag_packs_first_layer() {
    // Two roots, a and b. c depends on both.
    let r = registry(vec![
        recipe("a", &[], &[]),
        recipe("b", &[], &[]),
        recipe("c", &["a", "b"], &[]),
    ]);
    let o = order(&r, Stage::Native).unwrap();
    assert_eq!(layers(&o), vec![vec!["a", "b"], vec!["c"]]);
}

#[test]
fn host_only_contributes_edges_too() {
    let r = registry(vec![
        recipe("autoconf", &[], &[]),
        recipe("foo", &[], &["autoconf"]),
    ]);
    let o = order(&r, Stage::Native).unwrap();
    assert_eq!(layers(&o), vec![vec!["autoconf"], vec!["foo"]]);
}

#[test]
fn unknown_dep_rejected() {
    let r = registry(vec![recipe("a", &["ghost"], &[])]);
    match order(&r, Stage::Native) {
        Err(Error::UnknownDep { recipe, dep }) => {
            assert_eq!(recipe, "a");
            assert_eq!(dep, "ghost");
        }
        other => panic!("expected UnknownDep, got {other:?}"),
    }
}

#[test]
fn self_loop_rejected_as_cycle() {
    let r = registry(vec![recipe("a", &["a"], &[])]);
    match order(&r, Stage::Native) {
        Err(Error::Cycle { chain }) => {
            assert!(chain.contains("a -> a"), "chain was {chain:?}");
        }
        other => panic!("expected Cycle, got {other:?}"),
    }
}

#[test]
fn two_node_cycle_rejected() {
    let r = registry(vec![
        recipe("a", &["b"], &[]),
        recipe("b", &["a"], &[]),
    ]);
    match order(&r, Stage::Native) {
        Err(Error::Cycle { chain }) => {
            assert!(chain.contains("->"), "chain was {chain:?}");
            assert!(chain.contains('a') && chain.contains('b'), "chain was {chain:?}");
        }
        other => panic!("expected Cycle, got {other:?}"),
    }
}

#[test]
fn three_node_cycle_rejected() {
    let r = registry(vec![
        recipe("a", &["b"], &[]),
        recipe("b", &["c"], &[]),
        recipe("c", &["a"], &[]),
    ]);
    match order(&r, Stage::Native) {
        Err(Error::Cycle { chain }) => {
            assert!(chain.matches("->").count() >= 3, "chain was {chain:?}");
        }
        other => panic!("expected Cycle, got {other:?}"),
    }
}

#[test]
fn cycle_chain_is_a_real_cycle_even_when_smallest_remaining_is_a_leaf_consumer() {
    // Regression: pre-fix find_cycle started at the smallest remaining
    // node and walked dependents (adj). With a layout where the
    // alphabetically-smallest node is a "leaf consumer" -- it depends
    // on the cycle but nothing in `remaining` depends on it -- that walk
    // dead-ended on the first hop and returned a single-node "chain"
    // like "a", not a real cycle. Post-fix the walk follows dependency
    // edges instead, which from any remaining node must revisit a node
    // within |remaining| hops.
    //
    // Layout: a depends on m; m and n form a cycle (m -> n -> m).
    // Nothing depends on `a`, so adj[a] is empty.
    let r = registry(vec![
        recipe("a", &["m"], &[]),
        recipe("m", &["n"], &[]),
        recipe("n", &["m"], &[]),
    ]);
    match order(&r, Stage::Native) {
        Err(Error::Cycle { chain }) => {
            assert!(
                chain.matches("->").count() >= 2,
                "chain {chain:?} is not a real cycle (no repeating arrow)"
            );
            assert!(
                chain.contains('m') && chain.contains('n'),
                "chain {chain:?} should name the cycle nodes m and n"
            );
            let parts: Vec<&str> = chain.split(" -> ").collect();
            assert!(parts.len() >= 3, "chain {chain:?} too short to be a cycle");
            assert_eq!(
                parts.first(),
                parts.last(),
                "chain {chain:?} should start and end on the same node to denote a cycle"
            );
        }
        other => panic!("expected Cycle, got {other:?}"),
    }
}

#[test]
fn stage_inversion_rejected() {
    let r = registry(vec![recipe_staged(
        "a",
        &[],
        &[],
        Stage::Stage2,
        Stage::Stage0,
    )]);
    match order(&r, Stage::Native) {
        Err(Error::StageInversion { recipe, min, max }) => {
            assert_eq!(recipe, "a");
            assert_eq!(min, "stage2");
            assert_eq!(max, "stage0");
        }
        other => panic!("expected StageInversion, got {other:?}"),
    }
}

#[test]
fn stage_incompatible_edge_rejected() {
    // Recipe `lib` is stage0-only; recipe `gcc-stage2` is stage2-pinned
    // and depends on lib. Build at stage2: lib is excluded by stage,
    // so the edge surfaces StageIncompatible.
    let r = registry(vec![
        recipe_staged("lib", &[], &[], Stage::Stage0, Stage::Stage0),
        recipe_staged(
            "gcc-stage2",
            &["lib"],
            &[],
            Stage::Stage2,
            Stage::Stage2,
        ),
    ]);
    match order(&r, Stage::Stage2) {
        Err(Error::StageIncompatible { recipe, dep, .. }) => {
            assert_eq!(recipe, "gcc-stage2");
            assert_eq!(dep, "lib");
        }
        other => panic!("expected StageIncompatible, got {other:?}"),
    }
}

#[test]
fn stage_incompatible_names_the_build_stage_and_the_deps_range() {
    // `late` only builds from stage2 on; `tool` spans stage0..stage2 and is
    // built at stage1, where `late` does not exist yet.
    let r = registry(vec![
        recipe_staged("late", &[], &[], Stage::Stage2, Stage::Stage2),
        recipe_staged("tool", &["late"], &[], Stage::Stage0, Stage::Stage2),
    ]);
    let err = order(&r, Stage::Stage1).unwrap_err();
    assert_eq!(
        err.to_string(),
        "recipe tool is built at stage1 but depends on late, which only builds at stage2..=stage2"
    );
}

#[test]
fn stage_filter_excludes_recipes_outside_range() {
    // `early` is stage0-only; building at native means `early` is not
    // in the order. `late` has no deps on `early`, so this is fine.
    let r = registry(vec![
        recipe_staged("early", &[], &[], Stage::Stage0, Stage::Stage0),
        recipe("late", &[], &[]),
    ]);
    let o = order(&r, Stage::Native).unwrap();
    assert_eq!(layers(&o), vec![vec!["late"]]);
}

#[test]
fn duplicate_needed_host_dep_counted_once() {
    // A recipe lists the same dep in both `needed` and `host_only`.
    // The edge must be added once; otherwise indegree accounting
    // could leave the recipe stuck.
    let r = registry(vec![
        recipe("autoconf", &[], &[]),
        recipe("foo", &["autoconf"], &["autoconf"]),
    ]);
    let o = order(&r, Stage::Native).unwrap();
    assert_eq!(layers(&o), vec![vec!["autoconf"], vec!["foo"]]);
}

#[test]
fn deterministic_layer_ordering() {
    // Two valid topo orders exist; only the name-sorted one is
    // emitted, and re-running yields byte-identical output.
    let r = registry(vec![
        recipe("zlib", &[], &[]),
        recipe("acl", &[], &[]),
        recipe("make", &["zlib", "acl"], &[]),
    ]);
    let a = order(&r, Stage::Native).unwrap();
    let b = order(&r, Stage::Native).unwrap();
    assert_eq!(a, b);
    assert_eq!(layers(&a), vec![vec!["acl", "zlib"], vec!["make"]]);
}
