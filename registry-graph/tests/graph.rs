use registry_graph::{ConsumeGraph, GraphError, RegistryNode};

fn node(name: &str, consumes: &[&str]) -> RegistryNode {
    RegistryNode::new(name, consumes.iter().map(|s| s.to_string()).collect())
}

fn graph(nodes: &[RegistryNode]) -> ConsumeGraph {
    ConsumeGraph::build(nodes.iter().cloned()).expect("valid graph")
}

#[test]
fn resolve_stack_is_preorder_dfs() {
    // R{consumes:[A,B]}, A{consumes:[C]} -> [R, A, C, B].
    let g = graph(&[node("R", &["A", "B"]), node("A", &["C"]), node("B", &[]), node("C", &[])]);
    assert_eq!(g.resolve_stack("R").unwrap(), vec!["R", "A", "C", "B"]);
}

#[test]
fn resolve_stack_dedups_diamond_to_first_occurrence() {
    // R->A, R->B, A->D, B->D : D appears once, on the A branch (first).
    let g = graph(&[
        node("R", &["A", "B"]),
        node("A", &["D"]),
        node("B", &["D"]),
        node("D", &[]),
    ]);
    assert_eq!(g.resolve_stack("R").unwrap(), vec!["R", "A", "D", "B"]);
}

#[test]
fn resolve_stack_is_consuming_registry_first() {
    let g = graph(&[node("common", &["base"]), node("base", &[])]);
    assert_eq!(g.resolve_stack("common").unwrap(), vec!["common", "base"]);
    assert_eq!(g.resolve_stack("base").unwrap(), vec!["base"]);
}

#[test]
fn resolve_stack_no_consumes_is_singleton() {
    let g = graph(&[node("solo", &[])]);
    assert_eq!(g.resolve_stack("solo").unwrap(), vec!["solo"]);
}

#[test]
fn resolve_stack_unknown_registry_errs() {
    let g = graph(&[node("base", &[])]);
    assert_eq!(g.resolve_stack("ghost"), Err(GraphError::UnknownRegistry("ghost".into())));
}

#[test]
fn empty_graph_is_valid_but_resolves_nothing() {
    let g = ConsumeGraph::build(std::iter::empty()).unwrap();
    assert!(!g.contains("anything"));
    assert_eq!(g.resolve_stack("anything"), Err(GraphError::UnknownRegistry("anything".into())));
}

#[test]
fn build_rejects_duplicate_registry() {
    let err = ConsumeGraph::build(vec![node("base", &[]), node("base", &[])]).unwrap_err();
    assert_eq!(err, GraphError::DuplicateRegistry("base".into()));
}

#[test]
fn build_rejects_self_consume() {
    let err = ConsumeGraph::build(vec![node("base", &["base"])]).unwrap_err();
    assert_eq!(err, GraphError::SelfConsume("base".into()));
}

#[test]
fn build_rejects_dangling_consume() {
    let err = ConsumeGraph::build(vec![node("common", &["base"])]).unwrap_err();
    assert_eq!(
        err,
        GraphError::DanglingConsume { registry: "common".into(), missing: "base".into() }
    );
}

#[test]
fn build_rejects_direct_cycle() {
    let err = ConsumeGraph::build(vec![node("a", &["b"]), node("b", &["a"])]).unwrap_err();
    match err {
        GraphError::Cycle(path) => assert_eq!(path, vec!["a", "b", "a"]),
        other => panic!("expected Cycle, got {other:?}"),
    }
}

#[test]
fn build_rejects_transitive_cycle() {
    let err =
        ConsumeGraph::build(vec![node("a", &["b"]), node("b", &["c"]), node("c", &["a"])])
            .unwrap_err();
    match err {
        GraphError::Cycle(path) => assert_eq!(path, vec!["a", "b", "c", "a"]),
        other => panic!("expected Cycle, got {other:?}"),
    }
}

#[test]
fn consumes_of_reports_direct_edges() {
    let g = graph(&[node("common", &["base"]), node("base", &[])]);
    assert_eq!(g.consumes_of("common"), Some(["base".to_string()].as_slice()));
    assert_eq!(g.consumes_of("base"), Some([].as_slice()));
    assert_eq!(g.consumes_of("ghost"), None);
}
