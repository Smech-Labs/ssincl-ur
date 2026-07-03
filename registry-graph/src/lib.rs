//! The recipe-registry consume graph.
//!
//! A recipe registry reads its build inputs from its own outputs first,
//! then from the registries it `consumes`, in declared order. This crate
//! owns that graph: the consume-edge schema, the validation
//! (no duplicate/self/dangling edges, acyclic), and the resolve stack --
//! the ordered, deduplicated, consuming-first list of registries a build
//! in a given registry sees.
//!
//! It is the single home for consume-graph logic across the workspace;
//! designer and dispatcher declare edges in their own configs and
//! delegate resolution here rather than each reimplementing it. No I/O,
//! no daemon deps -- pure graph over registry names.
//!
//! Resolve order is pre-order DFS from the starting registry with
//! first-occurrence dedup, matching `docs/design/catalog.md`
//! ("this registry's own outputs, then consumes[0], consumes[1], ...").

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// The registries a registry reads build inputs from, in declared
/// precedence order. Consumers embed this behind `#[serde(default)]`.
pub type Consumes = Vec<String>;

/// One node: a registry and the registries it consumes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryNode {
    pub name: String,
    #[serde(default)]
    pub consumes: Consumes,
}

impl RegistryNode {
    pub fn new(name: impl Into<String>, consumes: Consumes) -> Self {
        Self { name: name.into(), consumes }
    }
}

/// A validated, acyclic consume graph over registry names. Insertion
/// order of `build`'s input is preserved for deterministic errors and
/// stack tails.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsumeGraph {
    nodes: Vec<RegistryNode>,
}

/// Why a graph is not well-formed, or a query names an unknown registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphError {
    /// Two nodes declare the same registry name.
    DuplicateRegistry(String),
    /// A registry lists itself in its own `consumes`.
    SelfConsume(String),
    /// A `consumes` entry names a registry with no declared node.
    DanglingConsume { registry: String, missing: String },
    /// A consume cycle; the vec is the offending path (a -> b -> ... -> a).
    Cycle(Vec<String>),
    /// `resolve_stack`/`consumes_of` for a name not in the graph.
    UnknownRegistry(String),
}

impl std::fmt::Display for GraphError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GraphError::DuplicateRegistry(n) => {
                write!(f, "registry {n:?} declared more than once")
            }
            GraphError::SelfConsume(n) => write!(f, "registry {n:?} consumes itself"),
            GraphError::DanglingConsume { registry, missing } => write!(
                f,
                "registry {registry:?} consumes {missing:?}, which is not a declared registry"
            ),
            GraphError::Cycle(path) => {
                write!(f, "consume cycle: {}", path.join(" -> "))
            }
            GraphError::UnknownRegistry(n) => write!(f, "unknown registry {n:?}"),
        }
    }
}

impl std::error::Error for GraphError {}

impl ConsumeGraph {
    /// Validate and build. Rejects duplicate names, self-consume,
    /// dangling consume edges, and cycles. An empty input is a valid
    /// empty graph (every `resolve_stack` then errs `UnknownRegistry`).
    pub fn build(nodes: impl IntoIterator<Item = RegistryNode>) -> Result<Self, GraphError> {
        let nodes: Vec<RegistryNode> = nodes.into_iter().collect();

        for (i, node) in nodes.iter().enumerate() {
            if nodes[..i].iter().any(|n| n.name == node.name) {
                return Err(GraphError::DuplicateRegistry(node.name.clone()));
            }
        }
        for node in &nodes {
            for dep in &node.consumes {
                if dep == &node.name {
                    return Err(GraphError::SelfConsume(node.name.clone()));
                }
                if !nodes.iter().any(|n| &n.name == dep) {
                    return Err(GraphError::DanglingConsume {
                        registry: node.name.clone(),
                        missing: dep.clone(),
                    });
                }
            }
        }

        let graph = ConsumeGraph { nodes };
        graph.check_acyclic()?;
        Ok(graph)
    }

    /// The ordered resolve stack for `registry`, highest precedence
    /// first: the registry itself, then each consumed registry with its
    /// transitive consumes (pre-order DFS), deduplicated to the first
    /// occurrence. Errs `UnknownRegistry` if the name is not declared.
    pub fn resolve_stack(&self, registry: &str) -> Result<Vec<String>, GraphError> {
        if !self.contains(registry) {
            return Err(GraphError::UnknownRegistry(registry.to_string()));
        }
        let mut out: Vec<String> = Vec::new();
        self.visit(registry, &mut out);
        Ok(out)
    }

    /// The direct consumes of `registry`, or `None` if not declared.
    pub fn consumes_of(&self, registry: &str) -> Option<&[String]> {
        self.node(registry).map(|n| n.consumes.as_slice())
    }

    pub fn contains(&self, registry: &str) -> bool {
        self.node(registry).is_some()
    }

    fn node(&self, name: &str) -> Option<&RegistryNode> {
        self.nodes.iter().find(|n| n.name == name)
    }

    /// Pre-order DFS append with first-occurrence dedup. The `contains`
    /// check keeps it terminating even on the (already-rejected) cyclic
    /// input, so it is safe to call before `check_acyclic` during build.
    fn visit(&self, name: &str, out: &mut Vec<String>) {
        if out.iter().any(|n| n == name) {
            return;
        }
        out.push(name.to_string());
        if let Some(node) = self.node(name) {
            for dep in &node.consumes {
                self.visit(dep, out);
            }
        }
    }

    fn index_of(&self, name: &str) -> Option<usize> {
        self.nodes.iter().position(|n| n.name == name)
    }

    fn check_acyclic(&self) -> Result<(), GraphError> {
        #[derive(Clone, Copy, PartialEq)]
        enum Mark {
            White,
            Grey,
            Black,
        }
        let mut marks = vec![Mark::White; self.nodes.len()];
        let mut stack: Vec<usize> = Vec::new();

        // Iterative pre-order DFS over node indices. `stack` holds the
        // grey path so a back-edge (grey target) yields the offending
        // cycle. Dangling edges are already rejected before this runs.
        fn dfs(
            graph: &ConsumeGraph,
            start: usize,
            marks: &mut [Mark],
            stack: &mut Vec<usize>,
        ) -> Result<(), GraphError> {
            marks[start] = Mark::Grey;
            stack.push(start);
            let mut i = 0;
            while i < graph.nodes[start].consumes.len() {
                let dep = &graph.nodes[start].consumes[i];
                let di = graph.index_of(dep).expect("dangling checked in build");
                match marks[di] {
                    Mark::Grey => {
                        let mut path: Vec<String> =
                            stack.iter().map(|&idx| graph.nodes[idx].name.clone()).collect();
                        path.push(graph.nodes[di].name.clone());
                        return Err(GraphError::Cycle(path));
                    }
                    Mark::White => dfs(graph, di, marks, stack)?,
                    Mark::Black => {}
                }
                i += 1;
            }
            stack.pop();
            marks[start] = Mark::Black;
            Ok(())
        }

        for i in 0..self.nodes.len() {
            if marks[i] == Mark::White {
                dfs(self, i, &mut marks, &mut stack)?;
            }
        }
        Ok(())
    }
}
