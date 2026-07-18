/// Errors from resolving a `Cargo.lock` into a buildable crate graph.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("Cargo.lock parse error: {0}")]
    Parse(String),

    /// A non-registry lock source (`git+`, `path+`, a bare path). v0 handles
    /// crates.io registry sources only; these are a deliberate later
    /// extension, named rather than silently skipped.
    #[error("crate {name} has unsupported source {source_uri:?}: only crates.io registry sources are supported")]
    UnsupportedSource { name: String, source_uri: String },

    /// A `dependencies` entry names a crate no `[[package]]` provides.
    #[error("dependency {dep:?} of crate {of:?} did not resolve to a locked package")]
    UnresolvedDependency { of: String, dep: String },

    /// A bare `dependencies` name matches more than one locked version and the
    /// entry carries no version to disambiguate.
    #[error("dependency {dep:?} of crate {of:?} is ambiguous across locked versions")]
    AmbiguousDependency { of: String, dep: String },

    /// The resolved graph is not a DAG.
    #[error("dependency cycle detected involving crate {0:?}")]
    Cycle(String),

    /// Two token-variants of one crate are staged in the same sysroot. Which
    /// one `--extern` binds would otherwise be `read_dir` order, i.e. chance:
    /// either an arbitrary ABI links silently, or rustc rejects it far from
    /// the cause. Refuse the plan instead.
    #[error("crate {ident:?} is staged at conflicting tokens {tokens:?}: the build sysroot is inconsistent")]
    AmbiguousStagedDep { ident: String, tokens: Vec<String> },
}
