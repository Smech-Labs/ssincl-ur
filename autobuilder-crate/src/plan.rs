/// What rustc emits for a crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrateType {
    /// A normal library crate -> `.rlib` + `.rmeta`.
    Lib,
    /// A procedural-macro crate -> a host dynamic library, consumed by
    /// dependents via `--extern`.
    ProcMacro,
}

/// Layout + reproducibility knobs shared across every crate's plan.
#[derive(Debug, Clone)]
pub struct PlanOptions {
    /// Directory the dependency `.rlib`/`.rmeta` are staged in and where this
    /// crate's output lands (e.g. `/usr/lib/rustlib/<target>/lib`).
    pub lib_dir: String,
    /// `--remap-path-prefix` value erasing the build path (e.g. `/build=.`).
    pub remap_prefix: String,
}

/// Cargo's release level; build scripts stay at 0 like cargo's build-override.
pub const OPT_LEVEL: &str = "2";

/// `-C opt-level=<OPT_LEVEL>`, as an argv pair.
pub fn opt_level_args() -> [String; 2] {
    ["-C".to_string(), format!("opt-level={OPT_LEVEL}")]
}
