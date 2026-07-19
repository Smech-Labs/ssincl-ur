//! The per-crate `rustc` compile plan: the argument vector that builds one
//! crate against its already-built dependency `.rlib`s. The engine's executor
//! (a later integration with pkg-build's sandbox) runs `rustc <args> <src>`;
//! this module owns the deterministic argument construction, which is testable
//! without a rustc.

use crate::graph::{CrateGraph, ResolvedCrate};

/// What rustc emits for a crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrateType {
    /// A normal library crate -> `.rlib` + `.rmeta`.
    Lib,
    /// A procedural-macro crate -> a host dynamic library, consumed by
    /// dependents via `--extern`.
    ProcMacro,
    /// The top crate of the graph -> an executable.
    Bin,
}

impl CrateType {
    fn rustc_value(self) -> &'static str {
        match self {
            CrateType::Lib => "lib",
            CrateType::ProcMacro => "proc-macro",
            CrateType::Bin => "bin",
        }
    }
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

/// A single crate's compile plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompilePlan {
    pub crate_name: String,
    pub crate_type: CrateType,
    /// The library filename stem (`libserde-<token>`); the executor appends
    /// `.rlib`/`.rmeta`. Empty for a `Bin`.
    pub lib_stem: String,
    /// The rustc argument vector, minus the trailing source path and any
    /// `-o`/`--out-dir` the executor supplies.
    pub args: Vec<String>,
}

/// rustc's crate identifier: hyphens become underscores.
fn crate_ident(name: &str) -> String {
    name.replace('-', "_")
}

/// Optimization level for every crate the distro compiles.
///
/// rustc defaults to `opt-level=0`, and nothing here used to override it, so
/// every Rust binary the distro shipped ran unoptimized -- roughly a tenth of
/// its speed. It is why `pkg upgrade` took ~20s on the VM where the same work
/// takes ~2s from an optimized build on the same CPU.
///
/// `2` is what cargo's release profile uses. Build scripts deliberately do NOT
/// get this: they run once and are thrown away, and cargo likewise leaves
/// `build-override` at 0.
///
/// Fixed policy for now. A recipe-level override (`[rust] opt_level`) is the
/// obvious extension but is deliberately not wired yet -- per-package
/// optimization levels are easy to reach for and hard to reason about.
pub const OPT_LEVEL: &str = "2";

/// `-C opt-level=<OPT_LEVEL>`, as an argv pair.
pub fn opt_level_args() -> [String; 2] {
    ["-C".to_string(), format!("opt-level={OPT_LEVEL}")]
}

/// The `lib<ident>-<token>` stem rustc produces with `-C extra-filename`.
pub fn lib_stem(name: &str, token: &str) -> String {
    format!("lib{}-{}", crate_ident(name), token)
}

/// Build one crate's compile plan.
pub fn compile_plan(
    graph: &CrateGraph,
    index: usize,
    crate_type: CrateType,
    opts: &PlanOptions,
) -> CompilePlan {
    let c: &ResolvedCrate = &graph.crates[index];
    let ident = crate_ident(&c.name);
    let mut args: Vec<String> = vec![
        "--crate-name".into(),
        ident.clone(),
        "--crate-type".into(),
        crate_type.rustc_value().into(),
        "-C".into(),
        format!("metadata={}", c.token),
        "-C".into(),
        format!("extra-filename=-{}", c.token),
        "-C".into(),
        format!("opt-level={OPT_LEVEL}"),
        "--remap-path-prefix".into(),
        opts.remap_prefix.clone(),
        "-L".into(),
        format!("dependency={}", opts.lib_dir),
    ];
    // Enabled features, sorted so the argv is deterministic.
    let mut feats = c.features.clone();
    feats.sort();
    for f in &feats {
        args.push("--cfg".into());
        args.push(format!("feature=\"{f}\""));
    }
    // Link each direct dependency by its exact token-stamped artifact.
    for &d in &c.dep_indices {
        let dep = &graph.crates[d];
        let dep_ident = crate_ident(&dep.name);
        args.push("--extern".into());
        args.push(format!(
            "{}={}/{}.rlib",
            dep_ident,
            opts.lib_dir,
            lib_stem(&dep.name, &dep.token)
        ));
    }
    let lib_stem = match crate_type {
        CrateType::Bin => String::new(),
        _ => lib_stem(&c.name, &c.token),
    };
    CompilePlan { crate_name: c.name.clone(), crate_type, lib_stem, args }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{resolve, FeatureMap};
    use crate::lockfile::parse;

    fn graph() -> CrateGraph {
        let locked = parse(
            r#"
[[package]]
name = "tool"
version = "0.1.0"
dependencies = ["serde-json"]

[[package]]
name = "serde-json"
version = "1.0.0"
source = "registry+https://x"
checksum = "cafe"
dependencies = []
"#,
        )
        .unwrap();
        resolve(&locked, "1.90.0", &FeatureMap::new()).unwrap()
    }

    fn opts() -> PlanOptions {
        PlanOptions {
            lib_dir: "/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib".into(),
            remap_prefix: "/build=.".into(),
        }
    }

    #[test]
    fn lib_stem_underscores_and_stamps_token() {
        assert_eq!(lib_stem("serde-json", "abcd1234abcd1234"), "libserde_json-abcd1234abcd1234");
    }

    #[test]
    fn dependency_is_linked_by_token_stamped_rlib() {
        let g = graph();
        let tool_idx = g.crates.iter().position(|c| c.name == "tool").unwrap();
        let plan = compile_plan(&g, tool_idx, CrateType::Bin, &opts());
        let dep = g.crates.iter().find(|c| c.name == "serde-json").unwrap();
        let extern_arg = format!(
            "serde_json=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libserde_json-{}.rlib",
            dep.token
        );
        assert!(plan.args.contains(&extern_arg), "args: {:?}", plan.args);
        assert!(plan.args.iter().any(|a| a == "--extern"));
        // The crate name is underscored on the command line.
        let name_pos = plan.args.iter().position(|a| a == "--crate-name").unwrap();
        assert_eq!(plan.args[name_pos + 1], "tool");
    }

    #[test]
    fn metadata_and_remap_are_pinned() {
        let g = graph();
        let idx = g.crates.iter().position(|c| c.name == "serde-json").unwrap();
        let plan = compile_plan(&g, idx, CrateType::Lib, &opts());
        assert!(plan.args.iter().any(|a| a == &format!("metadata={}", g.crates[idx].token)));
        assert!(plan.args.iter().any(|a| a == "--remap-path-prefix"));
        assert!(plan.args.contains(&"/build=.".to_string()));
        assert_eq!(plan.lib_stem, format!("libserde_json-{}", g.crates[idx].token));
    }
}
