//! Rust crate build engine.
//!
//! Resolves a `Cargo.lock` into a topo-ordered crate graph
//! ([`build_graph`]), computes each crate's deterministic metadata-hash ABI
//! token, emits the `rustlib:` provides/requires that let the rebuild
//! machinery track compiled-crate linkage, and produces the per-crate `rustc`
//! compile plan ([`plan::compile_plan`]). See docs/design/rust-packaging.md
//! and docs/design/rustlib-capability.md.
//!
//! This crate owns the deterministic *decision* layer -- what to build, in what
//! order, with what identity, against what artifacts. The *execution* layer
//! (running rustc and `build.rs` in pkg-build's hermetic sandbox, and
//! resolving features via `cargo metadata`) is a separate integration built on
//! top; see STATUS.toml for the remaining work.

#![forbid(unsafe_code)]

mod error;
mod features;
mod graph;
mod lockfile;
mod plan;
mod single;
mod sysroot;
mod target_cfg;
mod token;

pub use error::Error;
pub use features::{ResolvedFeatures, resolve_features};
pub use target_cfg::{TargetFacts, facts_for, spec_matches};
pub use graph::{CrateGraph, FeatureMap, ResolvedCrate, resolve};
pub use lockfile::{CrateSource, DepRef, LockedCrate, parse as parse_lockfile};
pub use plan::{CompilePlan, CrateType, PlanOptions, compile_plan, lib_stem};
pub use single::{
    BinCratePlan, BinTarget, CargoDep, CargoManifest, DepArtifact, PlannedBin, SingleCratePlan,
    TargetDeps, WorkspacePackage, find_workspace_package, parse_manifest, parse_manifest_in_workspace,
    parse_workspace_package, plan_bin_crate, plan_bin_crate_with_externs, plan_single_crate,
    plan_single_crate_with_externs,
};
pub use sysroot::{
    insandbox_rustlib_lib_dir, parse_rlib_filename, rustlib_lib_dir, scan_staged_deps,
    target_triple,
};
pub use token::compute_token;

use pkg_format::{Capability, ProvideAttrs};

/// Parse a `Cargo.lock` and resolve it into the token-annotated crate graph.
///
/// `rustc_version` is folded into every token so a toolchain upgrade (a rustc
/// "epoch") flips every crate's ABI identity. `features` supplies each crate's
/// enabled feature set (v0: from a later `cargo metadata` step; empty means
/// no non-default features).
pub fn build_graph(
    lockfile: &str,
    rustc_version: &str,
    features: &FeatureMap,
) -> Result<CrateGraph, Error> {
    let locked = lockfile::parse(lockfile)?;
    graph::resolve(&locked, rustc_version, features)
}

impl ResolvedCrate {
    /// The `rustlib:` capability this crate provides: `rustlib:<name>` at its
    /// version, with the metadata-hash token in the `abi` attribute.
    pub fn rustlib_provide(&self) -> (Capability, ProvideAttrs) {
        (
            Capability::rustlib(&self.name),
            ProvideAttrs { abi: Some(self.token.clone()) },
        )
    }
}

impl CrateGraph {
    /// The `rustlib:` requires for `crates[index]`: one per direct dependency,
    /// each at the exact token that dependency provides. These are recorded as
    /// build-provenance on the produced package -- the build closure stages
    /// them, the install resolver skips them (see rustlib-capability.md).
    pub fn rustlib_requires(&self, index: usize) -> Vec<(Capability, String)> {
        self.crates[index]
            .dep_indices
            .iter()
            .map(|&d| {
                (
                    Capability::rustlib(&self.crates[d].name),
                    self.crates[d].token.clone(),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = r#"
[[package]]
name = "tool"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cafe"
dependencies = ["serde_derive"]

[[package]]
name = "serde_derive"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "beef"
"#;

    #[test]
    fn provide_and_require_use_matching_tokens() {
        let g = build_graph(LOCK, "1.90.0", &FeatureMap::new()).unwrap();
        let serde_idx = g.crates.iter().position(|c| c.name == "serde").unwrap();
        let (cap, attrs) = g.crates[serde_idx].rustlib_provide();
        assert_eq!(cap, Capability::rustlib("serde"));
        let provided = attrs.abi.unwrap();

        // The tool requires serde at exactly the hash serde provides.
        let tool_idx = g.crates.iter().position(|c| c.name == "tool").unwrap();
        let reqs = g.rustlib_requires(tool_idx);
        let serde_req = reqs.iter().find(|(c, _)| *c == Capability::rustlib("serde")).unwrap();
        assert_eq!(serde_req.1, provided, "require hash must equal provide hash");
    }

    #[test]
    fn build_graph_is_reproducible() {
        let a = build_graph(LOCK, "1.90.0", &FeatureMap::new()).unwrap();
        let b = build_graph(LOCK, "1.90.0", &FeatureMap::new()).unwrap();
        assert_eq!(a, b);
    }
}
