//! Rust crate build planning.
//!
//! Plans one crate package build against the dependency `.rlib`s staged in
//! the build sysroot: the crate's deterministic metadata-hash ABI token, the
//! `rustc` argument vectors, and the `rustlib:` provides/requires that let the
//! rebuild machinery track compiled-crate linkage. See
//! docs/design/rust-packaging.md and docs/design/rustlib-capability.md.

#![forbid(unsafe_code)]

mod error;
mod features;
mod plan;
mod single;
mod sysroot;
mod target_cfg;
mod token;

pub use error::Error;
pub use features::{ResolvedFeatures, resolve_features};
pub use target_cfg::{TargetFacts, facts_for, spec_matches};
pub use plan::{CrateType, PlanOptions};
pub use single::{
    BinCratePlan, BinTarget, CargoDep, CargoManifest, DepArtifact, PlannedBin, SingleCratePlan,
    TargetDeps, WorkspacePackage, find_workspace_package, parse_manifest, parse_manifest_in_workspace,
    parse_workspace_package, plan_bin_crate, plan_bin_crate_with_externs, plan_single_crate,
    plan_single_crate_with_externs,
};
pub use sysroot::{
    DeclaredDep, StagedDeps, insandbox_rustlib_lib_dir, parse_rlib_filename, rustlib_lib_dir,
    scan_staged_deps, target_triple,
};
pub use token::{TOKEN_FORMAT, compute_token};
