#![forbid(unsafe_code)]
//! Autobuilder pipeline orchestrator for the Ur Project.
//!
//! Reads a per-upstream recipe directory (`recipe.toml` plus
//! optional sidecars: `patches/`, `overrides.lua`,
//! `upstream-key.asc`), runs the
//! fetch -> verify -> unpack -> patch -> probe -> build -> classify
//! -> emit pipeline, and returns signed `pkg-meta` manifests + their
//! `pkg-data` payloads.
//!
//! Authoritative spec: `docs/design/recipes.md` (the file shape) and
//! `docs/design/autobuilder.md` (pipeline semantics).

mod arch_detect;
mod check_detect;
mod check_parse;
mod dispatch;
mod elf;
mod error;
mod fetch;
mod license_install;
mod lua_classify;
mod manifest_lint;
mod overrides;
mod pipeline;
mod pkgconfig_autodep;
mod probe;
mod probe_policy;
mod recipe;
mod rustlib_autodep;
mod repro_delta;
mod result;
mod sources;
mod tree;
mod unpack;

#[cfg(feature = "fixtures")]
pub mod fixtures;

pub use check_parse::{CheckResult, CheckStatus, classify as classify_check};
pub use dispatch::{ProbePlan, build_plans, detect_applying, filter_disabled, select_winner};
pub use error::Error;
pub use fetch::{cache_path, fetch, fetch_all, verify};
pub use overrides::OverridesToml;
pub use pipeline::{
    BUILD_NS_ROOT, PackageIdentity, PrivateKey, RunConfig, detect, run, run_check,
    run_with_progress,
};
pub use pkg_build::{PhaseBoundary, SeccompDenyAction, StripPolicy};
pub use probe::{BuildEnv, PathPattern, Probe, detect_libdir};
pub use probe_policy::{PolicyError, ProbePolicy};
pub use recipe::{
    Abi, BuildDeps, BuildSection, CdylibNaming, CheckSection, ExtraDeps, PatchEntryRaw,
    PatchSeriesRaw, Probes, RecipeHeader, RecipeToml, RustCrateType, StageRange, parse_recipe,
    parse_recipe_text, patch_series_for_apply, recipe_schema_json,
};
pub use repro_delta::repro_delta;
pub use result::{BuildResult, CheckPlanned, UsedLicenseRef, Warning};
pub use sources::{Source, SourceOrigin, SourcesToml, intree_content_digest};
pub use tree::{LuaScript, UpstreamTree};
pub use unpack::{ArchiveFormat, detect_format, unpack};
