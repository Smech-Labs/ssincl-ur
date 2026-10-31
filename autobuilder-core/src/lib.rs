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
mod cargo_manifest;
mod check_detect;
mod check_parse;
mod dispatch;
mod dlopen_autodep;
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
mod pyproject;
mod recipe;
mod rustlib_autodep;
mod repro_delta;
mod result;
mod sources;
mod tree;
mod unpack;

#[cfg(feature = "fixtures")]
pub mod fixtures;

pub use cargo_manifest::{MANIFEST_MAX_BYTES, cargo_package_manifest, cargo_package_manifest_in, read_manifest};
pub use check_parse::{CheckResult, CheckStatus};
pub use dispatch::detect_applying;
pub use error::Error;
pub use fetch::{cache_path, fetch};
pub use overrides::OverridesToml;
pub use pipeline::{
    BUILD_NS_ROOT, PackageIdentity, PrivateKey, RunConfig, detect, run, run_check,
    run_with_progress,
};
pub use pkg_build::{PhaseBoundary, SeccompDenyAction, StripPolicy};
pub use probe::{BuildEnv, Probe, detect_libdir};
pub use probe_policy::{PolicyError, ProbePolicy};
pub use pyproject::pyproject_has_build_system;
pub use recipe::{
    BuildDeps, BuildSection, CdylibNaming, CheckSection, ExtraDeps, PatchEntryRaw,
    PatchSeriesRaw, Probes, RecipeHeader, RecipeToml, RustCrateType, parse_recipe,
    parse_recipe_text, patch_series_for_apply, recipe_schema_json,
};
pub use repro_delta::{DivergedFile, diverged_files, repro_delta};
pub use result::{BuildResult, CheckPlanned, UsedLicenseRef, Warning};
pub use sources::{Source, SourceOrigin, SourcesToml, intree_content_digest};
pub use tree::{LuaScript, UpstreamTree};
pub use unpack::{is_gem_member_set, unpack, GEM_DATA};
