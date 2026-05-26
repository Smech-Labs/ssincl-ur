#![forbid(unsafe_code)]
//! Autobuilder pipeline orchestrator for urlinux.
//!
//! Reads a per-upstream git tree (`sources.toml`, `overrides.toml`,
//! `patches/`, optional `overrides.lua`), runs the
//! fetch -> verify -> unpack -> patch -> probe -> build -> classify
//! -> emit pipeline, and returns signed `pkg-meta` manifests + their
//! `pkg-data` payloads.
//!
//! Status: scaffold. Public types and the `Probe` trait are fixed so
//! downstream consumers (autobuilder-probe-* crates, the runner, the
//! signing farm controller) can compile against them; `run()` itself
//! returns `Error::NotImplemented` until each pipeline stage lands.
//!
//! Authoritative spec: `docs/components/autobuilder-core.md`.

mod arch_detect;
mod dispatch;
mod error;
mod fetch;
mod license_install;
mod overrides;
// Consumed by the pipeline's manifest-emit (contents pruning + derived
// requires) in the next slices; see docs/design/autobuilder.md
// "Directory ownership and derived requires". Drop the allow once
// emit_manifests calls it.
#[allow(dead_code)]
mod ownership;
mod pipeline;
mod probe;
mod result;
mod sources;
mod tree;
mod unpack;

pub use dispatch::{ProbePlan, build_plans, detect_applying, filter_disabled};
pub use error::Error;
pub use fetch::{cache_path, fetch, fetch_all, verify};
pub use overrides::{
    BuildDepsOverrides, BuildOverrides, OverridesToml, PackageOverrides, StageOverrides,
    parse_overrides, parse_overrides_str,
};
pub use pipeline::{BUILD_NS_ROOT, PackageIdentity, PrivateKey, RunConfig, run};
pub use probe::{BuildEnv, PathPattern, Probe, detect_libdir};
pub use result::{BuildResult, Warning};
pub use sources::{Source, SourcesToml, parse_sources, parse_sources_str};
pub use tree::{LuaScript, UpstreamTree};
pub use unpack::{ArchiveFormat, detect_format, unpack};
