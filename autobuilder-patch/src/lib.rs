//! Patch staging for the Ur Project autobuilder.
//!
//! Patches are declared in a TOML series file. Each entry carries a stage
//! (one of `pre-probe`, `build`, `post-build`; default `build`) and a strip
//! count for `patch -p<N>` (default `1`). Within a stage, patches are applied
//! in series-file order. A single patch failure is a hard error -- any
//! patches already applied in the stage are reverse-applied (`patch -R`) so
//! `apply_stage` leaves the source tree in its pre-call state.

#![forbid(unsafe_code)]

use std::path::PathBuf;

mod apply;
mod error;
mod series;

pub use apply::apply_stage;
pub use error::Error;
pub use series::parse_series;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PatchStage {
    PreProbe,
    #[default]
    Build,
    PostBuild,
}

fn default_strip() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchEntry {
    pub file: PathBuf,
    #[serde(default)]
    pub stage: PatchStage,
    #[serde(default = "default_strip")]
    pub strip: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchSeries {
    // Wire key is `[[patch]]` per docs/design/recipes.md; a legacy
    // `[[patches]]` file must fail loudly, not parse as empty.
    #[serde(default, rename = "patch")]
    pub patches: Vec<PatchEntry>,
}
