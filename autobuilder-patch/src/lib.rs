//! Patch staging for the urlinux autobuilder.
//!
//! Patches are declared in a TOML series file. Each entry carries a stage
//! (one of `pre-probe`, `build`, `post-build`; default `build`) and a strip
//! count for `patch -p<N>` (default `1`). Within a stage, patches are applied
//! in series-file order. A single patch failure is a hard error -- any
//! patches already applied in the stage are reverse-applied (`patch -R`) so
//! `apply_stage` leaves the source tree in its pre-call state.

use std::path::PathBuf;

mod apply;
mod error;
mod series;

pub use apply::apply_stage;
pub use error::Error;
pub use series::parse_series;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
#[derive(Default)]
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
pub struct PatchEntry {
    pub file: PathBuf,
    #[serde(default)]
    pub stage: PatchStage,
    #[serde(default = "default_strip")]
    pub strip: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PatchSeries {
    // Absent or empty `patches` parses to no patches: an empty series
    // file legitimately means "this recipe ships no patches" (e.g. the
    // empty scaffold `designer redo` drops into a candidate dir).
    #[serde(default)]
    pub patches: Vec<PatchEntry>,
}
