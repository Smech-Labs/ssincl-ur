//! Patch staging for the Ur Project autobuilder.
//!
//! A `PatchSeries` lists patches. Each entry carries a stage
//! (one of `pre-probe`, `build`, `post-build`; default `build`) and a strip
//! count for `patch -p<N>` (default `1`). Within a stage, patches are applied
//! in series order. A single patch failure is a hard error -- any
//! patches already applied in the stage are reverse-applied (`patch -R`) so
//! `apply_stage` leaves the source tree in its pre-call state.

#![forbid(unsafe_code)]

use std::path::PathBuf;

mod apply;
mod error;

pub use apply::apply_stage;
pub use error::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PatchStage {
    PreProbe,
    #[default]
    Build,
    PostBuild,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchEntry {
    pub file: PathBuf,
    pub stage: PatchStage,
    pub strip: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchSeries {
    pub patches: Vec<PatchEntry>,
}
