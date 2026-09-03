//! Patch staging for the Ur Project autobuilder.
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
    // The `[[patch]]` array-of-tables, in apply order. Absent or
    // empty parses to no patches.
    //
    // The serde key is `patch` (singular) to match the canonical
    // shape declared in docs/design/recipes.md: every recipe writes
    // `[[patch]]` blocks. The Rust field stays plural-noun
    // (`patches`) because callers iterate it as a collection.
    #[serde(default, rename = "patch")]
    pub patches: Vec<PatchEntry>,
}
