use std::path::PathBuf;

use autobuilder_api::{BuildMode, RecipeName, RegistryName, RunId, StageRepoName, Trigger};
use serde::{Deserialize, Serialize};

use crate::Error;

/// Request submitted to the scheduler to start a new run.
///
/// Two shapes; see the `DispatchKind` variants for invariants on
/// which fields must be `Some` together.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct DispatchRequest {
    pub kind: DispatchKind,
    pub mode: BuildMode,
    pub trigger: Trigger,
}

/// Distinguishes registry-driven dispatch (the production path) from
/// scratch dispatch (the dev iteration path: build a recipe by its
/// directory path, no registry, publish to an operator-chosen stage
/// repo).
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum DispatchKind {
    /// Walk a registry's recipes (whole-registry or rooted at one
    /// recipe via `recipe = Some(...)`). The stage repo comes from
    /// the registry's `default_stage_repo`.
    Registry {
        registry: RegistryName,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recipe: Option<RecipeName>,
        /// Release the minted job must build/sign/publish at, overriding
        /// the recipe's authored `release`. Set by the convergence
        /// planner to the next free release when a present build is
        /// floor-stale, so the re-floor lands flat without a path-
        /// immutability collision. `None` (the full-registry walk and
        /// every non-convergence dispatch) keeps the authored release.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        release_override: Option<u64>,
    },
    /// Build one recipe rooted at `recipe_path` on the daemon host,
    /// publishing to `stage_repo`. No registry walk, no closure
    /// expansion. The recipe's `[build_deps]` must already be
    /// available in the stage repo (the scratch flow does not resolve
    /// them) -- unless `closure_store` is set, in which case deps are
    /// also resolved from that per-closure store and the build's own
    /// output is published into it (see [`DispatchKind`] docs and
    /// docs/components/dispatcher.md "Closure store").
    Scratch {
        recipe_path: PathBuf,
        stage_repo: StageRepoName,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        closure_store: Option<PathBuf>,
    },
}

/// Scheduler trait. The concrete implementation consumes
/// [`autobuilder_deps::BuildOrder`], persists a [`Run`] and per-recipe
/// [`Job`] rows, walks layers, and spawns worker subprocesses for
/// each.
///
/// Live implementation: `LocalScheduler` (`scheduler_local`).
pub trait Scheduler: Send + Sync {
    fn dispatch_run(&self, req: DispatchRequest) -> Result<RunId, Error>;
    fn cancel_run(&self, id: &RunId) -> Result<(), Error>;
}
