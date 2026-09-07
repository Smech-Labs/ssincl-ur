use std::path::PathBuf;

use autobuilder_api::{
    BuildMode, RecipeName, RegistryName, RunId, SourceAttestationInput, StageRepoName, Trigger,
};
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
    /// Pin-time upstream signature attestations for this run's sources
    /// (out of designer's journal). Persisted on the run and joined by
    /// `sha256` into the signed provenance record at build time; empty
    /// for submitters without a journal. See
    /// docs/design/upstream-signature-attestation.md.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attestations: Vec<SourceAttestationInput>,
}

/// Distinguishes registry-driven dispatch (the production path) from
/// scratch dispatch (the dev iteration path: build a recipe by its
/// directory path, no registry, publish to an operator-chosen stage
/// repo).
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum DispatchKind {
    /// Walk a registry's recipes (whole-registry or rooted at one
    /// recipe via `recipe = Some(...)`). The run publishes to
    /// `stage_repo` when set, else the registry's primary realizing repo.
    /// Convergence sets it explicitly when a registry is realized by
    /// more than one repo, so each leg's build lands in its own repo.
    Registry {
        registry: RegistryName,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recipe: Option<RecipeName>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stage_repo: Option<StageRepoName>,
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
    /// Compose one descriptor from `<state_dir>/compositions/<composition>`
    /// and publish the artifact to the image store.
    ///
    /// One job, no layers: a descriptor directory has no inter-composition
    /// edges to order, so there is nothing for a layer to mean here. The
    /// run's `mode` is ignored -- `BuildMode` distinguishes bootstrap from
    /// release *builds*, and composition has no such axis -- but the field
    /// stays on `DispatchRequest` rather than growing a per-kind request
    /// type for one unused value.
    ///
    /// See docs/design/images.md and docs/design/image-store.md.
    Composition { composition: String },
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
