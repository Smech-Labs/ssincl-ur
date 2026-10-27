use std::path::PathBuf;

use autobuilder_api::{
    BuildMode, RecipeName, RegistryName, RunId, SourceAttestationInput, StageRepoName, Trigger,
};
use serde::{Deserialize, Serialize};

use crate::Error;

/// Request submitted to the scheduler to start a new run.
///
/// See the `DispatchKind` variants for the fields each kind requires.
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
    /// Build one `recipe` of `registry`. The run publishes to
    /// `stage_repo` when set, else the registry's primary realizing repo.
    /// Convergence sets it explicitly when a registry is realized by
    /// more than one repo, so each leg's build lands in its own repo.
    Registry {
        registry: RegistryName,
        recipe: RecipeName,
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
    /// One job: a descriptor directory has no inter-composition edges to
    /// order. The run's `mode` is ignored -- `BuildMode` distinguishes bootstrap from
    /// release *builds*, and composition has no such axis -- but the field
    /// stays on `DispatchRequest` rather than growing a per-kind request
    /// type for one unused value.
    ///
    /// With `overlay` set it is a closure compose: the closure's store is
    /// overlaid on the descriptor's repos and the build publishes under the
    /// closure's `images/`, outside the drift sweep.
    ///
    /// See docs/design/images.md and docs/design/image-store.md.
    Composition {
        composition: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        overlay: Option<ClosureOverlay>,
    },
}

/// The closure half of a closure compose (docs/design/image-store.md,
/// "Closure images"). `store` is absolute on the daemon host and is named
/// `store`; its sibling `images/` is where the build publishes. `stage_repo`
/// is the repo whose seed signed the closure's builds. `patch` is the
/// package patch's TOML text ([`crate::compose_patch`]).
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClosureOverlay {
    pub closure: String,
    pub store: PathBuf,
    pub stage_repo: StageRepoName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<String>,
}

impl ClosureOverlay {
    /// The image store a closure compose publishes into.
    pub fn images_root(store: &std::path::Path) -> PathBuf {
        store.with_file_name("images")
    }

    /// Why `store` cannot be a closure store: it must be absolute and named
    /// `store`, since its sibling is where images are written and removed.
    pub fn store_shape_error(store: &std::path::Path) -> Option<String> {
        (!store.is_absolute() || store.file_name().is_none_or(|n| n != "store")).then(|| {
            format!("store {} must be an absolute path ending in /store", store.display())
        })
    }

    /// `store` as the directory it really is, refused unless its `images/`
    /// sibling is some closure's and never `main_images`, the published
    /// store: a closure compose writes there and its GC deletes there.
    pub fn confined_store(store: &std::path::Path, main_images: &std::path::Path) -> Result<PathBuf, String> {
        if let Some(why) = Self::store_shape_error(store) {
            return Err(why);
        }
        if store.components().skip(1).any(|c| !matches!(c, std::path::Component::Normal(_))) {
            return Err(format!("store {} must not contain . or ..", store.display()));
        }
        let real = std::fs::canonicalize(store)
            .map_err(|e| format!("store {} is not a directory ({e})", store.display()))?;
        if !real.is_dir() || Self::store_shape_error(&real).is_some() {
            return Err(format!("store {} is not a directory named store", store.display()));
        }
        let main = std::fs::canonicalize(main_images).unwrap_or_else(|_| main_images.to_path_buf());
        if Self::images_root(&real) == main || Self::images_root(store) == main_images {
            return Err(format!(
                "store {} sits beside the published image store {}",
                store.display(),
                main_images.display()
            ));
        }
        Ok(real)
    }
}

/// Scheduler trait. The concrete implementation persists a [`Run`] and
/// its [`Job`] row; the run executor picks the job up and spawns its
/// worker.
///
/// Live implementation: `LocalScheduler` (`scheduler_local`).
pub trait Scheduler: Send + Sync {
    fn dispatch_run(&self, req: DispatchRequest) -> Result<RunId, Error>;
    fn cancel_run(&self, id: &RunId) -> Result<(), Error>;
}
