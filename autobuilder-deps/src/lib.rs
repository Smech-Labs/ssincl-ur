#![forbid(unsafe_code)]
//! Build-time dependency DAG over a recipe registry.
//!
//! Given a [recipe registry](../../docs/design/recipes.md), produces a
//! topologically ordered, parallel-layer-grouped build plan. Pure graph
//! computation: never invokes the build pipeline, never reads tarballs,
//! never spawns sandboxes.
//!
//! Status: scaffold. The public surface is pinned so the runner
//! (`dispatcher`) can compile against it; `load()`,
//! `order()`, and `closure()` return `Error::NotImplemented` until the
//! parser + DAG land.
//!
//! Authoritative spec: `docs/components/autobuilder-deps.md`.

mod error;
mod registry;
mod stage;

pub use error::Error;
pub use registry::{
    BuildOrder, ClosureResolver, LoadedSets, ManifestRef, RecipeAbi, RecipeBuildDeps,
    RecipeHeader, RecipeName, RecipeRef, RecipeStage, RecipeToml, Registry, RegistryHeader,
    RegistryRecipeEntry, RegistryToml, check_closed, closure, load, load_sets, order,
    read_recipe_toml,
};
pub use stage::Stage;
