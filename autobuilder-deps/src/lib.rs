#![forbid(unsafe_code)]
//! Build-time dependency view of a recipe registry.
//!
//! Loads and validates a [recipe registry](../../docs/design/recipes.md)
//! and answers closure questions over its declared build deps. Pure
//! graph computation: never invokes the build pipeline, never reads
//! tarballs, never spawns sandboxes.
//!
//! Authoritative spec: `docs/components/autobuilder-deps.md`.

mod error;
mod registry;
mod stage;

pub use error::Error;
pub use registry::{
    ClosureResolver, LoadedSets, ManifestRef, RecipeBuildDeps, RecipeHeader, RecipeName,
    RecipeRef, RecipeStage, RecipeToml, Registry, RegistryHeader, RegistryRecipeEntry,
    RegistryToml, check_closed, closure, load, load_sets, read_recipe_toml,
};
pub use stage::Stage;
