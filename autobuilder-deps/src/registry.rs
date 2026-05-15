use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use autobuilder_core::UpstreamTree;
use serde::Deserialize;

use crate::{Error, Stage};

/// A urlinux package name (matches the `name` field of a produced
/// manifest). Newtyped so misuse in API positions is a type error
/// rather than a string-stringly bug.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipeName(pub String);

impl RecipeName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for RecipeName {
    fn from(s: String) -> Self {
        RecipeName(s)
    }
}

impl From<&str> for RecipeName {
    fn from(s: &str) -> Self {
        RecipeName(s.to_string())
    }
}

/// One recipe in a loaded registry.
#[derive(Debug)]
pub struct RecipeRef {
    pub name: RecipeName,
    pub version: String,
    pub sha256: String,
    pub tree: UpstreamTree,
    pub build_deps_needed: Vec<RecipeName>,
    pub build_deps_host_only: Vec<RecipeName>,
    pub stage_min: Stage,
    pub stage_max: Stage,
}

/// A loaded registry: the `registry.toml` manifest plus every recipe
/// it names, parsed and cross-checked.
#[derive(Debug)]
pub struct Registry {
    pub root: PathBuf,
    pub manifest: RegistryToml,
    pub recipes: BTreeMap<RecipeName, RecipeRef>,
}

/// Parsed `registry.toml`.
///
/// Field shape mirrors `docs/design/recipes.md`. Fields are public so
/// downstream tools can introspect without round-tripping the file.
#[derive(Debug, Clone, Deserialize)]
pub struct RegistryToml {
    pub registry: RegistryHeader,
    #[serde(default, rename = "recipe")]
    pub recipes: Vec<RegistryRecipeEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegistryHeader {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub seed: String,
    #[serde(default)]
    pub stage_max: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegistryRecipeEntry {
    pub name: String,
    pub path: String,
    pub version: String,
    pub sha256: String,
}

/// Topologically ordered partition of the registry's recipes. Recipes
/// within `layers[i]` have no inter-recipe build dependency and can be
/// dispatched in parallel. Names within a single layer are sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildOrder {
    pub layers: Vec<Vec<RecipeName>>,
}

/// Reference to a manifest in the produced stage repo. The runner
/// passes one back through `ClosureResolver`; `autobuilder-deps`
/// holds these opaquely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestRef {
    pub name: String,
    pub subpackage: String,
    pub version: String,
    pub release: u64,
}

/// Hook for `pkg-resolve` (or a test double). `autobuilder-deps` does
/// not link `pkg-resolve` directly so that registry-only consumers
/// (e.g., a `--graph` CLI flag, a static-analysis pass) can skip the
/// resolver entirely.
pub trait ClosureResolver {
    fn resolve(&self, name: &RecipeName) -> Result<Vec<ManifestRef>, Error>;
}

/// Load a registry from disk. Reads `registry.toml`, parses each named
/// recipe's `sources.toml` and `overrides.toml`, and cross-checks
/// versions + sha256 against the registry manifest.
///
/// Scaffold: returns [`Error::NotImplemented`].
pub fn load(_root: &Path) -> Result<Registry, Error> {
    Err(Error::NotImplemented)
}

/// Build the build-time DAG over the registry's recipes and partition
/// it into parallel layers. Errors:
///
/// - cycle in `build_deps`
/// - reference to a recipe not in the registry
/// - `stage_max < stage_min` on the same recipe
/// - stage incompatibility on an edge
///
/// Scaffold: returns [`Error::NotImplemented`].
pub fn order(_registry: &Registry, _stage: Stage) -> Result<BuildOrder, Error> {
    Err(Error::NotImplemented)
}

/// Expand a single recipe's `[build_deps]` into the full transitive
/// set of manifests the runner must install in the sandbox rootfs
/// before invoking `autobuilder-core`.
///
/// Scaffold: returns [`Error::NotImplemented`].
pub fn closure(
    _registry: &Registry,
    _recipe: &RecipeName,
    _resolver: &dyn ClosureResolver,
) -> Result<Vec<ManifestRef>, Error> {
    Err(Error::NotImplemented)
}
