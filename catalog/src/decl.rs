use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::types::{
    Arch, KeyFingerprint, RegistryName, RegistryShape, RepoName, RepoSnapshotRef, Stage,
};

/// Fully-validated catalog ready for orchestrator consumption.
///
/// Returned only by [`crate::load`]; never constructed by callers.
/// Maps are keyed by the declarative name so downstream consumers can
/// look entries up directly: `catalog.stage_repos[&RepoName::new("foo")]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Catalog {
    pub schema: u32,
    pub name: String,
    pub revision: u64,
    pub generated_at: String,
    pub arches: Vec<Arch>,
    pub owner_key: KeyFingerprint,

    pub stage_repos: BTreeMap<RepoName, StageRepoDecl>,
    pub release_repos: BTreeMap<RepoName, ReleaseRepoDecl>,
    pub recipe_registries: BTreeMap<RegistryName, RecipeRegistryDecl>,
    pub image_registries: BTreeMap<RegistryName, ImageRegistryDecl>,
    pub signing: SigningDecl,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageRepoDecl {
    pub name: RepoName,
    pub tuf_root: TrustRoot,
    pub retention_runs: u32,
    pub retention_days: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseRepoDecl {
    pub name: RepoName,
    pub url: String,
    pub tuf_root: TrustRoot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipeRegistryDecl {
    pub name: RegistryName,
    pub git_url: String,
    pub git_ref: String,
    pub shape: RegistryShape,
    pub publishes_to: RepoName,
    pub stage_max: Stage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageRegistryDecl {
    pub name: RegistryName,
    pub git_url: String,
    pub git_ref: String,
    pub shape: RegistryShape,
    pub consumes: RepoSnapshotRef,
}

/// A TUF root referenced by a stage or release repo, loaded from
/// `trust/<file>.root.json` under the catalog repo root, sha256-
/// verified against the declared hash, and parsed via `pkg-tuf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustRoot {
    pub path: PathBuf,
    pub sha256: String,
    pub root_json: pkg_tuf::Root,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningDecl {
    pub farm_url: String,
}
