//! `topology.toml`, read straight off disk.
//!
//! A local mirror of only the fields this crate needs, rather than a
//! dependency on `dispatcher`: that crate is `api_stable = false` and would
//! drag tokio, axum and rusqlite into a binary whose whole point is to be
//! small enough to trust.
//!
//! Read rather than asked for over the layout API, because the two operations
//! that use it -- the verification sweep and the round comparison -- are both
//! what an operator runs when the daemon is the thing they doubt.

use crate::error::Error;
use std::path::PathBuf;

#[derive(Debug, Clone, serde::Deserialize)]
pub struct Repo {
    pub name: String,
    pub root: PathBuf,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub trust_root_path: Option<PathBuf>,
    /// The repo this one builds against. The floor collapsed onto the repo
    /// itself (`docs/design/topology-store.md`), so a wave's round chain is
    /// exactly what this field links together.
    #[serde(default)]
    pub buildroot_repo: Option<String>,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct Topology {
    #[serde(default)]
    pub stage_repos: Vec<Repo>,
}

impl Topology {
    pub fn get(&self, name: &str) -> Option<&Repo> {
        self.stage_repos.iter().find(|r| r.name == name)
    }
}

pub fn read(layout: &deploy_env::Layout) -> Result<Topology, Error> {
    let path = layout.topology();
    let text = std::fs::read_to_string(&path).map_err(|e| Error::io(&path, e))?;
    toml::from_str(&text).map_err(|e| Error::Wire(format!("{}: {e}", path.display())))
}
