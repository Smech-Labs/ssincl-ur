//! `topology.toml` read off disk, for the operations run when the daemon is what is in doubt.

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
