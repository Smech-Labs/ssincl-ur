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
    #[serde(default)]
    pub realizes: Option<String>,
    /// The one realizing repo whose `provisional_pins.json` the registry drives.
    #[serde(default)]
    pub primary: bool,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct Registry {
    pub name: String,
    pub local_path: PathBuf,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct Topology {
    #[serde(default)]
    pub registries: Vec<Registry>,
    #[serde(default)]
    pub stage_repos: Vec<Repo>,
}

impl Topology {
    pub fn get(&self, name: &str) -> Option<&Repo> {
        self.stage_repos.iter().find(|r| r.name == name)
    }

    /// The registry `repo` is the primary realization of: the only pairing
    /// in which the registry decides what the repo pins.
    pub fn primary_registry(&self, repo: &Repo) -> Option<&Registry> {
        let reg = repo.realizes.as_deref().filter(|_| repo.primary)?;
        self.registries.iter().find(|r| r.name == reg)
    }
}

pub fn read(layout: &deploy_env::Layout) -> Result<Topology, Error> {
    let path = layout.topology();
    let text = std::fs::read_to_string(&path).map_err(|e| Error::io(&path, e))?;
    toml::from_str(&text).map_err(|e| Error::Wire(format!("{}: {e}", path.display())))
}
