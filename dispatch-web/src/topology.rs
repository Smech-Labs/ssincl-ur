//! The daemon's machine-written `topology.toml` -- one reader for the
//! crate.
//!
//! Every view that needs to know what the daemon actually runs reads
//! it through here rather than deriving it from the disk. The two are
//! not the same thing: `/local/repos` and `/local/stages` enumerate
//! directories under `<data-dir>/repos/`, and a repo dropped from the
//! layout keeps its tree until someone reaps it.

use std::path::Path;

use serde::Deserialize;

/// Only the fields this crate reads. The daemon owns the file and
/// writes more than this; unknown keys are ignored on purpose so a
/// daemon-side addition never breaks the web layer.
#[derive(Debug, Default, Deserialize)]
pub struct Topology {
    #[serde(default, alias = "default_buildroot_repo")]
    pub scratch_buildroot_repo: String,
    #[serde(default)]
    pub stage_repos: Vec<StageRepo>,
}

#[derive(Debug, Deserialize)]
pub struct StageRepo {
    pub name: String,
    #[serde(default)]
    pub buildroot_repo: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub scratch_floor: bool,
    /// Local mirror dir. Needed to tell "configured but never synced"
    /// from "not configured at all" -- see `federation::load_view`.
    #[serde(default)]
    pub root: String,
    #[serde(default)]
    pub trust_root_path: String,
}

/// Best-effort read. An absent, unreadable or unparseable file yields
/// an empty topology: these are read-only dashboard views, and a
/// daemon mid-write must not turn into a 500.
pub fn read(path: Option<&Path>) -> Topology {
    path.and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| toml::from_str::<Topology>(&t).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_tolerates_daemon_side_keys_it_does_not_know() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("topology.toml");
        std::fs::write(
            &p,
            "[[stage_repos]]\nname = \"Seed\"\nkind = \"seed\"\nwatch_cve = false\n",
        )
        .unwrap();
        let t = read(Some(&p));
        assert_eq!(t.stage_repos.len(), 1);
        assert_eq!(t.stage_repos[0].name, "Seed");
    }
}
