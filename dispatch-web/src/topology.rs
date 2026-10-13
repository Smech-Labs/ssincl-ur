//! The daemon's machine-written `topology.toml` -- one reader for the
//! crate.
//!
//! Every view that needs to know what the daemon actually runs reads
//! it through here rather than deriving it from the disk. The two are
//! not the same thing: `/local/repos` and `/local/stages` enumerate
//! directories under `<data-dir>/repos/`, and a repo dropped from the
//! layout keeps its tree until someone reaps it. See [`Declared`].

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Only the fields this crate reads. The daemon owns the file and
/// writes more than this; unknown keys are ignored on purpose so a
/// daemon-side addition never breaks the web layer.
#[derive(Debug, Default, Deserialize)]
pub struct Topology {
    #[serde(default, alias = "default_buildroot_repo")]
    pub scratch_buildroot_repo: String,
    #[serde(default)]
    pub registries: Vec<Registry>,
    #[serde(default)]
    pub stage_repos: Vec<StageRepo>,
}

#[derive(Debug, Deserialize)]
pub struct Registry {
    pub name: String,
    #[serde(default)]
    pub local_path: String,
}

impl Topology {
    /// The recipe tree of registry `name`; `None` for a registry the daemon
    /// does not list, so a dropped registry never resolves to a stale tree.
    pub fn registry_root(&self, name: &str) -> Option<PathBuf> {
        self.registries
            .iter()
            .find(|r| r.name == name && !r.local_path.is_empty())
            .map(|r| PathBuf::from(&r.local_path))
    }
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
    /// The registry this repo realizes, and whether it is that registry's
    /// primary realization -- the repo whose pointer is the registry's
    /// published set.
    #[serde(default)]
    pub realizes: Option<String>,
    #[serde(default)]
    pub primary: bool,
}

/// Best-effort read. An absent, unreadable or unparseable file yields
/// an empty topology: these are read-only dashboard views, and a
/// daemon mid-write must not turn into a 500.
pub fn read(path: Option<&Path>) -> Topology {
    path.and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| toml::from_str::<Topology>(&t).ok())
        .unwrap_or_default()
}

/// Which repos the daemon currently declares, in the two forms a disk
/// walk can be checked against.
///
/// Built only when there is a topology to read: `None` means "we
/// cannot tell", which every caller renders as "not retired" rather
/// than labelling every repo on the host as undeclared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    roots: BTreeSet<PathBuf>,
    names: BTreeSet<String>,
}

impl Declared {
    /// `None` when no topology path is configured (explicit-config
    /// mode) or the file names no stage repo at all -- an empty
    /// declaration is indistinguishable from a failed read, and
    /// calling every repo on the host retired on a parse error is the
    /// worse mistake.
    pub fn read(path: Option<&Path>) -> Option<Declared> {
        let t = read(path);
        if t.stage_repos.is_empty() {
            return None;
        }
        Some(Declared {
            roots: t
                .stage_repos
                .iter()
                .filter(|s| !s.root.is_empty())
                .map(|s| canonical(Path::new(&s.root)))
                .collect(),
            names: t.stage_repos.iter().map(|s| normalize(&s.name)).collect(),
        })
    }

    /// Is the repo the disk walk found at `<repo_root>/<name>` one the
    /// daemon declares?
    ///
    /// The path is what actually matches: a streamed repo is
    /// `Sandcastle-Base` in the topology and `Sandcastle/Base` on
    /// disk, and only `root` bridges the two without guessing. The
    /// normalized name is the fallback for an entry that declares no
    /// root.
    pub fn contains(&self, repo_root: &Path, name: &str) -> bool {
        self.roots.contains(&canonical(&repo_root.join(name)))
            || self.names.contains(&normalize(name))
    }
}

/// `Sandcastle/Base` and `Sandcastle-Base` name the same repo -- the
/// streams migration renamed the topology entry and left the directory
/// alone.
fn normalize(name: &str) -> String {
    name.replace('/', "-")
}

/// Resolve symlinks so a tree reached by two paths compares equal.
/// Falls back to the path as given: a declared repo whose directory
/// does not exist cannot be canonicalized, and dropping it from the
/// set would mark every sibling retired.
fn canonical(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIVE: &str = r#"
[[stage_repos]]
name = "Buildroot-5.5"
root = "/var/lib/dispatcher/repos/Buildroot-5.5"

[[stage_repos]]
name = "Sandcastle-Base"
root = "/var/lib/dispatcher/repos/Sandcastle/Base"
stream = "Sandcastle"
"#;

    fn declared() -> Declared {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("topology.toml");
        std::fs::write(&p, LIVE).unwrap();
        Declared::read(Some(&p)).unwrap()
    }

    #[test]
    fn a_root_matches_a_repo_whose_name_does_not() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("topology.toml");
        std::fs::write(
            &p,
            "[[stage_repos]]\nname = \"Renamed\"\nroot = \"/srv/repos/Old\"\n\n[[stage_repos]]\nname = \"Rootless\"\n",
        )
        .unwrap();
        let declared = Declared::read(Some(&p)).unwrap();
        assert!(declared.contains(Path::new("/srv/repos"), "Old"));
        assert!(declared.contains(Path::new("/srv/repos"), "Rootless"));
        assert_eq!(declared.roots.len(), 1);
    }

    #[test]
    fn a_declared_repo_is_found_by_its_root_path() {
        let root = Path::new("/var/lib/dispatcher/repos");
        assert!(declared().contains(root, "Buildroot-5.5"));
    }

    // The whole point of matching on `root`: the topology calls this
    // repo Sandcastle-Base and the disk walk calls it Sandcastle/Base.
    // Matching names alone would report the node's most important repo
    // as retired.
    #[test]
    fn a_streamed_repo_matches_across_the_name_skew() {
        let root = Path::new("/var/lib/dispatcher/repos");
        assert!(declared().contains(root, "Sandcastle/Base"));
    }

    // A generation's intermediates leave the layout at convergence and
    // keep their trees until someone reaps them. That is the case this
    // whole module exists to name.
    #[test]
    fn a_repo_the_topology_dropped_is_not_declared() {
        let root = Path::new("/var/lib/dispatcher/repos");
        assert!(!declared().contains(root, "Buildroot-5.1"));
    }

    #[test]
    fn no_topology_path_yields_no_declaration() {
        assert_eq!(Declared::read(None), None);
    }

    // An unreadable or truncated file must not read as "nothing is
    // declared" -- that would label every repo on the host retired.
    #[test]
    fn an_unparseable_topology_yields_no_declaration() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("topology.toml");
        std::fs::write(&p, "[[stage_repos]]\nname = ").unwrap();
        assert_eq!(Declared::read(Some(&p)), None);

        let missing = d.path().join("absent.toml");
        assert_eq!(Declared::read(Some(&missing)), None);
    }

    #[test]
    fn an_entry_without_a_root_still_matches_by_name() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("topology.toml");
        std::fs::write(&p, "[[stage_repos]]\nname = \"Seed\"\n").unwrap();
        let declared = Declared::read(Some(&p)).unwrap();
        assert!(declared.contains(Path::new("/var/lib/dispatcher/repos"), "Seed"));
    }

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
