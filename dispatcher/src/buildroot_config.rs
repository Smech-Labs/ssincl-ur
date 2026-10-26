//! Build-floor composition policy, read from `<config>/buildroot.toml`.
//!
//! Today this carries the probe -> build-system-tool map: when a recipe's
//! winning probe is `cmake`/`meson`/`autotools`/..., the named tool
//! packages are provisioned into the build sysroot on demand. That lets
//! the floor stop carrying every build system (the wholesale
//! `@buildsys-build` idiom) and lets recipes lean on stated dependencies
//! for everything else. The file is the home for the eventual base-floor
//! allow/block list too; it is deliberately NOT in dispatch.toml (wrong
//! layer) nor the registry (premature).
//!
//! Absent file -> empty policy: no detection, no injection, zero cost.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::Error;

/// What a bare floor, host_only or probe-tool name stages; pkg-sysroot's
/// needed-host rule is the one source of truth.
pub use pkg_sysroot::HOST_SUBPKGS;

#[derive(Debug, Default, Deserialize)]
pub struct BuildrootConfig {
    #[serde(default)]
    pub floor: FloorConfig,
    /// Winning-probe name -> build-system tool package names to install
    /// into the sysroot. Empty/absent for a probe means inject nothing
    /// (e.g. `make` needs no extra tool).
    #[serde(default)]
    pub probe_tools: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct FloorConfig {
    /// Curated build floor (pure needed-host). Each entry is either a
    /// bare package name -- expanded to its host subpackages (bin/data/
    /// lib), never dev -- or an explicit `name/subpkg` taken verbatim,
    /// the escape hatch for the compile-time bits the toolchain itself
    /// needs (`glibc/dev`, `gcc/dev`). Empty means the wholesale floor:
    /// every package in the buildroot, build-relevant subpackages -- the
    /// historical `@buildsys-build` behavior, unchanged.
    ///
    /// Resolves against the buildroot repo ONLY (the frozen native base,
    /// `Buildroot-N.5`) -- never the `Base` overlay or closure store. This
    /// is the permanent compile-time base, so a name added here does
    /// nothing until it exists in the buildroot repo (i.e. the next
    /// buildroot generation). To pull a package the frozen base lacks into
    /// one build now, declare it in that recipe's `[build_deps]`, which
    /// DOES resolve against the overlay chain. See `buildroot.md`, "Floor
    /// vs build deps: two levers, different scopes." A bare entry the
    /// buildroot does not carry is skipped with a stderr warning, not a
    /// silent no-op.
    #[serde(default)]
    pub base: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FloorEntry {
    pub entry: String,
    pub package: String,
    pub subpkgs: Vec<String>,
}

impl BuildrootConfig {
    /// Load `<config_dir>/buildroot.toml`. A missing file is not an error
    /// -- it yields the empty policy, leaving the wholesale floor and
    /// skipping probe detection entirely.
    pub fn load(config_dir: &Path) -> Result<Self, Error> {
        let path = config_dir.join("buildroot.toml");
        match std::fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text).map_err(|e| Error::ConfigInvalid {
                message: format!("parse {}: {e}", path.display()),
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(Error::ConfigInvalid {
                message: format!("read {}: {e}", path.display()),
            }),
        }
    }

    /// True when no probe maps to any tool -- the caller skips the
    /// (potentially expensive) detect pass entirely.
    pub fn is_empty(&self) -> bool {
        self.probe_tools.values().all(|v| v.is_empty())
    }

    /// Each `[floor].base` entry split into its package and the subpackages
    /// it stages: [`HOST_SUBPKGS`] for a bare name, the named one otherwise.
    pub fn floor_entries(&self) -> Vec<FloorEntry> {
        self.floor
            .base
            .iter()
            .map(|entry| {
                let (package, subpkgs) = match entry.split_once('/') {
                    Some((name, sub)) => (name, vec![sub.to_string()]),
                    None => (entry.as_str(), HOST_SUBPKGS.iter().map(|s| s.to_string()).collect()),
                };
                FloorEntry { entry: entry.clone(), package: package.to_string(), subpkgs }
            })
            .collect()
    }

    /// The probe -> tool map convergence orders by, from `sysconf` (the
    /// daemon's config dir). Unset or unreadable -> empty, so planning
    /// falls back to declared deps rather than failing the pass.
    pub fn probe_tools_for_planning(sysconf: Option<&Path>) -> BTreeMap<String, Vec<String>> {
        let Some(dir) = sysconf else {
            return BTreeMap::new();
        };
        match Self::load(dir) {
            Ok(cfg) => cfg.probe_tools,
            Err(e) => {
                eprintln!("converge: {e}; ordering by declared deps only");
                BTreeMap::new()
            }
        }
    }

    /// Tool packages to inject for a set of winning probe names, deduped
    /// and order-stable.
    pub fn tools_for(&self, probes: &[String]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for probe in probes {
            if let Some(tools) = self.probe_tools.get(probe) {
                for t in tools {
                    if !out.contains(t) {
                        out.push(t.clone());
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_cfg(dir: &Path, body: &str) {
        std::fs::write(dir.join("buildroot.toml"), body).unwrap();
    }

    #[test]
    fn absent_file_is_empty_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = BuildrootConfig::load(tmp.path()).unwrap();
        assert!(cfg.is_empty());
        assert!(cfg.tools_for(&["cmake".to_string()]).is_empty());
    }

    #[test]
    fn maps_winning_probes_to_deduped_tools() {
        let tmp = tempfile::tempdir().unwrap();
        write_cfg(
            tmp.path(),
            r#"
[probe_tools]
cmake = ["cmake"]
meson = ["meson", "ninja"]
autotools = ["autoconf", "automake", "pkg-config"]
make = []
"#,
        );
        let cfg = BuildrootConfig::load(tmp.path()).unwrap();
        assert!(!cfg.is_empty());
        assert_eq!(cfg.tools_for(&["cmake".to_string()]), vec!["cmake"]);
        assert_eq!(
            cfg.tools_for(&["meson".to_string()]),
            vec!["meson", "ninja"]
        );
        // make maps to nothing; unknown probe contributes nothing.
        assert!(cfg.tools_for(&["make".to_string()]).is_empty());
        assert!(cfg.tools_for(&["mystery".to_string()]).is_empty());
    }

    #[test]
    fn all_empty_probe_tools_is_empty_policy() {
        let tmp = tempfile::tempdir().unwrap();
        write_cfg(tmp.path(), "[probe_tools]\nmake = []\n");
        let cfg = BuildrootConfig::load(tmp.path()).unwrap();
        assert!(cfg.is_empty());
    }

    #[test]
    fn floor_base_parses_and_defaults_empty() {
        let tmp = tempfile::tempdir().unwrap();
        // Absent file -> empty base (wholesale floor).
        assert!(BuildrootConfig::load(tmp.path()).unwrap().floor.base.is_empty());

        write_cfg(
            tmp.path(),
            r#"
[floor]
base = ["glibc", "glibc/dev", "gcc", "bash"]

[probe_tools]
cmake = ["cmake"]
"#,
        );
        let cfg = BuildrootConfig::load(tmp.path()).unwrap();
        assert_eq!(cfg.floor.base, vec!["glibc", "glibc/dev", "gcc", "bash"]);
        assert_eq!(cfg.tools_for(&["cmake".to_string()]), vec!["cmake"]);
    }

    #[test]
    fn floor_entries_expand_bare_names_to_host_subpkgs_and_keep_coordinates() {
        let tmp = tempfile::tempdir().unwrap();
        write_cfg(tmp.path(), "[floor]\nbase = [\"zlib\", \"glibc/dev\"]\n");
        let cfg = BuildrootConfig::load(tmp.path()).unwrap();
        assert_eq!(
            cfg.floor_entries(),
            vec![
                FloorEntry {
                    entry: "zlib".into(),
                    package: "zlib".into(),
                    subpkgs: vec!["bin".into(), "data".into(), "lib".into()],
                },
                FloorEntry {
                    entry: "glibc/dev".into(),
                    package: "glibc".into(),
                    subpkgs: vec!["dev".into()],
                },
            ]
        );
    }

    #[test]
    fn malformed_toml_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        write_cfg(tmp.path(), "this is not = = toml");
        assert!(BuildrootConfig::load(tmp.path()).is_err());
    }
}
