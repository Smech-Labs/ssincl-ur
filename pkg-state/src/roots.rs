use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::Error;

/// The selection roots: what the operator explicitly asked for.
///
/// A root records **intent**, never a frozen expansion. A package root is a
/// bare name (no N-V-R -- converge follows the pin, up or down); a set root
/// is a bare set name (no `+` sigil -- the sigil is worn only at the
/// reference site). Set membership is re-derived from `sets.json` on every
/// converge, so a producer-side set edit reaches the system with no
/// per-machine action.
///
/// Everything installed that is not reachable from a root is a dependency,
/// eligible for the orphan sweep (`remove = installed - closure(roots)`).
/// That reachability lives in the resolver, which owns capability matching;
/// this type is only the durable store. See docs/design/package-sets.md.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roots {
    #[serde(default)]
    packages: BTreeSet<String>,
    #[serde(default)]
    sets: BTreeSet<String>,
}

impl Roots {
    pub fn packages(&self) -> impl Iterator<Item = &str> {
        self.packages.iter().map(String::as_str)
    }

    pub fn sets(&self) -> impl Iterator<Item = &str> {
        self.sets.iter().map(String::as_str)
    }

    pub fn is_empty(&self) -> bool {
        self.packages.is_empty() && self.sets.is_empty()
    }

    pub fn contains_package(&self, name: &str) -> bool {
        self.packages.contains(name)
    }

    pub fn contains_set(&self, name: &str) -> bool {
        self.sets.contains(name)
    }

    /// Mark a package name an explicit root ("mark manual"). Returns true if
    /// it was newly added. Idempotent: promoting an already-explicit package
    /// is a no-op that returns false.
    pub fn add_package(&mut self, name: impl Into<String>) -> bool {
        self.packages.insert(name.into())
    }

    /// Record a set name as a selection root. `name` is the bare set name,
    /// not the `+name` reference form. Returns true if newly added.
    pub fn add_set(&mut self, name: impl Into<String>) -> bool {
        self.sets.insert(name.into())
    }

    pub fn remove_package(&mut self, name: &str) -> bool {
        self.packages.remove(name)
    }

    pub fn remove_set(&mut self, name: &str) -> bool {
        self.sets.remove(name)
    }

    /// Load roots from disk. A missing file is the empty set (a system that
    /// has never recorded a root), not an error.
    pub(crate) fn load(path: &Path) -> Result<Self, Error> {
        match std::fs::read(path) {
            Ok(bytes) => Self::parse(path, &bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(Error::io(path, e)),
        }
    }

    pub(crate) fn parse(path: &Path, bytes: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(bytes).map_err(|e| {
            Error::io(path, std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        })?;
        toml::from_str(text).map_err(|source| Error::RootsParse {
            path: path.to_path_buf(),
            source,
        })
    }

    pub(crate) fn to_toml(&self) -> Result<String, Error> {
        toml::to_string_pretty(self).map_err(Error::RootsSerialize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A lossy decode turned "gcc\xff" into a root that matches nothing,
    // and the next update_roots persisted the mangled name.
    #[test]
    fn load_refuses_invalid_utf8() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("roots.toml");
        std::fs::write(&path, b"packages = [\"a\xff\"]\n").unwrap();
        assert!(matches!(Roots::load(&path), Err(Error::Io { .. })));
    }

    #[test]
    fn add_remove_and_membership() {
        let mut r = Roots::default();
        assert!(r.is_empty());
        assert!(r.add_package("gcc"));
        assert!(!r.add_package("gcc")); // idempotent -> false
        assert!(r.add_set("dev-tools"));
        assert!(!r.is_empty());
        assert!(r.contains_package("gcc"));
        assert!(r.contains_set("dev-tools"));
        assert!(!r.contains_package("dev-tools"));
        assert!(!r.contains_set("gcc")); // false for an absent set
        assert!(!r.contains_package("absent"));
        assert_eq!(r.packages().collect::<Vec<_>>(), vec!["gcc"]);
        assert_eq!(r.sets().collect::<Vec<_>>(), vec!["dev-tools"]);
        assert!(r.remove_package("gcc"));
        assert!(!r.remove_package("gcc"));
        assert!(r.remove_set("dev-tools"));
        assert!(r.is_empty());
    }

    #[test]
    fn is_empty_needs_both_kinds_empty() {
        // Only a package root: not empty (guards is_empty against &&->||).
        let mut only_pkg = Roots::default();
        only_pkg.add_package("gcc");
        assert!(!only_pkg.is_empty());

        // Only a set root: also not empty.
        let mut only_set = Roots::default();
        only_set.add_set("dev-tools");
        assert!(!only_set.is_empty());
    }

    #[test]
    fn load_non_notfound_read_error_propagates() {
        // A read error that is NOT NotFound (here EISDIR: the path is a
        // directory) must surface, not be swallowed as the empty-set
        // sentinel -- the NotFound match guard must stay a real check.
        let tmp = tempfile::TempDir::new().unwrap();
        let dir_path = tmp.path().join("roots.toml");
        std::fs::create_dir(&dir_path).unwrap();
        assert!(matches!(Roots::load(&dir_path), Err(Error::Io { .. })));
    }

    #[test]
    fn toml_round_trip() {
        let mut r = Roots::default();
        r.add_package("binutils");
        r.add_package("gcc");
        r.add_set("dev-tools");
        let text = r.to_toml().unwrap();
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("roots.toml");
        std::fs::write(&path, text).unwrap();
        assert_eq!(Roots::load(&path).unwrap(), r);
    }

    #[test]
    fn load_missing_is_empty() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("nonexistent.toml");
        assert!(Roots::load(&path).unwrap().is_empty());
    }

    #[test]
    fn load_partial_toml_defaults_absent_arrays() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("roots.toml");
        std::fs::write(&path, "packages = [\"gcc\"]\n").unwrap();
        let r = Roots::load(&path).unwrap();
        assert!(r.contains_package("gcc"));
        assert!(r.sets().next().is_none());
    }

    #[test]
    fn load_malformed_toml_errors() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("roots.toml");
        std::fs::write(&path, "packages = = bad").unwrap();
        assert!(matches!(Roots::load(&path), Err(Error::RootsParse { .. })));
    }
}
