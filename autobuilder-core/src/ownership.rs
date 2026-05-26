//! Build-closure directory ownership map.
//!
//! See `docs/design/autobuilder.md` "Directory ownership and derived
//! requires". At manifest-emit the pipeline knows the build closure
//! (the packages assembled into the sysroot). This module reads those
//! packages' manifests and records which package owns each directory
//! -- a directory is owned by the package whose `[[files]]` table
//! lists it as a `Directory` entry -- then drives two derivations on
//! the package being built:
//!
//!   * [`prune_owned_dirs`](OwnershipMap::prune_owned_dirs): drop a
//!     directory a closure dependency owns from this package's own
//!     contents (it references, it does not ship, that directory).
//!   * [`derived_requires`](OwnershipMap::derived_requires): require
//!     the owner of every directory this package installs into.
//!
//! Both keep the dep graph honest -- the edge is derived from a real
//! ownership relationship, never injected. The stage-0 exemption falls
//! out naturally: a stage-0 build is given no closure manifests, so
//! the map is empty and both derivations are no-ops. The
//! `filesystem`-self exemption is the `self_name` guard: a package is
//! never pruned against, nor made to require, its own ownership.

use std::collections::{BTreeMap, BTreeSet};

use pkg_format::{FileEntry, Manifest};

/// Directory -> owning package(s), built from a set of build-closure
/// manifests. In a correct closure each directory has exactly one
/// owner; the map keeps a set per directory so a mis-owned directory
/// is handled honestly rather than silently collapsed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OwnershipMap {
    dirs: BTreeMap<String, BTreeSet<String>>,
}

impl OwnershipMap {
    /// Build from `(package_name, file_entries)` pairs. Only
    /// `Directory` entries confer ownership. Decoupled from
    /// [`Manifest`] so it tests without constructing full manifests;
    /// [`OwnershipMap::from_manifests`] is the pipeline-facing wrapper.
    pub fn from_packages<'a, I>(packages: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a [FileEntry])>,
    {
        let mut dirs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (name, files) in packages {
            for entry in files {
                if let FileEntry::Directory(d) = entry {
                    dirs.entry(d.path.clone()).or_default().insert(name.to_string());
                }
            }
        }
        OwnershipMap { dirs }
    }

    /// Build from build-closure manifests.
    pub fn from_manifests<'a, I>(manifests: I) -> Self
    where
        I: IntoIterator<Item = &'a Manifest>,
    {
        Self::from_packages(
            manifests
                .into_iter()
                .map(|m| (m.package.name.as_str(), m.files.as_slice())),
        )
    }

    /// True when a package other than `self_name` owns directory
    /// `path`.
    fn owned_by_other(&self, path: &str, self_name: &str) -> bool {
        self.dirs
            .get(path)
            .map(|owners| owners.iter().any(|o| o != self_name))
            .unwrap_or(false)
    }

    /// Return `files` with every `Directory` entry a build-closure
    /// dependency owns removed. Regular files and symlinks pass
    /// through untouched -- a package keeps the files it adds under a
    /// directory it doesn't own; it just stops claiming the directory.
    /// `self_name` is the package being built (self-exemption). An
    /// empty map prunes nothing.
    pub fn prune_owned_dirs(&self, self_name: &str, files: &[FileEntry]) -> Vec<FileEntry> {
        files
            .iter()
            .filter(|e| match e {
                FileEntry::Directory(d) => !self.owned_by_other(&d.path, self_name),
                _ => true,
            })
            .cloned()
            .collect()
    }

    /// The set of packages this build must `requires`, derived from
    /// directory ownership: for every path in `files`, each ancestor
    /// directory (and, for a `Directory` entry, the entry itself) that
    /// a package other than `self_name` owns contributes its owner.
    /// A package that installs a file under `/usr/bin` therefore
    /// requires whoever owns `/usr/bin` (`filesystem`). Empty map -> no
    /// derived requires.
    pub fn derived_requires(&self, self_name: &str, files: &[FileEntry]) -> BTreeSet<String> {
        let mut requires = BTreeSet::new();
        for entry in files {
            if let FileEntry::Directory(_) = entry {
                self.collect_owners(entry.path(), self_name, &mut requires);
            }
            let mut cur = entry.path();
            while let Some(parent) = parent_dir(cur) {
                self.collect_owners(parent, self_name, &mut requires);
                cur = parent;
            }
        }
        requires
    }

    fn collect_owners(&self, path: &str, self_name: &str, out: &mut BTreeSet<String>) {
        if let Some(owners) = self.dirs.get(path) {
            for o in owners {
                if o != self_name {
                    out.insert(o.clone());
                }
            }
        }
    }
}

/// Parent directory of an absolute path, or `None` at the root. Trims
/// a trailing slash first so `/usr/` and `/usr` behave alike.
fn parent_dir(path: &str) -> Option<&str> {
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    if trimmed.is_empty() || trimmed == "/" {
        return None;
    }
    match trimmed.rfind('/') {
        Some(0) => Some("/"),
        Some(i) => Some(&trimmed[..i]),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{DirectoryEntry, RegularFile};

    fn dir(path: &str) -> FileEntry {
        FileEntry::Directory(DirectoryEntry {
            path: path.to_string(),
            ..Default::default()
        })
    }

    fn reg(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.to_string(),
            ..Default::default()
        })
    }

    fn fs_map() -> OwnershipMap {
        let fs = vec![dir("/usr"), dir("/usr/bin"), dir("/etc")];
        OwnershipMap::from_packages([("filesystem", fs.as_slice())])
    }

    #[test]
    fn prune_drops_dep_owned_dirs_keeps_files_under_them() {
        let map = fs_map();
        let bzip2 = vec![
            dir("/usr"),
            dir("/usr/bin"),
            reg("/usr/bin/bzip2"),
            dir("/usr/lib/bzip2"), // a dir bzip2 genuinely introduces
        ];
        let pruned = map.prune_owned_dirs("bzip2", &bzip2);
        let paths: Vec<&str> = pruned.iter().map(|e| e.path()).collect();
        assert_eq!(paths, vec!["/usr/bin/bzip2", "/usr/lib/bzip2"]);
    }

    #[test]
    fn prune_self_exemption_keeps_own_dirs() {
        let map = fs_map();
        let own = vec![dir("/usr"), dir("/usr/bin")];
        assert_eq!(map.prune_owned_dirs("filesystem", &own).len(), 2);
    }

    #[test]
    fn prune_empty_map_is_noop() {
        let map = OwnershipMap::from_packages([]);
        let contents = vec![dir("/usr"), reg("/usr/bin/x")];
        assert_eq!(map.prune_owned_dirs("p", &contents), contents);
    }

    #[test]
    fn requires_derived_from_file_under_owned_dir() {
        let map = fs_map();
        // bzip2 ships only a binary; the ancestor /usr/bin is owned by
        // filesystem, so bzip2 requires filesystem.
        let bzip2 = vec![reg("/usr/bin/bzip2")];
        let req = map.derived_requires("bzip2", &bzip2);
        assert_eq!(req, ["filesystem".to_string()].into_iter().collect());
    }

    #[test]
    fn requires_derived_from_claimed_owned_dir() {
        let map = fs_map();
        // Even if a package only (wrongly) lists /etc as its own dir,
        // the ownership edge to filesystem is recorded as a requires.
        let pkg = vec![dir("/etc")];
        let req = map.derived_requires("pkg", &pkg);
        assert_eq!(req, ["filesystem".to_string()].into_iter().collect());
    }

    #[test]
    fn requires_self_and_empty_exemptions() {
        let map = fs_map();
        // filesystem building itself derives no requires on itself.
        assert!(map
            .derived_requires("filesystem", &[dir("/usr"), dir("/usr/bin")])
            .is_empty());
        // Empty closure -> no requires.
        let empty = OwnershipMap::from_packages([]);
        assert!(empty.derived_requires("p", &[reg("/usr/bin/x")]).is_empty());
    }

    #[test]
    fn parent_dir_walks_to_root() {
        assert_eq!(parent_dir("/usr/bin/bzip2"), Some("/usr/bin"));
        assert_eq!(parent_dir("/usr/bin"), Some("/usr"));
        assert_eq!(parent_dir("/usr"), Some("/"));
        assert_eq!(parent_dir("/usr/"), Some("/"));
        assert_eq!(parent_dir("/"), None);
        assert_eq!(parent_dir(""), None);
    }
}
