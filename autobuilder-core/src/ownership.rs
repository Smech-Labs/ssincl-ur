//! Build-closure directory ownership map.
//!
//! See `docs/design/autobuilder.md` "Directory ownership and derived
//! requires". At manifest-emit the pipeline knows the build closure
//! (the packages assembled into the sysroot). This module reads those
//! packages' manifests and records which package owns each directory
//! -- a directory is owned by the package whose `[[files]]` table
//! lists it as a `Directory` entry.
//!
//! This is slice 1: the map plus its queries, nothing more. The
//! consumers -- pruning a directory from a package's own contents when
//! a closure dependency already owns it, and deriving a `requires` on
//! that owner -- layer on top and apply the stage-0 / `filesystem`-
//! self exemptions at their own call sites. The map itself is policy-
//! free: it records ownership exactly as the manifests declare it,
//! including any conflicts (a directory two packages both claim), so
//! callers and diagnostics can see the real picture.

use std::collections::{BTreeMap, BTreeSet};

use pkg_format::{FileEntry, Manifest};

/// Directory -> owning package(s), built from a set of build-closure
/// manifests. In a correct closure each directory has exactly one
/// owner; the map keeps a set per directory so a mis-owned directory
/// (the bug this whole mechanism exists to catch) is visible via
/// [`OwnershipMap::conflicts`] rather than silently collapsed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OwnershipMap {
    dirs: BTreeMap<String, BTreeSet<String>>,
}

impl OwnershipMap {
    /// Build from `(package_name, file_entries)` pairs. Only
    /// `Directory` entries confer ownership; regular files and
    /// symlinks a package ships under a directory it does not own do
    /// not make it an owner of that directory. Decoupled from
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

    /// True when some closure package owns directory `path`.
    pub fn is_owned_dir(&self, path: &str) -> bool {
        self.dirs.contains_key(path)
    }

    /// The package(s) owning directory `path`, or `None` if unowned.
    pub fn owners_of_dir(&self, path: &str) -> Option<&BTreeSet<String>> {
        self.dirs.get(path)
    }

    /// A single owner for `path`, if exactly one package owns it.
    /// `None` when the directory is unowned or contested -- callers
    /// deriving a `requires` want an unambiguous owner; a contested
    /// directory is a [`conflicts`](Self::conflicts) case to surface,
    /// not to guess at.
    pub fn sole_owner_of_dir(&self, path: &str) -> Option<&str> {
        match self.dirs.get(path) {
            Some(owners) if owners.len() == 1 => owners.iter().next().map(String::as_str),
            _ => None,
        }
    }

    /// Directories claimed by more than one package -- the mis-
    /// ownership the derived-requires/pruning mechanism is meant to
    /// eliminate. Each item is `(directory, owners)`.
    pub fn conflicts(&self) -> impl Iterator<Item = (&str, &BTreeSet<String>)> {
        self.dirs
            .iter()
            .filter(|(_, owners)| owners.len() > 1)
            .map(|(dir, owners)| (dir.as_str(), owners))
    }

    /// Number of owned directories recorded.
    pub fn len(&self) -> usize {
        self.dirs.len()
    }

    /// True when no directory is owned (empty closure).
    pub fn is_empty(&self) -> bool {
        self.dirs.is_empty()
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

    #[test]
    fn records_directory_ownership_only() {
        // filesystem owns the skeleton; bzip2 ships a regular file
        // under /usr/bin but owns no directory there.
        let fs = vec![dir("/usr"), dir("/usr/bin"), dir("/etc")];
        let bzip2 = vec![reg("/usr/bin/bzip2")];
        let map = OwnershipMap::from_packages([
            ("filesystem", fs.as_slice()),
            ("bzip2", bzip2.as_slice()),
        ]);
        assert!(map.is_owned_dir("/usr"));
        assert!(map.is_owned_dir("/usr/bin"));
        assert_eq!(map.sole_owner_of_dir("/usr"), Some("filesystem"));
        assert_eq!(map.sole_owner_of_dir("/usr/bin"), Some("filesystem"));
        // The regular file does not register bzip2 as a dir owner.
        assert!(!map.is_owned_dir("/usr/bin/bzip2"));
        assert_eq!(map.len(), 3);
        assert!(map.conflicts().next().is_none());
    }

    #[test]
    fn surfaces_contested_directories() {
        // Two packages both claim /usr/bin -- the mis-ownership bug.
        let a = vec![dir("/usr/bin")];
        let b = vec![dir("/usr/bin")];
        let map = OwnershipMap::from_packages([("a", a.as_slice()), ("b", b.as_slice())]);
        assert!(map.is_owned_dir("/usr/bin"));
        // Contested -> no sole owner, and it shows up in conflicts().
        assert_eq!(map.sole_owner_of_dir("/usr/bin"), None);
        let owners = map.owners_of_dir("/usr/bin").unwrap();
        assert!(owners.contains("a") && owners.contains("b"));
        let conflicts: Vec<_> = map.conflicts().collect();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].0, "/usr/bin");
    }

    #[test]
    fn unowned_and_empty() {
        let map = OwnershipMap::from_packages([]);
        assert!(map.is_empty());
        assert!(!map.is_owned_dir("/usr"));
        assert_eq!(map.sole_owner_of_dir("/usr"), None);
        assert!(map.owners_of_dir("/usr").is_none());
    }
}
