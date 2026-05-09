use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use pkg_format::{FileEntry, Manifest};

use crate::PackageId;

pub(crate) struct PathIndex {
    map: BTreeMap<PathBuf, PackageId>,
}

impl PathIndex {
    pub(crate) fn build(manifests: &BTreeMap<PackageId, Manifest>) -> Self {
        let mut map = BTreeMap::new();
        for (id, m) in manifests {
            for f in &m.files {
                let path = match f {
                    FileEntry::Regular(r) => &r.path,
                    FileEntry::Symlink(s) => &s.path,
                    FileEntry::Directory(d) => &d.path,
                };
                map.insert(PathBuf::from(path), id.clone());
            }
        }
        Self { map }
    }

    pub(crate) fn owner_of(&self, path: &Path) -> Option<&PackageId> {
        self.map.get(path)
    }
}
