use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use pkg_format::Manifest;

use crate::PackageId;

pub(crate) struct PathIndex {
    map: BTreeMap<PathBuf, PackageId>,
}

impl PathIndex {
    pub(crate) fn build(manifests: &BTreeMap<PackageId, Manifest>) -> Self {
        let mut map = BTreeMap::new();
        for (id, m) in manifests {
            for f in &m.files {
                map.insert(PathBuf::from(f.path()), id.clone());
            }
        }
        Self { map }
    }

    pub(crate) fn owner_of(&self, path: &Path) -> Option<&PackageId> {
        self.map.get(path)
    }
}
