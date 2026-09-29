use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use pkg_format::Manifest;

use crate::PackageId;

pub(crate) struct PathIndex {
    // Point lookups only; nothing observes iteration order.
    map: HashMap<PathBuf, PackageId>,
}

impl PathIndex {
    pub(crate) fn build(manifests: &BTreeMap<PackageId, Manifest>) -> Self {
        let capacity = manifests.values().map(|m| m.files.len()).sum();
        let mut map = HashMap::with_capacity(capacity);
        // Where two packages claim a path, the greatest id wins.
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
