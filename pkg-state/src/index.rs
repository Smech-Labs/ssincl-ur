use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use pkg_format::Manifest;

use crate::PackageId;

pub(crate) struct PathIndex {
    // Point lookups only, and nothing observes iteration order, so the
    // ordering a BTreeMap would buy is dead weight: on a 5,000-package
    // system this is a quarter of a million path keys and the per-insert
    // memcmp chain dominated State::open.
    map: HashMap<PathBuf, PackageId>,
}

impl PathIndex {
    pub(crate) fn build(manifests: &BTreeMap<PackageId, Manifest>) -> Self {
        let capacity = manifests.values().map(|m| m.files.len()).sum();
        let mut map = HashMap::with_capacity(capacity);
        // Ascending PackageId order, so where two packages claim a path the
        // last (greatest) id wins -- unchanged from the BTreeMap build.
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
