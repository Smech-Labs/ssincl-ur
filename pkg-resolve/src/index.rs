use std::collections::BTreeMap;

use pkg_format::Manifest;

use crate::version::VersionConstraint;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PackageId {
    pub name: String,
    pub subpkg: String,
}

impl PackageId {
    pub fn new(name: impl Into<String>, subpkg: impl Into<String>) -> Self {
        Self { name: name.into(), subpkg: subpkg.into() }
    }

    pub fn from_manifest(m: &Manifest) -> Self {
        Self::new(&m.package.name, &m.package.subpkg)
    }
}

impl std::fmt::Display for PackageId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.name, self.subpkg)
    }
}

#[derive(Debug, Clone)]
pub struct PackageSpec {
    pub id: PackageId,
    pub constraint: VersionConstraint,
}

impl PackageSpec {
    pub fn any(id: PackageId) -> Self {
        Self { id, constraint: VersionConstraint::Any }
    }

    pub fn exact(id: PackageId, version: impl Into<String>) -> Self {
        Self { id, constraint: VersionConstraint::exact(version) }
    }
}

#[derive(Debug, Default)]
pub struct RepoIndex {
    by_id: BTreeMap<PackageId, Vec<Manifest>>,
}

impl RepoIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, manifest: Manifest) {
        let id = PackageId::from_manifest(&manifest);
        self.by_id.entry(id).or_default().push(manifest);
    }

    pub fn from_manifests<I: IntoIterator<Item = Manifest>>(it: I) -> Self {
        let mut idx = Self::new();
        for m in it {
            idx.insert(m);
        }
        idx
    }

    pub fn candidates(&self, id: &PackageId) -> &[Manifest] {
        self.by_id.get(id).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn ids(&self) -> impl Iterator<Item = &PackageId> {
        self.by_id.keys()
    }

    pub fn manifests(&self) -> impl Iterator<Item = &Manifest> {
        self.by_id.values().flatten()
    }
}

#[derive(Debug, Default)]
pub struct StateView {
    by_id: BTreeMap<PackageId, Manifest>,
}

impl StateView {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, manifest: Manifest) {
        let id = PackageId::from_manifest(&manifest);
        self.by_id.insert(id, manifest);
    }

    pub fn from_manifests<I: IntoIterator<Item = Manifest>>(it: I) -> Self {
        let mut s = Self::new();
        for m in it {
            s.insert(m);
        }
        s
    }

    pub fn get(&self, id: &PackageId) -> Option<&Manifest> {
        self.by_id.get(id)
    }

    pub fn ids(&self) -> impl Iterator<Item = &PackageId> {
        self.by_id.keys()
    }

    pub fn manifests(&self) -> impl Iterator<Item = &Manifest> {
        self.by_id.values()
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}
