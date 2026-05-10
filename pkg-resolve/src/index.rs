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

/// A specific installed-or-selected instance of a package: a `PackageId`
/// plus the exact version. For single-installable packages there is at
/// most one Selected per PackageId at any moment; multi-installable
/// packages (kernels, gcc, etc.) can have several side by side.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Selected {
    pub id: PackageId,
    pub version: String,
}

impl Selected {
    pub fn new(id: PackageId, version: impl Into<String>) -> Self {
        Self { id, version: version.into() }
    }

    pub fn from_manifest(m: &Manifest) -> Self {
        Self { id: PackageId::from_manifest(m), version: m.package.version.clone() }
    }
}

impl std::fmt::Display for Selected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}", self.id, self.version)
    }
}

#[derive(Debug, Default)]
pub struct StateView {
    by_id: BTreeMap<PackageId, Vec<Manifest>>,
}

impl StateView {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a manifest to the state. Single-installable manifests with the
    /// same `PackageId` replace any prior entry; multi-installable
    /// manifests are appended unless the same version is already present
    /// (in which case the call is a no-op).
    pub fn insert(&mut self, manifest: Manifest) {
        let id = PackageId::from_manifest(&manifest);
        if !manifest.multi_installable.enabled {
            self.by_id.insert(id, vec![manifest]);
            return;
        }
        let bucket = self.by_id.entry(id).or_default();
        if bucket.iter().any(|m| m.package.version == manifest.package.version) {
            return;
        }
        bucket.push(manifest);
    }

    pub fn from_manifests<I: IntoIterator<Item = Manifest>>(it: I) -> Self {
        let mut s = Self::new();
        for m in it {
            s.insert(m);
        }
        s
    }

    /// Return any installed instance for `id`. For multi-installable
    /// packages this is the first version inserted; prefer `versions`
    /// when more than one instance matters.
    pub fn get(&self, id: &PackageId) -> Option<&Manifest> {
        self.by_id.get(id).and_then(|v| v.first())
    }

    /// All installed instances for `id`. Empty slice if none.
    pub fn versions(&self, id: &PackageId) -> &[Manifest] {
        self.by_id.get(id).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn ids(&self) -> impl Iterator<Item = &PackageId> {
        self.by_id.keys()
    }

    pub fn manifests(&self) -> impl Iterator<Item = &Manifest> {
        self.by_id.values().flatten()
    }

    pub fn len(&self) -> usize {
        self.by_id.values().map(|v| v.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.values().all(|v| v.is_empty())
    }
}
