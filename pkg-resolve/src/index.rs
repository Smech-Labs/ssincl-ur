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
    /// Position at which each id was first inserted: the provider ranking.
    rank: BTreeMap<PackageId, usize>,
}

impl RepoIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, manifest: Manifest) {
        let id = PackageId::from_manifest(&manifest);
        let next = self.rank.len();
        self.rank.entry(id.clone()).or_insert(next);
        self.by_id.entry(id).or_default().push(manifest);
    }

    pub(crate) fn rank(&self, id: &PackageId) -> Option<usize> {
        self.rank.get(id).copied()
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

    /// The candidate for `id` whose payload matches `digest`. Content lookup
    /// rather than N-V-R lookup: a consume stack can offer several candidates
    /// sharing one N-V-R, and only the digest tells them apart.
    pub fn by_digest(&self, id: &PackageId, digest: &str) -> Option<&Manifest> {
        self.candidates(id).iter().find(|m| m.payload.sha256 == digest)
    }

    /// The candidate that is exactly `sel`, payload and label: a same-bytes
    /// release bump leaves [`by_digest`](Self::by_digest) two matches.
    pub fn exact(&self, sel: &Selected) -> Option<&Manifest> {
        self.candidates(&sel.id).iter().find(|m| {
            m.payload.sha256 == sel.digest
                && m.package.version == sel.version
                && m.package.release == sel.release
        })
    }

    pub fn ids(&self) -> impl Iterator<Item = &PackageId> {
        self.by_id.keys()
    }

    pub fn manifests(&self) -> impl Iterator<Item = &Manifest> {
        self.by_id.values().flatten()
    }

    /// Every manifest, by value, in the order [`Self::manifests`] gives:
    /// for building another index out of this one without a copy of each.
    pub fn into_manifests(self) -> impl Iterator<Item = Manifest> {
        self.by_id.into_values().flatten()
    }
}

/// One installed-or-selected instance. `digest` is the identity; the N-V-R
/// label is not unique across repos or same-bytes release bumps.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Selected {
    pub id: PackageId,
    pub version: String,
    pub release: u32,
    pub digest: String,
}

impl Selected {
    pub fn new(
        id: PackageId,
        version: impl Into<String>,
        release: u32,
        digest: impl Into<String>,
    ) -> Self {
        Self { id, version: version.into(), release, digest: digest.into() }
    }

    pub fn from_manifest(m: &Manifest) -> Self {
        Self {
            id: PackageId::from_manifest(m),
            version: m.package.version.clone(),
            release: m.package.release,
            digest: m.payload.sha256.clone(),
        }
    }

    /// The N-V-R label. Not an identity -- see the type docs.
    pub fn nvr(&self) -> String {
        format!("{}-{}", self.version, self.release)
    }
}

impl std::fmt::Display for Selected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}", self.id, self.nvr())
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

    /// A single-installable manifest replaces its id's entry; a
    /// multi-installable one is appended unless its digest is already there.
    pub fn insert(&mut self, manifest: Manifest) {
        let id = PackageId::from_manifest(&manifest);
        if !manifest.multi_installable.enabled {
            self.by_id.insert(id, vec![manifest]);
            return;
        }
        let bucket = self.by_id.entry(id).or_default();
        if bucket.iter().any(|m| m.payload.sha256 == manifest.payload.sha256) {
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

    pub(crate) fn buckets(&self) -> impl Iterator<Item = (&PackageId, &[Manifest])> {
        self.by_id.iter().map(|(id, v)| (id, v.as_slice()))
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
        self.by_id.is_empty()
    }
}
