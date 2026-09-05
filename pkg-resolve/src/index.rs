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

    /// The candidate for `id` whose payload matches `digest`. Content lookup
    /// rather than N-V-R lookup: a consume stack can offer several candidates
    /// sharing one N-V-R, and only the digest tells them apart.
    pub fn by_digest(&self, id: &PackageId, digest: &str) -> Option<&Manifest> {
        self.candidates(id).iter().find(|m| m.payload.sha256 == digest)
    }

    /// The candidate that is exactly `sel`: same payload AND same label.
    ///
    /// [`by_digest`](Self::by_digest) alone is ambiguous whenever a release
    /// bump reproduced byte-identical bytes, which the repo layout expects to
    /// happen. Both candidates then match the digest and `find` returns
    /// whichever the index holds first -- so a caller that means one specific
    /// published artifact (the one a pin names, the one whose manifest is
    /// about to be written into installed state) must ask for it by label too.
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
}

/// A specific installed-or-selected instance of a package. For
/// single-installable packages there is at most one Selected per PackageId at
/// any moment; multi-installable packages (kernels, gcc, etc.) can have
/// several side by side.
///
/// `digest` (the payload sha256) is the identity. `version` and `release` are
/// a human label that is NOT unique: two repos in a consume stack routinely
/// publish the same N-V-R built against different buildroots (`expect
/// 5.45.4-8` differs between Base and Common in `bin`/`lib`/`debug`), and a
/// release bump within one repo often reproduces byte-identical payloads.
/// Equality therefore keys on content, never on a version or release
/// comparison -- convergence is "is this the same artifact?", not "is this
/// newer?".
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
        write!(f, "{}@{}-{}", self.id, self.version, self.release)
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
    /// manifests are appended unless the identical artifact is already
    /// present (in which case the call is a no-op). Dedup keys on payload
    /// digest, not version: two builds can share an N-V-R.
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
        self.by_id.values().all(|v| v.is_empty())
    }
}
