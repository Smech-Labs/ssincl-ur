use pkg_format::Manifest;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PackageId {
    pub name: String,
    pub subpkg: String,
}

impl PackageId {
    pub fn new(name: impl Into<String>, subpkg: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            subpkg: subpkg.into(),
        }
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
