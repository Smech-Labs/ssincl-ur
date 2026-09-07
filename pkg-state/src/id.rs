use std::path::PathBuf;

use pkg_format::Manifest;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PackageId {
    pub name: String,
    pub subpkg: String,
    // Some("<version>-<release>") for multi-installable packages, None
    // for single-instance. Discriminates concurrent installs (e.g.
    // kernel-6.1 vs kernel-6.2) without colliding on the file layout.
    pub variant: Option<String>,
}

impl PackageId {
    pub fn new(name: impl Into<String>, subpkg: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            subpkg: subpkg.into(),
            variant: None,
        }
    }

    pub fn with_variant(
        name: impl Into<String>,
        subpkg: impl Into<String>,
        variant: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            subpkg: subpkg.into(),
            variant: Some(variant.into()),
        }
    }

    pub fn from_manifest(m: &Manifest) -> Self {
        let variant = if m.multi_installable.enabled {
            Some(format!("{}-{}", m.package.version, m.package.release))
        } else {
            None
        };
        Self {
            name: m.package.name.clone(),
            subpkg: m.package.subpkg.clone(),
            variant,
        }
    }

    // The relative directory path under installed/ (and under
    // staging/<txn>/add/, staging/<txn>/backup/) where this package's
    // manifest.toml lives. Single-instance: <name>/<subpkg>.
    // Multi-installable: <name>/<subpkg>/<variant>.
    pub(crate) fn relative_path(&self) -> PathBuf {
        let mut p = PathBuf::from(&self.name);
        p.push(&self.subpkg);
        if let Some(v) = &self.variant {
            p.push(v);
        }
        p
    }

    // Two ids can name the same directory, because the last segment of
    // the path is either the trailing subpkg segment or the variant:
    // (n, "a/b", None) and (n, "a", Some("b")) both resolve to n/a/b.
    // No other pair can collide -- name is always the first component
    // and a variant is always a single trailing one -- so this is the
    // whole of it. Returns the partner id, when there is one.
    pub(crate) fn path_alias(&self) -> Option<PackageId> {
        match &self.variant {
            Some(v) => Some(PackageId::new(
                self.name.clone(),
                format!("{}/{}", self.subpkg, v),
            )),
            None => {
                let (head, last) = self.subpkg.rsplit_once('/')?;
                Some(PackageId::with_variant(self.name.clone(), head, last))
            }
        }
    }
}

impl std::fmt::Display for PackageId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.variant {
            Some(v) => write!(f, "{}/{}/{}", self.name, self.subpkg, v),
            None => write!(f, "{}/{}", self.name, self.subpkg),
        }
    }
}
