//! Feeder: a published pkg-meta manifest -> documents. Source of the
//! `file`, `provides`, `requires`, and `package` kinds.

use pkg_format::Manifest;

use crate::model::{Document, Kind};

/// Expand one manifest into its index documents. `repo` is the repo the
/// target was published into; `source_key` is the stable back-link
/// (canonically the pkg-meta path relative to the repo root).
pub fn documents_from_manifest(repo: &str, source_key: &str, m: &Manifest) -> Vec<Document> {
    let h = &m.package;
    let base = |kind: Kind, namespace: Option<String>, text: String| Document {
        kind,
        repo: repo.to_string(),
        package: h.name.clone(),
        subpkg: h.subpkg.clone(),
        version: h.version.clone(),
        release: h.release.to_string(),
        arch: h.arch.clone(),
        namespace,
        text,
        source_key: source_key.to_string(),
    };

    let mut docs = Vec::new();

    // The package name itself, so name queries land even with no file match.
    docs.push(base(Kind::Package, None, h.name.clone()));

    for f in &m.files {
        docs.push(base(Kind::File, None, f.path().to_string()));
    }

    for cap in m.deps.provides.keys() {
        docs.push(base(
            Kind::Provides,
            Some(cap.namespace.as_str().to_string()),
            cap.name.clone(),
        ));
    }

    for cap in m.deps.requires.keys() {
        docs.push(base(
            Kind::Requires,
            Some(cap.namespace.as_str().to_string()),
            cap.name.clone(),
        ));
    }

    docs
}
