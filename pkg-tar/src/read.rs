use std::io::Read;
use std::path::Path;

use pkg_format::Manifest;

use crate::error::Error;

/// Open a `.pkgtar` byte stream for inspection and extraction.
///
/// The reader parses the bundle's TUF metadata up front (so manifest
/// signatures and data-blob hashes can be checked lazily as callers walk
/// it), but does not extract anything until [`BundleReader::extract_to_repo`]
/// is invoked.
///
/// Scaffold: currently returns `Error::NotImplemented("read_bundle")` for
/// every input. The signature is locked.
pub fn read_bundle<R: Read>(reader: R) -> Result<BundleReader<R>, Error> {
    let _ = reader;
    Err(Error::NotImplemented("read_bundle"))
}

/// A parsed-but-not-yet-extracted `.pkgtar`.
///
/// Manifests are surfaced through [`manifests`](Self::manifests).
/// Payload extraction is deferred to [`extract_to_repo`](Self::extract_to_repo),
/// which lays files out in the canonical published-repo layout
/// (`pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta` plus
/// `data/<sha[:2]>/<sha[2:4]>/<sha>`).
pub struct BundleReader<R: Read> {
    _reader: R,
    manifests: Vec<Manifest>,
}

impl<R: Read> BundleReader<R> {
    /// The manifests carried by this bundle. Order is the canonical sort
    /// applied at write time (sorted by repo path) so callers can rely on
    /// it for deterministic iteration.
    pub fn manifests(&self) -> &[Manifest] {
        &self.manifests
    }

    /// Extract the full bundle into `dest`, producing the canonical
    /// published-repo layout.
    ///
    /// Verifies, in order: outer tar integrity, frozen TUF snapshot,
    /// each manifest's signing chain against that snapshot, and each
    /// referenced data blob's SHA-256 against its manifest entry. Any
    /// mismatch surfaces as a typed [`Error`] and leaves `dest`
    /// unchanged (no partial-extract on failure).
    ///
    /// Scaffold: currently returns `Error::NotImplemented("extract_to_repo")`.
    pub fn extract_to_repo(&mut self, dest: &Path) -> Result<(), Error> {
        let _ = dest;
        Err(Error::NotImplemented("extract_to_repo"))
    }
}
