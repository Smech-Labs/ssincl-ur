//! The closure-extract step shared by the payload-extracting backends.

use std::path::Path;

use pkg_install::PayloadStore;

use crate::verify::{install_side, repo_manifest};
use crate::{Closure, Error, RepoIndex};

/// Does not verify signatures: the caller must have run [`crate::compose`]
/// against the same `repo`, so the bytes extracted are the ones it trusted.
pub fn extract_closure(
    closure: &Closure,
    repo: &RepoIndex,
    store: &dyn PayloadStore,
    staging_dir: &Path,
) -> Result<(), Error> {
    for sel in install_side(closure) {
        let manifest =
            repo_manifest(repo, sel).ok_or_else(|| Error::ManifestMissing(sel.clone()))?;
        let reader = store
            .open(&manifest.payload.sha256)
            .map_err(|source| Error::PayloadStore {
                sha256: manifest.payload.sha256.clone(),
                source,
            })?;
        pkg_payload::open(reader, manifest)
            .extract_to(staging_dir)
            .map_err(Error::PayloadExtract)?;
    }
    Ok(())
}
