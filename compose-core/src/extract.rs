//! The shared closure-extract step: materialize a verified closure's
//! payloads into a staging tree. compose-slice's and compose-disk's
//! `write_files` are exactly this -- the materializer step common to the
//! payload-extracting backends. compose-core owns it so the two backends
//! cannot drift on which bytes they extract or how the failure modes map.

use std::path::Path;

use pkg_install::PayloadStore;

use crate::verify::repo_manifest;
use crate::{Closure, Error, RepoIndex, Selected};

/// Extract every package in `closure` (the `install` set plus the new
/// side of each `upgrade`) into `staging_dir`. Each [`Selected`] is
/// resolved to the same manifest compose-core's signature step already
/// trusted (via `repo_manifest`), so the bytes extracted are exactly the
/// verified bytes; `pkg_payload`'s per-file hash check inside `extract_to`
/// is the step-2 payload-verification signal.
pub fn extract_closure(
    closure: &Closure,
    repo: &RepoIndex,
    store: &dyn PayloadStore,
    staging_dir: &Path,
) -> Result<(), Error> {
    let mut install: Vec<&Selected> = closure.install.iter().collect();
    install.extend(closure.upgrade.iter().map(|(_, new)| new));
    for sel in install {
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
