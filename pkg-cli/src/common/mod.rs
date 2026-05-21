pub mod repo;
pub mod store;

use pkg_install::PayloadStore;

use crate::cmd::{Ctx, Error};

/// Build the payload-store backend for `ctx`.
///
/// - `ctx.repo_url = Some(url)` -> [`pkg_fetch_blob::HttpStore`]
///   rooted at the URL, fetching blobs over HTTP via the canonical
///   `<base>/data/<sha[:2]>/<sha[2:4]>/<sha>` layout.
/// - `ctx.repo_url = None`      -> [`store::FilesystemStore`]
///   reading from `ctx.payload_dir` (canonical layout under
///   `<dir>/data/...` or flat `<dir>/<sha>.pkg-data` fallback).
///
/// pkg-install consumes both as `&dyn PayloadStore`; the caller
/// boxes the chosen variant so the engine doesn't care which
/// transport landed the bytes.
pub fn payload_store_for(ctx: &Ctx) -> Result<Box<dyn PayloadStore>, Error> {
    match &ctx.repo_url {
        Some(url) => {
            let s = pkg_fetch_blob::HttpStore::new(url.clone())
                .map_err(|e| Error::InvalidArg(e.to_string()))?;
            Ok(Box::new(s))
        }
        None => Ok(Box::new(store::FilesystemStore {
            dir: ctx.payload_dir.clone(),
        })),
    }
}
