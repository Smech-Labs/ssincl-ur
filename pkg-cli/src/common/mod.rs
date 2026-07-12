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

/// Build the [`pkg_resolve::RepoIndex`] backing `ctx`'s repo
/// discovery.
///
/// Routing rules:
///
/// - `ctx.repo_url = Some(url)` + `ctx.tuf_root = Some(path)`
///   -> TUF discovery. Loads the root from `path`, builds a
///   [`pkg_fetch_blob::TufClient`], calls [`TufClient::refresh`],
///   walks every `pkgs/<...>/pkg-meta` target key, fetches +
///   verifies each, parses with `pkg_format::parse`, and inserts
///   into a fresh [`RepoIndex`].
///
/// - `ctx.repo_url = Some(url)` + `ctx.tuf_root = None`
///   -> [`Error::InvalidArg`]. `--repo-url` for blob fetches is
///   fine without `--tuf-root`, but if the operator is asking
///   for *manifest* discovery from a remote there must be a
///   trust anchor.
///
/// - `ctx.repo_url = None` + `ctx.tuf_root = Some(_)`
///   -> [`Error::InvalidArg`]. A trust anchor with no remote
///   to anchor against is a misconfiguration.
///
/// - both `None` -> local FS via [`repo::load(&ctx.repo_dir)`].
///   Same behaviour as the pre-TUF slice.
pub fn repo_index_for(ctx: &Ctx) -> Result<pkg_resolve::RepoIndex, Error> {
    repo_index_inner(ctx, false)
}

/// Like [`repo_index_for`], but for a remote TUF repo it folds the full
/// history (`archive.json`) into the index instead of only the current set.
/// Use for explicit-version / rollback resolution, where a requested N-V-R may
/// be superseded and thus absent from `targets.json`. The extra cost -- one
/// `archive.json` fetch plus every historical `pkg-meta` -- is why the default
/// [`repo_index_for`] stays current-only (the install-latest hot path). The
/// local-FS path already carries every version, so this is identical to
/// [`repo_index_for`] there.
pub fn repo_index_for_history(ctx: &Ctx) -> Result<pkg_resolve::RepoIndex, Error> {
    repo_index_inner(ctx, true)
}

fn repo_index_inner(ctx: &Ctx, include_history: bool) -> Result<pkg_resolve::RepoIndex, Error> {
    match (&ctx.repo_url, &ctx.tuf_root) {
        (Some(url), Some(root_path)) => {
            let root_bytes = std::fs::read(root_path).map_err(|source| Error::Io {
                path: root_path.clone(),
                source,
            })?;
            let client = pkg_fetch_blob::TufClient::with_root_bytes(url.clone(), &root_bytes)
                .map_err(|e| Error::InvalidArg(e.to_string()))?;
            let view = client
                .refresh()
                .map_err(|e| Error::Resolve(format!("tuf refresh: {e}")))?;
            let mut idx = pkg_resolve::RepoIndex::new();
            let parse_into = |idx: &mut pkg_resolve::RepoIndex, key: &str, bytes: &[u8]| {
                let manifest = pkg_format::parse(bytes).map_err(|e| Error::Manifest {
                    path: std::path::PathBuf::from(key),
                    source: Box::new(e),
                })?;
                idx.insert(manifest);
                Ok::<(), Error>(())
            };
            if include_history {
                // archive.json is the full history (a superset of the current
                // set), so index it alone -- no double-fetch of current keys.
                let archive = client
                    .fetch_archive(&view)
                    .map_err(|e| Error::Resolve(format!("fetch archive.json: {e}")))?;
                for key in archive.pkg_meta_keys() {
                    let bytes = client
                        .fetch_archived_bytes(&archive, key)
                        .map_err(|e| Error::Resolve(format!("fetch {key}: {e}")))?;
                    parse_into(&mut idx, key, &bytes)?;
                }
            } else {
                for key in view.pkg_meta_keys() {
                    let bytes = client
                        .fetch_target_bytes(&view, key)
                        .map_err(|e| Error::Resolve(format!("fetch {key}: {e}")))?;
                    parse_into(&mut idx, key, &bytes)?;
                }
            }
            Ok(idx)
        }
        (Some(_), None) => Err(Error::InvalidArg(
            "--repo-url is set but --tuf-root is not; \
             remote manifest discovery needs an operator-supplied trust root"
                .into(),
        )),
        (None, Some(_)) => Err(Error::InvalidArg(
            "--tuf-root is set but --repo-url is not; \
             the trust root only applies to a remote repo"
                .into(),
        )),
        // Local FS already carries every version on disk.
        (None, None) => repo::load(&ctx.repo_dir),
    }
}
