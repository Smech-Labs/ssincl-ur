//! Complete manifests for the packages a plan touches, for a caller that
//! resolved against [`super::repo::Facet::Resolve`] heads.

use std::borrow::Cow;
use std::path::Path;

use pkg_format::Manifest;
use pkg_resolve::{RepoIndex, Selected};

use super::{Ctx, RepoSrc, cache, ordered_repo_srcs_cached, tuf_archive, tuf_client, verbose};
use crate::cmd::Error;

/// Re-reads whole manifests from the same repos the index was built from.
///
/// The engine needs the file list and the canonical bytes for everything it
/// installs (see `pkg_install::ManifestSource`), but only for that -- a plan
/// touches a few hundred packages, not the 19,189 the chain carries. So the
/// index is built cheaply from heads and the handful of complete manifests
/// are fetched back here.
///
/// No memo: `full` is called about three times per installed package (once at
/// plan for the fetch spec, twice at apply) and each call is a small local
/// read. The remote arm goes through the content-addressed target cache the
/// index build already populated, so it is a file read there too rather than
/// a GET.
pub struct FullManifests<'a> {
    heads: &'a RepoIndex,
    srcs: Vec<(String, RepoSrc)>,
}

impl<'a> FullManifests<'a> {
    /// `heads` is the index resolution ran against -- it supplies the arch,
    /// which `Selected` does not carry but the canonical repo path needs.
    pub fn new(ctx: &Ctx, heads: &'a RepoIndex) -> Result<Self, Error> {
        Ok(Self {
            heads,
            srcs: ordered_repo_srcs_cached(ctx, None)?,
        })
    }

    /// The repo-relative pkg-meta key for `selected`. repo-layout owns the
    /// shape, including the subpkg escaping a locale modifier needs
    /// (`lang/be@latin` is `lang/be\x40latin` on disk).
    ///
    /// The arch comes from the head, because `Selected` does not carry one --
    /// which is also why this cannot answer for a package the index does not
    /// hold.
    fn key(&self, selected: &Selected) -> Option<String> {
        let head = self.heads.by_digest(&selected.id, &selected.digest)?;
        Some(repo_layout::pkgs_target_key(
            &selected.id.name,
            &selected.id.subpkg,
            &selected.version,
            selected.release.into(),
            &head.package.arch,
        ))
    }
}

impl pkg_install::ManifestSource for FullManifests<'_> {
    fn full(&self, selected: &Selected) -> Option<Cow<'_, Manifest>> {
        let key = self.key(selected)?;
        for (name, src) in &self.srcs {
            match read_one(src, &key, selected) {
                // The caller re-checks the digest; a repo answering for this
                // key with another artifact is not this one, so keep looking
                // rather than handing back the first hit.
                Ok(Some(m)) if m.payload.sha256 == selected.digest => {
                    return Some(Cow::Owned(m));
                }
                Ok(_) => {}
                Err(e) => verbose::log(2, format!("{name}: {key}: {e}")),
            }
        }
        None
    }
}

/// One manifest from one repo, fully parsed. `Ok(None)` means this repo does
/// not carry the key, which is ordinary in a chain.
fn read_one(
    src: &RepoSrc,
    key: &str,
    selected: &Selected,
) -> Result<Option<Manifest>, Error> {
    let bytes = match src {
        RepoSrc::Local(dir) => match std::fs::read(dir.join(key)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return read_flat(dir, selected);
            }
            Err(source) => {
                return Err(Error::Io {
                    path: dir.join(key),
                    source,
                });
            }
        },
        RepoSrc::Remote { url, root } => match remote_bytes(url, root, key)? {
            Some(b) => b,
            None => return Ok(None),
        },
    };
    pkg_format::parse(&bytes)
        .map(Some)
        .map_err(|e| Error::Manifest {
            path: std::path::PathBuf::from(key),
            source: Box::new(e),
        })
}

/// Verified bytes for one remote target, cache-first: the signed view names
/// the sha256, the cache is addressed by it, and a hit is re-hashed against
/// that pin before it is used. Hits are the exception now -- only a
/// `Facet::Full` index build fills the cache, and planning off the published
/// `metadata/resolve-index` fetches no manifests at all -- so applying
/// normally reads each manifest it lays down over the network.
fn remote_bytes(url: &str, root: &Path, key: &str) -> Result<Option<Vec<u8>>, Error> {
    let client = tuf_client(url, root)?;
    let view = client
        .refresh()
        .map_err(|e| Error::Resolve(format!("tuf refresh: {e}")))?;
    let Some(target) = view.target(key) else {
        // Not in the current set. An explicit-version or rollback install
        // resolves against archive.json, so a superseded manifest is there
        // and nowhere else.
        return archived_bytes(&client, url, root, key);
    };
    if let Some(sha) = target.hashes.get("sha256") {
        if let Ok(path) = repo_layout::data_path(&cache::targets_dir(), sha) {
            if let Ok(bytes) = std::fs::read(&path) {
                if &hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes)) == sha {
                    return Ok(Some(bytes));
                }
                // Same policy as the index build: an entry that is not what
                // it claims is discarded rather than trusted or reported.
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    client
        .fetch_target_bytes(&view, key)
        .map(Some)
        .map_err(|e| Error::Resolve(format!("fetch {key}: {e}")))
}

/// A superseded manifest, through the signed `archive.json` enumeration. Only
/// reached when the current pointer does not name the key -- the cold
/// explicit-version path. The archive is memoized per process, or each of the
/// three calls per package would re-fetch several MiB of it.
fn archived_bytes(
    client: &pkg_fetch_blob::TufClient,
    url: &str,
    root: &Path,
    key: &str,
) -> Result<Option<Vec<u8>>, Error> {
    let Ok(archive) = tuf_archive(url, root) else {
        return Ok(None);
    };
    if archive.target(key).is_none() {
        return Ok(None);
    }
    client
        .fetch_archived_bytes(&archive, key)
        .map(Some)
        .map_err(|e| Error::Resolve(format!("fetch {key}: {e}")))
}

/// The flat dev layout `super::repo::load` also accepts: manifests as `*.toml`
/// / `*.pkg-meta` directly under the repo dir, with no canonical path to
/// address them by. Selected identifies by payload content, so the match is on
/// the digest. Such fixtures are tiny -- the same reason `load_from_pins`
/// walks and filters there rather than resolving paths.
fn read_flat(dir: &Path, selected: &Selected) -> Result<Option<Manifest>, Error> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(None);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if !path.is_file() || (ext != "toml" && ext != "pkg-meta") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else { continue };
        if let Ok(m) = pkg_format::parse(&bytes) {
            if m.payload.sha256 == selected.digest {
                return Ok(Some(m));
            }
        }
    }
    Ok(None)
}
