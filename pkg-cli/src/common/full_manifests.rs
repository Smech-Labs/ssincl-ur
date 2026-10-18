//! Complete manifests for the packages a plan touches, for a caller that
//! resolved against [`super::repo::Facet::Resolve`] heads.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use pkg_format::Manifest;
use pkg_resolve::{RepoIndex, Selected};

use super::{Ctx, RepoSrc, ordered_repo_srcs_cached, tuf_archive, tuf_client, verbose};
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
///
/// A remote manifest is also checked against the keys its repo's root chain
/// enrolled for targets before it is handed out (docs/design/repo.md, read
/// model step 4). One that fails is refused, not skipped for the next repo.
pub struct FullManifests<'a> {
    heads: &'a RepoIndex,
    srcs: Vec<(String, RepoSrc)>,
    /// Per `srcs` entry, loaded on first use: the chain walk is a few GETs.
    keys: Vec<OnceLock<Result<BTreeSet<String>, String>>>,
    reported: Mutex<BTreeSet<String>>,
}

impl<'a> FullManifests<'a> {
    /// `heads` is the index resolution ran against -- it supplies the arch,
    /// which `Selected` does not carry but the canonical repo path needs.
    pub fn new(ctx: &Ctx, heads: &'a RepoIndex) -> Result<Self, Error> {
        let srcs = ordered_repo_srcs_cached(ctx, Some(&super::listing_cache()))?;
        Ok(Self {
            heads,
            keys: srcs.iter().map(|_| OnceLock::new()).collect(),
            srcs,
            reported: Mutex::new(BTreeSet::new()),
        })
    }

    /// Why `m`, read from `srcs[i]`, must not be installed, if it must not.
    fn refusal(&self, i: usize, m: &Manifest) -> Option<String> {
        let (name, RepoSrc::Remote { url, root }) = &self.srcs[i] else {
            return None;
        };
        let keys = self.keys[i].get_or_init(|| {
            super::chain_keys::url_targets_keys(name, url, root)
                .map(|k| k.into_iter().collect())
                .map_err(|e| e.to_string())
        });
        let who = format!(
            "{name}: {}/{} {}-{}",
            m.package.name, m.package.subpkg, m.package.version, m.package.release
        );
        let keys = match keys {
            Ok(k) => k,
            Err(e) => return Some(format!("{who}: no package keys to check it against: {e}")),
        };
        let key_hex = m.signature.public_key.to_ascii_lowercase();
        if !keys.contains(&key_hex) {
            let short = &key_hex[..16.min(key_hex.len())];
            return Some(format!(
                "{who} is signed by {short}, which {name}'s root chain never enrolled"
            ));
        }
        let checked = pkg_sign::decode_pubkey(&key_hex)
            .map_err(|e| format!("unreadable signing key: {e}"))
            .and_then(|key| {
                let sig = pkg_sign::Signature::from_hex(&m.signature.value)
                    .map_err(|e| format!("unreadable signature: {e}"))?;
                pkg_sign::verify(&key, m, &sig).map_err(|e| format!("signature INVALID: {e}"))
            });
        checked.err().map(|e| format!("{who}: {e}"))
    }

    /// Say once per manifest why it was refused; the engine then fails on
    /// the missing manifest without knowing why.
    fn report(&self, why: String) {
        let mut seen = self.reported.lock().unwrap_or_else(|e| e.into_inner());
        if seen.insert(why.clone()) {
            crate::common::progress::clear();
            eprintln!("error: {why}; refusing it");
        }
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
        repo_layout::pkgs_target_key(
            &selected.id.name,
            &selected.id.subpkg,
            &selected.version,
            selected.release.into(),
            &head.package.arch,
        )
        .ok()
    }
}

impl pkg_install::ManifestSource for FullManifests<'_> {
    fn full(&self, selected: &Selected) -> Option<Cow<'_, Manifest>> {
        let key = self.key(selected)?;
        // Every repo's current set before any archive: a key a later repo
        // carries currently is not worth an earlier repo's several-MiB
        // archive.json, which one pass fetched for every package the first
        // repo in the chain does not hold.
        let passes = [Lookup::Current, Lookup::Archive];
        let order = passes.iter().flat_map(|&p| self.srcs.iter().enumerate().map(move |s| (p, s)));
        for (lookup, (i, (name, src))) in order {
            match read_one(src, &key, selected, lookup) {
                // The caller re-checks the digest; a repo answering for this
                // key with another artifact is not this one, so keep looking
                // rather than handing back the first hit.
                Ok(Some(m)) if m.payload.sha256 == selected.digest => {
                    if let Some(why) = self.refusal(i, &m) {
                        self.report(why);
                        return None;
                    }
                    if let RepoSrc::Remote { url, .. } = src {
                        super::store::note_origin(&selected.digest, url);
                    }
                    return Some(Cow::Owned(m));
                }
                Ok(_) => {}
                Err(e) => verbose::log(2, format!("{name}: {key}: {e}")),
            }
        }
        None
    }
}

/// Which of a remote repo's enumerations a lookup may answer from.
#[derive(Clone, Copy, PartialEq)]
enum Lookup {
    Current,
    Archive,
}

/// One manifest from one repo, fully parsed. `Ok(None)` means this repo does
/// not carry the key, which is ordinary in a chain.
fn read_one(
    src: &RepoSrc,
    key: &str,
    selected: &Selected,
    lookup: Lookup,
) -> Result<Option<Manifest>, Error> {
    let bytes = match src {
        RepoSrc::Local(_) if lookup == Lookup::Archive => return Ok(None),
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
        RepoSrc::Remote { url, root } => match remote_bytes(url, root, key, lookup)? {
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

/// Verified bytes for one remote target, cache-first, through the same store
/// the index build uses. Planning off the published `metadata/resolve-index`
/// fetches no manifests at all, so the first apply reads each one it lays
/// down over the network; storing them is what keeps the second from
/// repeating it.
fn remote_bytes(url: &str, root: &Path, key: &str, lookup: Lookup) -> Result<Option<Vec<u8>>, Error> {
    let client = tuf_client(url, root)?;
    let view = client
        .refresh()
        .map_err(|e| Error::Resolve(format!("tuf refresh: {e}")))?;
    // The current set is current.json's once the repo has rolled under the
    // split, and targets.json then names no pkg-meta at all -- so asking the
    // view alone sends every CURRENT manifest down the archive path, which is
    // uncached and re-fetches on every call.
    let current = super::tuf_current(url, root)?;
    let target = current
        .as_ref()
        .and_then(|c| c.target(key))
        .or_else(|| view.target(key));
    let Some(target) = target else {
        // Not in the current set. An explicit-version or rollback install
        // resolves against archive.json, so a superseded manifest is there
        // and nowhere else.
        if lookup == Lookup::Current {
            return Ok(None);
        }
        return archived_bytes(&client, url, root, key);
    };
    if lookup == Lookup::Archive {
        return Ok(None);
    }
    // The same cache-first read the index build uses, which is also what
    // stores the bytes: an install of the same closure twice fetched every
    // manifest twice while this had its own copy of the read and none of the
    // write.
    super::target_bytes_cached(&client, key, target).map(Some)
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
