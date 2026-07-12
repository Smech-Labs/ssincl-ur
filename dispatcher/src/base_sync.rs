//! `dispatch base-sync`: mirror a remote (federated) stage repo into a
//! local build base.
//!
//! For each configured stage repo carrying a `url`, TUF-verify the
//! upstream release repo against the operator-pinned `1.root.json`
//! (`trust_root_path`) and copy its signed `pkgs/.../pkg-meta`
//! manifests plus the content-addressed `data/` blobs they reference
//! into the repo's local `root`. Every manifest is verified against the
//! signed `targets.json`, and every blob against its own sha256, so the
//! mirror holds upstream's bytes verbatim -- the byte-for-byte reuse the
//! federated build base depends on. The build path (floor + sysroot
//! assembly) then reads `root` as an ordinary local repo, unaware it
//! came from a peer.
//!
//! Only `pkgs/` and `data/` are mirrored -- the two trees the floor and
//! sysroot assembly read. The upstream `metadata/` (TUF) is consumed
//! live during the sync for verification and is not copied; the local
//! mirror is validated by `repo_server::Repo::validate`, which walks
//! `pkgs/`+`data/`, not `metadata/`.

use std::collections::BTreeSet;

use crate::Error;
use crate::config::{Config, StageRepoConfig};

/// Subpackage classes a build base never installs into a sysroot, so the
/// mirror skips them: debuginfo (`debug`/`debugsrc`), documentation
/// (`doc`/`man`/`info`), and runtime translations (`lang`). The floor
/// (`[floor].base` -> bin/data/lib/dev/staticdev) and per-recipe
/// `[build_deps]` (lib+dev) only ever pull the build-relevant classes, so
/// curating these out mirrors the floor-curation philosophy -- and avoids
/// pulling multi-GB debuginfo (e.g. `llvm/debug` is ~22 GB) onto a
/// downstream builder that will never use it. Match is on the subpkg's
/// first path segment: `debug`, `lang/en\x40boldquot`, etc.
const SKIP_SUBPKG_CLASSES: &[&str] =
    &["debug", "debugsrc", "doc", "man", "info", "lang", "sources"];

/// Blob-size ceiling for base-sync fetches. Generous headroom over the
/// largest build-relevant payload (`llvm/staticdev` ~2.9 GB) once the
/// debuginfo classes above are skipped; a legitimately larger build blob
/// still rides through, while the 4 GiB `HttpStore` default -- meant for
/// install-time payloads -- would reject it.
const BASE_SYNC_MAX_BLOB_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// The subpkg's first path segment for a `pkgs/<name>/<subpkg...>/<v>/<r>/
/// <a>/pkg-meta` target key: `key.split('/')` -> [pkgs, name, seg, ...].
fn subpkg_class(key: &str) -> Option<&str> {
    key.split('/').nth(2)
}

/// Per-repo outcome of a base-sync pass.
pub struct RepoSyncReport {
    pub name: String,
    pub url: String,
    /// pkg-meta manifests fetched + written this pass.
    pub manifests: usize,
    /// Payload blobs downloaded this pass (absent from the mirror).
    pub blobs_fetched: usize,
    /// Payload blobs already present in the mirror (skipped).
    pub blobs_present: usize,
    /// pkg-metas skipped as non-build-relevant subpackage classes
    /// (debug/debugsrc/doc/man/info/lang/sources).
    pub skipped: usize,
    pub bytes_fetched: u64,
    /// Post-sync `Repo::validate` counts -- both must be zero for a
    /// coherent mirror.
    pub validate_missing: usize,
    pub validate_orphan: usize,
}

/// Outcome of syncing every remote stage repo in the config.
pub struct SyncReport {
    pub repos: Vec<RepoSyncReport>,
}

/// Mirror every `[[stage_repos]]` entry that declares a `url`.
pub fn sync_all(cfg: &Config) -> Result<SyncReport, Error> {
    let remotes: Vec<&StageRepoConfig> =
        cfg.stage_repos.iter().filter(|s| s.url.is_some()).collect();
    if remotes.is_empty() {
        return Err(Error::BaseSync {
            message: "no stage repos have a `url` to sync -- add `url = \"http://...\"` to a \
                      [[stage_repos]] entry to mark it a remote base"
                .into(),
        });
    }
    let mut repos = Vec::with_capacity(remotes.len());
    for s in remotes {
        repos.push(sync_one(s)?);
    }
    Ok(SyncReport { repos })
}

fn sync_one(s: &StageRepoConfig) -> Result<RepoSyncReport, Error> {
    let url = s.url.as_deref().expect("filtered to url.is_some()");

    let root_bytes = std::fs::read(&s.trust_root_path).map_err(|e| Error::BaseSync {
        message: format!(
            "{}: read pinned trust root {}: {e}",
            s.name,
            s.trust_root_path.display()
        ),
    })?;
    let client =
        pkg_fetch_blob::TufClient::with_root_bytes(url, &root_bytes).map_err(|e| Error::BaseSync {
            message: format!("{}: build TUF client for {url}: {e}", s.name),
        })?;
    let view = client.refresh().map_err(|e| Error::BaseSync {
        message: format!("{}: verify metadata chain from {url}: {e}", s.name),
    })?;
    let store = pkg_fetch_blob::HttpStore::new(url)
        .map_err(|e| Error::BaseSync {
            message: format!("{}: build blob store for {url}: {e}", s.name),
        })?
        .with_max_bytes(BASE_SYNC_MAX_BLOB_BYTES);

    std::fs::create_dir_all(&s.root).map_err(|e| Error::BaseSync {
        message: format!("{}: create mirror dir {}: {e}", s.name, s.root.display()),
    })?;

    let mut manifests = 0usize;
    let mut blobs_fetched = 0usize;
    let mut blobs_present = 0usize;
    let mut bytes_fetched = 0u64;
    let mut skipped = 0usize;
    let mut seen_blobs: BTreeSet<String> = BTreeSet::new();

    let keys: Vec<String> = view.pkg_meta_keys().cloned().collect();
    for key in &keys {
        // A build base only needs build-relevant subpackages. Skip the
        // debuginfo/doc/translation classes entirely -- neither the
        // pkg-meta nor its (often multi-GB) payload is mirrored, so
        // Repo::validate sees no dangling reference.
        if subpkg_class(key).is_some_and(|c| SKIP_SUBPKG_CLASSES.contains(&c)) {
            skipped += 1;
            continue;
        }
        // Fetch + verify the pkg-meta against the signed targets.json.
        let bytes = client
            .fetch_target_bytes(&view, key)
            .map_err(|e| Error::BaseSync {
                message: format!("{}: fetch/verify {key}: {e}", s.name),
            })?;
        // The TUF key IS the repo-relative path; write it verbatim.
        let dest = s.root.join(key);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| Error::BaseSync {
                message: format!("{}: create {}: {e}", s.name, parent.display()),
            })?;
        }
        repo_layout::atomic_write(&dest, &bytes).map_err(|e| Error::BaseSync {
            message: format!("{}: write {}: {e}", s.name, dest.display()),
        })?;
        manifests += 1;

        // Fetch the payload blob this manifest references (content-
        // addressed; one blob may back several manifests, so dedup and
        // skip anything already on disk).
        let manifest = pkg_format::parse(&bytes).map_err(|e| Error::BaseSync {
            message: format!("{}: parse {key}: {e}", s.name),
        })?;
        let sha = manifest.payload.sha256;
        if !seen_blobs.insert(sha.clone()) {
            continue;
        }
        let blob_dest = repo_layout::data_path(&s.root, &sha).map_err(|e| Error::BaseSync {
            message: format!("{}: invalid payload sha256 {sha} in {key}: {e}", s.name),
        })?;
        if blob_dest.exists() {
            blobs_present += 1;
            continue;
        }
        if let Some(parent) = blob_dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| Error::BaseSync {
                message: format!("{}: create {}: {e}", s.name, parent.display()),
            })?;
        }
        // fetch_to streams through a sha256 verifier and only lands the
        // bytes at blob_dest once the body EOFs with the expected hash.
        let n = pkg_fetch_blob::fetch_to(&store, &sha, &blob_dest).map_err(|e| Error::BaseSync {
            message: format!("{}: fetch payload {sha}: {e}", s.name),
        })?;
        blobs_fetched += 1;
        bytes_fetched += n;
    }

    // Gate: the mirror must validate as a coherent local repo -- every
    // pkg-meta's payload present, no unreferenced blobs.
    let repo = repo_server::Repo::open(&s.root).map_err(|e| Error::BaseSync {
        message: format!("{}: open mirror {}: {e}", s.name, s.root.display()),
    })?;
    let report = repo.validate().map_err(|e| Error::BaseSync {
        message: format!("{}: validate mirror {}: {e}", s.name, s.root.display()),
    })?;

    Ok(RepoSyncReport {
        name: s.name.clone(),
        url: url.to_string(),
        manifests,
        blobs_fetched,
        blobs_present,
        skipped,
        bytes_fetched,
        validate_missing: report.missing_blobs.len(),
        validate_orphan: report.orphan_blobs.len(),
    })
}
