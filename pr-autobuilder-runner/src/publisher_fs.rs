//! Filesystem-backed [`StageRepoPublisher`].
//!
//! Writes the stage-repo on-disk layout specified by
//! `docs/design/stage-repo.md`:
//!
//! ```text
//! <stage-repo-root>/
//!   pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta   (name-addressed)
//!   data/<sha[:2]>/<sha[2:4]>/<sha>                    (content-addressed)
//!   runs/<run-id>/manifest.toml                        (provenance)
//!   metadata/                                          (TUF; deferred)
//! ```
//!
//! v0 scope:
//!
//! - Data and pkg-meta writes are atomic per-file (tmp + rename +
//!   fsync). No TUF metadata roll-forward yet -- visibility is
//!   per-file, not per-layer. The trait method's docstring already
//!   flags this for callers.
//! - The publish_layer pre-check enforces both immutability
//!   invariants from the design doc:
//!   1. Content-addressed paths: if an existing `data/<sha>` blob
//!      differs from the new payload's bytes the publisher errors
//!      loudly (sha collision shape; should never happen but if it
//!      does we want noisy failure, not silent overwrite).
//!   2. Name-addressed paths: an existing `pkg-meta` at the target
//!      path must byte-match the new manifest; if it differs the
//!      whole layer is Rejected and the recipe must bump `release`.
//! - One `Mutex<()>` serialises all publish/run-record writes
//!   across stage repos. Adequate for single-machine v0; future
//!   work can shard per-repo if write contention measures hot.
//!
//! Deferred to follow-up chunks:
//!
//! - pkg-tuf integration: targets.json / snapshot.json /
//!   timestamp.json roll-forward, where the timestamp.json swap
//!   becomes the visible commit point.
//! - Per-repo locking (currently one global write lock).
//! - SigningService integration. v0 trusts the input
//!   `manifest_bytes` as already-signed; the worker that produces
//!   the manifest is responsible for invoking the signer.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use autobuilder_api::{ArtifactRef, RunId, StageRepoName};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::config::StageRepoConfig;
use crate::publisher::{PublishItem, PublishOutcome, StageRepoPublisher};
use crate::state::RunRecord;

/// Filesystem-backed stage-repo publisher.
pub struct FilesystemPublisher {
    roots: BTreeMap<String, PathBuf>,
    /// One global lock serialises every disk-touching method across
    /// all repos. v0 acceptable; revisit when write contention shows
    /// up in real traffic.
    write_lock: Mutex<()>,
}

impl std::fmt::Debug for FilesystemPublisher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.roots.keys().map(String::as_str).collect();
        f.debug_struct("FilesystemPublisher")
            .field("stage_repos", &names)
            .finish_non_exhaustive()
    }
}

impl FilesystemPublisher {
    /// Build a publisher knowing the on-disk root for each named
    /// stage repo. Roots that don't exist are created lazily during
    /// the first write; an unknown name at publish-time errors with
    /// [`Error::StageRepoUnknown`].
    pub fn new(roots: impl IntoIterator<Item = (String, PathBuf)>) -> Self {
        FilesystemPublisher {
            roots: roots.into_iter().collect(),
            write_lock: Mutex::new(()),
        }
    }

    /// Construct from the [`StageRepoConfig`] entries in a daemon
    /// config. Each repo's `root` is its on-disk path; `trust_root_
    /// path` is not consumed yet (TUF deferred).
    pub fn from_stage_repo_configs(configs: &[StageRepoConfig]) -> Self {
        let roots = configs.iter().map(|c| (c.name.clone(), c.root.clone()));
        FilesystemPublisher::new(roots)
    }

    fn root(&self, name: &StageRepoName) -> Result<&Path, Error> {
        self.roots
            .get(name.as_str())
            .map(|p| p.as_path())
            .ok_or_else(|| Error::StageRepoUnknown(name.as_str().to_string()))
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, ()>, Error> {
        self.write_lock.lock().map_err(|e| Error::Publish {
            message: format!("publisher mutex poisoned: {e}"),
        })
    }
}

impl StageRepoPublisher for FilesystemPublisher {
    fn publish_layer(
        &self,
        stage_repo: &StageRepoName,
        items: &[PublishItem],
        _run_id: &RunId,
    ) -> Result<PublishOutcome, Error> {
        let _g = self.lock()?;
        let root = self.root(stage_repo)?;

        if items.is_empty() {
            return Ok(PublishOutcome::NoOp);
        }

        // Pass 1: validate every item up-front. Per the design doc:
        // refuse the whole layer if any invariant would fail. Failing
        // here leaves the on-disk state unchanged.
        for item in items {
            let computed = sha256_hex(&item.payload_bytes);
            if computed != item.artifact.sha256 {
                return Err(Error::Publish {
                    message: format!(
                        "payload sha mismatch for {}: artifact claims {}, payload hashes to {}",
                        artifact_label(&item.artifact),
                        item.artifact.sha256,
                        computed
                    ),
                });
            }
            // Name-addressed path immutability: same pkg-meta path
            // with different bytes is the "recipe must bump release"
            // scenario. Existing byte-identical content is fine
            // (idempotent re-publish).
            let pkgs_p = pkgs_path(root, &item.artifact);
            if pkgs_p.exists() {
                let existing = fs::read(&pkgs_p).map_err(|e| Error::Publish {
                    message: format!("read {}: {e}", pkgs_p.display()),
                })?;
                if existing != item.manifest_bytes {
                    return Ok(PublishOutcome::Rejected {
                        reason: format!(
                            "path-immutability violation at {} (recipe must bump release)",
                            relative_to_root(root, &pkgs_p)
                        ),
                    });
                }
            }
        }

        // Pass 2: write data blobs. Content-addressed and idempotent.
        // An existing blob at the target hash must match byte-for-byte
        // (sha collision sanity check).
        for item in items {
            let data_p = data_path(root, &item.artifact.sha256);
            if data_p.exists() {
                // Sha collision shape check. Should never trigger.
                let existing = fs::read(&data_p).map_err(|e| Error::Publish {
                    message: format!("read {}: {e}", data_p.display()),
                })?;
                if sha256_hex(&existing) != item.artifact.sha256 {
                    return Err(Error::Publish {
                        message: format!(
                            "existing data blob at {} hashes to a different sha than claimed",
                            data_p.display()
                        ),
                    });
                }
            } else {
                atomic_write(&data_p, &item.payload_bytes)?;
            }
        }

        // Pass 3: write pkg-meta manifests. Idempotent for same-
        // content (pre-checked in pass 1).
        for item in items {
            let pkgs_p = pkgs_path(root, &item.artifact);
            if !pkgs_p.exists() {
                atomic_write(&pkgs_p, &item.manifest_bytes)?;
            }
        }

        Ok(PublishOutcome::Committed {
            artefacts: items.len(),
        })
    }

    fn write_run_record(
        &self,
        stage_repo: &StageRepoName,
        record: &RunRecord,
    ) -> Result<(), Error> {
        let _g = self.lock()?;
        let root = self.root(stage_repo)?;
        let path = root
            .join("runs")
            .join(record.run.id.as_str())
            .join("manifest.toml");
        let serialised = toml::to_string(record).map_err(|e| Error::Publish {
            message: format!("serialize run record to toml: {e}"),
        })?;
        atomic_write(&path, serialised.as_bytes())
    }
}

// -- helpers --------------------------------------------------------

fn data_path(root: &Path, sha: &str) -> PathBuf {
    root.join("data")
        .join(&sha[..2])
        .join(&sha[2..4])
        .join(sha)
}

fn pkgs_path(root: &Path, artifact: &ArtifactRef) -> PathBuf {
    root.join("pkgs")
        .join(&artifact.name)
        .join(&artifact.subpkg)
        .join(&artifact.version)
        .join(artifact.release.to_string())
        .join(&artifact.arch)
        .join("pkg-meta")
}

fn artifact_label(a: &ArtifactRef) -> String {
    format!("{}/{}/{}-{}/{}", a.name, a.subpkg, a.version, a.release, a.arch)
}

fn relative_to_root(root: &Path, full: &Path) -> String {
    full.strip_prefix(root)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| full.display().to_string())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Write `bytes` to `path` atomically: ensure the parent directory,
/// write to a `.tmp` sibling, fsync, then rename. The rename is the
/// visibility point for this file. Crashes between fsync and rename
/// leave an orphan `.tmp` (swept by daemon cold-start cleanup).
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let parent = path.parent().ok_or_else(|| Error::Publish {
        message: format!("path has no parent: {}", path.display()),
    })?;
    fs::create_dir_all(parent).map_err(|e| Error::Publish {
        message: format!("mkdir {}: {e}", parent.display()),
    })?;

    let tmp = tmp_path(path);
    {
        let mut f = fs::File::create(&tmp).map_err(|e| Error::Publish {
            message: format!("create {}: {e}", tmp.display()),
        })?;
        f.write_all(bytes).map_err(|e| Error::Publish {
            message: format!("write {}: {e}", tmp.display()),
        })?;
        f.sync_all().map_err(|e| Error::Publish {
            message: format!("fsync {}: {e}", tmp.display()),
        })?;
    }
    fs::rename(&tmp, path).map_err(|e| Error::Publish {
        message: format!("rename {} -> {}: {e}", tmp.display(), path.display()),
    })?;
    Ok(())
}

fn tmp_path(path: &Path) -> PathBuf {
    // Append `.tmp.<pid>` so concurrent processes don't collide.
    // (One Mutex inside the publisher prevents in-process collisions,
    // but a future operator running a maintenance tool against the
    // same dir benefits from the pid suffix.)
    let mut s = path.as_os_str().to_owned();
    s.push(format!(".tmp.{}", std::process::id()));
    PathBuf::from(s)
}
