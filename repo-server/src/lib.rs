//! `repo-server` -- static-files writer for the canonical repo
//! layout from `docs/design/repo.md`.
//!
//! Single crate backing both:
//!
//! - **Stage repos** (orchestrator-driven publishes; stage hot key
//!   signs the TUF roles).
//! - **Release repos** (promoted from stage, release-trust-root-
//!   signed; CDN-fronted).
//!
//! The two differ in **trust root**, **retention**, and **who calls
//! in** -- not in on-disk shape. This crate stays trust-root-
//! agnostic at the path layer; the caller configures the right
//! signer per `Repo` instance.
//!
//! ### Current scope
//!
//! This first slice lands the read-only release-side operations
//! that the migration path in `docs/components/repo-server.md`
//! calls out as "step 4 -- release-side prep":
//!
//! - [`Repo::open`] -- attach to an existing root or create an
//!   empty one.
//! - [`Repo::validate`] -- walk pkgs/ + data/, return a
//!   [`ValidateReport`] tallying manifests + dangling references
//!   + orphan blobs.
//! - [`Repo::gc`] -- sweep orphan `data/` blobs older than a
//!   configurable retention window. Builds refcount lazily from
//!   the manifest tree; never persists.
//!
//! Steps 2 and 3 of the migration (taking `publish_layer` and
//! `retract_package` out of dispatcher's `FilesystemPublisher`)
//! land in the next slice; `Repo::publish_layer` is intentionally
//! absent here so the dispatcher cutover stays bounded.

#![forbid(unsafe_code)]

pub mod error;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub use error::Error;
use pkg_format::Manifest;
use sha2::{Digest, Sha256};

/// Handle to an on-disk canonical-layout repo.
///
/// Holds the absolute root path. Open is cheap; no FS state is
/// cached, so a `Repo` can be passed around freely.
#[derive(Debug, Clone)]
pub struct Repo {
    root: PathBuf,
}

/// Result of [`Repo::validate`].
#[derive(Debug, Clone, Default)]
pub struct ValidateReport {
    /// Number of `pkg-meta` files parsed successfully.
    pub manifests: usize,
    /// Number of distinct payload sha256 values referenced by the
    /// manifest tree.
    pub referenced_blobs: usize,
    /// Number of `data/<sha[:2]>/<sha[2:4]>/<sha>` blobs found on
    /// disk.
    pub blobs_on_disk: usize,
    /// `data/` blobs not referenced by any pkg-meta. Each entry
    /// is the (sha, file-mtime) pair so callers can render a
    /// retention-window-aware view.
    pub orphan_blobs: Vec<OrphanBlob>,
    /// Payload references with no backing `data/` blob. Each
    /// entry pairs the missing sha with one pkg-meta path that
    /// referenced it (more may exist; one is enough to surface
    /// the issue).
    pub missing_blobs: Vec<MissingBlob>,
}

/// A `data/` blob with no pkg-meta referencing it.
#[derive(Debug, Clone)]
pub struct OrphanBlob {
    pub sha256: String,
    pub path: PathBuf,
    pub mtime: SystemTime,
    pub size: u64,
}

/// A pkg-meta references a sha that has no backing blob.
#[derive(Debug, Clone)]
pub struct MissingBlob {
    pub sha256: String,
    pub referenced_by: PathBuf,
}

/// Result of [`Repo::gc`].
#[derive(Debug, Clone, Default)]
pub struct GcStats {
    /// Number of `data/` blobs deleted.
    pub deleted: usize,
    /// Number of orphan blobs kept because their mtime was newer
    /// than the retention window.
    pub kept_recent: usize,
    /// Total bytes freed.
    pub bytes_freed: u64,
}

impl Repo {
    /// The repo root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Open a repo at `root`. The directory must already exist;
    /// missing subtrees (`pkgs/`, `data/`, `metadata/`) are
    /// tolerated -- `validate` and `gc` treat them as "no
    /// manifests yet" / "no blobs yet".
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, Error> {
        let root = root.into();
        if !root.exists() {
            return Err(Error::RootMissing { path: root });
        }
        Ok(Self { root })
    }

    /// Walk the layout and report on its health.
    ///
    /// Performs no writes. Failures parsing a pkg-meta surface as
    /// hard errors (the caller is expected to fix or remove
    /// before treating this tree as shippable). Dangling
    /// references and orphan blobs are folded into the report so
    /// callers can decide whether to treat them as fatal.
    pub fn validate(&self) -> Result<ValidateReport, Error> {
        let manifests = walk_pkg_metas(&self.root)?;
        let blobs_on_disk = walk_data_blobs(&self.root)?;

        let mut referenced: BTreeMap<String, PathBuf> = BTreeMap::new();
        for (path, m) in &manifests {
            referenced
                .entry(m.payload.sha256.clone())
                .or_insert_with(|| path.clone());
        }

        let on_disk_set: BTreeSet<&String> =
            blobs_on_disk.iter().map(|b| &b.sha256).collect();

        let mut missing_blobs = Vec::new();
        for (sha, ref_path) in &referenced {
            if !on_disk_set.contains(sha) {
                missing_blobs.push(MissingBlob {
                    sha256: sha.clone(),
                    referenced_by: ref_path.clone(),
                });
            }
        }

        let mut orphan_blobs = Vec::new();
        for blob in &blobs_on_disk {
            if !referenced.contains_key(&blob.sha256) {
                orphan_blobs.push(OrphanBlob {
                    sha256: blob.sha256.clone(),
                    path: blob.path.clone(),
                    mtime: blob.mtime,
                    size: blob.size,
                });
            }
        }

        Ok(ValidateReport {
            manifests: manifests.len(),
            referenced_blobs: referenced.len(),
            blobs_on_disk: blobs_on_disk.len(),
            orphan_blobs,
            missing_blobs,
        })
    }

    /// Sweep `data/` blobs not referenced by any pkg-meta in
    /// `pkgs/**`. `min_age` is a retention window: an orphan blob
    /// whose mtime is younger than `now - min_age` is left alone
    /// so an in-flight client can finish a download started just
    /// before retraction.
    ///
    /// Idempotent. Never touches a referenced blob. Walks `pkgs/`
    /// fresh on every call -- refcount drift is impossible because
    /// there is no persistent refcount file.
    pub fn gc(&self, min_age: Duration) -> Result<GcStats, Error> {
        let report = self.validate()?;
        let now = SystemTime::now();
        let mut stats = GcStats::default();
        for orphan in report.orphan_blobs {
            let age = now
                .duration_since(orphan.mtime)
                .unwrap_or(Duration::from_secs(0));
            if age < min_age {
                stats.kept_recent += 1;
                continue;
            }
            std::fs::remove_file(&orphan.path).map_err(|source| Error::Io {
                path: orphan.path.clone(),
                source,
            })?;
            stats.deleted += 1;
            stats.bytes_freed = stats.bytes_freed.saturating_add(orphan.size);
        }
        Ok(stats)
    }
}

/// Walk `<root>/pkgs/**/pkg-meta`, parse each, return (path,
/// manifest) pairs. Missing `pkgs/` -> empty vec.
fn walk_pkg_metas(root: &Path) -> Result<Vec<(PathBuf, Manifest)>, Error> {
    let pkgs_root = root.join("pkgs");
    if !pkgs_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut stack = vec![pkgs_root];
    while let Some(dir) = stack.pop() {
        for entry in read_dir(&dir)? {
            let entry = entry.map_err(|source| Error::Io {
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|source| Error::Io {
                path: path.clone(),
                source,
            })?;
            if file_type.is_dir() {
                stack.push(path);
                continue;
            }
            if file_type.is_file()
                && path.file_name().and_then(|s| s.to_str()) == Some("pkg-meta")
            {
                let bytes = std::fs::read(&path).map_err(|source| Error::Io {
                    path: path.clone(),
                    source,
                })?;
                let m = pkg_format::parse(&bytes).map_err(|e| Error::Manifest {
                    path: path.clone(),
                    source: Box::new(e),
                })?;
                out.push((path, m));
            }
        }
    }
    Ok(out)
}

/// On-disk record of a single `data/<sha[:2]>/<sha[2:4]>/<sha>` blob.
#[derive(Debug, Clone)]
struct DataBlob {
    sha256: String,
    path: PathBuf,
    mtime: SystemTime,
    size: u64,
}

/// Walk `<root>/data/<aa>/<bb>/<sha>`, returning every blob found.
/// Missing `data/` -> empty vec. Entries that don't fit the
/// `data/<2hex>/<2hex>/<64hex>` shape are skipped (the canonical
/// layout writers never emit them, but we don't crash if a
/// maintenance tool leaves a stray file behind).
fn walk_data_blobs(root: &Path) -> Result<Vec<DataBlob>, Error> {
    let data_root = root.join("data");
    if !data_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for aa_entry in read_dir(&data_root)? {
        let aa_entry = aa_entry.map_err(|source| Error::Io {
            path: data_root.clone(),
            source,
        })?;
        let aa_dir = aa_entry.path();
        if !aa_dir.is_dir() {
            continue;
        }
        let aa = aa_dir.file_name().and_then(|s| s.to_str());
        if aa.map(|s| !is_lowercase_hex(s, 2)).unwrap_or(true) {
            continue;
        }
        for bb_entry in read_dir(&aa_dir)? {
            let bb_entry = bb_entry.map_err(|source| Error::Io {
                path: aa_dir.clone(),
                source,
            })?;
            let bb_dir = bb_entry.path();
            if !bb_dir.is_dir() {
                continue;
            }
            let bb = bb_dir.file_name().and_then(|s| s.to_str());
            if bb.map(|s| !is_lowercase_hex(s, 2)).unwrap_or(true) {
                continue;
            }
            for blob_entry in read_dir(&bb_dir)? {
                let blob_entry = blob_entry.map_err(|source| Error::Io {
                    path: bb_dir.clone(),
                    source,
                })?;
                let blob_path = blob_entry.path();
                if !blob_path.is_file() {
                    continue;
                }
                let blob_name = blob_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                if !is_lowercase_hex(blob_name, 64) {
                    continue;
                }
                let aa_s = aa.unwrap_or("");
                let bb_s = bb.unwrap_or("");
                if !blob_name.starts_with(&format!("{aa_s}{bb_s}")) {
                    // Shard-prefix mismatch: blob name doesn't
                    // match its directory. Skip rather than
                    // crash; a `validate` follow-up could surface
                    // these as a separate report category.
                    continue;
                }
                let meta = std::fs::metadata(&blob_path).map_err(|source| Error::Io {
                    path: blob_path.clone(),
                    source,
                })?;
                let mtime = meta.modified().unwrap_or_else(|_| SystemTime::now());
                out.push(DataBlob {
                    sha256: blob_name.to_string(),
                    path: blob_path,
                    mtime,
                    size: meta.len(),
                });
            }
        }
    }
    Ok(out)
}

fn read_dir(p: &Path) -> Result<std::fs::ReadDir, Error> {
    std::fs::read_dir(p).map_err(|source| Error::Io {
        path: p.to_path_buf(),
        source,
    })
}

fn is_lowercase_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

#[allow(dead_code)]
fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}
