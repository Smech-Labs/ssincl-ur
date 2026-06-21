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
//! - [`Repo::open`] -- attach to an existing root.
//! - [`Repo::validate`] -- read-only walk; returns a
//!   [`ValidateReport`] tallying manifests, dangling references,
//!   orphan blobs.
//! - [`Repo::gc`] -- sweep orphan `data/` blobs older than a
//!   retention window. Builds refcount lazily from the manifest
//!   tree; never persists.
//! - [`Repo::publish_layer`] -- atomic per-layer publish:
//!   validates every item (payload sha + path immutability)
//!   before any write; writes data blobs (idempotent on content-
//!   addressed dedup); writes pkg-meta files; optionally rolls
//!   the TUF metadata forward under a caller-supplied signer.
//!   `timestamp.json` rename is the visibility commit point.
//! - [`Repo::retract_package_nvra`] -- signed retraction:
//!   removes pkg-meta files matching the n-v-r-arch tuple, drops
//!   the entries from `targets.json`, re-rolls snapshot +
//!   timestamp. Content-addressed `data/` blobs are left in
//!   place for [`Repo::gc`] to sweep when their refcount drops.
//!
//! Still deferred to a later slice:
//!
//! - [`Repo::promote_from`] -- stage->release copy + re-sign.
//!   Needs a clear ArtifactRef-shaped boundary that does not
//!   exist yet.

#![forbid(unsafe_code)]

pub mod error;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub use error::Error;
use pkg_format::Manifest;
use pkg_tuf::{MetaFile, RoleName, Root, Signed, Snapshot, TargetFile, Targets, Timestamp};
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

/// A single artifact to publish: identity for the
/// name-addressed pkg-meta path, the canonical bytes for that
/// `pkg-meta`, and the payload bytes that hash to
/// `claimed_sha256` (the content-addressed `data/` blob).
///
/// Neutral types -- no autobuilder-api / dispatcher coupling --
/// so callers in both stage (orchestrator) and release
/// (signing-farm-controller) contexts marshal their own
/// "artifact ref" shape onto this struct.
#[derive(Debug, Clone)]
pub struct PublishItem {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u64,
    pub arch: String,
    pub claimed_sha256: String,
    pub manifest_bytes: Vec<u8>,
    /// Path to the on-disk `pkg-data` payload. Streamed into the
    /// content-addressed blob (hashed while copying) rather than held
    /// in memory -- a full-tree debug payload can be tens of GB.
    pub payload_path: PathBuf,
}

/// Result of [`Repo::publish_layer`].
#[derive(Debug, Clone)]
pub enum PublishOutcome {
    /// Every item was either freshly written or already on disk
    /// with byte-identical content. `artefacts` is the number of
    /// items the caller supplied.
    Committed { artefacts: usize },
    /// The caller supplied zero items.
    NoOp,
    /// An item failed the name-addressed path-immutability check
    /// (same `pkg-meta` path, different bytes). Per the design
    /// doc, the recipe must bump `release` rather than overwrite.
    /// On rejection nothing is written; the on-disk state is
    /// exactly as it was before the call.
    Rejected { reason: String },
}

/// Result of [`Repo::retract_package_nvra`].
#[derive(Debug, Clone)]
pub struct RetractOutcome {
    /// `targets.json` keys removed (each is a
    /// `pkgs/<n>/<s>/<v>/<r>/<a>/pkg-meta` path-key).
    pub removed_target_keys: Vec<String>,
    /// Files removed from `pkgs/` on disk.
    pub removed_files: Vec<PathBuf>,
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

    /// Publish a layer atomically.
    ///
    /// Per the design doc, the call enforces three invariants
    /// before any write:
    ///
    /// 1. Each item's payload file (`payload_path`) must hash to its
    ///    `claimed_sha256`. A mismatch surfaces as
    ///    [`Error::PayloadShaMismatch`].
    /// 2. Name-addressed path immutability: if a `pkg-meta`
    ///    already exists at the item's path, its bytes must
    ///    byte-match `manifest_bytes`. Divergent same-path
    ///    content is the "recipe must bump release" case and
    ///    surfaces as [`PublishOutcome::Rejected`].
    /// 3. Existing `data/<sha>` blobs must hash to the claimed
    ///    sha (sanity check; collisions should never happen).
    ///
    /// Failing any of pass-1 leaves the on-disk state unchanged.
    /// After pass-1, data blobs are written (idempotent on
    /// content-addressed dedup), pkg-meta files are written
    /// (idempotent on byte-identity), and -- if a `signer` is
    /// supplied -- the TUF metadata roll-forward happens last.
    /// The `timestamp.json` rename is the visibility commit
    /// point.
    pub fn publish_layer(
        &self,
        items: &[PublishItem],
        signer: Option<&pkg_tuf::Signer>,
    ) -> Result<PublishOutcome, Error> {
        if items.is_empty() {
            return Ok(PublishOutcome::NoOp);
        }
        let root = self.root.as_path();

        // Serialize the entire publish under the repo's advisory lock.
        // Without it, two concurrent publishers can both pass the pass-1
        // path-immutability check (file absent for both) and then race
        // pass 3, and a concurrent gc can delete a pass-2 data blob
        // before pass 3/4 reference it. The pass-4 TUF roll runs under
        // this same lock (roll_tuf_metadata assumes the caller holds it).
        let _lock = lock_repo(root)?;

        // Pass 1: validate every item up-front.
        for item in items {
            check_item_components(item)?;
            let computed = sha256_file(&item.payload_path).map_err(|source| Error::Io {
                path: item.payload_path.clone(),
                source,
            })?;
            if computed != item.claimed_sha256 {
                return Err(Error::PayloadShaMismatch {
                    label: artifact_label(item),
                    claimed: item.claimed_sha256.clone(),
                    actual: computed,
                });
            }
            let pkgs_p = pkgs_path_for(root, item);
            if pkgs_p.exists() {
                let existing = std::fs::read(&pkgs_p).map_err(|source| Error::Io {
                    path: pkgs_p.clone(),
                    source,
                })?;
                if existing != item.manifest_bytes {
                    return Ok(PublishOutcome::Rejected {
                        reason: format!(
                            "path-immutability violation at {} (recipe must bump release)",
                            repo_layout::relative_to_root(root, &pkgs_p)
                        ),
                    });
                }
            }
        }

        // Pass 2: write data blobs (content-addressed, idempotent).
        for item in items {
            let data_p = repo_layout::data_path(root, &item.claimed_sha256).map_err(|_| {
                Error::UnsafePathComponent {
                    field: "sha256".to_string(),
                    value: item.claimed_sha256.clone(),
                }
            })?;
            if data_p.exists() {
                let actual = sha256_file(&data_p).map_err(|source| Error::Io {
                    path: data_p.clone(),
                    source,
                })?;
                if actual != item.claimed_sha256 {
                    return Err(Error::DataBlobShaMismatch {
                        path: data_p,
                        expected: item.claimed_sha256.clone(),
                        actual,
                    });
                }
            } else {
                let payload_path = item.payload_path.clone();
                repo_layout::atomic_write_streamed(&data_p, |f| {
                    let mut src = std::fs::File::open(&payload_path)?;
                    std::io::copy(&mut src, f)?;
                    Ok(())
                })
                .map_err(|source| Error::Io {
                    path: data_p.clone(),
                    source,
                })?;
            }
        }

        // Pass 3: write pkg-meta files (name-addressed; only
        // when absent -- byte-identity precheck happened in
        // pass 1).
        for item in items {
            let pkgs_p = pkgs_path_for(root, item);
            if !pkgs_p.exists() {
                repo_layout::atomic_write(&pkgs_p, &item.manifest_bytes).map_err(|source| {
                    Error::Io {
                        path: pkgs_p.clone(),
                        source,
                    }
                })?;
            }
        }

        // Pass 4 (optional): TUF roll-forward.
        if let Some(signer) = signer {
            roll_tuf_metadata(root, signer, items)?;
        }

        Ok(PublishOutcome::Committed {
            artefacts: items.len(),
        })
    }

    /// Retract every pkg-meta target whose key matches
    /// `pkgs/<name>/.../<version>/<release>/<arch>/pkg-meta`,
    /// drop those entries from `targets.json`, re-roll
    /// `snapshot.json` + `timestamp.json` under `signer`. The
    /// `timestamp.json` rename is the visible commit point.
    ///
    /// Content-addressed `data/` blobs are NOT removed: blobs
    /// are shared across manifests and a [`Repo::gc`] pass can
    /// sweep orphans once their refcount drops.
    ///
    /// Fails fast if `targets.json` is missing (the repo has no
    /// signed metadata to retract from) and if no target key
    /// matches the n-v-r-arch tuple (caller passed something
    /// that was never published or has already been retracted).
    pub fn retract_package_nvra(
        &self,
        signer: &pkg_tuf::Signer,
        name: &str,
        version: &str,
        release: u64,
        arch: &str,
    ) -> Result<RetractOutcome, Error> {
        check_path_component("name", name)?;
        check_path_component("version", version)?;
        check_path_component("arch", arch)?;
        let root = self.root.as_path();
        let meta_dir = root.join("metadata");
        let targets_path = meta_dir.join("targets.json");
        if !targets_path.exists() {
            return Err(Error::TufMetadataMissing { path: targets_path });
        }
        let _lock = lock_repo(root)?;
        let mut targets =
            read_signed_or_init::<Targets>(&targets_path, |v| Targets::new(v, far_future_expires()))?;

        let prefix = format!("pkgs/{name}/");
        let suffix = format!("/{version}/{release}/{arch}/pkg-meta");
        let matching: Vec<String> = targets
            .targets
            .keys()
            .filter(|k| k.starts_with(&prefix) && k.ends_with(&suffix))
            .cloned()
            .collect();
        if matching.is_empty() {
            return Err(Error::RetractNoMatch {
                name: name.into(),
                version: version.into(),
                release,
                arch: arch.into(),
            });
        }

        let mut removed_files: Vec<PathBuf> = Vec::with_capacity(matching.len());
        for key in &matching {
            targets.targets.remove(key);
            let path = root.join(key);
            if path.exists() {
                std::fs::remove_file(&path).map_err(|source| Error::Io {
                    path: path.clone(),
                    source,
                })?;
                removed_files.push(path);
            }
        }

        targets.version = next_version(&targets_path)?;
        targets.expires = far_future_expires();
        let signed_targets = signer.sign_role(targets).map_err(Error::tuf)?;
        let targets_bytes = signed_targets.to_json_bytes().map_err(Error::tuf)?;
        repo_layout::atomic_write(&targets_path, &targets_bytes).map_err(|source| Error::Io {
            path: targets_path.clone(),
            source,
        })?;
        roll_snapshot_and_timestamp(
            &meta_dir,
            signer,
            signed_targets.signed.version,
            &targets_bytes,
        )?;

        Ok(RetractOutcome {
            removed_target_keys: matching,
            removed_files,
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
        // Share the publish advisory lock: an orphan blob seen by
        // validate() could belong to a publish in flight (pass 2 wrote
        // the blob, pass 3 has not yet written its referencing pkg-meta),
        // so scanning and deleting without the lock can corrupt it.
        let _lock = lock_repo(self.root.as_path())?;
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

    /// One-time backfill of the denormalized payload-size `custom`
    /// (see [`repo_layout::TARGET_CUSTOM_PAYLOAD_SIZE`]) onto every
    /// `targets.json` entry published before the denormalization landed.
    ///
    /// A target key *is* its pkg-meta's repo-relative path, so each
    /// missing entry's manifest is read from `root.join(key)` and run
    /// through the same `target_payload_custom` the publisher uses. When
    /// anything was filled the targets role is re-signed and the
    /// snapshot/timestamp chain re-rolled, all under the publish lock.
    ///
    /// Idempotent: entries already carrying `payload_size` are skipped,
    /// so a second run fills nothing and performs no roll. `dry_run`
    /// computes the counts without touching metadata. Refuses to write
    /// unless `signer` is the key enrolled for the targets role in
    /// `1.root.json` -- a wrong key would strand the metadata unverifiable.
    pub fn backfill_payload_custom(
        &self,
        signer: &pkg_tuf::Signer,
        dry_run: bool,
    ) -> Result<BackfillOutcome, Error> {
        let root = self.root.as_path();
        let _lock = lock_repo(root)?;
        let meta_dir = root.join("metadata");
        let targets_path = meta_dir.join("targets.json");

        let mut out = BackfillOutcome::default();
        if !targets_path.exists() {
            return Ok(out);
        }
        let mut targets = read_signed_or_init::<Targets>(&targets_path, |v| {
            Targets::new(v, far_future_expires())
        })?;

        for (key, tf) in targets.targets.iter_mut() {
            if custom_has_payload_size(tf.custom.as_ref()) {
                out.already += 1;
                continue;
            }
            let meta_path = root.join(key);
            let bytes = match std::fs::read(&meta_path) {
                Ok(b) => b,
                Err(_) => {
                    out.missing_meta += 1;
                    continue;
                }
            };
            match target_payload_custom(&bytes) {
                Some(custom) => {
                    tf.custom = Some(custom);
                    out.filled += 1;
                }
                None => out.unparseable += 1,
            }
        }

        if dry_run || out.filled == 0 {
            return Ok(out);
        }

        ensure_signer_enrolled(&meta_dir, signer)?;
        targets.version = next_version(&targets_path)?;
        let signed_targets = signer.sign_role(targets).map_err(Error::tuf)?;
        let targets_bytes = signed_targets.to_json_bytes().map_err(Error::tuf)?;
        repo_layout::atomic_write(&targets_path, &targets_bytes).map_err(|source| Error::Io {
            path: targets_path.clone(),
            source,
        })?;
        roll_snapshot_and_timestamp(
            &meta_dir,
            signer,
            signed_targets.signed.version,
            &targets_bytes,
        )?;
        out.rolled = true;
        Ok(out)
    }
}

/// Outcome of [`Repo::backfill_payload_custom`]. The counts always
/// reflect the full target sweep; `rolled` says whether the metadata
/// chain was actually re-signed (false for a dry run or a no-op pass).
#[derive(Debug, Default, Clone)]
pub struct BackfillOutcome {
    pub filled: u64,
    pub already: u64,
    pub missing_meta: u64,
    pub unparseable: u64,
    pub rolled: bool,
}

fn custom_has_payload_size(custom: Option<&serde_json::Value>) -> bool {
    custom
        .and_then(|c| c.as_object())
        .is_some_and(|o| o.contains_key(repo_layout::TARGET_CUSTOM_PAYLOAD_SIZE))
}

fn ensure_signer_enrolled(meta_dir: &Path, signer: &pkg_tuf::Signer) -> Result<(), Error> {
    let root_path = meta_dir.join("1.root.json");
    let bytes = std::fs::read(&root_path).map_err(|source| Error::Io {
        path: root_path.clone(),
        source,
    })?;
    let root: Signed<Root> = Signed::parse(&bytes).map_err(Error::tuf)?;
    let enrolled = root
        .signed
        .role(RoleName::Targets)
        .map_err(Error::tuf)?
        .keyids
        .iter()
        .any(|k| k == signer.keyid());
    if !enrolled {
        return Err(Error::SignerNotEnrolled {
            keyid: signer.keyid().to_string(),
        });
    }
    Ok(())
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

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Denormalize a pkg-meta's payload sizes into a TUF target `custom`
/// object (compressed `.pkg-data` blob + summed regular-file sizes),
/// keyed by the [`repo_layout`] contract constants. Lets a catalog view
/// render bytes without parsing every pkg-meta. Best-effort: an
/// unparseable manifest yields `None` and the view falls back to its own
/// parse, so this never turns a publishable layer into a failure.
fn target_payload_custom(manifest_bytes: &[u8]) -> Option<serde_json::Value> {
    let m: Manifest = pkg_format::parse(manifest_bytes).ok()?;
    let uncompressed: u64 = m
        .files
        .iter()
        .filter_map(|f| match f {
            pkg_format::FileEntry::Regular(r) => Some(r.size),
            _ => None,
        })
        .sum();
    let mut obj = serde_json::Map::new();
    obj.insert(
        repo_layout::TARGET_CUSTOM_PAYLOAD_SIZE.to_string(),
        serde_json::Value::from(m.payload.size),
    );
    obj.insert(
        repo_layout::TARGET_CUSTOM_UNCOMPRESSED_SIZE.to_string(),
        serde_json::Value::from(uncompressed),
    );
    Some(serde_json::Value::Object(obj))
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

fn artifact_label(item: &PublishItem) -> String {
    format!(
        "{}/{}/{}-{}/{}",
        item.name, item.subpkg, item.version, item.release, item.arch
    )
}

/// Reject an externally-influenced single path component before
/// it is joined into a filesystem path. Mirrors the manifest-field
/// policy in docs/design/repo.md: non-empty, no NUL/control bytes,
/// no `/`, and not a `.`/`..` traversal segment. `name`, `version`,
/// and `arch` originate from upstream-derived manifests and are
/// passed verbatim into `repo_layout::pkgs_path`, which encodes
/// only `subpkg`; without this guard a `name = ".."` escapes the
/// repo root.
fn check_path_component(field: &str, value: &str) -> Result<(), Error> {
    let unsafe_component = value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.bytes().any(|b| b == 0 || b.is_ascii_control());
    if unsafe_component {
        return Err(Error::UnsafePathComponent {
            field: field.to_string(),
            value: value.to_string(),
        });
    }
    Ok(())
}

/// `subpkg` is the one multi-segment component (e.g. `lang/en`).
/// `repo_layout::encode_subpkg_path` escapes unsafe bytes but does
/// NOT reject a `.`/`..` segment (`.` is a safe byte), so the
/// traversal check for subpkg must happen here, per-segment.
fn check_subpkg(value: &str) -> Result<(), Error> {
    for seg in value.split('/') {
        check_path_component("subpkg", seg)?;
    }
    Ok(())
}

fn check_item_components(item: &PublishItem) -> Result<(), Error> {
    check_path_component("name", &item.name)?;
    check_subpkg(&item.subpkg)?;
    check_path_component("version", &item.version)?;
    check_path_component("arch", &item.arch)?;
    Ok(())
}

fn pkgs_path_for(root: &Path, item: &PublishItem) -> PathBuf {
    repo_layout::pkgs_path(
        root,
        &item.name,
        &item.subpkg,
        &item.version,
        item.release,
        &item.arch,
    )
}

/// Exclusive cross-process advisory lock over a repo's TUF
/// metadata roll. `atomic_write` makes each file swap atomic,
/// but the targets/snapshot/timestamp roll is a read-modify-
/// write whose window must be serialised: two concurrent jobs
/// publishing to the same repo would each read targets v1, bump
/// to v2, and the later writer would clobber the earlier one's
/// new entry (lost update). The per-job in-memory mutex upstream
/// cannot help -- each job builds its own publisher. An flock on
/// a dedicated lock file at the repo root serialises the window
/// across jobs and across processes. Released on drop (fd close).
/// The lock lives at the root, not under `metadata/`, so a publish
/// with no signer (which writes no TUF metadata) does not create a
/// `metadata/` directory just to hold the lock.
struct MetadataLock {
    _file: std::fs::File,
}

impl MetadataLock {
    fn acquire(lock_path: &Path) -> Result<Self, Error> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lock_path)
            .map_err(|source| Error::Io {
                path: lock_path.to_path_buf(),
                source,
            })?;
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
            .map_err(|e| Error::Io {
                path: lock_path.to_path_buf(),
                source: std::io::Error::from(e),
            })?;
        Ok(MetadataLock { _file: file })
    }
}

/// Acquire the repo's single advisory lock (`<root>/.repo.lock`).
/// Publish, retract, and gc all take this one lock so their data/ and
/// pkgs/ mutations cannot interleave. The repo root already exists.
fn lock_repo(root: &Path) -> Result<MetadataLock, Error> {
    MetadataLock::acquire(&root.join(".repo.lock"))
}

/// Roll the repo's TUF metadata forward to include the items'
/// pkg-meta hashes. Idempotent on first publish (bootstraps a
/// self-signed `1.root.json`). The `timestamp.json` rename is
/// the visibility commit point.
///
/// The caller (`publish_layer`) must already hold the metadata lock;
/// this does not re-acquire it (flock is not reentrant across fds in
/// one process, so a second acquire would self-deadlock).
fn roll_tuf_metadata(
    root: &Path,
    signer: &pkg_tuf::Signer,
    items: &[PublishItem],
) -> Result<(), Error> {
    let meta_dir = root.join("metadata");
    std::fs::create_dir_all(&meta_dir).map_err(|source| Error::Io {
        path: meta_dir.clone(),
        source,
    })?;
    ensure_root_json(&meta_dir, signer)?;

    let targets_path = meta_dir.join("targets.json");
    let mut targets =
        read_signed_or_init::<Targets>(&targets_path, |v| Targets::new(v, far_future_expires()))?;
    targets.version = next_version(&targets_path)?;
    targets.expires = far_future_expires();
    for item in items {
        let path_key = repo_layout::pkgs_target_key(
            &item.name,
            &item.subpkg,
            &item.version,
            item.release,
            &item.arch,
        );
        let length = item.manifest_bytes.len() as u64;
        let mut hashes = BTreeMap::new();
        hashes.insert("sha256".to_string(), sha256_hex(&item.manifest_bytes));
        let custom = target_payload_custom(&item.manifest_bytes);
        targets
            .targets
            .insert(path_key, TargetFile { length, hashes, custom });
    }
    let signed_targets = signer.sign_role(targets).map_err(Error::tuf)?;
    let targets_bytes = signed_targets.to_json_bytes().map_err(Error::tuf)?;
    repo_layout::atomic_write(&targets_path, &targets_bytes).map_err(|source| Error::Io {
        path: targets_path.clone(),
        source,
    })?;

    roll_snapshot_and_timestamp(
        &meta_dir,
        signer,
        signed_targets.signed.version,
        &targets_bytes,
    )
}

/// Ensure `metadata/1.root.json` exists. If missing, write a
/// self-signed Root enrolling `signer` for all four roles
/// (single-key v0 bootstrap). Idempotent.
fn ensure_root_json(meta_dir: &Path, signer: &pkg_tuf::Signer) -> Result<(), Error> {
    let path = meta_dir.join("1.root.json");
    if path.exists() {
        return Ok(());
    }
    let mut root = Root::new(1, far_future_expires());
    for role in [
        RoleName::Root,
        RoleName::Targets,
        RoleName::Snapshot,
        RoleName::Timestamp,
    ] {
        pkg_tuf::enroll(&mut root, role, signer).map_err(Error::tuf)?;
    }
    let signed = signer.sign_role(root).map_err(Error::tuf)?;
    let bytes = signed.to_json_bytes().map_err(Error::tuf)?;
    repo_layout::atomic_write(&path, &bytes).map_err(|source| Error::Io {
        path: path.clone(),
        source,
    })
}

/// Re-sign + atomically write `snapshot.json` (pointing at the
/// freshly signed `targets.json`) and `timestamp.json`
/// (pointing at the new snapshot). The `timestamp.json` rename
/// is the visibility commit point.
fn roll_snapshot_and_timestamp(
    meta_dir: &Path,
    signer: &pkg_tuf::Signer,
    targets_version: u64,
    targets_bytes: &[u8],
) -> Result<(), Error> {
    let snapshot_path = meta_dir.join("snapshot.json");
    let mut snapshot = read_signed_or_init::<Snapshot>(&snapshot_path, |v| {
        Snapshot::new(v, far_future_expires())
    })?;
    snapshot.version = next_version(&snapshot_path)?;
    snapshot.expires = far_future_expires();
    let mut targets_hashes = BTreeMap::new();
    targets_hashes.insert("sha256".to_string(), sha256_hex(targets_bytes));
    snapshot.meta.insert(
        "targets.json".to_string(),
        MetaFile {
            version: targets_version,
            length: Some(targets_bytes.len() as u64),
            hashes: Some(targets_hashes),
        },
    );
    let signed_snapshot = signer.sign_role(snapshot).map_err(Error::tuf)?;
    let snapshot_bytes = signed_snapshot.to_json_bytes().map_err(Error::tuf)?;
    repo_layout::atomic_write(&snapshot_path, &snapshot_bytes).map_err(|source| Error::Io {
        path: snapshot_path.clone(),
        source,
    })?;

    let timestamp_path = meta_dir.join("timestamp.json");
    let mut timestamp = read_signed_or_init::<Timestamp>(&timestamp_path, |v| {
        Timestamp::new(v, far_future_expires())
    })?;
    timestamp.version = next_version(&timestamp_path)?;
    timestamp.expires = far_future_expires();
    let mut snapshot_hashes = BTreeMap::new();
    snapshot_hashes.insert("sha256".to_string(), sha256_hex(&snapshot_bytes));
    timestamp.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: signed_snapshot.signed.version,
            length: Some(snapshot_bytes.len() as u64),
            hashes: Some(snapshot_hashes),
        },
    );
    let signed_timestamp = signer.sign_role(timestamp).map_err(Error::tuf)?;
    let timestamp_bytes = signed_timestamp.to_json_bytes().map_err(Error::tuf)?;
    repo_layout::atomic_write(&timestamp_path, &timestamp_bytes).map_err(|source| Error::Io {
        path: timestamp_path.clone(),
        source,
    })?;
    Ok(())
}

fn read_signed_or_init<T>(path: &Path, init: impl Fn(u64) -> T) -> Result<T, Error>
where
    T: pkg_tuf::Role,
{
    if !path.exists() {
        return Ok(init(1));
    }
    let bytes = std::fs::read(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let signed: Signed<T> = Signed::parse(&bytes).map_err(Error::tuf)?;
    Ok(signed.signed)
}

fn next_version(path: &Path) -> Result<u64, Error> {
    if !path.exists() {
        return Ok(1);
    }
    let bytes = std::fs::read(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| Error::TufFormat {
        path: path.to_path_buf(),
        message: format!("parse json: {e}"),
    })?;
    let cur = v
        .get("signed")
        .and_then(|s| s.get("version"))
        .and_then(|n| n.as_u64())
        .ok_or_else(|| Error::TufFormat {
            path: path.to_path_buf(),
            message: "no signed.version".into(),
        })?;
    Ok(cur + 1)
}

/// Expires field for the v0 demo: 10 years in the future. Real
/// production rotates metadata far more aggressively (per
/// docs/design/stage-repo.md: 1-hour timestamp.json TTL).
fn far_future_expires() -> String {
    "2099-01-01T00:00:00Z".to_string()
}
