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
use std::sync::{Arc, Mutex};

use autobuilder_api::{ArtifactRef, RunId, StageRepoName};
use pkg_tuf::{MetaFile, RoleName, Root, Signed, Snapshot, TargetFile, Targets, Timestamp};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::config::StageRepoConfig;
use crate::publisher::{PublishItem, PublishOutcome, StageRepoPublisher};
use crate::state::RunRecord;

/// Filesystem-backed stage-repo publisher.
pub struct FilesystemPublisher {
    roots: BTreeMap<String, PathBuf>,
    /// Optional per-stage-repo TUF signer. When present, publish_layer
    /// rolls targets.json / snapshot.json / timestamp.json forward
    /// after writing pkg-meta files; the timestamp.json swap is the
    /// visible commit point. When absent, the on-disk layout is just
    /// data + pkg-meta + runs (no TUF metadata).
    tuf_signers: BTreeMap<String, Arc<pkg_tuf::Signer>>,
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
            tuf_signers: BTreeMap::new(),
            write_lock: Mutex::new(()),
        }
    }

    /// Attach a TUF signer for a stage repo. publish_layer rolls
    /// targets.json + snapshot.json + timestamp.json forward after
    /// writing the layer's pkg-meta files, and writes a self-signed
    /// metadata/1.root.json on first use (single-key v0; multi-role
    /// keys land with proper trust-root bootstrap).
    ///
    /// Multiple calls for the same stage repo replace the prior
    /// signer.
    pub fn with_tuf_signer(
        mut self,
        stage_repo_name: impl Into<String>,
        signer: pkg_tuf::Signer,
    ) -> Self {
        self.tuf_signers
            .insert(stage_repo_name.into(), Arc::new(signer));
        self
    }

    /// Attach signers for every stage repo whose config has a
    /// `signing_key_seed_hex`. Repos without a configured seed are
    /// left untouched (no TUF metadata is emitted for them).
    pub fn with_tuf_signers_from_configs(
        mut self,
        configs: &[StageRepoConfig],
    ) -> Result<Self, Error> {
        for cfg in configs {
            if let Some(seed_hex) = &cfg.signing_key_seed_hex {
                let signer = signer_from_seed_hex(seed_hex)?;
                self.tuf_signers
                    .insert(cfg.name.clone(), Arc::new(signer));
            }
        }
        Ok(self)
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

        // Pass 4 (optional): TUF metadata roll-forward. Visible
        // commit point is timestamp.json swap.
        if let Some(signer) = self.tuf_signers.get(stage_repo.as_str()) {
            roll_tuf_metadata(root, signer.as_ref(), items)?;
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

/// Roll the stage repo's TUF metadata forward to include any new
/// pkg-meta files. Reads existing targets/snapshot/timestamp (or
/// initialises empty ones), adds entries for each item in `items`,
/// signs with `signer`, atomically writes:
///
///   metadata/targets.json    (version bumped)
///   metadata/snapshot.json   (pins new targets version + hash)
///   metadata/timestamp.json  (pins new snapshot version + hash)
///
/// The timestamp.json rename is the visible commit point: until it
/// completes, consumers verifying through TUF still see the prior
/// snapshot.
fn roll_tuf_metadata(
    root: &Path,
    signer: &pkg_tuf::Signer,
    items: &[PublishItem],
) -> Result<(), Error> {
    let meta_dir = root.join("metadata");
    fs::create_dir_all(&meta_dir).map_err(|e| Error::Publish {
        message: format!("mkdir {}: {e}", meta_dir.display()),
    })?;

    // First publish bootstraps a self-signed root.json. Idempotent
    // on subsequent publishes.
    ensure_root_json(&meta_dir, signer)?;

    let targets_path = meta_dir.join("targets.json");

    // -- Targets ---------------------------------------------------
    let mut targets = read_signed_or_init::<Targets>(&targets_path, |v| {
        Targets::new(v, far_future_expires())
    })?;
    targets.version = next_version(&targets_path)?;
    targets.expires = far_future_expires();
    for item in items {
        let path_key = pkgs_target_key(&item.artifact);
        let length = item.manifest_bytes.len() as u64;
        let mut hashes = BTreeMap::new();
        hashes.insert("sha256".to_string(), sha256_hex(&item.manifest_bytes));
        targets
            .targets
            .insert(path_key, TargetFile { length, hashes });
    }
    let signed_targets = signer.sign_role(targets).map_err(tuf_err)?;
    let targets_bytes = signed_targets.to_json_bytes().map_err(tuf_err)?;
    atomic_write(&targets_path, &targets_bytes)?;

    // -- Snapshot + Timestamp (visible commit point) --------------
    roll_snapshot_and_timestamp(
        &meta_dir,
        signer,
        signed_targets.signed.version,
        &targets_bytes,
    )
}

/// Ensure metadata/1.root.json exists for this stage repo. If
/// missing, write a self-signed Root enrolling `signer` for all
/// four roles (Root, Targets, Snapshot, Timestamp) -- single-key
/// v0 bootstrap. Idempotent.
///
/// Real production replaces this with an out-of-band trust-root
/// bootstrap where the Root is signed by an offline-held key that
/// delegates to the hot signer. The publisher's contract is the
/// same: it consumes a signer that already has authority for the
/// delegated roles.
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
        pkg_tuf::enroll(&mut root, role, signer).map_err(tuf_err)?;
    }
    let signed = signer.sign_role(root).map_err(tuf_err)?;
    let bytes = signed.to_json_bytes().map_err(tuf_err)?;
    atomic_write(&path, &bytes)
}

/// Retract every (subpkg, lang/<locale>) pkg-meta target matching
/// `<name>/<any-subpkg>/<version>/<release>/<arch>/pkg-meta` from a
/// stage repo: remove the on-disk pkg-meta files, then re-roll
/// targets.json (entries dropped), snapshot.json (new targets
/// hash+version), and timestamp.json (new snapshot hash+version).
/// The timestamp.json swap is the visible commit point, matching
/// the normal publish path.
///
/// Refuses if `targets.json` is missing (the stage repo has no
/// signed metadata to retract from), and if zero target keys match
/// the n-v-r-arch tuple (caller passed something that was never
/// published, or it was retracted already).
///
/// Content-addressed data blobs under `data/<sha[:2]>/<sha[2:4]>/`
/// are intentionally NOT deleted: blobs are shared across manifests
/// (a different subpkg can reference the same payload sha) and a
/// garbage collector pass can sweep orphans later. Retracting the
/// pkg-meta file plus dropping the TUF target entry is the
/// invisibility contract; the blob may linger.
#[derive(Debug)]
pub struct RetractOutcome {
    pub removed_target_keys: Vec<String>,
    pub removed_files: Vec<PathBuf>,
}

pub fn retract_package_nvra(
    stage_root: &Path,
    signer: &pkg_tuf::Signer,
    name: &str,
    version: &str,
    release: u64,
    arch: &str,
) -> Result<RetractOutcome, Error> {
    let meta_dir = stage_root.join("metadata");
    let targets_path = meta_dir.join("targets.json");
    if !targets_path.exists() {
        return Err(Error::Publish {
            message: format!(
                "no targets.json at {} (stage repo has no signed metadata)",
                targets_path.display()
            ),
        });
    }
    let mut targets = read_signed_or_init::<Targets>(&targets_path, |v| {
        Targets::new(v, far_future_expires())
    })?;

    let prefix = format!("pkgs/{name}/");
    let suffix = format!("/{version}/{release}/{arch}/pkg-meta");
    let matching: Vec<String> = targets
        .targets
        .keys()
        .filter(|k| k.starts_with(&prefix) && k.ends_with(&suffix))
        .cloned()
        .collect();
    if matching.is_empty() {
        return Err(Error::Publish {
            message: format!(
                "no targets matching {name}/_/{version}-{release}/{arch} in {}",
                targets_path.display()
            ),
        });
    }

    let mut removed_files: Vec<PathBuf> = Vec::with_capacity(matching.len());
    for key in &matching {
        targets.targets.remove(key);
        let path = stage_root.join(key);
        if path.exists() {
            std::fs::remove_file(&path).map_err(|e| Error::Publish {
                message: format!("remove {}: {e}", path.display()),
            })?;
            removed_files.push(path);
        }
    }

    // Re-roll TUF: targets first, then snapshot (pins new targets
    // hash+version), then timestamp (pins new snapshot hash+version).
    targets.version = next_version(&targets_path)?;
    targets.expires = far_future_expires();
    let signed_targets = signer.sign_role(targets).map_err(tuf_err)?;
    let targets_bytes = signed_targets.to_json_bytes().map_err(tuf_err)?;
    atomic_write(&targets_path, &targets_bytes)?;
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

/// Re-sign + atomically write snapshot.json (pointing at the
/// freshly signed targets.json) and timestamp.json (pointing at
/// the new snapshot). Shared between [`roll_tuf_metadata`]'s
/// publish path and [`retract_package_nvra`]'s retract path; the
/// only thing that differs between them is whose `targets.json`
/// bytes get hashed.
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
    let signed_snapshot = signer.sign_role(snapshot).map_err(tuf_err)?;
    let snapshot_bytes = signed_snapshot.to_json_bytes().map_err(tuf_err)?;
    atomic_write(&snapshot_path, &snapshot_bytes)?;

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
    let signed_timestamp = signer.sign_role(timestamp).map_err(tuf_err)?;
    let timestamp_bytes = signed_timestamp.to_json_bytes().map_err(tuf_err)?;
    atomic_write(&timestamp_path, &timestamp_bytes)?;
    Ok(())
}

/// Construct a [`pkg_tuf::Signer`] from a hex-encoded 32-byte
/// Ed25519 seed. v0 dev-mode only; see [`StageRepoConfig::
/// signing_key_seed_hex`] for the production guidance.
pub fn signer_from_seed_hex(hex_str: &str) -> Result<pkg_tuf::Signer, Error> {
    let bytes = hex::decode(hex_str).map_err(|e| Error::ConfigInvalid {
        message: format!("signing_key_seed_hex is not valid hex: {e}"),
    })?;
    if bytes.len() != 32 {
        return Err(Error::ConfigInvalid {
            message: format!(
                "signing_key_seed_hex must decode to 32 bytes; got {}",
                bytes.len()
            ),
        });
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    let priv_key = pkg_sign::PrivateKey::from_bytes(seed);
    pkg_tuf::Signer::new(priv_key).map_err(tuf_err)
}

/// Read and parse the signed envelope at `path`, returning its body
/// `T` for in-place mutation. If the file does not exist, returns
/// `init(1)` -- a fresh role at version 1.
fn read_signed_or_init<T>(path: &Path, init: impl Fn(u64) -> T) -> Result<T, Error>
where
    T: pkg_tuf::Role,
{
    if !path.exists() {
        return Ok(init(1));
    }
    let bytes = fs::read(path).map_err(|e| Error::Publish {
        message: format!("read {}: {e}", path.display()),
    })?;
    let signed: Signed<T> = Signed::parse(&bytes).map_err(tuf_err)?;
    Ok(signed.signed)
}

/// Next monotonic version for a role's metadata file: previous + 1
/// (or 1 if the file doesn't exist).
fn next_version(path: &Path) -> Result<u64, Error> {
    if !path.exists() {
        return Ok(1);
    }
    // Re-read for the version only; the field is always at the
    // body's top level. Parse as a tagged Value to avoid coupling
    // to a specific role type here.
    let bytes = fs::read(path).map_err(|e| Error::Publish {
        message: format!("read {}: {e}", path.display()),
    })?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| Error::Publish {
        message: format!("parse {}: {e}", path.display()),
    })?;
    let cur = v
        .get("signed")
        .and_then(|s| s.get("version"))
        .and_then(|n| n.as_u64())
        .ok_or_else(|| Error::Publish {
            message: format!("no signed.version in {}", path.display()),
        })?;
    Ok(cur + 1)
}

/// TUF target keys are slash-delimited paths relative to the stage
/// repo root, with no leading slash. The pkgs/.../pkg-meta layout
/// maps directly.
fn pkgs_target_key(a: &ArtifactRef) -> String {
    format!(
        "pkgs/{}/{}/{}/{}/{}/pkg-meta",
        a.name, a.subpkg, a.version, a.release, a.arch
    )
}

/// Expires field for the v0 demo: 10 years in the future. Real
/// production would rotate metadata far more aggressively (per
/// docs/design/stage-repo.md: 1-hour timestamp.json TTL).
fn far_future_expires() -> String {
    "2099-01-01T00:00:00Z".to_string()
}

fn tuf_err(e: pkg_tuf::Error) -> Error {
    Error::Publish {
        message: format!("tuf: {e}"),
    }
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
