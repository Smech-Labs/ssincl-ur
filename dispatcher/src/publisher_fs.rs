//! Filesystem-backed [`StageRepoPublisher`].
//!
//! Thin dispatcher-side marshaller over `repo_server::Repo`.
//! Owns the per-process write lock, the `StageRepoName` ->
//! root mapping, and the configured TUF signer per stage repo;
//! delegates the actual on-disk publish + retract + TUF roll-
//! forward to [`repo_server`].
//!
//! Run records (`runs/<run-id>/manifest.toml`) stay here: they
//! are a dispatcher-only provenance shape, not part of the
//! canonical repo layout.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use autobuilder_api::{RunId, StageRepoName};
use repo_server::{PublishItem as RepoPublishItem, PublishOutcome as RepoPublishOutcome, Repo};

use crate::Error;
use crate::config::StageRepoConfig;
use crate::publisher::{PublishItem, PublishOutcome, StageRepoPublisher};
use crate::state::RunRecord;

/// Re-exported from `repo-server` so dispatcher's public API
/// surface keeps `dispatcher::RetractOutcome` as the canonical
/// name for the type.
pub use repo_server::RetractOutcome;

/// Filesystem-backed stage-repo publisher.
pub struct FilesystemPublisher {
    roots: BTreeMap<String, PathBuf>,
    /// Optional per-stage-repo TUF signer. When present,
    /// publish_layer rolls targets.json / snapshot.json /
    /// timestamp.json forward after writing pkg-meta files; the
    /// timestamp.json swap is the visible commit point. When
    /// absent, the on-disk layout is just data + pkg-meta + runs
    /// (no TUF metadata).
    tuf_signers: BTreeMap<String, Arc<pkg_tuf::Signer>>,
    /// The TTLs a public repo's rolls sign with: `[trust]` in the config.
    freshness: repo_server::Freshness,
    /// Per-stage-repo transitive floor chain, as repo names, nearest floor
    /// first, published under the legacy `consumes` wire name. Published into
    /// the repo's own pins pointer so a client can order its chain from the
    /// repos themselves rather than being told the layering out of band.
    /// Empty for a root repo.
    ///
    /// Filtered to the publishing repo's own stream. See
    /// [`Self::with_floor_chain_edges`].
    consumes: BTreeMap<String, Vec<String>>,
    /// Per-stage-repo product line, published beside the edge so a consumer
    /// reads the repo's identity from a signature-verified file instead of
    /// inferring it from a URL path. Absent for a repo in no stream.
    streams: BTreeMap<String, String>,
    /// Serialises this instance's disk-touching methods only; workers are
    /// separate processes, so repo-server's `.repo.lock` flock is the real
    /// cross-process serialiser.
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
    pub fn new(roots: impl IntoIterator<Item = (String, PathBuf)>) -> Self {
        FilesystemPublisher {
            roots: roots.into_iter().collect(),
            tuf_signers: BTreeMap::new(),
            freshness: repo_server::Freshness::default(),
            consumes: BTreeMap::new(),
            streams: BTreeMap::new(),
            write_lock: Mutex::new(()),
        }
    }

    pub fn with_freshness(mut self, freshness: repo_server::Freshness) -> Self {
        self.freshness = freshness;
        self
    }

    /// Record each repo's floor chain (nearest-first, filtered to its own
    /// stream) and stream for its pins pointer. An empty chain is recorded too:
    /// empty clears the on-disk edge, absent leaves it alone.
    pub fn with_floor_chain_edges(mut self, stage_repos: &[StageRepoConfig]) -> Self {
        for cfg in stage_repos {
            let chain: Vec<String> = crate::config::floor_chain_names(stage_repos, &cfg.name)
                .into_iter()
                .filter(|floor| {
                    stage_repos
                        .iter()
                        .find(|o| &o.name == floor)
                        .is_some_and(|o| o.stream == cfg.stream)
                })
                .collect();
            self.consumes.insert(cfg.name.clone(), chain);
            if let Some(stream) = &cfg.stream {
                self.streams.insert(cfg.name.clone(), stream.clone());
            }
        }
        self
    }

    pub fn with_tuf_signer(
        mut self,
        stage_repo_name: impl Into<String>,
        signer: pkg_tuf::Signer,
    ) -> Self {
        self.tuf_signers
            .insert(stage_repo_name.into(), Arc::new(signer));
        self
    }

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

    /// Write a build's buildroot attestation: the signed, content-
    /// addressed record blob under `provenance/<record_sha>`, plus a stub
    /// beside each output's pkg-meta pointing at it. Operational
    /// provenance (stage-key signed, not a TUF target) like run records,
    /// so it writes directly via `repo_layout::atomic_write` rather than
    /// through `repo_server`. The blob write is idempotent: a re-publish
    /// of the same content-addressed record overwrites identical bytes.
    pub fn write_provenance_record(
        &self,
        stage_repo: &StageRepoName,
        record_sha: &str,
        record_blob: &[u8],
        stub_bytes: &[u8],
        targets: &[pkg_format::provenance::OutputRef],
        license_refs: &[(&str, &[u8])],
    ) -> Result<(), Error> {
        let _g = self.lock()?;
        let root = self.root(stage_repo)?;
        ensure_root_dir(root)?;

        // License-reference blobs first, so the record we write next never
        // points at an absent license-refs/<sha>. Content-addressed and
        // idempotent, like the record blob.
        for (sha, bytes) in license_refs {
            let lr_path = repo_layout::license_ref_path(root, sha).map_err(|e| Error::Publish {
                message: format!("license_ref_path({sha}): {e}"),
            })?;
            repo_layout::atomic_write(&lr_path, bytes).map_err(|e| Error::Publish {
                message: format!("atomic_write {}: {e}", lr_path.display()),
            })?;
        }

        let blob_path = repo_layout::provenance_path(root, record_sha).map_err(|e| {
            Error::Publish {
                message: format!("provenance_path({record_sha}): {e}"),
            }
        })?;
        repo_layout::atomic_write(&blob_path, record_blob).map_err(|e| Error::Publish {
            message: format!("atomic_write {}: {e}", blob_path.display()),
        })?;

        for t in targets {
            let stub_path = repo_layout::provenance_stub_path(
                root,
                &t.name,
                &t.subpkg,
                &t.version,
                t.release as u64,
                &t.arch,
            )
            .map_err(|e| Error::Publish {
                message: format!("provenance_stub_path: {e}"),
            })?;
            repo_layout::atomic_write(&stub_path, stub_bytes).map_err(|e| Error::Publish {
                message: format!("atomic_write {}: {e}", stub_path.display()),
            })?;
        }
        Ok(())
    }

    /// Publish each upstream source archive into the repo's `sources/<sha>`
    /// content-addressed store, reflink-or-copying the bytes from the
    /// dispatcher's fetch cache. Like the provenance/license-refs stores this
    /// is written directly via `repo_layout` (not a TUF target); its trust
    /// comes from the content address, which is carried in the stage-key-
    /// signed provenance record. Idempotent: an already-present blob (same
    /// content address) is a no-op, so a re-publish never rewrites bytes.
    ///
    /// `sources` pairs each declared source sha256 with the path to its
    /// verified blob in the fetch cache (`autobuilder_core::cache_path`). A
    /// cache blob that is absent (e.g. an in-tree source that never fetched)
    /// is skipped, not an error -- the caller only passes remote sources.
    pub fn publish_sources(
        &self,
        stage_repo: &StageRepoName,
        sources: &[(String, PathBuf)],
    ) -> Result<(), Error> {
        if sources.is_empty() {
            return Ok(());
        }
        let _g = self.lock()?;
        let root = self.root(stage_repo)?;
        ensure_root_dir(root)?;

        for (sha, cache_blob) in sources {
            let dest = repo_layout::sources_path(root, sha).map_err(|e| Error::Publish {
                message: format!("sources_path({sha}): {e}"),
            })?;
            if dest.exists() {
                continue;
            }
            if !cache_blob.exists() {
                continue;
            }
            reflink_or_copy(cache_blob, &dest)?;
        }
        Ok(())
    }

    /// Store a recipe bundle under `recipes/<sha>`; trust rides the signed
    /// provenance record that pins it as `recipe_bundle_sha256`.
    pub fn publish_recipe_bundle(
        &self,
        stage_repo: &StageRepoName,
        sha256: &str,
        bytes: &[u8],
    ) -> Result<(), Error> {
        self.store_content_addressed(stage_repo, "recipe bundle", repo_layout::recipes_path, sha256, bytes)
    }

    /// Store a `probes.toml` flag policy under `policies/<sha>`, the builtin
    /// included: one blob per repo is cheaper than recovering it from a
    /// `builder_version` tree.
    pub fn publish_probe_policy(
        &self,
        stage_repo: &StageRepoName,
        sha256: &str,
        bytes: &[u8],
    ) -> Result<(), Error> {
        self.store_content_addressed(stage_repo, "probe policy", repo_layout::policies_path, sha256, bytes)
    }

    /// In-memory bytes, not a TUF target; a present blob is a no-op.
    fn store_content_addressed(
        &self,
        stage_repo: &StageRepoName,
        what: &str,
        dest_fn: fn(&Path, &str) -> Result<PathBuf, repo_layout::LayoutError>,
        sha256: &str,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let _g = self.lock()?;
        let root = self.root(stage_repo)?;
        ensure_root_dir(root)?;
        let dest = dest_fn(root, sha256).map_err(|e| Error::Publish {
            message: format!("{what} path ({sha256}): {e}"),
        })?;
        if dest.exists() {
            return Ok(());
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| Error::Publish {
                message: format!("mkdir {}: {e}", parent.display()),
            })?;
        }
        repo_layout::atomic_write(&dest, bytes).map_err(|e| Error::Publish {
            message: format!("write {what} {}: {e}", dest.display()),
        })
    }
}

/// Copy `src` to `dst` preferring a reflink (CoW) so a same-filesystem
/// publish is near-free and a cross-filesystem one falls back to a full
/// copy. Stages into `<dst>.tmp` and renames, so a reader never observes a
/// half-written source blob; the rename is the commit point. Mirrors the
/// `cp --reflink=auto` pattern in `crate::floor_cache`.
fn reflink_or_copy(src: &Path, dst: &Path) -> Result<(), Error> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(|e| Error::Publish {
            message: format!("mkdir {}: {e}", parent.display()),
        })?;
    }
    let tmp = repo_layout::tmp_path(dst);
    // No --preserve=timestamps: the published blob takes a publish-time mtime,
    // the clock the source-orphan GC sweep reads once a source is unrooted.
    let status = std::process::Command::new("cp")
        .arg("--reflink=auto")
        .arg(src)
        .arg(&tmp)
        .status()
        .map_err(|e| Error::Publish {
            message: format!("cp --reflink {} -> {}: {e}", src.display(), tmp.display()),
        })?;
    if !status.success() {
        let _ = std::fs::remove_file(&tmp);
        return Err(Error::Publish {
            message: format!(
                "cp --reflink {} -> {} exited {status}",
                src.display(),
                tmp.display()
            ),
        });
    }
    std::fs::rename(&tmp, dst).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        Error::Publish {
            message: format!("rename {} -> {}: {e}", tmp.display(), dst.display()),
        }
    })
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
        ensure_root_dir(root)?;

        let signer = self
            .tuf_signers
            .get(stage_repo.as_str())
            .map(|s| s.as_ref());

        let repo_items: Vec<RepoPublishItem> = items
            .iter()
            .map(|i| RepoPublishItem {
                name: i.artifact.name.clone(),
                subpkg: i.artifact.subpkg.clone(),
                version: i.artifact.version.clone(),
                release: i.artifact.release,
                arch: i.artifact.arch.clone(),
                claimed_sha256: i.artifact.sha256.clone(),
                manifest_bytes: i.manifest_bytes.clone(),
                payload_path: i.payload_path.clone(),
            })
            .collect();

        let repo = Repo::open(root).map_err(repo_server_err)?.with_freshness(self.freshness);
        let outcome = repo
            .publish_layer(&repo_items, None, signer)
            .map_err(repo_server_err)?;
        Ok(map_outcome(outcome))
    }

    fn publish_provisional_pins(
        &self,
        stage_repo: &StageRepoName,
        registry: &BTreeMap<String, (String, u32)>,
        published: &BTreeMap<String, (String, u32)>,
    ) -> Result<(), Error> {
        if registry.is_empty() {
            return Ok(());
        }
        let _g = self.lock()?;
        let root = self.root(stage_repo)?;
        ensure_root_dir(root)?;
        // A pins pointer is a TUF target -- only meaningful with a signer to
        // roll it into targets.json. No signer -> the repo carries no TUF
        // metadata, so there is nothing to pin the pointer into.
        let Some(signer) = self.tuf_signers.get(stage_repo.as_str()).map(|s| s.as_ref()) else {
            return Ok(());
        };
        // The single write choke point, so the worker and the reconciler share
        // one merge. The pointer is carried forward and advanced by what this
        // roll published -- never recomputed from the registry's declared
        // N-V-Rs, which move at recipe-commit time and would evict every
        // mid-bump name on an unrelated package's publish (see
        // crate::pin_reconcile::advance_pins).
        //
        // An unreadable archive.json is NOT "nothing built": with the merge
        // reading it to decide what the pointer may still hold, treating a read
        // failure as an empty archive would write a pointer carrying only this
        // roll's own names and drop every other one. Write nothing instead and
        // leave the good pointer standing, the way the recompute did.
        let Ok(archive) = crate::pin_reconcile::load_archive(root) else {
            return Ok(());
        };
        let observed = crate::pin_reconcile::observed_pins(root);
        let pins = crate::pin_reconcile::advance_pins(&observed, published, registry, &archive.built);
        // No roll raises the floor above the pkg the stream pins; the build
        // stays archived and a later reconcile advances it once pkg has.
        let stream = self.streams.get(stage_repo.as_str());
        let stream_roots = self
            .roots
            .iter()
            .filter(|(name, _)| stream.is_some() && self.streams.get(*name) == stream)
            .map(|(_, r)| r.as_path());
        let ceiling = crate::pin_reconcile::floor_ceiling(root, &pins, stream_roots);
        let (pins, holds) = crate::pin_reconcile::hold_floor(root, &archive, &observed, pins, ceiling);
        for h in holds {
            eprintln!("publish: {}: {h}", stage_repo.as_str());
        }
        if pins.is_empty() {
            return Ok(());
        }
        let mut pinset = pins_to_pinset(&pins);
        // Restate the edge on every roll we know it for; leaving it None would
        // preserve whatever is on disk, which is right for a repo we have no
        // configured edge for but wrong for one whose edge just changed.
        pinset.consumes = self.consumes.get(stage_repo.as_str()).cloned();
        // Identity is restated on every roll for the same reason the edge is:
        // leaving it None preserves whatever is on disk, which is wrong for a
        // repo whose stream just changed. A repo in no stream restates the
        // empty string, which clears the key rather than preserving a stale one.
        pinset.stream = Some(
            self.streams
                .get(stage_repo.as_str())
                .cloned()
                .unwrap_or_default(),
        );
        pinset.name = Some(stage_repo.as_str().to_string());
        let repo = Repo::open(root).map_err(repo_server_err)?.with_freshness(self.freshness);
        // Empty-layer publish: writes provisional_pins.json + rolls TUF to
        // hash-pin it, without touching pkgs/ or data/ (the reconcile path).
        repo.publish_layer(&[], Some(&pinset), Some(signer))
            .map_err(repo_server_err)?;
        Ok(())
    }

    fn published_facts(&self, stage_repo: &StageRepoName) -> (String, Vec<String>) {
        (
            self.streams.get(stage_repo.as_str()).cloned().unwrap_or_default(),
            self.consumes.get(stage_repo.as_str()).cloned().unwrap_or_default(),
        )
    }

    fn clear_provisional_pins(&self, stage_repo: &StageRepoName) -> Result<(), Error> {
        let _g = self.lock()?;
        let root = self.root(stage_repo)?;
        // Only retract an existing pointer; never create an empty one on a repo
        // that has none (a fresh repo has nothing to clear).
        if !root.join(repo_server::PROVISIONAL_PINS_FILE).exists() {
            return Ok(());
        }
        let Some(signer) = self.tuf_signers.get(stage_repo.as_str()).map(|s| s.as_ref()) else {
            return Ok(());
        };
        // Write an empty pins map: retracts every stale name while keeping the
        // pointer a valid, hash-pinned target ("current set is empty").
        let empty = repo_server::PinSet::default();
        let repo = Repo::open(root).map_err(repo_server_err)?.with_freshness(self.freshness);
        repo.publish_layer(&[], Some(&empty), Some(signer))
            .map_err(repo_server_err)?;
        Ok(())
    }

    fn publish_sets(
        &self,
        stage_repo: &StageRepoName,
        sets: &pkg_set::SetsJson,
    ) -> Result<bool, Error> {
        let _g = self.lock()?;
        let root = self.root(stage_repo)?;
        ensure_root_dir(root)?;
        // sets.json is a TUF target; without a stage signer there is no
        // metadata to hash-pin it into, so nothing to publish.
        let Some(signer) = self.tuf_signers.get(stage_repo.as_str()).map(|s| s.as_ref()) else {
            return Ok(false);
        };
        let repo = Repo::open(root).map_err(repo_server_err)?.with_freshness(self.freshness);
        repo.publish_sets(sets, signer).map_err(repo_server_err)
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
        repo_layout::atomic_write(&path, serialised.as_bytes()).map_err(|e| Error::Publish {
            message: format!("atomic_write {}: {e}", path.display()),
        })
    }
}

/// The daemon's run-record sink: resolves each repo's root from the live
/// topology per write, so a repo the layout API adds records its runs
/// without a restart.
pub struct LiveRunRecordSink {
    topology: crate::config::SharedTopology,
}

impl LiveRunRecordSink {
    pub fn new(topology: crate::config::SharedTopology) -> Self {
        LiveRunRecordSink { topology }
    }

    fn current(&self) -> FilesystemPublisher {
        let topo = self.topology.read().unwrap_or_else(|e| e.into_inner());
        FilesystemPublisher::from_stage_repo_configs(&topo.stage_repos)
    }
}

impl StageRepoPublisher for LiveRunRecordSink {
    fn publish_layer(
        &self,
        stage_repo: &StageRepoName,
        items: &[PublishItem],
        run_id: &RunId,
    ) -> Result<PublishOutcome, Error> {
        self.current().publish_layer(stage_repo, items, run_id)
    }

    fn write_run_record(&self, stage_repo: &StageRepoName, record: &RunRecord) -> Result<(), Error> {
        self.current().write_run_record(stage_repo, record)
    }
}

/// Retract every pkg-meta target matching `<name>/<any-subpkg>/
/// <version>/<release>/<arch>/pkg-meta` from the stage repo at
/// `stage_root`. Thin wrapper over
/// [`repo_server::Repo::retract_package_nvra`].
pub fn retract_package_nvra(
    stage_root: &Path,
    freshness: repo_server::Freshness,
    signer: &pkg_tuf::Signer,
    name: &str,
    version: &str,
    release: u64,
    arch: &str,
) -> Result<RetractOutcome, Error> {
    let repo = Repo::open(stage_root).map_err(repo_server_err)?.with_freshness(freshness);
    repo.retract_package_nvra(signer, name, version, release, arch)
        .map_err(repo_server_err)
}

/// Construct a [`pkg_tuf::Signer`] from a hex-encoded 32-byte
/// Ed25519 seed. v0 dev-mode only; see
/// [`StageRepoConfig::signing_key_seed_hex`] for production
/// guidance.
pub fn signer_from_seed_hex(hex_str: &str) -> Result<pkg_tuf::Signer, Error> {
    // pkg-sign's constructor owns the decode + length validation and
    // zeroizes intermediate seed buffers; its error Display is static
    // ("invalid seed encoding" / "invalid seed length") and never
    // echoes input, so it is safe to embed verbatim.
    let priv_key =
        pkg_sign::PrivateKey::from_seed_hex(hex_str).map_err(|e| Error::ConfigInvalid {
            message: format!("signing_key_seed_hex: {e}"),
        })?;
    pkg_tuf::Signer::new(priv_key).map_err(|e| Error::Publish {
        message: format!("tuf: {e}"),
    })
}

// -- error / type marshalling ---------------------------------------

fn repo_server_err(e: repo_server::Error) -> Error {
    Error::Publish {
        message: e.to_string(),
    }
}

/// Marshal the dispatcher's ad-hoc `name -> (version, release)` pin map into
/// the repo-server [`repo_server::PinSet`]. Release widens u32 -> u64.
fn pins_to_pinset(pins: &BTreeMap<String, (String, u32)>) -> repo_server::PinSet {
    repo_server::PinSet {
        current: pins
            .iter()
            .map(|(name, (version, release))| {
                (
                    name.clone(),
                    repo_server::Nvr {
                        version: version.clone(),
                        release: *release as u64,
                    },
                )
            })
            .collect(),
        ..Default::default()
    }
}

fn map_outcome(o: RepoPublishOutcome) -> PublishOutcome {
    match o {
        RepoPublishOutcome::Committed { artefacts } => PublishOutcome::Committed { artefacts },
        RepoPublishOutcome::NoOp => PublishOutcome::NoOp,
        RepoPublishOutcome::Rejected { reason } => PublishOutcome::Rejected { reason },
    }
}

/// Eagerly create the on-disk root of every *native* stage repo, so a
/// build's sysroot assembly never races the first publish to create it.
/// A native stage repo declared in the topology exists on disk from the
/// moment it is declared; remote mirrors (which carry a `url`) are
/// read-only and get no local root. Idempotent.
///
/// Without this, a fresh stage repo's root appears only when the first
/// package publishes, and the parallel first wave of zero-dep builds
/// races: any build reaching `pkg_sysroot`'s `repo.is_dir()` check before
/// that publish fails `NotADirectory`. See docs/design/topology-store.md.
///
/// Best-effort: a root that cannot be created (an unwritable parent, a
/// repo on a not-yet-mounted filesystem) is warned about, not fatal --
/// bricking daemon startup over one repo dir is worse than the per-build
/// assembly check still erroring on it. The normal path creates the dir
/// and the race is gone.
pub fn provision_stage_roots(configs: &[StageRepoConfig]) {
    for cfg in configs.iter().filter(|c| c.url.is_none()) {
        if let Err(e) = ensure_root_dir(&cfg.root) {
            eprintln!(
                "provision: stage repo {} root {}: {e} -- not provisioned",
                cfg.name,
                cfg.root.display()
            );
        }
    }
}

/// `repo_server::Repo::open` rejects a missing root; the
/// dispatcher's old behaviour was to lazily create roots on
/// first write. Mirror that here.
fn ensure_root_dir(root: &Path) -> Result<(), Error> {
    if !root.exists() {
        std::fs::create_dir_all(root).map_err(|e| Error::Publish {
            message: format!("mkdir {}: {e}", root.display()),
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_names_the_publisher() {
        let p = FilesystemPublisher::new(std::iter::empty::<(String, PathBuf)>());
        assert!(format!("{p:?}").contains("FilesystemPublisher"));
    }

    fn stage_cfg(name: &str, root: PathBuf, url: Option<String>) -> StageRepoConfig {
        StageRepoConfig {
            name: name.into(),
            root,
            url,
            trust_root_path: PathBuf::from("/t.root.json"),
            retention_days: 30,
            kind: crate::config::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: None,
            primary: false,
            buildroot_repo: None,
            watch_upstream: true,
            watch_cve: true,
            watch_bump: true,
            watch_malware: true, scratch_floor: false,
                ..Default::default()
            }
    }

    #[test]
    fn provision_creates_native_roots_but_not_mirror_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let native = tmp.path().join("Native");
        let mirror = tmp.path().join("Mirror");
        let cfgs = vec![
            stage_cfg("Native", native.clone(), None),
            stage_cfg("Mirror", mirror.clone(), Some("https://x.invalid/repo".into())),
        ];

        // A brand-new native repo: root absent before, present after -- this is
        // what closes the first-publish race in sysroot assembly.
        assert!(!native.exists());
        provision_stage_roots(&cfgs);
        assert!(native.is_dir(), "native root must be created");
        // A remote mirror is read-only; no local root is fabricated for it.
        assert!(!mirror.exists(), "mirror root must not be created");

        // Idempotent: a second pass over an existing root is a no-op.
        provision_stage_roots(&cfgs);
    }

    #[test]
    fn write_provenance_record_lands_blob_and_per_output_stubs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("stage");
        let publisher =
            FilesystemPublisher::new([("stage".to_string(), root.clone())]);
        let name = StageRepoName::from("stage");

        let record_sha = "ab".repeat(32); // valid 64-char lowercase hex
        let blob = b"[buildroot]\nkind = \"buildroot-attestation\"\n";
        let stub = b"[provenance]\nschema = 1\n";
        let targets = vec![
            pkg_format::provenance::OutputRef {
                name: "zstd".into(),
                subpkg: "bin".into(),
                version: "1.5.7".into(),
                release: 13,
                arch: "x86_64".into(),
                payload_sha256: "00".into(),
            },
            pkg_format::provenance::OutputRef {
                name: "zstd".into(),
                subpkg: "lib".into(),
                version: "1.5.7".into(),
                release: 13,
                arch: "x86_64".into(),
                payload_sha256: "11".into(),
            },
        ];

        let lr_bytes: &[u8] = b"CURL LICENSE TEXT";
        let lr_sha = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(lr_bytes));

        publisher
            .write_provenance_record(
                &name,
                &record_sha,
                blob,
                stub,
                &targets,
                &[(lr_sha.as_str(), lr_bytes)],
            )
            .unwrap();

        // The content-addressed blob landed at the sharded provenance path.
        let blob_path = repo_layout::provenance_path(&root, &record_sha).unwrap();
        assert_eq!(std::fs::read(&blob_path).unwrap(), blob);

        // The license-reference text landed in the license-refs shard.
        let lr_path = repo_layout::license_ref_path(&root, &lr_sha).unwrap();
        assert_eq!(std::fs::read(&lr_path).unwrap(), lr_bytes);

        // A stub landed beside each output's pkg-meta, pointing at the blob.
        for (sub, _) in [("bin", ()), ("lib", ())] {
            let stub_path =
                repo_layout::provenance_stub_path(&root, "zstd", sub, "1.5.7", 13, "x86_64").unwrap();
            assert_eq!(std::fs::read(&stub_path).unwrap(), stub, "stub for {sub}");
            // It sits in the same dir the pkg-meta would.
            assert_eq!(
                stub_path.parent().unwrap(),
                repo_layout::pkgs_path(&root, "zstd", sub, "1.5.7", 13, "x86_64").unwrap()
                    .parent()
                    .unwrap()
            );
        }
    }

    #[test]
    fn publish_sources_reflinks_blobs_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("stage");
        let cache = tmp.path().join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        let publisher = FilesystemPublisher::new([("stage".to_string(), root.clone())]);
        let name = StageRepoName::from("stage");

        let bytes = b"upstream-tarball-bytes";
        let sha = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(bytes));
        let cache_blob = cache.join(&sha);
        std::fs::write(&cache_blob, bytes).unwrap();

        // A missing cache blob is skipped, not an error.
        let missing_sha = "ab".repeat(32);
        publisher
            .publish_sources(
                &name,
                &[
                    (sha.clone(), cache_blob.clone()),
                    (missing_sha.clone(), cache.join("nope")),
                ],
            )
            .unwrap();

        let dest = repo_layout::sources_path(&root, &sha).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), bytes);
        assert!(!repo_layout::sources_path(&root, &missing_sha).unwrap().exists());

        // Idempotent: a second publish of the same content is a no-op that
        // leaves the bytes intact.
        publisher
            .publish_sources(&name, &[(sha.clone(), cache_blob)])
            .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), bytes);
    }

    #[test]
    fn publish_recipe_bundle_stores_content_addressed_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("stage");
        let publisher = FilesystemPublisher::new([("stage".to_string(), root.clone())]);
        let name = StageRepoName::from("stage");

        let bytes = b"deterministic-recipe-bundle-bytes";
        let sha = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(bytes));

        publisher.publish_recipe_bundle(&name, &sha, bytes).unwrap();
        let dest = repo_layout::recipes_path(&root, &sha).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), bytes);

        // Idempotent: a second publish of the same content is a no-op.
        publisher.publish_recipe_bundle(&name, &sha, bytes).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), bytes);
    }

    #[test]
    fn publish_probe_policy_stores_content_addressed_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("stage");
        let publisher = FilesystemPublisher::new([("stage".to_string(), root.clone())]);
        let name = StageRepoName::from("stage");

        let bytes = b"schema_version = 1\n[tuning]\njobs = 8\n";
        let sha = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(bytes));

        publisher.publish_probe_policy(&name, &sha, bytes).unwrap();
        let dest = repo_layout::policies_path(&root, &sha).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), bytes);

        // Idempotent: a second publish of the same content is a no-op.
        publisher.publish_probe_policy(&name, &sha, bytes).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), bytes);
    }

    /// The stored policy is the flag contract verbatim -- a consumer re-hashing
    /// the blob must land back on the sha the record pinned, or the store is
    /// not resolving anything.
    #[test]
    fn published_policy_rehashes_to_the_recorded_sha() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("stage");
        let publisher = FilesystemPublisher::new([("stage".to_string(), root.clone())]);
        let name = StageRepoName::from("stage");

        let policy = autobuilder_core::ProbePolicy::builtin();
        let bytes = policy.source_text().as_bytes();
        let sha = policy.fingerprint().to_string();

        publisher.publish_probe_policy(&name, &sha, bytes).unwrap();
        let back = std::fs::read(repo_layout::policies_path(&root, &sha).unwrap()).unwrap();
        assert_eq!(
            format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(&back)),
            sha
        );
        assert!(autobuilder_core::ProbePolicy::parse(
            std::str::from_utf8(&back).unwrap()
        )
        .is_ok());
    }

    #[test]
    fn publish_sets_writes_signed_sets_json_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Common");
        std::fs::create_dir_all(&root).unwrap();
        let (_, priv_key) = pkg_sign::generate();
        let signer = pkg_tuf::Signer::new(priv_key).unwrap();
        let publisher = FilesystemPublisher::new([("Common".to_string(), root.clone())])
            .with_tuf_signer("Common", signer);
        let name = StageRepoName::from("Common");

        let sets = pkg_set::SetsJson::from_defs([
            pkg_set::parse_set_toml("[set]\nname = \"dev\"\nmembers = [\"gcc\"]\n").unwrap(),
        ]);

        // First publish writes metadata/sets.json and rolls the chain.
        assert!(publisher.publish_sets(&name, &sets).unwrap());
        assert!(root.join(repo_server::SETS_FILE).exists());

        // Idempotent by content: same sets -> no re-roll.
        assert!(!publisher.publish_sets(&name, &sets).unwrap());
    }

    #[test]
    fn publish_sets_without_signer_is_a_noop() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("X");
        std::fs::create_dir_all(&root).unwrap();
        // No signer configured for "X": sets.json is a TUF target, so there is
        // nothing to hash-pin it into -- publish is a no-op, nothing written.
        let publisher = FilesystemPublisher::new([("X".to_string(), root.clone())]);
        let sets = pkg_set::SetsJson::from_defs([
            pkg_set::parse_set_toml("[set]\nname = \"dev\"\nmembers = [\"gcc\"]\n").unwrap(),
        ]);
        assert!(!publisher.publish_sets(&StageRepoName::from("X"), &sets).unwrap());
        assert!(!root.join(repo_server::SETS_FILE).exists());
    }

    #[test]
    fn write_provenance_record_rejects_a_malformed_sha() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("stage");
        let publisher = FilesystemPublisher::new([("stage".to_string(), root)]);
        let name = StageRepoName::from("stage");
        let err = publisher
            .write_provenance_record(&name, "not-a-sha", b"x", b"y", &[], &[])
            .unwrap_err();
        assert!(matches!(err, Error::Publish { .. }));
    }

    fn publish_err(r: Result<(), Error>, starts: &str) {
        let err = r.expect_err(starts);
        assert!(matches!(&err, Error::Publish { message } if message.starts_with(starts)), "{err:?}");
    }

    #[test]
    fn content_addressed_writers_refuse_a_malformed_sha() {
        let tmp = tempfile::tempdir().unwrap();
        let p = FilesystemPublisher::new([("stage".to_string(), tmp.path().join("stage"))]);
        let name = StageRepoName::from("stage");
        let good = "ab".repeat(32);
        let out = pkg_format::provenance::OutputRef {
            name: "../x".into(),
            subpkg: "bin".into(),
            version: "1".into(),
            release: 1,
            arch: "x86_64".into(),
            payload_sha256: "00".into(),
        };
        publish_err(
            p.write_provenance_record(&name, &good, b"x", b"y", &[], &[("nope", b"t")]),
            "license_ref_path(nope): ",
        );
        publish_err(p.write_provenance_record(&name, &good, b"x", b"y", &[out], &[]), "provenance_stub_path: ");
        publish_err(p.publish_sources(&name, &[("nope".into(), tmp.path().join("c"))]), "sources_path(nope): ");
        publish_err(p.publish_recipe_bundle(&name, "nope", b"r"), "recipe bundle path (nope): ");
        assert!(matches!(
            p.publish_probe_policy(&StageRepoName::from("other"), &good, b"p"),
            Err(Error::StageRepoUnknown(r)) if r == "other"
        ));
    }

    #[test]
    fn a_source_blob_that_cannot_be_copied_or_placed_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let unreadable = tmp.path().join("dir-not-file");
        std::fs::create_dir_all(&unreadable).unwrap();
        publish_err(reflink_or_copy(&unreadable, &tmp.path().join("out")), "cp --reflink ");

        let src = tmp.path().join("src");
        std::fs::write(&src, b"s").unwrap();
        let blocked = tmp.path().join("file");
        std::fs::write(&blocked, b"f").unwrap();
        publish_err(reflink_or_copy(&src, &blocked.join("under/dst")), "mkdir ");

        let occupied = tmp.path().join("occupied");
        std::fs::create_dir_all(occupied.join("full")).unwrap();
        publish_err(reflink_or_copy(&src, &occupied), "rename ");
        assert!(!repo_layout::tmp_path(&occupied).exists(), "the staged copy is cleaned up");
    }
}
