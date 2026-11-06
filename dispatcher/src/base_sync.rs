//! Federated upstream fetch: mirror a remote (federated) release repo into
//! a local build base.
//!
//! For each configured stage repo carrying a `url`, TUF-verify the upstream
//! against the operator-pinned `1.root.json` (`trust_root_path`), then bring
//! its signed `pkgs/.../pkg-meta` manifests + the content-addressed blobs
//! they reference into two places:
//!
//! - **Cache** -- payload blobs land once in a content-addressed cache
//!   (`<cache_dir>/upstream/<sha[:2]>/<sha[2:4]>/<sha>`, the
//!   `autobuilder_core::cache_path` layout), deduped across every upstream:
//!   a blob shared by `Base` and `Buildroot-2.5` is downloaded once.
//! - **View** -- a per-upstream repo-shaped tree at the repo's `root`
//!   (`<state_dir>/upstream/<name>/`): `pkgs/.../pkg-meta` written directly,
//!   `data/<sha shards>/<sha>` **hardlinked** from the cache blob (same
//!   filesystem, immutable content -> shared storage at zero cost, OS
//!   refcounted). The build path (floor + sysroot assembly) reads the view
//!   as an ordinary local repo, unaware it came from a peer.
//!
//! Every manifest is verified against the signed `targets.json` and every
//! blob against its own sha256, so the bytes are upstream's verbatim -- the
//! byte-for-byte reuse the federated build base depends on. Only
//! build-relevant subpackage classes are mirrored (see
//! [`SKIP_SUBPKG_CLASSES`]). `repo_server::Repo::validate` gates each view.
//!
//! This is the shared fetch primitive: `dispatch base-sync` (the manual
//! trigger) and the daemon's federation poll loop both call [`sync_all`].

use std::collections::BTreeSet;
use std::path::Path;

use sha2::Digest;

use crate::Error;
use crate::config::{Config, PayloadSync, StageRepoConfig};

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
pub(crate) const BASE_SYNC_MAX_BLOB_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// The subpkg's first path segment for a `pkgs/<name>/<subpkg...>/<v>/<r>/
/// <a>/pkg-meta` target key: `key.split('/')` -> [pkgs, name, seg, ...].
fn subpkg_class(key: &str) -> Option<&str> {
    key.split('/').nth(2)
}

/// True when a target key names a non-build-relevant subpackage class (see
/// [`SKIP_SUBPKG_CLASSES`]), so the base mirror skips it -- neither the
/// pkg-meta nor its payload is fetched.
fn is_skip_class(key: &str) -> bool {
    subpkg_class(key).is_some_and(|c| SKIP_SUBPKG_CLASSES.contains(&c))
}

/// A signed key is still peer-chosen: it is joined onto the view root, so
/// only plain relative components may reach the filesystem.
fn is_plain_key(key: &str) -> bool {
    !key.contains('\0')
        && Path::new(key).components().all(|c| matches!(c, std::path::Component::Normal(_)))
}

/// Self-describing marker written at each view's root after a successful
/// sync+validate: what upstream this federated base came from, at which
/// signed version, when. Its presence+matching `timestamp_version` is what
/// lets the next poll skip (subsumes the old `.last-seen`), and it lets the
/// topology UI describe the base without the daemon's `dispatch.toml`.
#[derive(serde::Serialize, serde::Deserialize)]
struct FederationMeta {
    url: String,
    trust_root_sha256: String,
    timestamp_version: u64,
    synced_at: String,
    /// The role versions and root this sync trusted, so the next one refuses
    /// an older validly signed set replayed in place of the current one.
    /// Absent in a marker written before it was kept: first contact.
    #[serde(default)]
    floor: Option<Floor>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Floor {
    root: u64,
    timestamp: u64,
    snapshot: u64,
    targets: u64,
    root_sha256: String,
}

const FEDERATION_META: &str = ".federation-meta";

/// In-flight marker at a view's root while a sync runs, so the topology UI
/// can show "syncing n/m" instead of a base that looks idle and never
/// synced. Removed when the sync ends, however it ends; read by dispatch-web.
const FEDERATION_SYNC: &str = ".federation-sync";

#[derive(serde::Serialize, serde::Deserialize)]
struct SyncProgress {
    started_at: String,
    timestamp_version: u64,
    done: usize,
    total: usize,
}

/// Where a view's first sync stands, for a build about to read it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FirstSync {
    Done,
    Running { done: usize, total: usize },
    NotStarted,
}

/// A view without `.federation-meta` is partial at best: a build resolving
/// its floor against it silently skips whatever names are not there yet.
pub(crate) fn first_sync(root: &Path) -> FirstSync {
    if root.join(FEDERATION_META).is_file() {
        return FirstSync::Done;
    }
    let marker = root.join(FEDERATION_SYNC);
    let fresh = std::fs::metadata(&marker)
        .and_then(|m| m.modified())
        .is_ok_and(|t| t.elapsed().unwrap_or_default() < SYNC_MARKER_STALE);
    if !fresh {
        return FirstSync::NotStarted;
    }
    match std::fs::read(&marker) {
        Ok(bytes) => match serde_json::from_slice::<SyncProgress>(&bytes) {
            Ok(p) => FirstSync::Running { done: p.done, total: p.total },
            Err(_) => FirstSync::Running { done: 0, total: 0 },
        },
        Err(_) => FirstSync::NotStarted,
    }
}

/// A marker this old outlived the sync that wrote it (a killed daemon
/// leaves it behind); it is rewritten every few seconds while one runs.
const SYNC_MARKER_STALE: std::time::Duration = std::time::Duration::from_secs(600);

/// Between `.federation-sync` rewrites and between progress log lines.
const SYNC_PROGRESS_WRITE_EVERY: std::time::Duration = std::time::Duration::from_secs(2);
const SYNC_PROGRESS_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

struct SyncMarker {
    path: std::path::PathBuf,
    name: String,
    progress: SyncProgress,
    written: std::time::Instant,
    logged: std::time::Instant,
}

impl SyncMarker {
    fn start(root: &Path, name: &str, timestamp_version: u64, total: usize) -> Self {
        eprintln!("federation: {name} syncing v{timestamp_version}: {total} manifest(s)");
        let now = std::time::Instant::now();
        let marker = SyncMarker {
            path: root.join(FEDERATION_SYNC),
            name: name.to_string(),
            progress: SyncProgress {
                started_at: crate::clock::now_rfc3339(),
                timestamp_version,
                done: 0,
                total,
            },
            written: now,
            logged: now,
        };
        marker.write();
        marker
    }

    fn advance(&mut self) {
        self.progress.done += 1;
        if self.written.elapsed() >= SYNC_PROGRESS_WRITE_EVERY {
            self.write();
            self.written = std::time::Instant::now();
        }
        if self.logged.elapsed() >= SYNC_PROGRESS_LOG_EVERY {
            eprintln!(
                "federation: {} syncing v{}: {}/{} manifest(s)",
                self.name, self.progress.timestamp_version, self.progress.done, self.progress.total
            );
            self.logged = std::time::Instant::now();
        }
    }

    /// Best-effort: a progress marker must never fail a sync.
    fn write(&self) {
        if let Ok(bytes) = serde_json::to_vec(&self.progress) {
            let _ = repo_layout::atomic_write(&self.path, &bytes);
        }
    }
}

impl Drop for SyncMarker {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The content-addressed federated-base blob cache: `<cache_dir>/upstream`,
/// matching `deploy_env::Layout::upstream_cache`.
///
/// Takes the cache root, not the state root. The blobs are re-fetchable
/// from the federated upstream, so they are regenerable by the definition
/// in docs/design/deployment-layout.md and belong on the cache volume --
/// `rm -rf /var/cache/dispatcher` must cost only refetch time. Keeping
/// them under `state_dir` also pointed `federation_gc`'s free-space floor
/// at the wrong filesystem.
pub fn cache_root_for(cache_dir: &Path) -> std::path::PathBuf {
    cache_dir.join("upstream")
}

/// Per-repo outcome of a base-sync pass.
pub struct RepoSyncReport {
    pub name: String,
    pub url: String,
    /// pkg-meta manifests fetched + written to the view this pass.
    pub manifests: usize,
    /// Payload blobs downloaded into the cache this pass (cache miss).
    pub blobs_fetched: usize,
    /// Payload blobs already in the cache or view (no download).
    pub blobs_reused: usize,
    /// Payload blobs an `on-demand` view left for the build that installs
    /// them. Always zero for a mirror.
    pub blobs_deferred: usize,
    /// pkg-metas skipped as non-build-relevant subpackage classes
    /// (debug/debugsrc/doc/man/info/lang/sources).
    pub skipped: usize,
    pub bytes_fetched: u64,
    /// Post-sync `Repo::validate` counts -- both must be zero for a
    /// coherent view.
    pub validate_missing: usize,
    pub validate_orphan: usize,
    /// Upstream `timestamp.json` version this view is at.
    pub timestamp_version: u64,
    /// True when the upstream timestamp had not advanced since the last
    /// successful sync, so nothing was fetched (the cheap poll no-op).
    pub up_to_date: bool,
}

/// One remote base that could not be synced this pass, kept alongside the
/// bases that did sync so a single broken upstream never hides the rest.
pub struct RepoSyncFailure {
    pub name: String,
    pub url: String,
    pub message: String,
}

/// Outcome of syncing every remote stage repo in the config.
pub struct SyncReport {
    pub repos: Vec<RepoSyncReport>,
    /// Bases that failed. Empty on a clean pass. Callers decide the
    /// severity: the CLI exits non-zero, the daemon poll logs and carries on.
    pub failures: Vec<RepoSyncFailure>,
}

/// Fetch every `[[stage_repos]]` entry that declares a `url` into the shared
/// cache + its per-upstream view. Blobs dedupe across upstreams via the
/// content-addressed cache under `<cache_dir>/upstream`. When `force`
/// is false, a repo whose upstream `timestamp.json` version has not advanced
/// since the last successful sync is skipped (the cheap poll no-op).
///
/// Every remote is attempted; a failing one lands in `failures` rather than
/// aborting the pass. It used to short-circuit on the first error, which made
/// one base's problem everyone's: a newly added repo whose operator-pinned
/// trust root is not installed yet fails at the very first step (reading the
/// anchor), and every base after it in config order silently stopped syncing
/// -- the mirrors just quietly went stale with one line an hour to say so.
pub fn sync_all(cfg: &Config, force: bool) -> Result<SyncReport, Error> {
    let remotes: Vec<&StageRepoConfig> =
        cfg.stage_repos.iter().filter(|s| s.url.is_some()).collect();
    if remotes.is_empty() {
        return Err(Error::BaseSync {
            message: "no stage repos have a `url` to sync -- add `url = \"http://...\"` to a \
                      [[stage_repos]] entry to mark it a remote base"
                .into(),
        });
    }
    let cache_root = cache_root_for(&cfg.cache_dir);
    let mut repos = Vec::with_capacity(remotes.len());
    let mut failures = Vec::new();
    for s in remotes {
        match sync_one(s, &cache_root, force) {
            Ok(r) => repos.push(r),
            Err(e) => failures.push(RepoSyncFailure {
                name: s.name.clone(),
                url: s.url.clone().unwrap_or_default(),
                message: e.to_string(),
            }),
        }
    }
    Ok(SyncReport { repos, failures })
}

fn sync_one(s: &StageRepoConfig, cache_root: &Path, force: bool) -> Result<RepoSyncReport, Error> {
    let url = s.url.as_deref().expect("filtered to url.is_some()");

    let root_bytes = std::fs::read(&s.trust_root_path).map_err(|e| Error::BaseSync {
        message: format!(
            "{}: read pinned trust root {}: {e}",
            s.name,
            s.trust_root_path.display()
        ),
    })?;
    let meta_path = s.root.join(FEDERATION_META);
    let trust_root_sha256 = hex::encode(sha2::Sha256::digest(&root_bytes));
    let held = std::fs::read(&meta_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<FederationMeta>(&b).ok())
        .filter(|m| m.url == url && m.trust_root_sha256 == trust_root_sha256);
    let mut client =
        pkg_fetch_blob::TufClient::with_root_bytes(url, &root_bytes).map_err(|e| Error::BaseSync {
            message: format!("{}: build TUF client for {url}: {e}", s.name),
        })?;
    if let Some(f) = held.as_ref().and_then(|m| m.floor.as_ref()) {
        client = client
            .with_trusted_versions(pkg_fetch_blob::TrustedVersions {
                root: f.root,
                timestamp: f.timestamp,
                snapshot: f.snapshot,
                targets: f.targets,
            })
            .with_trusted_root_digest(f.root, f.root_sha256.clone());
    }
    let view = client.refresh().map_err(|e| {
        // A floor that refuses a peer deliberately recreated under the same
        // pinned root has one way out; say it rather than leave it to be found.
        let hint = if held.as_ref().is_some_and(|m| m.floor.is_some()) {
            format!(
                " (if {url} was deliberately recreated, remove {} to sync it as first contact)",
                meta_path.display()
            )
        } else {
            String::new()
        };
        Error::BaseSync {
            message: format!("{}: verify metadata chain from {url}: {e}{hint}", s.name),
        }
    })?;
    let timestamp_version = view.verified.timestamp.version;

    // Skip-if-unchanged: `.federation-meta` holds the upstream timestamp
    // version of the last sync that fully completed + validated (written
    // last). If it matches, nothing to do -- the cheap poll no-op.
    if !force {
        if let Ok(bytes) = std::fs::read(&meta_path) {
            if serde_json::from_slice::<FederationMeta>(&bytes)
                .ok()
                .map(|m| m.timestamp_version)
                == Some(timestamp_version)
            {
                return Ok(RepoSyncReport {
                    name: s.name.clone(),
                    url: url.to_string(),
                    manifests: 0,
                    blobs_fetched: 0,
                    blobs_reused: 0,
                    blobs_deferred: 0,
                    skipped: 0,
                    bytes_fetched: 0,
                    validate_missing: 0,
                    validate_orphan: 0,
                    timestamp_version,
                    up_to_date: true,
                });
            }
        }
    }

    let store = pkg_fetch_blob::HttpStore::new(url)
        .map_err(|e| Error::BaseSync {
            message: format!("{}: build blob store for {url}: {e}", s.name),
        })?
        .with_max_bytes(BASE_SYNC_MAX_BLOB_BYTES);

    let view_root = &s.root;
    std::fs::create_dir_all(view_root).map_err(|e| Error::BaseSync {
        message: format!("{}: create view dir {}: {e}", s.name, view_root.display()),
    })?;

    let mut manifests = 0usize;
    let mut blobs_fetched = 0usize;
    let mut blobs_reused = 0usize;
    let mut blobs_deferred = 0usize;
    let mut bytes_fetched = 0u64;
    let mut skipped = 0usize;
    let mut seen_blobs: BTreeSet<String> = BTreeSet::new();
    let mut written_keys: BTreeSet<String> = BTreeSet::new();

    // A producer past the current.json split lists its manifests there, not
    // in targets.json, which then carries only the index files. Reading
    // targets.json alone saw an empty upstream and recorded it as synced.
    let current = client.fetch_current(&view).map_err(|e| Error::BaseSync {
        message: format!("{}: fetch/verify {}: {e}", s.name, pkg_fetch_blob::CURRENT_TARGET_KEY),
    })?;
    let keys: Vec<String> = match &current {
        Some(map) => map.pkg_meta_keys().cloned().collect(),
        None => view.pkg_meta_keys().cloned().collect(),
    };
    if keys.is_empty() {
        return Err(Error::BaseSync {
            message: format!(
                "{}: {url} lists no pkg-meta in targets.json or current.json -- refusing to \
                 record an empty floor as synced",
                s.name
            ),
        });
    }
    let mut marker = SyncMarker::start(view_root, &s.name, timestamp_version, keys.len());
    for key in &keys {
        marker.advance();
        if !is_plain_key(key) {
            return Err(Error::BaseSync {
                message: format!("{}: refusing target key {key:?}: not a plain relative path", s.name),
            });
        }
        // A build base only needs build-relevant subpackages. Skip the
        // debuginfo/doc/translation classes entirely -- neither the
        // pkg-meta nor its (often multi-GB) payload is mirrored, so
        // Repo::validate sees no dangling reference.
        if is_skip_class(key) {
            skipped += 1;
            continue;
        }
        // Fetch + verify the pkg-meta against whichever signed map listed it.
        let bytes = match &current {
            Some(map) => client.fetch_mapped_bytes(map, pkg_fetch_blob::CURRENT_TARGET_KEY, key),
            None => client.fetch_target_bytes(&view, key),
        }
        .map_err(|e| Error::BaseSync {
                message: format!("{}: fetch/verify {key}: {e}", s.name),
            })?;
        // The TUF key IS the repo-relative path; write it into the view.
        let dest = view_root.join(key);
        write_atomic_mkdir(&dest, &bytes, &s.name)?;
        written_keys.insert(key.clone());
        manifests += 1;

        // Resolve the payload blob (content-addressed; one blob may back
        // several manifests, so dedup within this pass).
        let manifest = pkg_format::parse(&bytes).map_err(|e| Error::BaseSync {
            message: format!("{}: parse {key}: {e}", s.name),
        })?;
        let sha = manifest.payload.sha256;
        if !seen_blobs.insert(sha.clone()) {
            continue;
        }
        let view_blob = repo_layout::data_path(view_root, &sha).map_err(|e| Error::BaseSync {
            message: format!("{}: invalid payload sha256 {sha} in {key}: {e}", s.name),
        })?;
        let cache_blob =
            autobuilder_core::cache_path(cache_root, &sha).map_err(|e| Error::BaseSync {
                message: format!("{}: cache path for {sha}: {e}", s.name),
            })?;

        // Download into the shared cache only on a cache miss (dedup across
        // upstreams). fetch_to streams through a sha256 verifier and only
        // lands the bytes once the body EOFs with the expected hash. An
        // on-demand view leaves a miss to the build that installs it (see
        // crate::floor_fetch) but still links whatever the cache holds.
        if cache_blob.exists() {
            blobs_reused += 1;
        } else if s.payloads == PayloadSync::OnDemand {
            blobs_deferred += 1;
            continue;
        } else {
            mkdir_parent(&cache_blob, &s.name)?;
            let n =
                pkg_fetch_blob::fetch_to(&store, &sha, &cache_blob).map_err(|e| Error::BaseSync {
                    message: format!("{}: fetch payload {sha}: {e}", s.name),
                })?;
            blobs_fetched += 1;
            bytes_fetched += n;
        }

        // Link the cache blob into this upstream's view (idempotent).
        if !view_blob.exists() {
            link_into_view(&cache_blob, &view_blob, &s.name)?;
        }
    }

    // Prune view content the new targets no longer list (an upstream
    // version bump leaves the old pkg-meta + blob behind otherwise). This
    // keeps the view exactly current -- so the build never resolves a stale
    // version, Repo::validate stays clean, and unlinking a stale view blob
    // drops its cache blob toward the unreferenced (nlink==1) state the
    // federation GC reaps.
    prune_view(view_root, &written_keys, &seen_blobs, &s.name)?;

    // Gate: the view must validate as a coherent local repo -- every
    // pkg-meta's payload present, no unreferenced blobs.
    let repo = repo_server::Repo::open(view_root).map_err(|e| Error::BaseSync {
        message: format!("{}: open view {}: {e}", s.name, view_root.display()),
    })?;
    let report = repo.validate().map_err(|e| Error::BaseSync {
        message: format!("{}: validate view {}: {e}", s.name, view_root.display()),
    })?;

    // Record the sync last: its presence+matching version is what lets the
    // next poll skip. Written only after validate passes, so an interrupted
    // sync (no/old marker) always re-syncs. Also self-describes the base for
    // the topology UI.
    let seen = client.observed_versions();
    let root_sha256 = client.trusted_root_digest().map_err(|e| Error::BaseSync {
        message: format!("{}: digest the trusted root: {e}", s.name),
    })?;
    let meta = FederationMeta {
        url: url.to_string(),
        trust_root_sha256,
        timestamp_version,
        synced_at: crate::clock::now_rfc3339(),
        floor: Some(Floor {
            root: seen.root,
            timestamp: seen.timestamp,
            snapshot: seen.snapshot,
            targets: seen.targets,
            root_sha256,
        }),
    };
    let meta_bytes = serde_json::to_vec_pretty(&meta).map_err(|e| Error::BaseSync {
        message: format!("{}: encode federation meta: {e}", s.name),
    })?;
    repo_layout::atomic_write(&meta_path, &meta_bytes).map_err(|e| Error::BaseSync {
        message: format!("{}: write {}: {e}", s.name, meta_path.display()),
    })?;

    Ok(RepoSyncReport {
        name: s.name.clone(),
        url: url.to_string(),
        manifests,
        blobs_fetched,
        blobs_reused,
        blobs_deferred,
        skipped,
        bytes_fetched,
        // An on-demand view lacks payloads by design; an orphan is still wrong.
        validate_missing: match s.payloads {
            PayloadSync::OnDemand => 0,
            PayloadSync::Mirror => report.missing_blobs.len(),
        },
        validate_orphan: report.orphan_blobs.len(),
        timestamp_version,
        up_to_date: false,
    })
}

/// Remove view content the current sync did not (re)write: pkg-metas whose
/// key is not in `live_keys` and `data/` blobs whose sha is not in
/// `live_shas`. Leaves the view exactly reflecting the current targets.
fn prune_view(
    view_root: &Path,
    live_keys: &BTreeSet<String>,
    live_shas: &BTreeSet<String>,
    name: &str,
) -> Result<(), Error> {
    let pkgs = view_root.join("pkgs");
    if pkgs.is_dir() {
        for p in repo_layout::pkg_meta_paths(&pkgs) {
            let p = p.map_err(|e| Error::BaseSync {
                message: format!("{name}: walk {}: {e}", pkgs.display()),
            })?;
            let key = p.strip_prefix(view_root).unwrap_or(&p).to_string_lossy();
            if !live_keys.contains(key.as_ref()) {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    let data = view_root.join("data");
    if data.is_dir() {
        // Content-addressed 2-level shard tree: data/<ab>/<cd>/<sha>.
        for ab in read_dir_paths(&data)? {
            for cd in read_dir_paths(&ab)? {
                for blob in read_dir_paths(&cd)? {
                    let sha = blob
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if !live_shas.contains(&sha) {
                        let _ = std::fs::remove_file(&blob);
                    }
                }
            }
        }
    }
    // Removing stale pkg-metas/blobs leaves their now-empty subpkg/shard dirs
    // behind; a run of version bumps would otherwise accumulate them. Sweep
    // them bottom-up so the view mirrors exactly the current targets.
    remove_empty_dirs_below(&pkgs);
    remove_empty_dirs_below(&data);
    Ok(())
}

/// Remove now-empty directories beneath `root` (bottom-up), leaving `root`
/// itself in place. `remove_dir` only succeeds on an empty dir, so a dir still
/// holding a live pkg-meta or blob is kept; recursing before the removal makes
/// it bottom-up, so a chain of emptied ancestors collapses in one pass.
fn remove_empty_dirs_below(root: &Path) {
    for sub in read_dir_paths(root).unwrap_or_default() {
        if sub.is_dir() {
            remove_empty_dirs_below(&sub);
            let _ = std::fs::remove_dir(&sub);
        }
    }
}

fn read_dir_paths(dir: &Path) -> Result<Vec<std::path::PathBuf>, Error> {
    let mut out = Vec::new();
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return Ok(out),
    };
    for e in rd.flatten() {
        out.push(e.path());
    }
    Ok(out)
}

fn write_atomic_mkdir(dest: &Path, bytes: &[u8], name: &str) -> Result<(), Error> {
    mkdir_parent(dest, name)?;
    repo_layout::atomic_write(dest, bytes).map_err(|e| Error::BaseSync {
        message: format!("{name}: write {}: {e}", dest.display()),
    })
}

fn mkdir_parent(path: &Path, name: &str) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| Error::BaseSync {
            message: format!("{name}: create {}: {e}", parent.display()),
        })?;
    }
    Ok(())
}

/// Link a cache blob into a view's `data/` tree. Immutable content-addressed
/// blobs on the same filesystem -> a hardlink shares the cache's storage at
/// zero cost and lets the OS refcount (the cache blob and every view that
/// links it are hardlinks to one inode). This realizes the content-addressed
/// cache + shared-storage repo-view model; a btrfs reflink would work too but
/// costs a subprocess/ioctl per blob for no gain on immutable data. Falls
/// back to a plain copy only if the link fails (e.g. cache and view somehow
/// land on different filesystems).
pub(crate) fn link_into_view(cache_blob: &Path, view_blob: &Path, name: &str) -> Result<(), Error> {
    mkdir_parent(view_blob, name)?;
    match std::fs::hard_link(cache_blob, view_blob) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(_) => {
            std::fs::copy(cache_blob, view_blob)
                .map(|_| ())
                .map_err(|e| Error::BaseSync {
                    message: format!(
                        "{name}: link/copy {} -> {}: {e}",
                        cache_blob.display(),
                        view_blob.display()
                    ),
                })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::os::unix::fs::MetadataExt;

    fn sha(prefix: &str) -> String {
        format!("{prefix}{}", "0".repeat(64 - prefix.len()))
    }

    #[test]
    fn a_file_in_the_parent_path_fails_the_write_naming_the_base() {
        let tmp = tempfile::tempdir().unwrap();
        let blocker = tmp.path().join("pkgs");
        std::fs::write(&blocker, b"not a dir").unwrap();
        let err = write_atomic_mkdir(&blocker.join("a/pkg-meta"), b"x", "Base").unwrap_err();
        assert!(matches!(&err, Error::BaseSync { message } if message.starts_with("Base: create ")), "{err}");
    }

    /// A Config carrying only what `sync_all` reads: state_dir + stage_repos.
    fn test_config(state_dir: &std::path::Path, stage_repos: Vec<StageRepoConfig>) -> Config {
        Config {
            socket_path: state_dir.join("api.sock"),
            state_dir: state_dir.to_path_buf(),
            cache_dir: state_dir.join("cache"),
            max_parallel_builds: 1,
            worker_mode: crate::WorkerMode::Noop,
            worker_run_pipeline: false,
            auth_verify_key_hex: "00".repeat(32),
            registries: Vec::new(),
            stage_repos,
            scratch_buildroot_repo: "stage0".into(),
            attestation_key_seed_hex: None,
            scratch_repo_root: None,
            license_reference_dir: None,
            seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
            gc: Default::default(),
            interrupt_retry_cap: 3,
            trust: Default::default(),
            alerts: Default::default(),
            repro_tests: Default::default(),
            package_tests: Default::default(),
            retention: Default::default(),
            converge: Default::default(),
            federation: Default::default(),
            compose: Default::default(),
            trust_key_dir: None,
        }
    }

    fn remote(name: &str, state: &std::path::Path) -> StageRepoConfig {
        StageRepoConfig {
            name: name.into(),
            root: state.join(format!("upstream/{name}")),
            url: Some("http://127.0.0.1:1/never-reached/".into()),
            // Deliberately absent: sync_one reads the pinned anchor first, so
            // this fails before any network call. That IS the live failure
            // mode -- a base declared but never anchored.
            trust_root_path: state.join(format!("trust/{name}.root.json")),
            retention_days: 30,
            kind: crate::config::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: None,
            primary: false,
            buildroot_repo: None,
            watch_upstream: false,
            watch_cve: false,
            watch_bump: false,
            watch_malware: true,
            scratch_floor: false,
            ..Default::default()
        }
    }

    /// Regression: sync_all used to `?` on the first failing base, so one
    /// un-anchored repo stopped every base after it in config order from
    /// syncing at all -- mirrors going stale with nothing but an hourly log
    /// line to say so. Every remote must be attempted and every failure
    /// reported.
    #[test]
    fn sync_all_attempts_every_remote_and_collects_failures() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().to_path_buf();
        let cfg = test_config(&state, vec![remote("Broken", &state), remote("AlsoBroken", &state)]);

        let report = sync_all(&cfg, false).expect("a per-repo failure is not a pass failure");
        assert!(report.repos.is_empty());
        let names: Vec<&str> = report.failures.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["Broken", "AlsoBroken"], "both must be attempted");
        assert!(
            report.failures[0].message.contains("trust root"),
            "the message must name the missing anchor: {}",
            report.failures[0].message
        );
    }

    #[test]
    fn sync_all_without_any_remote_is_still_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = test_config(tmp.path(), Vec::new());
        assert!(sync_all(&cfg, false).is_err());
    }

    #[test]
    fn subpkg_class_is_the_third_path_segment() {
        assert_eq!(
            subpkg_class("pkgs/acl/lang/en/2.4.0/3/noarch/pkg-meta"),
            Some("lang")
        );
        assert_eq!(
            subpkg_class("pkgs/foo/bin/1.0.0/1/x86_64/pkg-meta"),
            Some("bin")
        );
        // Fewer than three segments -> no class.
        assert_eq!(subpkg_class("pkgs/foo"), None);
    }

    #[test]
    fn is_skip_class_matches_only_non_build_classes() {
        // Skipped: debuginfo / docs / translations / sources.
        for c in SKIP_SUBPKG_CLASSES {
            let key = format!("pkgs/foo/{c}/1.0.0/1/x86_64/pkg-meta");
            assert!(is_skip_class(&key), "{c} should be skipped");
        }
        // Kept: the build-relevant classes a sysroot actually installs.
        for c in ["bin", "lib", "dev", "staticdev", "data"] {
            let key = format!("pkgs/foo/{c}/1.0.0/1/x86_64/pkg-meta");
            assert!(!is_skip_class(&key), "{c} should be kept");
        }
        // A key with no class segment is not skipped (nothing to match).
        assert!(!is_skip_class("pkgs/foo"));
    }

    #[test]
    fn is_plain_key_refuses_traversal_and_absolute_keys() {
        for bad in [
            "pkgs/../x/pkg-meta",
            "pkgs/../../../home/x/pkg-meta",
            "/pkgs/foo/pkg-meta",
            "pkgs/foo\0/pkg-meta",
        ] {
            assert!(!is_plain_key(bad), "{bad}");
        }
        assert!(is_plain_key("pkgs/m4/bin/1.0/1/x86_64/pkg-meta"));
        assert!(is_plain_key("pkgs/gettext/lang/en\\x40boldquot/1.0/1/noarch/pkg-meta"));
    }

    #[test]
    fn federation_meta_roundtrips_and_drives_the_skip_decision() {
        let meta = FederationMeta {
            url: "http://peer.example/repo".into(),
            trust_root_sha256: "deadbeef".into(),
            timestamp_version: 42,
            synced_at: "2026-07-13T00:00:00Z".into(),
            floor: None,
        };
        let bytes = serde_json::to_vec(&meta).unwrap();

        // Same version -> the poll no-op skip fires.
        let parsed = serde_json::from_slice::<FederationMeta>(&bytes).ok();
        assert_eq!(parsed.map(|m| m.timestamp_version), Some(42));
        // A bumped upstream version does not match -> re-sync.
        let parsed = serde_json::from_slice::<FederationMeta>(&bytes).ok();
        assert_ne!(parsed.map(|m| m.timestamp_version), Some(43));
        // A corrupt marker parses to None -> always re-sync (never skips).
        assert!(serde_json::from_slice::<FederationMeta>(b"{not json").is_err());
    }

    #[test]
    fn prune_view_keeps_live_content_and_drops_the_rest() {
        let tmp = tempfile::tempdir().unwrap();
        let view = tmp.path();

        let live_key = "pkgs/foo/bin/1.0.0/1/x86_64/pkg-meta";
        let stale_key = "pkgs/bar/bin/2.0.0/1/x86_64/pkg-meta";
        write_atomic_mkdir(&view.join(live_key), b"live", "t").unwrap();
        write_atomic_mkdir(&view.join(stale_key), b"stale", "t").unwrap();

        let live_sha = sha("aa");
        let stale_sha = sha("bb");
        let live_blob = repo_layout::data_path(view, &live_sha).unwrap();
        let stale_blob = repo_layout::data_path(view, &stale_sha).unwrap();
        write_atomic_mkdir(&live_blob, b"L", "t").unwrap();
        write_atomic_mkdir(&stale_blob, b"S", "t").unwrap();

        let live_keys: BTreeSet<String> = [live_key.to_string()].into_iter().collect();
        let live_shas: BTreeSet<String> = [live_sha.clone()].into_iter().collect();
        prune_view(view, &live_keys, &live_shas, "t").unwrap();

        assert!(view.join(live_key).exists(), "live pkg-meta kept");
        assert!(!view.join(stale_key).exists(), "stale pkg-meta dropped");
        assert!(live_blob.exists(), "live blob kept");
        assert!(!stale_blob.exists(), "stale blob dropped");

        // The stale entries' now-empty parent dirs are swept; the live ones' stay.
        assert!(!view.join("pkgs/bar").exists(), "emptied subpkg dir removed");
        assert!(!view.join("data/bb").exists(), "emptied shard dir removed");
        assert!(view.join("pkgs/foo/bin").exists(), "live subpkg dir kept");
        assert!(view.join("data/aa").exists(), "live shard dir kept");
    }

    #[test]
    fn prune_view_on_empty_view_is_a_noop() {
        let tmp = tempfile::tempdir().unwrap();
        // No pkgs/ or data/ yet -- must not error.
        prune_view(tmp.path(), &BTreeSet::new(), &BTreeSet::new(), "t").unwrap();
    }

    #[test]
    fn link_into_view_hardlinks_and_shares_the_inode() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_blob = tmp.path().join("cache/aa/00/blob");
        write_atomic_mkdir(&cache_blob, b"payload", "t").unwrap();
        let view_blob = tmp.path().join("view/data/aa/00/blob");

        link_into_view(&cache_blob, &view_blob, "t").unwrap();

        assert!(view_blob.exists());
        assert_eq!(std::fs::read(&view_blob).unwrap(), b"payload");
        // Same filesystem -> a hardlink: nlink==2 and one shared inode.
        let cm = std::fs::metadata(&cache_blob).unwrap();
        let vm = std::fs::metadata(&view_blob).unwrap();
        assert_eq!(vm.nlink(), 2);
        assert_eq!(cm.ino(), vm.ino());
    }

    #[test]
    fn link_into_view_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_blob = tmp.path().join("cache/aa/00/blob");
        write_atomic_mkdir(&cache_blob, b"payload", "t").unwrap();
        let view_blob = tmp.path().join("view/data/aa/00/blob");

        link_into_view(&cache_blob, &view_blob, "t").unwrap();
        // A second link onto an existing view blob is AlreadyExists -> Ok.
        link_into_view(&cache_blob, &view_blob, "t").unwrap();
        assert_eq!(std::fs::read(&view_blob).unwrap(), b"payload");
    }

    #[test]
    fn link_into_view_errors_when_source_is_absent() {
        let tmp = tempfile::tempdir().unwrap();
        // Neither hardlink nor the copy fallback can source a missing blob.
        let missing = tmp.path().join("cache/aa/00/gone");
        let view_blob = tmp.path().join("view/data/aa/00/gone");
        assert!(matches!(
            link_into_view(&missing, &view_blob, "t"),
            Err(Error::BaseSync { .. })
        ));
    }

    /// Serves the files under `root` by request path, 404 for anything else.
    fn serve_dir(root: std::path::PathBuf) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").trim_start_matches('/');
                match std::fs::read(root.join(path)) {
                    Ok(body) => {
                        let _ = write!(
                            s,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(&body);
                    }
                    Err(_) => {
                        let _ = write!(
                            s,
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                    }
                }
            }
        });
        url
    }

    /// A signed upstream as our own publisher lays one down: `m4/bin`
    /// published, and pinned into the current set only when `pinned`.
    fn published_upstream(dir: &std::path::Path, pinned: bool) -> std::path::PathBuf {
        use crate::publisher::StageRepoPublisher;
        use pkg_format::*;
        let root = dir.join("upstream");
        let payload = dir.join("payload");
        std::fs::write(&payload, b"payload bytes").unwrap();
        let sha = hex::encode(sha2::Sha256::digest(b"payload bytes"));
        let m = Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: "m4".into(),
                subpkg: "bin".into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef { algorithm: "tar.zst".into(), sha256: sha.clone(), size: 13 },
            deps: Default::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Default::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        };
        let signer =
            pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_bytes([7; 32])).expect("signer");
        let p = crate::FilesystemPublisher::new([("Up".to_string(), root.clone())])
            .with_tuf_signer("Up", signer);
        let repo = crate::StageRepoName::from("Up");
        p.publish_layer(
            &repo,
            &[crate::PublishItem {
                manifest_bytes: pkg_format::write(&m),
                payload_path: payload,
                artifact: crate::ArtifactRef {
                    name: "m4".into(),
                    subpkg: "bin".into(),
                    version: "1.0".into(),
                    release: 1,
                    arch: "x86_64".into(),
                    sha256: sha,
                },
            }],
            &crate::RunId::from("R1"),
        )
        .unwrap();
        let pins: std::collections::BTreeMap<String, (String, u32)> = if pinned {
            [("m4".to_string(), ("1.0".to_string(), 1))].into()
        } else {
            Default::default()
        };
        p.publish_provisional_pins(&repo, &pins, &pins).unwrap();
        root
    }

    fn federate(tmp: &std::path::Path, upstream: &std::path::Path) -> Config {
        let state = tmp.join("state");
        let trust = state.join("trust/Up.root.json");
        std::fs::create_dir_all(trust.parent().unwrap()).unwrap();
        std::fs::copy(upstream.join("metadata/1.root.json"), &trust).unwrap();
        test_config(
            &state,
            vec![StageRepoConfig {
                name: "Up".into(),
                root: state.join("view/Up"),
                url: Some(serve_dir(upstream.to_path_buf())),
                payloads: PayloadSync::OnDemand,
                trust_root_path: trust,
                ..Default::default()
            }],
        )
    }

    /// Regression: a producer past the current.json split lists its
    /// manifests there and none in targets.json. base-sync read targets.json
    /// alone, synced zero manifests from the public Sandcastle repos, and
    /// recorded that as a completed sync.
    #[test]
    fn manifests_listed_only_in_current_json_are_synced() {
        let tmp = tempfile::tempdir().unwrap();
        let upstream = published_upstream(tmp.path(), true);
        let targets = std::fs::read_to_string(upstream.join("metadata/targets.json")).unwrap();
        assert!(!targets.contains("/pkg-meta"), "fixture must be past the split");

        let cfg = federate(tmp.path(), &upstream);
        let report = sync_all(&cfg, false).unwrap();
        assert!(report.failures.is_empty(), "{:?}", report.failures.first().map(|f| &f.message));
        assert_eq!(report.repos[0].manifests, 1);
        assert_eq!(report.repos[0].blobs_deferred, 1);
        assert!(cfg.stage_repos[0].root.join("pkgs/m4/bin/1.0/1/x86_64/pkg-meta").is_file());
    }

    #[test]
    fn first_sync_reads_the_markers_a_sync_leaves() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(first_sync(tmp.path()), FirstSync::NotStarted);
        let marker = SyncMarker::start(tmp.path(), "Up", 7, 3);
        assert_eq!(first_sync(tmp.path()), FirstSync::Running { done: 0, total: 3 });
        std::fs::write(tmp.path().join(FEDERATION_SYNC), b"torn").unwrap();
        assert_eq!(first_sync(tmp.path()), FirstSync::Running { done: 0, total: 0 });
        std::fs::write(tmp.path().join(FEDERATION_META), b"{}").unwrap();
        assert_eq!(first_sync(tmp.path()), FirstSync::Done);
        drop(marker);
    }

    #[test]
    fn a_sync_in_flight_is_marked_at_the_view_root_until_it_ends() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(FEDERATION_SYNC);
        let mut marker = SyncMarker::start(tmp.path(), "Up", 7, 3);
        let read = || serde_json::from_slice::<SyncProgress>(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!((read().timestamp_version, read().done, read().total), (7, 0, 3));

        marker.written -= SYNC_PROGRESS_WRITE_EVERY;
        marker.advance();
        assert_eq!(read().done, 1);
        drop(marker);
        assert!(!path.exists());
    }

    #[test]
    fn an_unchanged_upstream_is_a_no_op_until_forced() {
        let tmp = tempfile::tempdir().unwrap();
        let upstream = published_upstream(tmp.path(), true);
        let cfg = federate(tmp.path(), &upstream);
        let first = sync_all(&cfg, false).unwrap();
        assert!(!first.repos[0].up_to_date);
        assert!(cfg.stage_repos[0].root.join(FEDERATION_META).is_file());
        assert!(!cfg.stage_repos[0].root.join(FEDERATION_SYNC).exists());

        let second = sync_all(&cfg, false).unwrap();
        assert!(second.repos[0].up_to_date);
        assert_eq!(second.repos[0].manifests, 0);

        let forced = sync_all(&cfg, true).unwrap();
        assert!(!forced.repos[0].up_to_date);
        assert_eq!(forced.repos[0].manifests, 1);
    }

    /// The marker's floor is what a replayed older upstream set is checked
    /// against: one below it fails the sync instead of rewriting the view.
    #[test]
    fn a_sync_refuses_an_upstream_older_than_the_last_one_it_trusted() {
        let tmp = tempfile::tempdir().unwrap();
        let upstream = published_upstream(tmp.path(), true);
        let cfg = federate(tmp.path(), &upstream);
        sync_all(&cfg, false).unwrap();
        let meta_path = cfg.stage_repos[0].root.join(FEDERATION_META);
        let mut meta: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
        let ts = meta["floor"]["timestamp"].as_u64().expect("a sync records its floor");
        assert_eq!(meta["timestamp_version"].as_u64(), Some(ts));
        meta["floor"]["timestamp"] = (ts + 10).into();
        std::fs::write(&meta_path, serde_json::to_vec(&meta).unwrap()).unwrap();

        let report = sync_all(&cfg, true).unwrap();
        let msg = &report.failures.first().expect("a replay must fail the sync").message;
        assert!(msg.contains("went backwards"), "{msg}");
        assert!(msg.contains(".federation-meta to sync it as first contact"), "{msg}");
    }

    #[test]
    fn a_mirror_fetches_into_the_cache_and_hardlinks_the_view() {
        let tmp = tempfile::tempdir().unwrap();
        let upstream = published_upstream(tmp.path(), true);
        let mut cfg = federate(tmp.path(), &upstream);
        cfg.stage_repos[0].payloads = PayloadSync::Mirror;
        let sha = hex::encode(sha2::Sha256::digest(b"payload bytes"));

        let first = sync_all(&cfg, false).unwrap();
        assert!(first.failures.is_empty(), "{:?}", first.failures.first().map(|f| &f.message));
        let r = &first.repos[0];
        assert_eq!((r.blobs_fetched, r.blobs_reused, r.blobs_deferred), (1, 0, 0));
        assert_eq!(r.bytes_fetched, 13);
        assert_eq!((r.validate_missing, r.validate_orphan), (0, 0));
        let cache_blob = autobuilder_core::cache_path(&cache_root_for(&cfg.cache_dir), &sha).unwrap();
        let view_blob = repo_layout::data_path(&cfg.stage_repos[0].root, &sha).unwrap();
        assert_eq!(
            std::fs::metadata(&cache_blob).unwrap().ino(),
            std::fs::metadata(&view_blob).unwrap().ino()
        );

        let again = sync_all(&cfg, true).unwrap();
        let r = &again.repos[0];
        assert_eq!((r.blobs_fetched, r.blobs_reused, r.bytes_fetched), (0, 1, 0));
    }

    #[test]
    fn an_upstream_with_no_current_manifest_is_not_recorded_as_synced() {
        let tmp = tempfile::tempdir().unwrap();
        let upstream = published_upstream(tmp.path(), false);
        let cfg = federate(tmp.path(), &upstream);
        let report = sync_all(&cfg, false).unwrap();
        assert_eq!(report.failures.len(), 1);
        assert!(report.failures[0].message.contains("lists no pkg-meta"), "{}", report.failures[0].message);
        assert!(!cfg.stage_repos[0].root.join(FEDERATION_META).exists());
    }

}
