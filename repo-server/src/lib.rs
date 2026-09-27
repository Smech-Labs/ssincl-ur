//! Repo writer: publish, retract, GC, and the signed TUF metadata roll.
//!
//! ### What's not in here (yet): the revert horizon
//!
//! A client can only revert to an artifact this repo still serves, so the
//! producer sets how far back a revert can reach. Right now that bound is
//! "everything ever published", and it is emergent rather than chosen.
//!
//! [`Repo::gc`] reaps only ORPHANS -- `data/` payloads no pkg-meta references.
//! A superseded build keeps its pkg-meta (demoted from `targets.json` to the
//! cold `archive.json`, but still on disk and still referencing its payload),
//! so it is never an orphan and never reaps.
//! [`Repo::retract_package_nvra`] is the only thing that drops a pkg-meta and
//! thereby lets a payload orphan, and nothing calls it on a schedule. Base
//! currently carries 19,567 archive targets against 1,671 current -- roughly
//! 17,900 superseded builds, every payload retained, ~187 GB in `data/`.
//!
//! So revert depth is unbounded by accident. The hazard is that whoever first
//! wires up periodic retraction will be setting the distro's revert guarantee
//! without necessarily realising that is what they are choosing.
//!
//! What is needed is a stated retention policy -- N generations, or T days, or
//! "every pin ever blessed" -- expressed the way source retention already is
//! ([`DEFAULT_SOURCES_COPYLEFT`] / [`DEFAULT_SOURCES_OTHER`]), driving
//! scheduled retraction of superseded builds. That policy IS the revert
//! guarantee; everything client-side is machinery on top of it. It also wants
//! to interact with the CVE lane: retaining a build known to be vulnerable is
//! a deliberate act, and a revert onto one should be answerable rather than
//! merely possible.
//!
//! ### What's not in here (yet): generation-stamped pin snapshots
//!
//! [`PROVISIONAL_PINS_FILE`] is a single mutable file: it always describes
//! now, and each roll overwrites the previous answer. Nothing records what the
//! pin set WAS, and the pin files carry no generation counter -- the only
//! monotonic value in the repo is the TUF `targets.json` version, which counts
//! rolls rather than naming a coherent published state.
//!
//! That makes whole-system revert inexpressible. Reverting one package needs
//! one artifact; reverting a system needs a POINT to converge onto, and a
//! client cannot reconstruct "what this repo pinned last Tuesday" from a file
//! that only ever holds today's answer.
//!
//! The proposal is to retain each rolled pin set immutably under
//! `metadata/pins/<generation>.json`, generation monotonic per repo, with the
//! current file becoming a pointer to the newest. Whole-system revert is then
//! one `Converge` per entry of generation N-1 -- no new client capability, no
//! new resolver goal, and the snapshot is signed and identical across every
//! machine consuming the repo. Retention of old generations is the same policy
//! question as above, and the two must agree: a pin snapshot naming artifacts
//! that have been retracted is worse than no snapshot, because it promises a
//! state the repo can no longer serve.
//!
//! This answers "go back to what the distro shipped on Tuesday". It does not
//! answer "undo what I just did" -- that one is machine-local and belongs to a
//! `pkg-state` transaction ledger. Both are wanted; neither subsumes the other.
//! `docs/design/downgrades.md` already recommends a monotonic
//! registry-generation along these lines.
//!
//! One limit worth stating wherever this gets a user-facing name: on an FHS
//! install, reverting the files does not revert the system. Triggers have
//! already run and a service that migrated its on-disk data format is not
//! un-migrated by restoring older binaries. The no-scriptlets install model
//! keeps this bounded -- there are no arbitrary `%post` scripts to un-run --
//! but "best-effort converge onto generation N" is the honest promise. Real
//! atomic rollback is what slices and images are for; see
//! `docs/design/install.md` on FHS trading atomicity for compatibility.

#![forbid(unsafe_code)]

pub mod error;
pub mod mirror;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use error::Error;

/// Default source-retention window for copyleft-licensed packages (~2 years):
/// the corresponding source of a copyleft binary must stay available well
/// beyond the binary's own lifetime. See `docs/design/repo.md` "Sources tree".
pub const DEFAULT_SOURCES_COPYLEFT: Duration = Duration::from_secs(2 * 365 * 24 * 60 * 60);

/// Default source-retention window for everything else (~6 months):
/// permissive, unknown, or unclassifiable licenses.
pub const DEFAULT_SOURCES_OTHER: Duration = Duration::from_secs(183 * 24 * 60 * 60);

/// Root-relative path (and TUF target key) of the current-version pointer a
/// stage repo publishes: a compact `name -> current N-V-R` map, stage-key-
/// signed by way of its hash in `targets.json`. It lives under `metadata/`
/// with the TUF role files (all `.json` control files share that home; the
/// repo root stays directories-only) even though it is a target, not a role.
/// The curated, release-key `pins.json` is a promotion-side artifact and is
/// not written here. See docs/design/repo.md and docs/design/stage-repo.md.
pub const PROVISIONAL_PINS_FILE: &str = "metadata/provisional_pins.json";

/// Root-relative path (and TUF target key) of the cold full-history index: the
/// complete `pkgs/.../pkg-meta` target map ever published, demoted to a single
/// hash-pinned target inside `targets.json`. `targets.json` itself carries only
/// the current pinned set (bounded); history-spanning reads fetch this and
/// verify it against its pinned hash. Not a signed TUF role. See
/// docs/design/repo.md "`targets.json` (current) vs `archive.json` (history)".
pub const ARCHIVE_FILE: &str = "metadata/archive.json";

/// The bounded CURRENT set, as a single hash-pinned target.
///
/// Same demotion `archive.json` performed for history, applied to the current
/// set: `targets.json` sits on the update hot path, and a client resolving a
/// pin reads four of its entries while carrying 20,139 `pkg-meta` hashes it
/// never looks at (4.25 MiB against Common, 2026-09-21). Those hashes live
/// here instead. See docs/design/repo.md, "`current.json`".
///
/// Transitional: the entries are written to BOTH this file and `targets.json`
/// until no deployed client resolves a `pkg-meta` key against `targets.json`.
/// Until they come out of `targets.json` the hot path still carries them, so
/// publishing this file enables the saving rather than banking it.
pub const CURRENT_FILE: &str = "metadata/current.json";

/// Root-relative path (and TUF target key) of the registry-authored package
/// sets pointer: `set name -> members`, hash-pinned inside `targets.json`
/// like the pins pointers, but a near-verbatim copy of the registry's set
/// definitions with NO built-ness gate (a set makes no claim about built
/// artifacts). Written by [`Repo::publish_sets`]; re-hashed on every roll so
/// it stays signed and current. See docs/design/repo.md "`sets.json`" and
/// docs/design/package-sets.md.
pub const SETS_FILE: &str = "metadata/sets.json";

/// Root-relative path (and TUF target key) of the **resolution index**: every
/// manifest in the current set, minus the `[[files]]` bulk, as one compressed
/// hash-pinned target.
///
/// A client resolving against this repo needs the header, payload ref and
/// deps of every current package and almost none of the file lists. Fetching
/// that as one target instead of one GET per `pkg-meta` is the difference
/// between a cold client being O(repo) and O(one file): on Common it is 2.84
/// MiB against 19,329 GETs totalling 114 MiB.
///
/// Rebuilt on every roll from the current set, reusing the previous index for
/// every target whose hash did not move -- so publishing one package parses
/// one manifest. Advisory, not authoritative: it is derived from the
/// `pkg-meta` targets that remain the source of truth, and a client that does
/// not find it (or refuses it) falls back to reading them. Format and
/// contract: [`pkg_format::index`].
pub const RESOLVE_INDEX_FILE: &str = "metadata/resolve-index";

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
    /// Number of buildroot-attestation record blobs under
    /// `provenance/` that parsed successfully.
    pub provenance_records: usize,
    /// Number of distinct record shas pointed at by a `provenance.toml`
    /// stub (the GC roots for the record store).
    pub referenced_records: usize,
    /// Record blobs in `provenance/` that no stub points at -- reapable
    /// by gc like an orphan payload blob.
    pub orphan_records: Vec<OrphanBlob>,
    /// Record blobs that could not be read or parsed. Non-fatal (their
    /// input shas can't be folded into the payload roots, so they are
    /// surfaced rather than silently trusted).
    pub malformed_records: Vec<PathBuf>,
    /// Stubs that point at a record sha with no blob in `provenance/` --
    /// a dangling pointer, the package's provenance is unreadable.
    pub missing_records: Vec<MissingRecord>,
    /// Record `[[output]]` entries with no matching pkg-meta in `pkgs/`
    /// -- the record claims an output this repo did not publish.
    pub missing_outputs: Vec<MissingOutput>,
    /// Total `[[input]]` entries across all parsed records.
    pub record_inputs_total: usize,
    /// Of `record_inputs_total`, how many resolve to a `data/` payload in
    /// THIS repo. The remainder are cross-repo (buildroot-chain) inputs,
    /// fetchable from sibling repos -- reported, not a failure.
    pub record_inputs_present_locally: usize,
    /// Number of upstream source-archive blobs under `sources/`.
    pub source_blobs: usize,
    /// Distinct source shas a provenance record pins (the GC roots for the
    /// source store): every schema-3 `[[source]].sha256` plus each record's
    /// primary `[recipe].source_sha256`.
    pub referenced_sources: usize,
    /// Source blobs in `sources/` that no record pins -- reapable by gc like
    /// an orphan payload blob.
    pub orphan_sources: Vec<OrphanBlob>,
    /// Schema-3 `[[source]]` shas with no blob in `sources/` -- the package's
    /// corresponding source is unavailable. Legacy (schema 1/2) records, whose
    /// primary source predates the `sources/` store, are not flagged here.
    pub missing_sources: Vec<MissingSource>,
    /// Record-rooted auxiliary stores: `recipes/`, `license-refs/`,
    /// `policies/`. Empty vectors when a store has no directory yet.
    pub aux_stores: Vec<AuxStoreReport>,
    /// Whether [`RESOLVE_INDEX_FILE`] agrees with the manifests it summarizes.
    /// `None` for a repo that publishes no index (it predates one, or has
    /// never rolled). See [`ResolveIndexCheck`].
    pub resolve_index: Option<ResolveIndexCheck>,
}

/// Whether the published resolution index still says what the current
/// `pkg-meta` targets say.
///
/// The index is DERIVED and clients resolve against it, so a publisher bug
/// would be signed-but-wrong: the hash pin proves the bytes are the ones the
/// repo meant to publish, not that they describe the packages correctly. The
/// trust boundary has not moved -- the same key already vouches for which
/// manifests are current -- but the blast radius of a producer bug has, and a
/// derived artifact nobody can re-derive is one nobody can audit.
///
/// So this re-derives it from the manifests and compares. `entries ==
/// current` and an empty `mismatched` is agreement.
#[derive(Debug, Clone, Default)]
pub struct ResolveIndexCheck {
    /// Entries the published index carries.
    pub entries: usize,
    /// Current `pkg-meta` targets it should have covered.
    pub current: usize,
    /// Current targets the index does not carry an entry for.
    pub missing: Vec<String>,
    /// Entries whose content differs from re-deriving the facet from the
    /// manifest on disk. Each is a `pkgs/...` target key.
    pub mismatched: Vec<String>,
    /// Entries naming a package that is not in the current set at all.
    pub unexpected: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MissingRecord {
    pub record_sha: String,
    pub stub_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct MissingSource {
    pub sha256: String,
    /// One provenance record that pins this source but whose blob is absent.
    pub referenced_by: PathBuf,
}

/// One content-addressed auxiliary store, rooted only by provenance records.
///
/// `recipes/`, `license-refs/` and `policies/` share a shape that differs from
/// `data/` and `sources/`: a blob is live exactly while some record on disk
/// pins it, with no license dimension and so no long retention window. They are
/// reported together rather than as three near-identical field triples, which
/// also means a seventh store costs a root-extractor and nothing else.
#[derive(Debug, Clone)]
pub struct AuxStoreReport {
    /// Store subdirectory: `recipes`, `license-refs`, `policies`.
    pub store: &'static str,
    /// Blobs present under the store.
    pub blobs: usize,
    /// Distinct shas the records pin.
    pub referenced: usize,
    /// Blobs no record pins -- reapable on the short window, like `data/`.
    pub orphans: Vec<OrphanBlob>,
    /// Shas a record pins whose blob is absent. A dangling pin: the record
    /// promises bytes the store cannot produce, which is what breaks an offline
    /// `pkg provenance rebuild`.
    pub missing: Vec<MissingSource>,
}

#[derive(Debug, Clone)]
pub struct MissingOutput {
    pub record_path: PathBuf,
    /// `name/subpkg/version/release/arch` of the unmatched output.
    pub output: String,
}

#[derive(Debug, Clone)]
pub struct OrphanBlob {
    pub sha256: String,
    pub path: PathBuf,
    pub mtime: SystemTime,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct MissingBlob {
    pub sha256: String,
    pub referenced_by: PathBuf,
}

#[derive(Debug, Clone, Default)]
pub struct GcStats {
    /// Number of orphan blobs deleted (payloads under `data/`, buildroot-
    /// attestation records under `provenance/`, and source archives under
    /// `sources/`).
    pub deleted: usize,
    /// Number of orphan blobs kept: either newer than the short retention
    /// window, or a stub-less provenance record still inside a rooted source's
    /// license window (holding that source alive).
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

/// The current-version pointer for a repo: `name -> current N-V-R`.
///
/// Authoritative and caller-supplied (the dispatcher builds it from registry
/// context). repo-server RECORDS it verbatim into
/// [`PROVISIONAL_PINS_FILE`]; it never derives a version by max-over-repo.
/// A pin may name an N-V-R with no build present yet (the repo-lags-registry
/// case) -- it is carried in the pins file regardless. One pin per name; the
/// map never contains a consumed repo's packages and the consume graph is
/// never resolved into it. The repo's own position in the stack IS published
/// alongside the map -- see [`PinSet::consumes`], which declares the edge
/// without resolving it. See docs/design/repo.md "Pins, the current set, and
/// the archive split".
#[derive(Debug, Clone, Default)]
pub struct PinSet {
    pub current: BTreeMap<String, Nvr>,
    /// The repos this repo sits on top of, by repo name, highest-precedence
    /// consumed repo first. `None` preserves whatever the last roll published,
    /// so a plain pins reconcile never drops the edge; `Some` sets it (an
    /// empty vec clears it).
    ///
    /// This is a repo-level fact published alongside the pin map, not part of
    /// it: the map still describes only this repo's own contents. Consumers
    /// need the edge to resolve a name across the stack, and it is the one
    /// thing they cannot derive from any repo's contents.
    pub consumes: Option<Vec<String>>,
    /// The product line this repo belongs to (`Sandcastle`, `Khufu`), or empty
    /// for a repo in none. `None` preserves the last roll's value, `Some` sets
    /// it, `Some("")` clears it -- the same three-way as [`Self::consumes`].
    ///
    /// Published so a consumer learns the repo's identity from a
    /// signature-verified file rather than guessing it from a URL path segment.
    /// It is also what makes [`Self::consumes`] unambiguous: an edge names a
    /// repo within the attesting repo's own stream, so a cross-stream layering
    /// edge has no encoding here.
    pub stream: Option<String>,
    /// This repo's own name (`Base`, `Common`), or empty when it states none.
    /// Same three-way as [`Self::stream`].
    ///
    /// A name is unique only within a stream -- two streams each have a `Base`
    /// -- so the identity a consumer keys on is the `(stream, name)` pair, and
    /// both halves have to be attested for the pair to be trustworthy.
    pub name: Option<String>,
}

/// A version-release pair -- the value side of a [`PinSet`] entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nvr {
    pub version: String,
    pub release: u64,
}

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

#[derive(Debug, Clone)]
pub struct RetractOutcome {
    /// `targets.json` keys removed (each is a
    /// `pkgs/<n>/<s>/<v>/<r>/<a>/pkg-meta` path-key).
    pub removed_target_keys: Vec<String>,
    /// Files removed from `pkgs/` on disk.
    pub removed_files: Vec<PathBuf>,
}

impl Repo {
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

        // missing_blobs is a MANIFEST-only property: a published pkg-meta
        // must have its payload on disk. Record inputs are deliberately
        // excluded -- a record's inputs mostly live in OTHER (buildroot)
        // repos, so treating an absent cross-repo input as "missing" here
        // would be a flood of false positives.
        let mut missing_blobs = Vec::new();
        for (sha, ref_path) in &referenced {
            if !on_disk_set.contains(sha) {
                missing_blobs.push(MissingBlob {
                    sha256: sha.clone(),
                    referenced_by: ref_path.clone(),
                });
            }
        }

        // Buildroot-attestation record store. Two roles:
        //   (a) every record's input payload_sha256 is an additional GC
        //       root for the PAYLOAD store, so a `data/` blob some local
        //       record needs (an overlay / same-stage input) is not reaped.
        //       Cross-repo inputs whose payloads live elsewhere are simply
        //       absent from this repo's data/, so this is a no-op for them;
        //       their retention is the buildroot repo's concern -- a chain
        //       property single-repo gc cannot enforce.
        //   (b) record blobs are themselves rooted on the per-output stubs;
        //       a record no stub points at is a provenance-orphan.
        let provenance_blobs = walk_provenance_blobs(&self.root)?;
        let provenance_shas: BTreeSet<String> =
            provenance_blobs.iter().map(|b| b.sha256.clone()).collect();

        // Parse each record once: fold its input shas into the GC roots
        // (role (a)) and keep the parsed record for the completeness checks.
        let mut record_input_shas: BTreeSet<String> = BTreeSet::new();
        let mut malformed_records = Vec::new();
        let mut parsed: Vec<(PathBuf, pkg_format::provenance::Record)> = Vec::new();
        for blob in &provenance_blobs {
            match std::fs::read_to_string(&blob.path)
                .ok()
                .and_then(|s| pkg_format::provenance::parse_record(&s).ok())
            {
                Some(rec) => {
                    for inp in &rec.input {
                        record_input_shas.insert(inp.payload_sha256.clone());
                    }
                    parsed.push((blob.path.clone(), rec));
                }
                None => malformed_records.push(blob.path.clone()),
            }
        }

        // A payload is an orphan only if NO manifest and NO local record
        // input references it.
        let mut orphan_blobs = Vec::new();
        for blob in &blobs_on_disk {
            if !referenced.contains_key(&blob.sha256)
                && !record_input_shas.contains(&blob.sha256)
            {
                orphan_blobs.push(OrphanBlob {
                    sha256: blob.sha256.clone(),
                    path: blob.path.clone(),
                    mtime: blob.mtime,
                    size: blob.size,
                });
            }
        }

        // Completeness: each record's claimed outputs must resolve to a
        // pkg-meta in this repo, and we report how much of its input set is
        // present locally (cross-repo inputs are external, not failures).
        let present_outputs: BTreeSet<String> = manifests
            .iter()
            .map(|(_, m)| {
                pkg_coord(
                    &m.package.name,
                    &m.package.subpkg,
                    &m.package.version,
                    m.package.release,
                    &m.package.arch,
                )
            })
            .collect();
        let mut missing_outputs = Vec::new();
        let mut record_inputs_total = 0usize;
        let mut record_inputs_present_locally = 0usize;
        for (rpath, rec) in &parsed {
            for out in &rec.output {
                let coord = pkg_coord(&out.name, &out.subpkg, &out.version, out.release, &out.arch);
                if !present_outputs.contains(&coord) {
                    missing_outputs.push(MissingOutput {
                        record_path: rpath.clone(),
                        output: coord,
                    });
                }
            }
            for inp in &rec.input {
                record_inputs_total += 1;
                if on_disk_set.contains(&inp.payload_sha256) {
                    record_inputs_present_locally += 1;
                }
            }
        }

        // Record-store roots + dangling-stub detection. The record sha each
        // output's provenance.toml stub points at; stubs sit beside pkg-meta,
        // so derive their paths from the manifests already walked. A stub
        // pointing at a sha with no record blob is a missing-record gap.
        let mut referenced_records: BTreeSet<String> = BTreeSet::new();
        let mut missing_records = Vec::new();
        for (mpath, _) in &manifests {
            let stub_path = mpath.with_file_name("provenance.toml");
            if let Ok(s) = std::fs::read_to_string(&stub_path) {
                if let Ok(stub) = pkg_format::provenance::parse_stub(&s) {
                    if let Some(sha) = stub.provenance.record_sha() {
                        referenced_records.insert(sha.to_string());
                        if !provenance_shas.contains(sha) {
                            missing_records.push(MissingRecord {
                                record_sha: sha.to_string(),
                                stub_path: stub_path.clone(),
                            });
                        }
                    }
                }
            }
        }
        let mut orphan_records = Vec::new();
        for blob in &provenance_blobs {
            if !referenced_records.contains(&blob.sha256) {
                orphan_records.push(OrphanBlob {
                    sha256: blob.sha256.clone(),
                    path: blob.path.clone(),
                    mtime: blob.mtime,
                    size: blob.size,
                });
            }
        }

        // Source-archive store (sources/). GC-rooted on the provenance
        // records' declared source shas: each record's primary
        // [recipe].source_sha256 (all schemas) plus every schema-3
        // [[source]].sha256. A source blob no record pins is an orphan.
        // Missing-source is reported only for schema-3 [[source]] entries --
        // records that promised to publish a source; a legacy record's
        // primary source predates the store and is not a gap here.
        let source_blobs = walk_sources_blobs(&self.root)?;
        let source_on_disk: BTreeSet<&String> =
            source_blobs.iter().map(|b| &b.sha256).collect();
        let mut source_roots: BTreeSet<String> = BTreeSet::new();
        let mut missing_sources = Vec::new();
        for (rpath, rec) in &parsed {
            if repo_layout::is_valid_sha256_hex(&rec.recipe.source_sha256) {
                source_roots.insert(rec.recipe.source_sha256.clone());
            }
            for s in &rec.sources {
                source_roots.insert(s.sha256.clone());
                if !source_on_disk.contains(&s.sha256) {
                    missing_sources.push(MissingSource {
                        sha256: s.sha256.clone(),
                        referenced_by: rpath.clone(),
                    });
                }
            }
        }
        let mut orphan_sources = Vec::new();
        for blob in &source_blobs {
            if !source_roots.contains(&blob.sha256) {
                orphan_sources.push(OrphanBlob {
                    sha256: blob.sha256.clone(),
                    path: blob.path.clone(),
                    mtime: blob.mtime,
                    size: blob.size,
                });
            }
        }

        // Record-rooted auxiliary stores. Same shape three times, so the roots
        // are the only thing that differs: a recipe bundle, the license
        // reference texts, and the flag policy each record pins.
        let aux_stores = vec![
            self.aux_store("recipes", &parsed, |rec, out| {
                if let Some(sha) = &rec.recipe.recipe_bundle_sha256 {
                    out.push(sha.clone());
                }
            })?,
            self.aux_store("license-refs", &parsed, |rec, out| {
                out.extend(rec.license_ref.iter().map(|l| l.sha256.clone()));
            })?,
            self.aux_store("policies", &parsed, |rec, out| {
                // Empty is the common case and means "built on the compiled-in
                // default", not a pin -- it must not become a root.
                if !rec.buildroot.probe_policy_sha256.is_empty() {
                    out.push(rec.buildroot.probe_policy_sha256.clone());
                }
            })?,
        ];

        Ok(ValidateReport {
            manifests: manifests.len(),
            referenced_blobs: referenced.len(),
            blobs_on_disk: blobs_on_disk.len(),
            orphan_blobs,
            missing_blobs,
            provenance_records: parsed.len(),
            referenced_records: referenced_records.len(),
            orphan_records,
            malformed_records,
            missing_records,
            missing_outputs,
            record_inputs_total,
            record_inputs_present_locally,
            source_blobs: source_blobs.len(),
            referenced_sources: source_roots.len(),
            orphan_sources,
            missing_sources,
            aux_stores,
            resolve_index: self.check_resolve_index(),
        })
    }

    /// Re-derive [`RESOLVE_INDEX_FILE`] from the manifests and compare. See
    /// [`ResolveIndexCheck`] for why a derived artifact has to be checkable.
    ///
    /// `None` when the repo publishes no index, or when `targets.json` cannot
    /// be read to say what the current set is -- there is nothing to compare
    /// against, which is not the same as a disagreement.
    fn check_resolve_index(&self) -> Option<ResolveIndexCheck> {
        let root = self.root.as_path();
        let bytes = std::fs::read(root.join(RESOLVE_INDEX_FILE)).ok()?;
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root.join("metadata/targets.json")).ok()?).ok()?;
        let signed: Targets = serde_json::from_value(doc.get("signed")?.clone()).ok()?;
        // Through the same rule a client reads by: current.json holds the set,
        // and comparing the index against targets.json instead would find it
        // disagreeing with an empty set on every published repo.
        let current: Vec<String> = load_current(root, &signed)
            .ok()?
            .into_keys()
            .filter(|k| pkg_tuf::is_pkg_meta_key(k))
            .collect();

        let mut out = ResolveIndexCheck { current: current.len(), ..Default::default() };
        // Undecodable is total disagreement, not a crash: every current target
        // is missing from it.
        let Some(entries) = pkg_format::index::decode(&bytes) else {
            out.missing = current;
            return Some(out);
        };
        out.entries = entries.len();

        let mut by_key: BTreeMap<String, Manifest> = entries
            .into_iter()
            .map(|m| {
                let key = repo_layout::pkgs_target_key(
                    &m.package.name,
                    &m.package.subpkg,
                    &m.package.version,
                    m.package.release.into(),
                    &m.package.arch,
                );
                (key, m)
            })
            .collect();

        for key in current {
            match by_key.remove(&key) {
                None => out.missing.push(key),
                Some(entry) => {
                    // The manifest is the source of truth; the entry has to be
                    // exactly what the shared facet makes of it.
                    let derived = std::fs::read(root.join(&key))
                        .ok()
                        .and_then(|b| pkg_format::index::facet(&b).ok());
                    match derived {
                        // An unreadable manifest cannot condemn the entry --
                        // validate reports that separately.
                        None => {}
                        Some(d) if d == entry => {}
                        Some(_) => out.mismatched.push(key),
                    }
                }
            }
        }
        out.unexpected = by_key.into_keys().collect();
        Some(out)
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
    ///
    /// When `pins` is supplied (and a `signer` is present), the roll also
    /// records the caller's current-version pointer into
    /// [`PROVISIONAL_PINS_FILE`] and hash-pins it as a TUF target in the same
    /// signed `targets.json`. The pins are recorded verbatim -- repo-server
    /// never derives a version by max-over-repo. An empty `items` with a
    /// non-`None` `pins` is a valid call: the registry-pin-change reconcile
    /// (re-point the pointer with no new artifact), symmetric for upgrade and
    /// downgrade. NOTE: this records the pin pointer additively; `targets.json`
    /// still enumerates every published pkg-meta (the current-set / archive
    /// split in docs/design/repo.md is a separate, later slice).
    pub fn publish_layer(
        &self,
        items: &[PublishItem],
        pins: Option<&PinSet>,
        signer: Option<&pkg_tuf::Signer>,
    ) -> Result<PublishOutcome, Error> {
        // An empty layer is a no-op UNLESS it carries a pin update to roll
        // (the reconcile) together with a signer to roll it under.
        if items.is_empty() && !(pins.is_some() && signer.is_some()) {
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
        if let Some(signer) = signer {
            ensure_signer_enrolled_if_rooted(root, signer)?;
        }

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

        if let Some(signer) = signer {
            roll_tuf_metadata(root, signer, items, pins)?;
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
        ensure_signer_enrolled(&meta_dir, signer)?;
        let mut targets =
            read_signed_or_init::<Targets>(&targets_path, |v| Targets::new(v, far_future_expires()))?;
        // The pkg-meta lives in the history index (archive.json); it is ALSO in
        // the current set if it is the current pinned N-V-R. Match over the
        // archive (the authoritative full set) and remove from both.
        let mut archive = load_archive(root)?;
        // The current set is current.json's now, so removing it from
        // targets.json no longer removes it from anywhere a client looks.
        let mut current = load_current(root, &targets)?;
        let previous_current = current_hashes(&current);

        let prefix = format!("pkgs/{name}/");
        let suffix = format!("/{version}/{release}/{arch}/pkg-meta");
        let matching: Vec<String> = archive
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

        for key in &matching {
            archive.remove(key);
            current.remove(key); // present only if it was current
            targets.targets.remove(key); // only on a repo mid-transition
        }

        // Rewrite archive.json and re-hash its target so targets.json pins the
        // post-retraction history.
        let archive_json = archive_bytes(&archive)?;
        let archive_path = root.join(ARCHIVE_FILE);
        repo_layout::atomic_write(&archive_path, &archive_json).map_err(|source| Error::Io {
            path: archive_path.clone(),
            source,
        })?;
        let mut archive_hashes = BTreeMap::new();
        archive_hashes.insert("sha256".to_string(), sha256_hex(&archive_json));
        targets.targets.insert(
            ARCHIVE_FILE.to_string(),
            TargetFile {
                length: archive_json.len() as u64,
                hashes: archive_hashes,
                custom: None,
            },
        );

        targets.version = next_version(&targets_path)?;
        targets.expires = far_future_expires();
        sync_current_index(root, &mut targets, &current)?;
        sync_resolve_index(root, &mut targets, &current, &previous_current)?;
        let signed_targets = signer.sign_role(targets).map_err(Error::tuf)?;
        let targets_bytes = signed_targets.to_json_bytes().map_err(Error::tuf)?;
        repo_layout::atomic_write(&targets_path, &targets_bytes).map_err(|source| Error::Io {
            path: targets_path.clone(),
            source,
        })?;
        roll_snapshot_and_timestamp(
            &meta_dir,
            signer,
            &signed_targets.signed,
            &targets_bytes,
        )?;

        // After the commit: a failed roll must leave the live chain's pkg-meta
        // in place, or it pins files that 404.
        let mut removed_files: Vec<PathBuf> = Vec::with_capacity(matching.len());
        for key in &matching {
            let path = root.join(key);
            if path.exists() {
                std::fs::remove_file(&path).map_err(|source| Error::Io {
                    path: path.clone(),
                    source,
                })?;
                removed_files.push(path);
            }
        }

        Ok(RetractOutcome {
            removed_target_keys: matching,
            removed_files,
        })
    }

    /// Scan one record-rooted auxiliary store: walk its sharded blobs, collect
    /// the shas the records pin via `roots`, and split the result into orphans
    /// (on disk, unpinned) and missing (pinned, absent).
    ///
    /// A store directory that does not exist yields an empty report rather than
    /// an error -- a repo that has never published a recipe bundle or a custom
    /// policy is not broken, it just has nothing there.
    fn aux_store(
        &self,
        store: &'static str,
        parsed: &[(PathBuf, pkg_format::provenance::Record)],
        roots: impl Fn(&pkg_format::provenance::Record, &mut Vec<String>),
    ) -> Result<AuxStoreReport, Error> {
        let blobs = walk_sharded_blobs(&self.root, store)?;
        let on_disk: BTreeSet<&String> = blobs.iter().map(|b| &b.sha256).collect();

        let mut referenced: BTreeSet<String> = BTreeSet::new();
        let mut missing = Vec::new();
        for (rpath, rec) in parsed {
            let mut shas = Vec::new();
            roots(rec, &mut shas);
            for sha in shas {
                if !on_disk.contains(&sha) {
                    missing.push(MissingSource {
                        sha256: sha.clone(),
                        referenced_by: rpath.clone(),
                    });
                }
                referenced.insert(sha);
            }
        }

        let orphans = blobs
            .iter()
            .filter(|b| !referenced.contains(&b.sha256))
            .map(|b| OrphanBlob {
                sha256: b.sha256.clone(),
                path: b.path.clone(),
                mtime: b.mtime,
                size: b.size,
            })
            .collect();

        Ok(AuxStoreReport {
            store,
            blobs: blobs.len(),
            referenced: referenced.len(),
            orphans,
            missing,
        })
    }

    /// Sweep orphan blobs: `data/` payloads referenced by no pkg-meta
    /// (and no local buildroot-attestation record's input) and
    /// `provenance/` records pointed at by no stub. `min_age` is a
    /// retention window: an orphan whose mtime is younger than `now -
    /// min_age` is left alone so an in-flight client can finish a
    /// download started just before retraction.
    ///
    /// Idempotent. Never touches a referenced blob. Walks `pkgs/` +
    /// `provenance/` fresh on every call -- refcount drift is impossible
    /// because there is no persistent refcount file.
    pub fn gc(&self, min_age: Duration) -> Result<GcStats, Error> {
        self.gc_with_source_retention(min_age, DEFAULT_SOURCES_COPYLEFT, DEFAULT_SOURCES_OTHER)
    }

    /// Like [`gc`](Self::gc), but with explicit source-retention windows.
    ///
    /// `data/` and truly-orphan `sources/` blobs reap on the short `min_age`
    /// window. The long, license-differentiated retention rides the provenance
    /// RECORD: a stub-less (retracted) record is held past `min_age` while it
    /// still roots a source within that source's window -- `sources_copyleft`
    /// for a copyleft package (all copyleft families: GPL/LGPL/AGPL/GFDL/MPL/
    /// EPL/...), `sources_other` otherwise (permissive, unknown, unparseable).
    /// The window is measured from the build's wall-clock `published` time (the
    /// record blob's mtime if `published` is unset). While such a record is
    /// held, the source it roots is not an orphan, so it survives; once the
    /// window elapses the record reaps and the source orphans and reaps on a
    /// following pass.
    pub fn gc_with_source_retention(
        &self,
        min_age: Duration,
        sources_copyleft: Duration,
        sources_other: Duration,
    ) -> Result<GcStats, Error> {
        // Share the publish advisory lock: an orphan blob seen by
        // validate() could belong to a publish in flight (pass 2 wrote
        // the blob, pass 3 has not yet written its referencing pkg-meta),
        // so scanning and deleting without the lock can corrupt it.
        let _lock = lock_repo(self.root.as_path())?;
        let report = self.validate()?;
        let now = SystemTime::now();
        let mut stats = GcStats::default();

        // Payload orphans (data/) and source orphans (sources/) reap on the
        // short window. A source is an orphan only when no record roots it, so
        // any blob a record still needs is never here; the long license window
        // lives on the record (below), not the blob.
        //
        // The record-rooted auxiliary stores (recipes/, license-refs/,
        // policies/) join the same window. They carry no license dimension --
        // a recipe bundle or a flag policy is a build input, not distributable
        // source -- so the long retention that holds a copyleft tarball has
        // nothing to say about them. Like sources, an entry here is already
        // known to be unpinned by any record on disk.
        let aux_orphans = report
            .aux_stores
            .iter()
            .flat_map(|a| a.orphans.iter());
        for orphan in report
            .orphan_blobs
            .iter()
            .chain(report.orphan_sources.iter())
            .chain(aux_orphans)
        {
            reap_orphan(orphan, now, min_age, &mut stats)?;
        }

        // Record orphans (no stub -- the package was retracted/superseded).
        // Held past min_age while still inside a rooted source's license
        // window; otherwise reaped like any orphan.
        for orphan in &report.orphan_records {
            if record_holds_source(&orphan.path, now, sources_copyleft, sources_other) {
                stats.kept_recent += 1;
                continue;
            }
            reap_orphan(orphan, now, min_age, &mut stats)?;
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

        // Payload sizes live on the history entries now (archive.json); the
        // current set copies them from there. Fill the archive.
        let mut archive = load_archive(root)?;
        for (key, tf) in archive.iter_mut() {
            if custom_has_payload_size(tf.custom.as_ref()) {
                out.already += 1;
                continue;
            }
            let bytes = match std::fs::read(root.join(key)) {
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
        // Persist the filled archive, then re-roll so the archive target hash
        // and the (custom-carrying) current set are re-signed together.
        let archive_json = archive_bytes(&archive)?;
        let archive_path = root.join(ARCHIVE_FILE);
        repo_layout::atomic_write(&archive_path, &archive_json).map_err(|source| Error::Io {
            path: archive_path.clone(),
            source,
        })?;
        roll_tuf_metadata(root, signer, &[], None)?;
        out.rolled = true;
        Ok(out)
    }

    /// One-time migration of a repo that predates the current/archive split:
    /// `targets.json` still carries every pkg-meta ever published and pins no
    /// `archive.json`. Writes an archive holding exactly those `pkgs/` entries
    /// and hash-pins it, leaving every entry in `targets.json` where it is, so
    /// each reader of the current set sees the keys it saw before.
    ///
    /// Not a [`roll_tuf_metadata`]: that roll folds `targets.json` into the
    /// archive and rebuilds the current set from the pins, and a pre-split repo
    /// has no pins file, so the set it rebuilt would be empty. What this buys is
    /// an archive [`Repo::retract_package_nvra`] can match against.
    ///
    /// Done is judged by the pin, not the file, so a run interrupted between
    /// writing the archive and re-signing is redone rather than skipped.
    /// `dry_run` counts without writing. Refuses unless `signer` is the key
    /// enrolled for the targets role.
    pub fn backfill_archive(
        &self,
        signer: &pkg_tuf::Signer,
        dry_run: bool,
    ) -> Result<ArchiveBackfill, Error> {
        let root = self.root.as_path();
        let _lock = lock_repo(root)?;
        let meta_dir = root.join("metadata");
        let targets_path = meta_dir.join("targets.json");
        if !targets_path.exists() {
            return Err(Error::TufMetadataMissing { path: targets_path });
        }
        let mut targets = read_signed_or_init::<Targets>(&targets_path, |v| {
            Targets::new(v, far_future_expires())
        })?;
        let mut out = ArchiveBackfill::default();
        if targets.targets.contains_key(ARCHIVE_FILE) {
            out.already_split = true;
            return Ok(out);
        }
        let archive: BTreeMap<String, TargetFile> = targets
            .targets
            .iter()
            .filter(|(k, _)| k.starts_with("pkgs/"))
            .map(|(k, tf)| (k.clone(), tf.clone()))
            .collect();
        out.archived = archive.len() as u64;
        if dry_run {
            return Ok(out);
        }

        ensure_signer_enrolled(&meta_dir, signer)?;
        let archive_json = archive_bytes(&archive)?;
        let archive_path = root.join(ARCHIVE_FILE);
        repo_layout::atomic_write(&archive_path, &archive_json).map_err(|source| Error::Io {
            path: archive_path.clone(),
            source,
        })?;
        let mut archive_hashes = BTreeMap::new();
        archive_hashes.insert("sha256".to_string(), sha256_hex(&archive_json));
        targets.targets.insert(
            ARCHIVE_FILE.to_string(),
            TargetFile {
                length: archive_json.len() as u64,
                hashes: archive_hashes,
                custom: None,
            },
        );

        // A pre-split repo has no pins, so the only statement of its current
        // set is the keys it already carries. They move to current.json rather
        // than staying in targets.json, so a reader finds the same keys where
        // every reader now looks for them.
        for key in archive.keys() {
            targets.targets.remove(key);
        }

        targets.version = next_version(&targets_path)?;
        targets.expires = far_future_expires();
        sync_current_index(root, &mut targets, &archive)?;
        let signed_targets = signer.sign_role(targets).map_err(Error::tuf)?;
        let targets_bytes = signed_targets.to_json_bytes().map_err(Error::tuf)?;
        repo_layout::atomic_write(&targets_path, &targets_bytes).map_err(|source| Error::Io {
            path: targets_path.clone(),
            source,
        })?;
        roll_snapshot_and_timestamp(
            &meta_dir,
            signer,
            &signed_targets.signed,
            &targets_bytes,
        )?;
        out.rolled = true;
        Ok(out)
    }

    /// Publish this repo's package sets as `metadata/sets.json` and hash-pin
    /// it in the signed `targets.json`. The bytes are a near-verbatim copy of
    /// the registry's set definitions -- ungated (no built-ness filter), since
    /// a set makes no claim about built artifacts; membership resolves to
    /// N-V-Rs on the client against the pins chain. See docs/design/repo.md
    /// "`sets.json`" and docs/design/package-sets.md.
    ///
    /// Idempotent by content: if the on-disk `sets.json` already equals the
    /// serialized `sets`, this is a no-op and returns `Ok(false)` without
    /// churning TUF versions. Otherwise it writes the file, re-rolls the
    /// metadata chain, and returns `Ok(true)`. Refuses to write unless
    /// `signer` is the key enrolled for the targets role (parity with
    /// `backfill_payload_custom`), so a wrong key cannot strand the metadata.
    pub fn publish_sets(
        &self,
        sets: &pkg_set::SetsJson,
        signer: &pkg_tuf::Signer,
    ) -> Result<bool, Error> {
        let root = self.root.as_path();
        let _lock = lock_repo(root)?;

        let bytes = sets_bytes(sets);
        let sets_path = root.join(SETS_FILE);
        if let Ok(existing) = std::fs::read(&sets_path) {
            if existing == bytes {
                return Ok(false);
            }
        }

        let meta_dir = root.join("metadata");
        std::fs::create_dir_all(&meta_dir).map_err(|source| Error::Io {
            path: meta_dir.clone(),
            source,
        })?;
        ensure_signer_enrolled_if_rooted(root, signer)?;
        repo_layout::atomic_write(&sets_path, &bytes).map_err(|source| Error::Io {
            path: sets_path.clone(),
            source,
        })?;
        roll_tuf_metadata(root, signer, &[], None)?;
        Ok(true)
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

/// Outcome of [`Repo::backfill_archive`].
#[derive(Debug, Default, Clone)]
pub struct ArchiveBackfill {
    /// `pkgs/` entries the archive holds, or would hold on a dry run.
    pub archived: u64,
    /// `targets.json` already pins an `archive.json`; nothing was done.
    pub already_split: bool,
    pub rolled: bool,
}

fn custom_has_payload_size(custom: Option<&serde_json::Value>) -> bool {
    custom
        .and_then(|c| c.as_object())
        .is_some_and(|o| o.contains_key(repo_layout::TARGET_CUSTOM_PAYLOAD_SIZE))
}

/// The newest trusted root, walked from `1.root.json` the way a client walks
/// it: each `N.root.json` must verify against its predecessor and declare
/// version N.
pub fn latest_trusted_root(meta_dir: &Path) -> Result<Root, Error> {
    let mut trusted: Option<Root> = None;
    for n in 1u64.. {
        let path = meta_dir.join(format!("{n}.root.json"));
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(source) => return Err(Error::Io { path, source }),
        };
        let root = pkg_tuf::verify_root(&bytes, trusted.as_ref()).map_err(|e| Error::TufFormat {
            path: path.clone(),
            message: e.to_string(),
        })?;
        // verify_root checks succession only from hop 2 on.
        if root.version != n {
            return Err(Error::TufFormat {
                path,
                message: format!("declares version {}", root.version),
            });
        }
        trusted = Some(root);
    }
    trusted.ok_or_else(|| Error::TufMetadataMissing {
        path: meta_dir.join("1.root.json"),
    })
}

/// Refuse a signer the newest trusted root does not enroll for every role a
/// roll re-signs: signing under it would leave the repo unverifiable.
fn ensure_signer_enrolled(meta_dir: &Path, signer: &pkg_tuf::Signer) -> Result<(), Error> {
    let root = latest_trusted_root(meta_dir)?;
    for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        let enrolled = root
            .role(role)
            .map_err(Error::tuf)?
            .keyids
            .iter()
            .any(|k| k == signer.keyid());
        if !enrolled {
            return Err(Error::SignerNotEnrolled {
                keyid: signer.keyid().to_string(),
                role: role.as_str(),
                root_version: root.version,
            });
        }
    }
    Ok(())
}

/// [`ensure_signer_enrolled`] once the repo has a root; a fresh repo has
/// nothing to check against and the roll bootstraps one.
fn ensure_signer_enrolled_if_rooted(root: &Path, signer: &pkg_tuf::Signer) -> Result<(), Error> {
    let meta_dir = root.join("metadata");
    if meta_dir.join("1.root.json").exists() {
        ensure_signer_enrolled(&meta_dir, signer)?;
    }
    Ok(())
}

/// `name/subpkg/version/release/arch` -- the coordinate used to match a
/// record `[[output]]` against a published pkg-meta.
fn pkg_coord(name: &str, subpkg: &str, version: &str, release: u32, arch: &str) -> String {
    format!("{name}/{subpkg}/{version}/{release}/{arch}")
}

fn walk_pkg_metas(root: &Path) -> Result<Vec<(PathBuf, Manifest)>, Error> {
    let pkgs_root = root.join("pkgs");
    if !pkgs_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for path in repo_layout::pkg_meta_paths(&pkgs_root) {
        let path = path.map_err(|source| Error::Io {
            path: pkgs_root.clone(),
            source,
        })?;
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

/// Walk `<root>/data/<aa>/<bb>/<sha>` (the payload blob store).
fn walk_data_blobs(root: &Path) -> Result<Vec<DataBlob>, Error> {
    walk_sharded_blobs(root, "data")
}

/// Walk `<root>/provenance/<aa>/<bb>/<sha>` -- the content-addressed
/// buildroot-attestation record store, a sibling of `data/` with the
/// identical shard shape.
fn walk_provenance_blobs(root: &Path) -> Result<Vec<DataBlob>, Error> {
    walk_sharded_blobs(root, "provenance")
}

fn walk_sources_blobs(root: &Path) -> Result<Vec<DataBlob>, Error> {
    walk_sharded_blobs(root, "sources")
}

/// Reap `orphan` if it has been on disk at least `min_age`; otherwise count it
/// as kept-recent. The min-age window protects a blob a publish is mid-writing.
fn reap_orphan(
    orphan: &OrphanBlob,
    now: SystemTime,
    min_age: Duration,
    stats: &mut GcStats,
) -> Result<(), Error> {
    let age = now
        .duration_since(orphan.mtime)
        .unwrap_or(Duration::from_secs(0));
    if age < min_age {
        stats.kept_recent += 1;
        return Ok(());
    }
    std::fs::remove_file(&orphan.path).map_err(|source| Error::Io {
        path: orphan.path.clone(),
        source,
    })?;
    stats.deleted += 1;
    stats.bytes_freed = stats.bytes_freed.saturating_add(orphan.size);
    Ok(())
}

/// True iff the record at `path` still holds at least one source inside its
/// license-retention window. The anchor is the build's wall-clock `published`
/// time (the record blob's mtime if unset); the window is `copyleft` for a
/// copyleft SPDX, else `other`. A parse failure or a record with no sources
/// holds nothing (returns false -- reap on the normal window).
fn record_holds_source(
    path: &Path,
    now: SystemTime,
    copyleft: Duration,
    other: Duration,
) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(rec) = pkg_format::provenance::parse_record(&text) else {
        return false;
    };
    if rec.sources.is_empty() {
        return false;
    }
    let anchor = if rec.buildroot.published > 0 {
        UNIX_EPOCH + Duration::from_secs(rec.buildroot.published)
    } else {
        match std::fs::metadata(path).and_then(|m| m.modified()) {
            Ok(t) => t,
            Err(_) => return false,
        }
    };
    let age = now.duration_since(anchor).unwrap_or(Duration::from_secs(0));
    rec.sources.iter().any(|src| {
        let window = if is_copyleft(&src.spdx) { copyleft } else { other };
        age < window
    })
}

/// Classify an SPDX license expression as copyleft (source-distribution
/// obligation). Token-scans the expression; if ANY component is a copyleft
/// license the whole is copyleft (conservative: an `(MIT OR GPL-3.0)` still
/// carries the copyleft option). Empty / unparseable / permissive -> false.
fn is_copyleft(spdx: &str) -> bool {
    const STEMS: &[&str] = &[
        "GPL", "AGPL", "LGPL", "GFDL", "MPL", "EPL", "EUPL", "CDDL", "OSL", "CECILL", "CPL",
        "RPL", "MS-RL", "SLEEPYCAT", "IPL", "SISSL", "QPL", "NPL", "APSL", "RPSL", "NPOSL",
        "MOTOSOTO", "NAUMEN", "VSL", "WATCOM", "YPL", "CATOSL", "SPL",
    ];
    let up = spdx.to_ascii_uppercase();
    up.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '+'))
        .any(|tok| !tok.is_empty() && STEMS.iter().any(|s| tok.starts_with(s)))
}

/// Walk `<root>/<subdir>/<aa>/<bb>/<sha>`, returning every blob found.
/// Missing `<subdir>/` -> empty vec. Entries that don't fit the
/// `<2hex>/<2hex>/<64hex>` shape are skipped (the canonical layout
/// writers never emit them, but we don't crash on a stray file).
fn walk_sharded_blobs(root: &Path, subdir: &str) -> Result<Vec<DataBlob>, Error> {
    let data_root = root.join(subdir);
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

/// The repo-level facts published beside the pin map, each already resolved
/// against what the last roll wrote. See [`resolve_facts`].
#[derive(Default)]
struct RepoFacts {
    stream: String,
    name: String,
    consumes: Vec<String>,
}

/// Serialize a [`PinSet`] to the on-disk `provisional_pins.json` bytes:
/// `{"schema":1,"pins":{"<name>":{"version":"..","release":N}, ..}}`, plus the
/// top-level `"stream"`, `"name"` and `"consumes"` keys this repo declares.
///
/// The repo-level facts are sibling keys rather than new files because both
/// readers ignore unknown top-level keys, so an existing client sees no
/// change: the file is already a hash-pinned target inside `targets.json` and
/// so already arrives signature-verified. Each key is omitted entirely when
/// empty, keeping the bytes (and therefore the TUF hash) identical to before
/// for a repo that declares none of them.
///
/// Deterministic (`serde_json::Map` keeps a stable order) so the TUF hash is
/// stable for a given pin map. Built as a `serde_json::Value` to avoid a
/// serde-derive dependency, matching `target_payload_custom`.
fn provisional_pins_bytes(pins: &PinSet, facts: &RepoFacts) -> Vec<u8> {
    let mut map = serde_json::Map::new();
    for (name, nvr) in &pins.current {
        let mut entry = serde_json::Map::new();
        entry.insert("version".to_string(), serde_json::Value::from(nvr.version.clone()));
        entry.insert("release".to_string(), serde_json::Value::from(nvr.release));
        map.insert(name.clone(), serde_json::Value::Object(entry));
    }
    let mut doc = serde_json::Map::new();
    doc.insert("schema".to_string(), serde_json::Value::from(1u32));
    doc.insert("pins".to_string(), serde_json::Value::Object(map));
    if !facts.stream.is_empty() {
        doc.insert(
            "stream".to_string(),
            serde_json::Value::from(facts.stream.clone()),
        );
    }
    if !facts.name.is_empty() {
        doc.insert(
            "name".to_string(),
            serde_json::Value::from(facts.name.clone()),
        );
    }
    if !facts.consumes.is_empty() {
        doc.insert(
            "consumes".to_string(),
            serde_json::Value::from(facts.consumes.clone()),
        );
    }
    serde_json::to_vec(&serde_json::Value::Object(doc))
        .expect("serde_json::to_vec of an owned Value map is infallible")
}

/// Serialize package sets to the on-disk `metadata/sets.json` bytes:
/// `{"schema":1,"sets":{"<name>":{"description":"..","members":[..]}, ..}}`.
/// The `sets` map is a `BTreeMap`, so output is deterministic and the TUF hash
/// is stable for a given set of definitions. A near-verbatim copy of the
/// registry's declarations -- members (including nested `+refs`) are kept
/// as-authored so the client unions and expands them across the chain.
fn sets_bytes(sets: &pkg_set::SetsJson) -> Vec<u8> {
    let mut doc = serde_json::Map::new();
    doc.insert("schema".to_string(), serde_json::Value::from(1u32));
    doc.insert(
        "sets".to_string(),
        serde_json::to_value(&sets.sets).expect("SetsJson is always serializable"),
    );
    serde_json::to_vec(&serde_json::Value::Object(doc))
        .expect("serde_json::to_vec of an owned Value map is infallible")
}

/// Resolve each repo-level fact for this roll: what the caller restated, else
/// what the last roll published. A reconcile carrying only pins must not
/// silently drop the repo out of its stack, or out of its stream.
fn resolve_facts(root: &Path, pins: &PinSet) -> RepoFacts {
    let disk = std::fs::read(root.join(PROVISIONAL_PINS_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let disk_str = |key: &str| {
        disk.as_ref()
            .and_then(|d| d.get(key))
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    RepoFacts {
        stream: pins.stream.clone().unwrap_or_else(|| disk_str("stream")),
        name: pins.name.clone().unwrap_or_else(|| disk_str("name")),
        consumes: pins.consumes.clone().unwrap_or_else(|| {
            disk.as_ref()
                .and_then(|d| d.get("consumes"))
                .and_then(|c| c.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        }),
    }
}

/// Load the cold history index (`archive.json`) as a target map. Absent -> an
/// empty map (a repo that has never rolled under the split). Not signed; its
/// integrity rides on its hash in `targets.json`, so this reads it directly.
fn load_archive(root: &Path) -> Result<BTreeMap<String, TargetFile>, Error> {
    let path = root.join(ARCHIVE_FILE);
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let bytes = std::fs::read(&path).map_err(|source| Error::Io {
        path: path.clone(),
        source,
    })?;
    let doc: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| Error::TufFormat {
        path: path.clone(),
        message: format!("parse archive.json: {e}"),
    })?;
    let mut out = BTreeMap::new();
    if let Some(obj) = doc.get("targets").and_then(|t| t.as_object()) {
        for (k, v) in obj {
            let tf: TargetFile = serde_json::from_value(v.clone()).map_err(|e| Error::TufFormat {
                path: path.clone(),
                message: format!("archive target {k}: {e}"),
            })?;
            out.insert(k.clone(), tf);
        }
    }
    Ok(out)
}

/// Serialize the history index to `archive.json` bytes:
/// `{"schema":1,"targets":{<pkgs-key>:<TargetFile>, ..}}`. Deterministic
/// (BTreeMap key order) so the hash is stable for a given history.
fn archive_bytes(archive: &BTreeMap<String, TargetFile>) -> Result<Vec<u8>, Error> {
    target_map_bytes(archive, ARCHIVE_FILE)
}

/// Serialize a `key -> TargetFile` map as a hash-pinned target document.
///
/// One shape for `archive.json` and `current.json` because they ARE one
/// shape: a target map demoted out of `targets.json` behind a single hash.
/// `load_archive` reads it back for either.
fn target_map_bytes(map: &BTreeMap<String, TargetFile>, file: &str) -> Result<Vec<u8>, Error> {
    let mut targets = serde_json::Map::new();
    for (k, tf) in map {
        let v = serde_json::to_value(tf).map_err(|e| Error::TufFormat {
            path: PathBuf::from(file),
            message: format!("serialize target {k}: {e}"),
        })?;
        targets.insert(k.clone(), v);
    }
    let mut doc = serde_json::Map::new();
    doc.insert("schema".to_string(), serde_json::Value::from(1u32));
    doc.insert("targets".to_string(), serde_json::Value::Object(targets));
    serde_json::to_vec(&serde_json::Value::Object(doc)).map_err(|e| Error::TufFormat {
        path: PathBuf::from(file),
        message: format!("serialize {file}: {e}"),
    })
}

/// The current pkg-meta set this repo publishes.
///
/// `current.json` when it is there, else the `pkgs/` entries in `targets.json`
/// -- what a repo that has not yet rolled under the split still carries. The
/// same rule every client reads by, so producer and consumer cannot disagree
/// about what "current" means.
fn load_current(root: &Path, targets: &Targets) -> Result<BTreeMap<String, TargetFile>, Error> {
    let bytes = std::fs::read(root.join(CURRENT_FILE)).ok();
    pkg_tuf::current_set(targets, bytes.as_deref()).map_err(|e| Error::TufFormat {
        path: root.join(CURRENT_FILE),
        message: e.to_string(),
    })
}

/// Write `current` to [`CURRENT_FILE`] and hash-pin it as a target.
///
/// `current` is the whole answer now: `targets.json` carries no `pkgs/` keys,
/// so there is nothing left to derive one from and every caller that changes
/// the set hands the changed set in. Each does -- the roll rebuilds it from
/// the pins, a retraction removes from it, the pre-split backfill seeds it --
/// and [`load_current`] reads it back.
fn sync_current_index(
    root: &Path,
    targets: &mut Targets,
    current: &BTreeMap<String, TargetFile>,
) -> Result<(), Error> {
    let bytes = target_map_bytes(current, CURRENT_FILE)?;
    let path = root.join(CURRENT_FILE);
    repo_layout::atomic_write(&path, &bytes).map_err(|source| Error::Io {
        path: path.clone(),
        source,
    })?;
    let mut hashes = BTreeMap::new();
    hashes.insert("sha256".to_string(), sha256_hex(&bytes));
    targets.targets.insert(
        CURRENT_FILE.to_string(),
        TargetFile {
            length: bytes.len() as u64,
            hashes,
            custom: None,
        },
    );
    Ok(())
}

/// Rebuild [`RESOLVE_INDEX_FILE`] for `current`, write it, and hash-pin it.
/// `previous_current` is the set going in (key -> sha256), so unchanged entries
/// are carried over instead of re-parsed.
fn sync_resolve_index(
    root: &Path,
    targets: &mut Targets,
    current: &BTreeMap<String, TargetFile>,
    previous_current: &BTreeMap<String, String>,
) -> Result<(), Error> {
    let bytes = build_resolve_index(root, current, previous_current)?;
    let path = root.join(RESOLVE_INDEX_FILE);
    repo_layout::atomic_write(&path, &bytes).map_err(|source| Error::Io {
        path: path.clone(),
        source,
    })?;
    let mut hashes = BTreeMap::new();
    hashes.insert("sha256".to_string(), sha256_hex(&bytes));
    targets.targets.insert(
        RESOLVE_INDEX_FILE.to_string(),
        TargetFile {
            length: bytes.len() as u64,
            hashes,
            custom: None,
        },
    );
    Ok(())
}

fn current_hashes(current: &BTreeMap<String, TargetFile>) -> BTreeMap<String, String> {
    current
        .iter()
        .filter_map(|(k, tf)| tf.hashes.get("sha256").map(|h| (k.clone(), h.clone())))
        .collect()
}

/// Read the current pins from `provisional_pins.json` on disk as
/// `name -> (version, release)`. Used to derive the current set on a roll that
/// carries no explicit `PinSet` (a plain pkg-meta publish). Absent / malformed
/// -> empty (no current pkg-meta targets until pins land).
fn read_disk_pins(root: &Path) -> BTreeMap<String, (String, u64)> {
    let mut out = BTreeMap::new();
    let Ok(bytes) = std::fs::read(root.join(PROVISIONAL_PINS_FILE)) else {
        return out;
    };
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return out;
    };
    let Some(pins) = doc.get("pins").and_then(|p| p.as_object()) else {
        return out;
    };
    for (name, entry) in pins {
        let (Some(v), Some(r)) = (
            entry.get("version").and_then(|x| x.as_str()),
            entry.get("release").and_then(|x| x.as_u64()),
        ) else {
            continue;
        };
        out.insert(name.clone(), (v.to_string(), r));
    }
    out
}

/// The current pkg-meta target set = every `archive` entry whose parsed key
/// matches a pinned name at its exact `(version, release)` (all subpkgs/arches
/// at that N-V-R). A pin naming an N-V-R absent from `archive` (unbuilt)
/// contributes nothing -- it is simply not current here.
fn current_targets_from_pins(
    archive: &BTreeMap<String, TargetFile>,
    pins: &BTreeMap<String, (String, u64)>,
) -> BTreeMap<String, TargetFile> {
    let mut current = BTreeMap::new();
    for (key, tf) in archive {
        if let Some(pt) = repo_layout::parse_pkgs_target_key(key) {
            if let Some((v, r)) = pins.get(&pt.name) {
                if &pt.version == v && pt.release == r.to_string() {
                    current.insert(key.clone(), tf.clone());
                }
            }
        }
    }
    current
}

/// Build [`RESOLVE_INDEX_FILE`]'s bytes for `current`.
///
/// Incremental against the index already on disk: an entry is carried over
/// when its target's sha256 is unchanged, so a roll that published one
/// package parses one `pkg-meta` rather than all 19,329. A cold build (no
/// previous index, or one this build cannot decode) simply parses everything.
///
/// A `pkg-meta` that is missing or will not parse is SKIPPED rather than
/// fatal. The index is advisory -- derived from targets that stay the source
/// of truth -- so a repo with one bad manifest should still publish an index
/// covering the rest, exactly as `validate` reports the bad one separately.
/// The count is returned to the caller through the log line, not silently.
fn build_resolve_index(
    root: &Path,
    current: &BTreeMap<String, TargetFile>,
    previous_current: &BTreeMap<String, String>,
) -> Result<Vec<u8>, Error> {
    let mut reusable: BTreeMap<String, Manifest> = std::fs::read(root.join(RESOLVE_INDEX_FILE))
        .ok()
        .and_then(|b| pkg_format::index::decode(&b))
        .map(|ms| {
            ms.into_iter()
                .map(|m| {
                    let key = repo_layout::pkgs_target_key(
                        &m.package.name,
                        &m.package.subpkg,
                        &m.package.version,
                        m.package.release.into(),
                        &m.package.arch,
                    );
                    (key, m)
                })
                .collect()
        })
        .unwrap_or_default();

    let mut entries = Vec::with_capacity(current.len());
    for (key, tf) in current {
        let unchanged = tf
            .hashes
            .get("sha256")
            .zip(previous_current.get(key))
            .is_some_and(|(now, before)| now == before);
        if unchanged {
            if let Some(m) = reusable.remove(key) {
                entries.push(m);
                continue;
            }
        }
        let Ok(bytes) = std::fs::read(root.join(key)) else {
            continue;
        };
        if let Ok(m) = pkg_format::index::facet(&bytes) {
            entries.push(m);
        }
    }

    // Canonical order, so identical input gives byte-identical bytes and a
    // roll that changed nothing does not churn the artifact's hash.
    pkg_format::index::canonical_order(&mut entries);
    Ok(pkg_format::index::encode(&entries))
}

fn pinset_to_map(pins: &PinSet) -> BTreeMap<String, (String, u64)> {
    pins.current
        .iter()
        .map(|(n, nvr)| (n.clone(), (nvr.version.clone(), nvr.release)))
        .collect()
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
    pins: Option<&PinSet>,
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

    // One-time migration for the root -> metadata/ pins move: an already-
    // deployed repo carries a stale, no-longer-updated root-level
    // `provisional_pins.json` (both a target entry and the file). Drop both on
    // every roll so `targets.json` and the tree stop advertising the frozen
    // copy; the live pointer is `PROVISIONAL_PINS_FILE` (under metadata/).
    // Idempotent: a no-op once a repo has rolled post-move. Remove this block
    // once every deployed repo has migrated.
    targets.targets.remove("provisional_pins.json");
    let legacy_root_pins = root.join("provisional_pins.json");
    if legacy_root_pins.exists() {
        let _ = std::fs::remove_file(&legacy_root_pins);
    }

    // --- current/archive split (docs/design/repo.md) ---
    // History (archive.json) accumulates every pkg-meta; targets.json carries
    // only the pinned CURRENT set. Fold any pkg-meta still sitting in
    // targets.json (the pre-split unbounded format, on an existing repo's first
    // roll under this code) plus the new items into the archive, then rebuild
    // the current set from the pins.
    let mut archive = load_archive(root)?;
    // What the current set looked like going in. The resolution index below
    // reuses an entry only when its target's hash is unchanged, and after the
    // fold these keys are gone from `targets`.
    // From the PREVIOUS roll's current.json, read before anything below
    // rewrites it. Reading targets.json instead finds nothing now that the set
    // lives elsewhere, and the index would then carry nothing over: every
    // manifest would be re-read on every roll, and one whose pkg-meta is gone
    // from disk would silently drop out of the index.
    let previous_current = current_hashes(&load_current(root, &targets)?);
    let existing_pkgs: Vec<String> = targets
        .targets
        .keys()
        .filter(|k| k.starts_with("pkgs/"))
        .cloned()
        .collect();
    for k in existing_pkgs {
        if let Some(tf) = targets.targets.remove(&k) {
            archive.entry(k).or_insert(tf);
        }
    }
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
        archive.insert(path_key, TargetFile { length, hashes, custom });
    }

    // The pins driving the current set: an explicit PinSet if this roll carries
    // one (a pins reconcile), else the last-published pins on disk (a plain
    // pkg-meta publish keeps the current set consistent with the standing pins).
    let pin_map = match pins {
        Some(p) => pinset_to_map(p),
        None => read_disk_pins(root),
    };

    // Record the current-version pointer as a hash-pinned target when supplied.
    if let Some(pins) = pins {
        let bytes = provisional_pins_bytes(pins, &resolve_facts(root, pins));
        let pins_path = root.join(PROVISIONAL_PINS_FILE);
        repo_layout::atomic_write(&pins_path, &bytes).map_err(|source| Error::Io {
            path: pins_path.clone(),
            source,
        })?;
        let mut hashes = BTreeMap::new();
        hashes.insert("sha256".to_string(), sha256_hex(&bytes));
        targets.targets.insert(
            PROVISIONAL_PINS_FILE.to_string(),
            TargetFile {
                length: bytes.len() as u64,
                hashes,
                custom: None,
            },
        );
    }

    // Rebuild the bounded current pkg-meta set from the pins. It goes to
    // current.json alone: the fold above already moved every pkgs/ key out of
    // targets.json into the archive and nothing puts them back, so the first
    // roll under this code is what drops the transitional duplicates and takes
    // targets.json from 4.25 MiB to its handful of metadata entries.
    let current = current_targets_from_pins(&archive, &pin_map);

    sync_resolve_index(root, &mut targets, &current, &previous_current)?;

    // Write archive.json and hash-pin it as a single cold target inside the
    // signed targets.json, so it inherits integrity + freshness from the roll.
    let archive_json = archive_bytes(&archive)?;
    let archive_path = root.join(ARCHIVE_FILE);
    repo_layout::atomic_write(&archive_path, &archive_json).map_err(|source| Error::Io {
        path: archive_path.clone(),
        source,
    })?;
    let mut archive_hashes = BTreeMap::new();
    archive_hashes.insert("sha256".to_string(), sha256_hex(&archive_json));
    targets.targets.insert(
        ARCHIVE_FILE.to_string(),
        TargetFile {
            length: archive_json.len() as u64,
            hashes: archive_hashes,
            custom: None,
        },
    );

    // Preserve the registry-authored sets pointer as a hash-pinned target
    // across every roll, so a later pkg-meta/pins roll that does not restate
    // sets never drops it from targets.json. Its contents are written by
    // publish_sets (registry-sourced, ungated); re-hashing the on-disk file
    // keeps it signed and current without repo-server owning what it says.
    let sets_path = root.join(SETS_FILE);
    if let Ok(bytes) = std::fs::read(&sets_path) {
        let mut hashes = BTreeMap::new();
        hashes.insert("sha256".to_string(), sha256_hex(&bytes));
        targets.targets.insert(
            SETS_FILE.to_string(),
            TargetFile {
                length: bytes.len() as u64,
                hashes,
                custom: None,
            },
        );
    }

    sync_current_index(root, &mut targets, &current)?;
    let signed_targets = signer.sign_role(targets).map_err(Error::tuf)?;
    let targets_bytes = signed_targets.to_json_bytes().map_err(Error::tuf)?;
    repo_layout::atomic_write(&targets_path, &targets_bytes).map_err(|source| Error::Io {
        path: targets_path.clone(),
        source,
    })?;

    roll_snapshot_and_timestamp(
        &meta_dir,
        signer,
        &signed_targets.signed,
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
///
/// Consistent snapshots (docs/design/repo.md): before that rename, every file
/// the new timestamp pins is also written under a write-once name --
/// `<V>.targets.json`, `<V>.snapshot.json`, `<sha256>.<basename>` for each
/// `metadata/` target -- so a reader holding an older timestamp keeps finding
/// its chain. The unprefixed names are still written for legacy clients.
fn roll_snapshot_and_timestamp(
    meta_dir: &Path,
    signer: &pkg_tuf::Signer,
    targets: &Targets,
    targets_bytes: &[u8],
) -> Result<(), Error> {
    let targets_version = targets.version;
    let superseded = chain_files(meta_dir);
    let mut current = BTreeSet::new();
    for (key, tf) in &targets.targets {
        if key.starts_with("metadata/") {
            current.insert(write_hashed_target(meta_dir, key, tf)?);
        }
    }
    let versioned_targets = format!("{targets_version}.targets.json");
    write_once(&meta_dir.join(&versioned_targets), targets_bytes)?;
    current.insert(versioned_targets);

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
    // Legacy name first: the next roll derives its version from it, so a crash
    // between the two writes must not leave a `<V>.snapshot.json` that a
    // retried roll would compute again with different bytes.
    repo_layout::atomic_write(&snapshot_path, &snapshot_bytes).map_err(|source| Error::Io {
        path: snapshot_path.clone(),
        source,
    })?;
    let versioned_snapshot = format!("{}.snapshot.json", signed_snapshot.signed.version);
    write_once(&meta_dir.join(&versioned_snapshot), &snapshot_bytes)?;
    current.insert(versioned_snapshot);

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

    // The commit is done; what follows only reclaims space, so it never fails
    // the roll. Touching the chain this roll superseded starts its retention
    // clock now rather than when it was written -- a chain that stayed current
    // for a day must still outlive its supersession by the full window.
    let now = SystemTime::now();
    let touched = superseded.difference(&current).all(|name| {
        match std::fs::File::options().write(true).open(meta_dir.join(name)) {
            Ok(f) => f.set_modified(now).is_ok(),
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        }
    });
    if touched {
        prune_superseded_metadata(meta_dir, &current, now, METADATA_RETENTION);
    }
    Ok(())
}

/// How long a superseded consistent-snapshot chain stays on disk: long enough
/// for a client command that started on it to finish reading it.
pub const METADATA_RETENTION: Duration = Duration::from_secs(60 * 60);

/// The write-once files the on-disk `timestamp.json` currently pins, by file
/// name under `metadata/`. Empty for a repo whose last roll predates
/// consistent snapshots; best effort, since it only feeds pruning.
fn chain_files(meta_dir: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(ts) = read_signed_or_init::<Timestamp>(&meta_dir.join("timestamp.json"), |v| {
        Timestamp::new(v, far_future_expires())
    }) else {
        return out;
    };
    let Some(snap_meta) = ts.meta.get("snapshot.json") else {
        return out;
    };
    let snapshot_name = format!("{}.snapshot.json", snap_meta.version);
    let snapshot_path = meta_dir.join(&snapshot_name);
    if !snapshot_path.exists() {
        return out;
    }
    out.insert(snapshot_name);
    let Ok(snapshot) = read_signed_or_init::<Snapshot>(&snapshot_path, |v| {
        Snapshot::new(v, far_future_expires())
    }) else {
        return out;
    };
    let Some(targets_meta) = snapshot.meta.get("targets.json") else {
        return out;
    };
    let targets_name = format!("{}.targets.json", targets_meta.version);
    let targets_path = meta_dir.join(&targets_name);
    if !targets_path.exists() {
        return out;
    }
    out.insert(targets_name);
    let Ok(targets) = read_signed_or_init::<Targets>(&targets_path, |v| {
        Targets::new(v, far_future_expires())
    }) else {
        return out;
    };
    for (key, tf) in &targets.targets {
        if let (Some(base), Some(sha)) = (key.strip_prefix("metadata/"), tf.hashes.get("sha256")) {
            out.insert(format!("{sha}.{base}"));
        }
    }
    out
}

/// Copy a `metadata/` target's legacy file to `metadata/<sha256>.<basename>`,
/// refusing if the file on disk is not the bytes the target entry pins --
/// signing that would publish a chain no client can verify.
fn write_hashed_target(meta_dir: &Path, key: &str, tf: &TargetFile) -> Result<String, Error> {
    let base = key
        .strip_prefix("metadata/")
        .filter(|b| !b.is_empty() && !b.contains('/'))
        .ok_or_else(|| Error::TufFormat {
            path: meta_dir.join(key),
            message: "metadata target key must name a file directly under metadata/".into(),
        })?;
    let path = meta_dir.join(base);
    let want = tf.hashes.get("sha256").ok_or_else(|| Error::TufFormat {
        path: path.clone(),
        message: "target entry carries no sha256".into(),
    })?;
    let bytes = std::fs::read(&path).map_err(|source| Error::Io {
        path: path.clone(),
        source,
    })?;
    if sha256_hex(&bytes) != *want {
        return Err(Error::TufFormat {
            path,
            message: format!("bytes on disk do not hash to the pinned {want}"),
        });
    }
    let name = format!("{want}.{base}");
    write_once(&meta_dir.join(&name), &bytes)?;
    Ok(name)
}

/// Atomic write of a consistent-snapshot file. An existing file with the same
/// bytes is a no-op; one with different bytes is refused, because a reader
/// may already hold a chain that pins it.
fn write_once(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    match std::fs::read(path) {
        Ok(existing) if existing == bytes => return Ok(()),
        Ok(_) => {
            return Err(Error::TufFormat {
                path: path.to_path_buf(),
                message: "write-once metadata already exists with different bytes".into(),
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(Error::Io {
                path: path.to_path_buf(),
                source,
            })
        }
    }
    repo_layout::atomic_write(path, bytes).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// A file name this crate writes under the consistent-snapshot scheme and may
/// therefore reclaim: `<V>.snapshot.json`, `<V>.targets.json`,
/// `<sha256>.<basename>`. Never a root, a legacy name, or a tmp file.
fn is_consistent_snapshot_name(name: &str) -> bool {
    if name.ends_with(".root.json") || name.contains(".tmp") {
        return false;
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if let Some(v) = name
        .strip_suffix(".snapshot.json")
        .or_else(|| name.strip_suffix(".targets.json"))
    {
        return digits(v);
    }
    match name.split_once('.') {
        Some((sha, rest)) => is_lowercase_hex(sha, 64) && !rest.is_empty(),
        None => false,
    }
}

/// Remove consistent-snapshot files the current chain does not pin and that
/// have not been written or superseded within `retention`.
fn prune_superseded_metadata(
    meta_dir: &Path,
    current: &BTreeSet<String>,
    now: SystemTime,
    retention: Duration,
) {
    let Ok(entries) = std::fs::read_dir(meta_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if current.contains(&name) || !is_consistent_snapshot_name(&name) {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        let expired = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age > retention);
        if meta.is_file() && expired {
            let _ = std::fs::remove_file(entry.path());
        }
    }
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

#[cfg(test)]
mod tests {
    use super::is_copyleft;

    #[test]
    fn is_copyleft_classifies_families_and_expressions() {
        for s in [
            "GPL-2.0-only",
            "GPL-3.0-or-later",
            "LGPL-2.1-or-later",
            "AGPL-3.0-only",
            "GFDL-1.3-only",
            "MPL-2.0",
            "EPL-2.0",
            "CDDL-1.0",
            "GPL-2.0-only WITH Classpath-exception-2.0",
            "(MIT OR GPL-3.0-only)",
        ] {
            assert!(is_copyleft(s), "{s} should be copyleft");
        }
        for s in ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC", "Zlib", "", "Unknown", "0BSD"] {
            assert!(!is_copyleft(s), "{s} should not be copyleft");
        }
    }
}
