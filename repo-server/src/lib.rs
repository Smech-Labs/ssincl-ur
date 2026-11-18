//! Repo writer: publish, retract, GC, and the signed TUF metadata roll.
//! Open retention and revert work: docs/design/downgrades.md.

#![forbid(unsafe_code)]

pub mod error;
mod retention;

pub use retention::{
    Budget, BuildId, EvictOutcome, PlannedBuild, RETENTION_LOG_KEEP, RetentionLog, RetentionPass,
    RetentionPlan, RetentionPolicy, RetentionTimer, evicted_keys, parse_budget, protected_inputs,
    retired_targets_keys,
};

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
/// hash-pinned target inside `targets.json`, as [`CURRENT_FILE`] is for the
/// current set; history-spanning reads fetch this and verify it against its
/// pinned hash. Not a signed TUF role. See
/// docs/design/repo.md "`targets.json` (current) vs `archive.json` (history)".
pub const ARCHIVE_FILE: &str = "metadata/archive.json";

/// The bounded current set, as a single hash-pinned target: the only statement
/// of it, since `targets.json` carries no `pkgs/` keys. See docs/design/repo.md,
/// "`current.json`".
pub const CURRENT_FILE: &str = pkg_tuf::CURRENT_TARGET_KEY;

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

/// [`RESOLVE_INDEX_FILE`] in the v2 container ([`pkg_format::index::encode_v2`]),
/// whose entries carry their manifest schema so a client keeps one it cannot
/// read as a stub. Published beside v1 from the same entries until every
/// client reads v2; see docs/design/manifest-schema.md, "The resolution index".
pub const RESOLVE_INDEX_V2_FILE: &str = "metadata/resolve-index.v2";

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
    freshness: Freshness,
    /// Whether this repo still publishes [`RESOLVE_INDEX_FILE`] (the v1
    /// container). True unless [`Repo::without_index_v1`] retired it.
    index_v1: bool,
}

/// The TTLs a public repo's metadata is signed with; docs/design/trust.md,
/// "Freshness". An internal repo ignores them and keeps a far-future expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Freshness {
    pub timestamp_ttl: Duration,
    pub metadata_ttl: Duration,
}

impl Default for Freshness {
    fn default() -> Self {
        Freshness {
            timestamp_ttl: Duration::from_secs(4 * 86_400),
            metadata_ttl: Duration::from_secs(365 * 86_400),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshKind {
    /// The repo's root key signs online too: nothing expires, nothing written.
    Internal,
    Timestamp,
    /// Targets or snapshot had under half their TTL left, so all three rolled.
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refreshed {
    pub kind: RefreshKind,
    pub timestamp_expires: String,
    pub root_expires: String,
}

#[derive(Debug, Clone, Default)]
pub struct ValidateReport {
    /// Number of `pkg-meta` files parsed successfully.
    pub manifests: usize,
    /// Of `manifests`, how many are evicted (`archive.json` `custom.evicted`):
    /// on disk for history, rooting no payload.
    pub evicted_manifests: usize,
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
    /// surfaced rather than silently trusted); gc refuses while any remain.
    pub malformed_records: Vec<PathBuf>,
    /// `provenance.toml` stubs that exist but could not be read or parsed.
    /// The record they point at looks unreferenced, so gc refuses while any
    /// remain.
    pub malformed_stubs: Vec<PathBuf>,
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
    /// For orphan `data/` and `provenance/` blobs, what still describes each:
    /// an evicted pkg-meta, a record's output or input, or for a record the
    /// build it attests. A blob nothing on disk names has no entry.
    pub orphan_labels: BTreeMap<String, String>,
    /// Whether [`RESOLVE_INDEX_FILE`] agrees with the manifests it summarizes.
    /// `None` for a repo that publishes no index (it predates one, or has
    /// never rolled). See [`ResolveIndexCheck`].
    pub resolve_index: Option<ResolveIndexCheck>,
    /// The same check for [`RESOLVE_INDEX_V2_FILE`].
    pub resolve_index_v2: Option<ResolveIndexCheck>,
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
    /// v2 entries this build cannot decode (a schema outside its range), so
    /// cannot re-derive. Always empty for v1, which has no such entry.
    pub unreadable: Vec<String>,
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

/// One blob in a sharded store: `<store>/<sha[:2]>/<sha[2:4]>/<sha>`.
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

/// One store's orphans as gc judges them: what it deletes now, what is too
/// young, and (records only) what a source's license window holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcStore {
    pub store: String,
    pub reap: usize,
    pub reap_bytes: u64,
    pub young: usize,
    pub held: usize,
    /// What `reap` counts, one per blob, so a plan can say what it deletes.
    pub items: Vec<GcItem>,
}

/// One blob gc deletes (or, in a plan, would).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcItem {
    pub sha256: String,
    pub size: u64,
    /// What still describes it, when anything does: an evicted pkg-meta, a
    /// record's output or input, or for a record the build it attests.
    pub label: Option<String>,
}

impl GcStats {
    fn from_stores(stores: &[GcStore]) -> GcStats {
        GcStats {
            deleted: stores.iter().map(|s| s.reap).sum(),
            kept_recent: stores.iter().map(|s| s.young + s.held).sum(),
            bytes_freed: stores.iter().map(|s| s.reap_bytes).sum(),
        }
    }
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
    /// Target keys removed from the archive and the current set (each is a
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
        Ok(Self {
            root,
            freshness: Freshness::default(),
            index_v1: true,
        })
    }

    pub fn with_freshness(mut self, freshness: Freshness) -> Self {
        self.freshness = freshness;
        self
    }

    /// Stop publishing the v1 resolution index. Only then may a manifest above
    /// schema 1 be published: v1 cannot express one, and clients that read
    /// only v1 would otherwise upgrade around it. A deliberate step, taken
    /// once every client reads v2 (docs/design/manifest-schema.md); the next
    /// roll unpins and removes v1.
    pub fn without_index_v1(mut self) -> Self {
        self.index_v1 = false;
        self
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
        let blobs_on_disk = walk_sharded_blobs(&self.root, "data")?;
        // Unreadable reads as nothing evicted: every manifest then roots its
        // payload, which can only keep too much.
        let evicted = retention::evicted_keys(&self.root).unwrap_or_default();
        let is_evicted = |path: &Path| retention::is_evicted_path(&self.root, &evicted, path);

        let mut referenced: BTreeMap<String, PathBuf> = BTreeMap::new();
        let mut evicted_manifests = 0usize;
        for (path, m) in &manifests {
            if is_evicted(path) {
                evicted_manifests += 1;
                continue;
            }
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
        //   (a) a LIVE record's input payload_sha256 is an additional GC
        //       root for the PAYLOAD store, so a `data/` blob some local
        //       record needs (an overlay / same-stage input) is not reaped.
        //       Live means a non-evicted pkg-meta's stub points at it: a
        //       record held for its source window, or kept because its build
        //       was evicted, holds no binaries. Cross-repo inputs whose
        //       payloads live elsewhere are simply absent from this repo's
        //       data/, so this is a no-op for them; their retention is the
        //       buildroot repo's concern -- a chain property single-repo gc
        //       cannot enforce.
        //   (b) record blobs are themselves rooted on the per-output stubs;
        //       a record no stub points at is a provenance-orphan.
        let provenance_blobs = walk_sharded_blobs(&self.root, "provenance")?;
        let provenance_shas: BTreeSet<String> =
            provenance_blobs.iter().map(|b| b.sha256.clone()).collect();

        // Record-store roots + dangling-stub detection. The record sha each
        // output's provenance.toml stub points at; stubs sit beside pkg-meta,
        // so derive their paths from the manifests already walked. A stub
        // pointing at a sha with no record blob is a missing-record gap.
        let mut referenced_records: BTreeSet<String> = BTreeSet::new();
        let mut live_records: BTreeSet<String> = BTreeSet::new();
        let mut missing_records = Vec::new();
        let mut malformed_stubs = Vec::new();
        for (mpath, _) in &manifests {
            let stub_path = mpath.with_file_name("provenance.toml");
            let stub = match std::fs::read_to_string(&stub_path) {
                // Legacy outputs carry no stub.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => None,
                Ok(s) => pkg_format::provenance::parse_stub(&s).ok(),
            };
            let Some(stub) = stub else {
                malformed_stubs.push(stub_path);
                continue;
            };
            if let Some(sha) = stub.provenance.record_sha() {
                referenced_records.insert(sha.to_string());
                if !is_evicted(mpath) {
                    live_records.insert(sha.to_string());
                }
                if !provenance_shas.contains(sha) {
                    missing_records.push(MissingRecord {
                        record_sha: sha.to_string(),
                        stub_path: stub_path.clone(),
                    });
                }
            }
        }

        // Parse each record once: fold a live one's input shas into the GC
        // roots (role (a)) and keep every parsed record for the completeness
        // checks.
        let mut record_input_shas: BTreeSet<String> = BTreeSet::new();
        let mut malformed_records = Vec::new();
        let mut parsed: Vec<(PathBuf, pkg_format::provenance::Record)> = Vec::new();
        for blob in &provenance_blobs {
            match std::fs::read_to_string(&blob.path)
                .ok()
                .and_then(|s| pkg_format::provenance::parse_record(&s).ok())
            {
                Some(rec) => {
                    if live_records.contains(&blob.sha256) {
                        for inp in &rec.input {
                            record_input_shas.insert(inp.payload_sha256.clone());
                        }
                    }
                    parsed.push((blob.path.clone(), rec));
                }
                None => malformed_records.push(blob.path.clone()),
            }
        }

        // A payload is an orphan only if NO manifest and NO local record
        // input references it.
        let orphan_blobs: Vec<OrphanBlob> = blobs_on_disk
            .iter()
            .filter(|b| !referenced.contains_key(&b.sha256) && !record_input_shas.contains(&b.sha256))
            .cloned()
            .collect();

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

        let orphan_records: Vec<OrphanBlob> = provenance_blobs
            .iter()
            .filter(|b| !referenced_records.contains(&b.sha256))
            .cloned()
            .collect();

        // Source-archive store (sources/). GC-rooted on the provenance
        // records' declared source shas: each record's primary
        // [recipe].source_sha256 (all schemas) plus every schema-3
        // [[source]].sha256. A source blob no record pins is an orphan.
        // Missing-source is reported only for schema-3 [[source]] entries --
        // records that promised to publish a source; a legacy record's
        // primary source predates the store and is not a gap here.
        let source_blobs = walk_sharded_blobs(&self.root, "sources")?;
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
        let orphan_sources: Vec<OrphanBlob> = source_blobs
            .iter()
            .filter(|b| !source_roots.contains(&b.sha256))
            .cloned()
            .collect();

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

        let orphan_labels = orphan_labels(&manifests, &parsed, &orphan_blobs, &orphan_records);
        Ok(ValidateReport {
            manifests: manifests.len(),
            evicted_manifests,
            referenced_blobs: referenced.len(),
            blobs_on_disk: blobs_on_disk.len(),
            orphan_blobs,
            missing_blobs,
            provenance_records: parsed.len(),
            referenced_records: referenced_records.len(),
            orphan_records,
            malformed_records,
            malformed_stubs,
            missing_records,
            missing_outputs,
            record_inputs_total,
            record_inputs_present_locally,
            source_blobs: source_blobs.len(),
            referenced_sources: source_roots.len(),
            orphan_sources,
            missing_sources,
            aux_stores,
            orphan_labels,
            resolve_index: self.check_resolve_index(RESOLVE_INDEX_FILE, decode_v1),
            resolve_index_v2: self.check_resolve_index(RESOLVE_INDEX_V2_FILE, decode_v2),
        })
    }

    /// Re-derive [`RESOLVE_INDEX_FILE`] from the manifests and compare. See
    /// [`ResolveIndexCheck`] for why a derived artifact has to be checkable.
    ///
    /// `None` when the repo publishes no index, or when `targets.json` cannot
    /// be read to say what the current set is -- there is nothing to compare
    /// against, which is not the same as a disagreement.
    fn check_resolve_index(&self, file: &str, decode: DecodeIndex) -> Option<ResolveIndexCheck> {
        let root = self.root.as_path();
        let bytes = std::fs::read(root.join(file)).ok()?;
        let signed: Targets = read_signed(&root.join("metadata/targets.json")).ok()?;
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
        let Some((entries, stubs)) = decode(&bytes) else {
            out.missing = current;
            return Some(out);
        };
        out.entries = entries.len() + stubs.len();

        let mut by_key = index_by_key(entries);
        for stub in &stubs {
            if let Ok(key) = repo_layout::pkgs_target_key(
                &stub.package.name,
                &stub.package.subpkg,
                &stub.package.version,
                stub.package.release.into(),
                &stub.package.arch,
            ) {
                by_key.remove(&key);
                out.unreadable.push(key);
            }
        }
        let unreadable: BTreeSet<&String> = out.unreadable.iter().collect();

        for key in current {
            if unreadable.contains(&key) {
                continue;
            }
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
    /// Per the design doc, the call enforces these invariants
    /// before any write:
    ///
    /// 1. Each item's payload file (`payload_path`) must hash to its
    ///    `claimed_sha256`. A mismatch surfaces as
    ///    [`Error::PayloadShaMismatch`].
    /// 2. The manifest must parse ([`Error::Manifest`]) and name the item's
    ///    package and payload ([`PublishOutcome::Rejected`]).
    /// 3. Name-addressed path immutability: a `pkg-meta` already on
    ///    disk, or earlier in the same layer, at the item's path must
    ///    byte-match `manifest_bytes`. Divergent same-path
    ///    content is the "recipe must bump release" case and
    ///    surfaces as [`PublishOutcome::Rejected`].
    /// 4. Existing `data/<sha>` blobs must hash to the claimed
    ///    sha ([`Error::DataBlobShaMismatch`]).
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
    /// downgrade.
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

        // Pass 1: every check, before any write.
        let mut in_layer: BTreeMap<PathBuf, &[u8]> = BTreeMap::new();
        let mut blobs_checked: BTreeSet<&str> = BTreeSet::new();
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
            let pkgs_p = pkgs_path_for(root, item)?;
            if let Some(reason) = manifest_disagrees(item, &pkgs_p)? {
                return Ok(PublishOutcome::Rejected { reason });
            }
            if self.index_v1 {
                if let Some(reason) = needs_index_v1_retired(item, &pkgs_p, pkg_format::schema_of)? {
                    return Ok(PublishOutcome::Rejected { reason });
                }
            }
            let immutability = || PublishOutcome::Rejected {
                reason: format!(
                    "path-immutability violation at {} (recipe must bump release)",
                    repo_layout::relative_to_root(root, &pkgs_p)
                ),
            };
            if in_layer
                .insert(pkgs_p.clone(), &item.manifest_bytes)
                .is_some_and(|prev| prev != item.manifest_bytes.as_slice())
            {
                return Ok(immutability());
            }
            if pkgs_p.exists() {
                let existing = std::fs::read(&pkgs_p).map_err(|source| Error::Io {
                    path: pkgs_p.clone(),
                    source,
                })?;
                if existing != item.manifest_bytes {
                    return Ok(immutability());
                }
            }
            let data_p = data_path_for(root, item)?;
            if blobs_checked.insert(&item.claimed_sha256) && data_p.exists() {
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
            }
        }

        // Pass 2: data blobs (content-addressed, so an existing one is done).
        for item in items {
            let data_p = data_path_for(root, item)?;
            if !data_p.exists() {
                copy_verified(&item.payload_path, &data_p, &item.claimed_sha256)?;
            }
        }

        // Pass 3: write pkg-meta files (name-addressed; only
        // when absent -- byte-identity precheck happened in
        // pass 1).
        for item in items {
            let pkgs_p = pkgs_path_for(root, item)?;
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
            roll_tuf_metadata(root, signer, items, pins, self.freshness, self.index_v1)?;
        }

        Ok(PublishOutcome::Committed {
            artefacts: items.len(),
        })
    }

    /// Retract every pkg-meta target whose key matches
    /// `pkgs/<name>/.../<version>/<release>/<arch>/pkg-meta`:
    /// drop them from `archive.json`, `current.json` and the
    /// resolve-index, re-roll the chain under `signer`, then unlink
    /// the pkg-meta files. The `timestamp.json` rename is the
    /// visible commit point.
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
        let mut targets = read_targets_or_init(&targets_path)?;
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

        write_pinned(root, &mut targets, ARCHIVE_FILE, &archive_bytes(&archive)?)?;
        commit_targets(root, signer, targets, &current, &previous_current, self.freshness, self.index_v1)?;

        // After the commit: a failed roll must leave the live chain's pkg-meta
        // in place, or it pins files that 404.
        let mut removed_files: Vec<PathBuf> = Vec::with_capacity(matching.len());
        let now = SystemTime::now();
        for key in &matching {
            let path = root.join(key);
            restart_payload_clock(root, key, now);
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
            .cloned()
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
    /// Idempotent. Never touches a referenced blob, and refuses with
    /// [`Error::GcRefused`] while a record or stub is unreadable. Walks `pkgs/` +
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
        let stores = self.sweep(min_age, sources_copyleft, sources_other, true)?;
        Ok(GcStats::from_stores(&stores))
    }

    /// What [`gc`](Self::gc) would do now, per store, without deleting: the
    /// same walk, the same age rule and the same license-window holds.
    pub fn gc_plan(&self, min_age: Duration) -> Result<Vec<GcStore>, Error> {
        self.sweep(min_age, DEFAULT_SOURCES_COPYLEFT, DEFAULT_SOURCES_OTHER, false)
    }

    fn sweep(
        &self,
        min_age: Duration,
        sources_copyleft: Duration,
        sources_other: Duration,
        delete: bool,
    ) -> Result<Vec<GcStore>, Error> {
        // Share the publish advisory lock: an orphan blob seen by
        // validate() could belong to a publish in flight (pass 2 wrote
        // the blob, pass 3 has not yet written its referencing pkg-meta),
        // so scanning and deleting without the lock can corrupt it.
        let _lock = lock_repo(self.root.as_path())?;
        let report = self.validate()?;
        // An unreadable record's inputs and sources, and an unreadable stub's
        // record, would all look unreferenced; reaping on that would delete
        // what they pin, copyleft sources included.
        let malformed: Vec<PathBuf> = report
            .malformed_records
            .iter()
            .chain(&report.malformed_stubs)
            .cloned()
            .collect();
        if !malformed.is_empty() {
            return Err(Error::GcRefused { malformed });
        }
        let now = SystemTime::now();
        let store = |name: &str| GcStore { store: name.to_string(), ..GcStore::default() };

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
        let mut stores = Vec::new();
        let mut short = vec![("data", &report.orphan_blobs), ("sources", &report.orphan_sources)];
        short.extend(report.aux_stores.iter().map(|a| (a.store, &a.orphans)));
        for (name, orphans) in short {
            let mut t = store(name);
            for orphan in orphans {
                reap_orphan(orphan, now, min_age, delete, &report.orphan_labels, &mut t)?;
            }
            stores.push(t);
        }

        // Record orphans (no stub -- the package was retracted/superseded).
        // Held past min_age while still inside a rooted source's license
        // window; otherwise reaped like any orphan.
        let mut records = store("provenance");
        for orphan in &report.orphan_records {
            if record_holds_source(&orphan.path, now, sources_copyleft, sources_other) {
                records.held += 1;
                continue;
            }
            reap_orphan(orphan, now, min_age, delete, &report.orphan_labels, &mut records)?;
        }
        stores.push(records);
        Ok(stores)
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
        // Judged by what the live timestamp pins, not by the file: a roll that
        // failed after the write left the file current and the chain stale.
        let base = SETS_FILE.trim_start_matches("metadata/");
        let committed = chain_files(&root.join("metadata"))
            .contains(&format!("{}.{base}", sha256_hex(&bytes)));
        if committed && std::fs::read(&sets_path).is_ok_and(|existing| existing == bytes) {
            return Ok(false);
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
        roll_tuf_metadata(root, signer, &[], None, self.freshness, self.index_v1)?;
        Ok(true)
    }

    /// Install a ceremony-signed root and re-sign the chain under it, so no
    /// client ever sees the new root beside metadata only the old clerk
    /// signed. Returns the installed version.
    pub fn install_root(&self, bytes: &[u8], signer: &pkg_tuf::Signer) -> Result<u64, Error> {
        let root = self.root.as_path();
        let _lock = lock_repo(root)?;
        let meta_dir = root.join("metadata");
        std::fs::create_dir_all(&meta_dir).map_err(|source| Error::Io {
            path: meta_dir.clone(),
            source,
        })?;
        let newest = match latest_trusted_root(&meta_dir) {
            Ok(r) => Some(r),
            Err(Error::TufMetadataMissing { .. }) => None,
            Err(e) => return Err(e),
        };
        let refused = |message: String| Error::RootRefused { message };
        let new = pkg_tuf::verify_root(bytes, newest.as_ref()).map_err(|e| refused(e.to_string()))?;
        let want = newest.as_ref().map_or(1, |r| r.version + 1);
        if new.version != want {
            return Err(refused(format!("declares version {}, the next is {want}", new.version)));
        }
        check_enrolled(&new, signer)?;
        write_once(&meta_dir.join(format!("{want}.root.json")), bytes)?;
        roll_tuf_metadata(root, signer, &[], None, self.freshness, self.index_v1)?;
        Ok(want)
    }

    /// The heartbeat (docs/design/trust.md, "Freshness").
    pub fn refresh(&self, signer: &pkg_tuf::Signer) -> Result<Refreshed, Error> {
        let root = self.root.as_path();
        let _lock = lock_repo(root)?;
        let meta_dir = root.join("metadata");
        let trusted = latest_trusted_root(&meta_dir)?;
        check_enrolled(&trusted, signer)?;
        let timestamp_path = meta_dir.join("timestamp.json");
        let mut timestamp: Timestamp = read_signed(&timestamp_path)?;
        if !is_public(&trusted, signer) {
            return Ok(Refreshed {
                kind: RefreshKind::Internal,
                timestamp_expires: timestamp.expires,
                root_expires: trusted.expires,
            });
        }
        let now = SystemTime::now();
        let kind = if pinned_metadata_is_fresh(&meta_dir, &timestamp, now, self.freshness) {
            let expiry = Expiry::for_roll(&meta_dir, signer, self.freshness, now)?;
            timestamp.version += 1;
            timestamp.expires = expiry.timestamp;
            let signed = signer.sign_role(timestamp).map_err(Error::tuf)?;
            let bytes = signed.to_json_bytes().map_err(Error::tuf)?;
            repo_layout::atomic_write(&timestamp_path, &bytes).map_err(|source| Error::Io {
                path: timestamp_path.clone(),
                source,
            })?;
            RefreshKind::Timestamp
        } else {
            roll_tuf_metadata(root, signer, &[], None, self.freshness, self.index_v1)?;
            RefreshKind::Full
        };
        let timestamp: Timestamp = read_signed(&timestamp_path)?;
        Ok(Refreshed {
            kind,
            timestamp_expires: timestamp.expires,
            root_expires: trusted.expires,
        })
    }
}

/// Whether the snapshot and targets `timestamp` pins both have at least half
/// their TTL left. False for anything unreadable, so the caller rolls instead.
fn pinned_metadata_is_fresh(
    meta_dir: &Path,
    timestamp: &Timestamp,
    now: SystemTime,
    freshness: Freshness,
) -> bool {
    let floor = now + freshness.metadata_ttl / 2;
    let fresh = |expires: &str| pkg_tuf::parse_expires(expires).is_ok_and(|t| t >= floor);
    let Some(snap_meta) = timestamp.meta.get("snapshot.json") else {
        return false;
    };
    let Ok(snapshot) = read_signed::<Snapshot>(&meta_dir.join(format!("{}.snapshot.json", snap_meta.version)))
    else {
        return false;
    };
    let Some(targets_meta) = snapshot.meta.get("targets.json") else {
        return false;
    };
    let Ok(targets) = read_signed::<Targets>(&meta_dir.join(format!("{}.targets.json", targets_meta.version)))
    else {
        return false;
    };
    fresh(&snapshot.expires) && fresh(&targets.expires)
}

/// A repo whose newest root names a root key other than its signer: the root
/// is offline and the signer is a clerk. Only these get real TTLs.
pub fn is_public(root: &Root, signer: &pkg_tuf::Signer) -> bool {
    root.role(RoleName::Root)
        .is_ok_and(|r| !r.keyids.iter().any(|k| k == signer.keyid()))
}

/// The `expires` a roll signs with.
struct Expiry {
    metadata: String,
    timestamp: String,
}

impl Expiry {
    fn for_roll(
        meta_dir: &Path,
        signer: &pkg_tuf::Signer,
        freshness: Freshness,
        now: SystemTime,
    ) -> Result<Expiry, Error> {
        if !is_public(&latest_trusted_root(meta_dir)?, signer) {
            return Ok(Expiry {
                metadata: far_future_expires(),
                timestamp: far_future_expires(),
            });
        }
        Ok(Expiry {
            metadata: pkg_tuf::format_expires(now + freshness.metadata_ttl),
            timestamp: pkg_tuf::format_expires(now + freshness.timestamp_ttl),
        })
    }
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
    check_enrolled(&latest_trusted_root(meta_dir)?, signer)
}

fn check_enrolled(root: &Root, signer: &pkg_tuf::Signer) -> Result<(), Error> {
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

/// gc ages an orphan by mtime, so a payload published long ago would reap at
/// once while a client reading the previous chain still names it; best effort.
fn restart_payload_clock(root: &Path, key: &str, now: SystemTime) {
    if let Some(blob) = std::fs::read(root.join(key))
        .ok()
        .and_then(|b| pkg_format::parse(&b).ok())
        .and_then(|m| repo_layout::data_path(root, &m.payload.sha256).ok())
    {
        if let Ok(f) = std::fs::File::options().write(true).open(&blob) {
            let _ = f.set_modified(now);
        }
    }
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

/// Names for the orphans gc would reap; first found wins. Only an evicted
/// pkg-meta can name an orphan payload, so pkg-metas go first.
fn orphan_labels(
    manifests: &[(PathBuf, Manifest)],
    records: &[(PathBuf, pkg_format::provenance::Record)],
    orphan_blobs: &[OrphanBlob],
    orphan_records: &[OrphanBlob],
) -> BTreeMap<String, String> {
    let wanted: BTreeSet<&str> = orphan_blobs.iter().map(|b| b.sha256.as_str()).collect();
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut name = |sha: &str, label: String| {
        if wanted.contains(sha) {
            out.entry(sha.to_string()).or_insert(label);
        }
    };
    for (_, m) in manifests {
        let p = &m.package;
        name(&m.payload.sha256, format!("{}/{} {}-{} {}, evicted", p.name, p.subpkg, p.version, p.release, p.arch));
    }
    for (_, rec) in records {
        for o in &rec.output {
            name(
                &o.payload_sha256,
                format!("{}/{} {}-{} {}, a record output", o.name, o.subpkg, o.version, o.release, o.arch),
            );
        }
    }
    for (_, rec) in records {
        for i in &rec.input {
            name(
                &i.payload_sha256,
                format!(
                    "{}/{} {}-{} {} from {}, an input of {} {}-{}",
                    i.name, i.subpkg, i.version, i.release, i.arch, i.repo, rec.recipe.name, rec.recipe.version, rec.recipe.release
                ),
            );
        }
    }
    let orphan_records: BTreeSet<&str> = orphan_records.iter().map(|b| b.sha256.as_str()).collect();
    for (path, rec) in records {
        let Some(sha) = path.file_name().and_then(|n| n.to_str()) else { continue };
        if orphan_records.contains(sha) {
            let r = &rec.recipe;
            out.insert(sha.to_string(), format!("record of {} {}-{}, build {}", r.name, r.version, r.release, rec.buildroot.build_id));
        }
    }
    out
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

/// Reap `orphan` (only counting it unless `delete`) if it has been on disk at
/// least `min_age`; otherwise count it as young. The min-age window protects a
/// blob a publish is mid-writing, and a payload a retraction just orphaned
/// (the retraction restarts its mtime).
fn reap_orphan(
    orphan: &OrphanBlob,
    now: SystemTime,
    min_age: Duration,
    delete: bool,
    labels: &BTreeMap<String, String>,
    tally: &mut GcStore,
) -> Result<(), Error> {
    let age = now
        .duration_since(orphan.mtime)
        .unwrap_or(Duration::from_secs(0));
    if age < min_age {
        tally.young += 1;
        return Ok(());
    }
    if delete {
        std::fs::remove_file(&orphan.path).map_err(|source| Error::Io {
            path: orphan.path.clone(),
            source,
        })?;
    }
    tally.reap += 1;
    tally.reap_bytes = tally.reap_bytes.saturating_add(orphan.size);
    tally.items.push(GcItem {
        sha256: orphan.sha256.clone(),
        size: orphan.size,
        label: labels.get(&orphan.sha256).cloned(),
    });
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
fn walk_sharded_blobs(root: &Path, subdir: &str) -> Result<Vec<OrphanBlob>, Error> {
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
                out.push(OrphanBlob {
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
    // The client's parser, so the producer never accepts what a client refuses.
    pkg_tuf::parse_target_map(&bytes).map_err(|e| Error::TufFormat {
        path,
        message: format!("parse archive.json: {e}"),
    })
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
/// [`pkg_tuf::parse_target_map`] reads it back for either.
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
    write_pinned(root, targets, CURRENT_FILE, &target_map_bytes(current, CURRENT_FILE)?)
}

/// Rebuild [`RESOLVE_INDEX_FILE`] for `current`, write it, and hash-pin it.
/// `previous_current` is the set going in (key -> sha256), so unchanged entries
/// are carried over instead of re-parsed.
///
/// Both containers come from the same entries while v1 is published
/// (`index_v1`). v1 cannot express an entry above schema 1, and an old client
/// reading a v1 that leaves one out, or finding none, can upgrade around it --
/// so with v1 still published such an entry is refused, never withdrawn
/// around: `publish_layer` rejects the item, and this is the backstop. With v1
/// retired only v2 is published, and a v1 left from earlier rolls is unpinned
/// and removed.
fn sync_resolve_index(
    root: &Path,
    targets: &mut Targets,
    current: &BTreeMap<String, TargetFile>,
    previous_current: &BTreeMap<String, String>,
    derive: fn(&Manifest) -> u32,
    floor: FloorFn,
    index_v1: bool,
) -> Result<(), Error> {
    let entries = build_resolve_index(root, current, previous_current);
    let (v1, v2) = encode_resolve_index(&entries, derive);
    match (index_v1, v1) {
        (true, Some(bytes)) => write_pinned(root, targets, RESOLVE_INDEX_FILE, &bytes)?,
        (true, None) => {
            return Err(Error::TufFormat {
                path: root.join(RESOLVE_INDEX_FILE),
                message: "a current manifest is above schema 1 while this repo still publishes the v1 \
                          resolution index; retire v1 first (Repo::without_index_v1)"
                    .into(),
            });
        }
        (false, _) => {
            targets.targets.remove(RESOLVE_INDEX_FILE);
            remove_if_present(&root.join(RESOLVE_INDEX_FILE))?;
        }
    }
    write_pinned(root, targets, RESOLVE_INDEX_V2_FILE, &v2)?;
    annotate_pin_file(root, targets, &pin_schemas(&entries, derive), floor(&entries))
}

/// Derives a repo's floor on pkg from its current manifests:
/// [`derive_floor`] outside tests.
type FloorFn = fn(&[Manifest]) -> Option<pkg_format::floor::Version>;

/// The floor the client-rule table derives for `entries`
/// (docs/design/manifest-schema-register.md, "Deriving the floor").
fn derive_floor(entries: &[Manifest]) -> Option<pkg_format::floor::Version> {
    pkg_format::floor::derive(&pkg_format::floor::Content { manifests: entries })
}

/// Each name whose current manifests derive above schema 1, with the highest
/// schema among them.
fn pin_schemas(entries: &[Manifest], derive: fn(&Manifest) -> u32) -> BTreeMap<String, u32> {
    let mut out: BTreeMap<String, u32> = BTreeMap::new();
    for m in entries {
        let schema = derive(m);
        if schema > 1 {
            let slot = out.entry(m.package.name.clone()).or_insert(schema);
            *slot = (*slot).max(schema);
        }
    }
    out
}

/// Record `schemas` as a `"schema"` key on each named pin in
/// [`PROVISIONAL_PINS_FILE`], and drop it from every other pin; and `floor` as
/// the file's top-level `"min_pkg"`, dropped when there is none. A client's
/// cheap tier reads only the pin file, so this is how it learns a name needs a
/// newer pkg without fetching the index, and every client learns the oldest
/// pkg that may plan from this repo. A repo where everything is schema 1 and
/// nothing relies on a client-rule change carries neither, so its pin file is
/// byte-identical to before; the file is rewritten and re-pinned only when a
/// key actually changes.
fn annotate_pin_file(
    root: &Path,
    targets: &mut Targets,
    schemas: &BTreeMap<String, u32>,
    floor: Option<pkg_format::floor::Version>,
) -> Result<(), Error> {
    let path = root.join(PROVISIONAL_PINS_FILE);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => return Err(Error::Io { path, source }),
    };
    let malformed = |message: String| Error::TufFormat { path: path.clone(), message };
    let mut doc: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| malformed(e.to_string()))?;
    let pins = doc
        .get_mut("pins")
        .and_then(|p| p.as_object_mut())
        .ok_or_else(|| malformed("no \"pins\" object".into()))?;
    let mut changed = false;
    for (name, entry) in pins.iter_mut() {
        let Some(entry) = entry.as_object_mut() else { continue };
        let want = schemas.get(name).map(|s| serde_json::Value::from(*s));
        if entry.get("schema") != want.as_ref() {
            changed = true;
            match want {
                Some(v) => entry.insert("schema".to_string(), v),
                None => entry.remove("schema"),
            };
        }
    }
    let top = doc.as_object_mut().ok_or_else(|| malformed("not a JSON object".into()))?;
    let want = floor.map(|f| serde_json::Value::from(f.to_string()));
    if top.get("min_pkg") != want.as_ref() {
        changed = true;
        match want {
            Some(v) => top.insert("min_pkg".to_string(), v),
            None => top.remove("min_pkg"),
        };
    }
    if !changed {
        return Ok(());
    }
    let out = serde_json::to_vec(&doc).expect("serde_json::to_vec of an owned Value is infallible");
    write_pinned(root, targets, PROVISIONAL_PINS_FILE, &out)
}

/// `(v1, v2)` bytes for `entries`; v1 is `None` once any entry derives above
/// schema 1. `derive` is [`pkg_format::schema_of`] outside tests.
fn encode_resolve_index(entries: &[Manifest], derive: fn(&Manifest) -> u32) -> (Option<Vec<u8>>, Vec<u8>) {
    let v1 = entries
        .iter()
        .all(|m| derive(m) == 1)
        .then(|| pkg_format::index::encode(entries));
    (v1, pkg_format::index::encode_v2(entries))
}

fn remove_if_present(path: &Path) -> Result<(), Error> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(Error::Io { path: path.to_path_buf(), source }),
    }
}

/// A container's decoder for `validate`: the entries it reads and the stubs
/// it does not.
type DecodeIndex = fn(&[u8]) -> Option<(Vec<Manifest>, Vec<pkg_format::index::Stub>)>;

fn decode_v1(bytes: &[u8]) -> Option<(Vec<Manifest>, Vec<pkg_format::index::Stub>)> {
    pkg_format::index::decode(bytes).map(|m| (m, Vec::new()))
}

fn decode_v2(bytes: &[u8]) -> Option<(Vec<Manifest>, Vec<pkg_format::index::Stub>)> {
    pkg_format::index::decode_v2(bytes).map(|d| (d.manifests, d.stubs))
}

/// Hash-pin `bytes` as the `metadata/` target `key`.
fn pin_target(targets: &mut Targets, key: &str, bytes: &[u8]) {
    let mut hashes = BTreeMap::new();
    hashes.insert("sha256".to_string(), sha256_hex(bytes));
    targets.targets.insert(
        key.to_string(),
        TargetFile {
            length: bytes.len() as u64,
            hashes,
            custom: None,
        },
    );
}

/// Write `bytes` to `root/key` and hash-pin them as that target.
fn write_pinned(root: &Path, targets: &mut Targets, key: &str, bytes: &[u8]) -> Result<(), Error> {
    let path = root.join(key);
    repo_layout::atomic_write(&path, bytes).map_err(|source| Error::Io {
        path: path.clone(),
        source,
    })?;
    pin_target(targets, key, bytes);
    Ok(())
}

/// Pin `current` and its resolution index, then sign `targets.json` and roll
/// snapshot and timestamp over it. Every signing site ends here, so none can
/// sign a `targets.json` that pins a stale current set.
fn commit_targets(
    root: &Path,
    signer: &pkg_tuf::Signer,
    mut targets: Targets,
    current: &BTreeMap<String, TargetFile>,
    previous_current: &BTreeMap<String, String>,
    freshness: Freshness,
    index_v1: bool,
) -> Result<(), Error> {
    let meta_dir = root.join("metadata");
    let targets_path = meta_dir.join("targets.json");
    let expiry = Expiry::for_roll(&meta_dir, signer, freshness, SystemTime::now())?;
    targets.version += 1;
    targets.expires = expiry.metadata.clone();
    sync_current_index(root, &mut targets, current)?;
    sync_resolve_index(root, &mut targets, current, previous_current, pkg_format::schema_of, derive_floor, index_v1)?;
    let signed_targets = signer.sign_role(targets).map_err(Error::tuf)?;
    let targets_bytes = signed_targets.to_json_bytes().map_err(Error::tuf)?;
    repo_layout::atomic_write(&targets_path, &targets_bytes).map_err(|source| Error::Io {
        path: targets_path.clone(),
        source,
    })?;
    roll_snapshot_and_timestamp(&meta_dir, signer, &signed_targets.signed, &targets_bytes, &expiry)
}

fn current_hashes(current: &BTreeMap<String, TargetFile>) -> BTreeMap<String, String> {
    current
        .iter()
        .filter_map(|(k, tf)| tf.hashes.get("sha256").map(|h| (k.clone(), h.clone())))
        .collect()
}

/// `name -> (version, release)`.
type PinMap = BTreeMap<String, (String, u64)>;

/// Read the current pins from `provisional_pins.json` on disk as
/// `name -> (version, release)`, for a roll that carries no explicit
/// `PinSet`. `None` when the file is absent; a file that is there but does not
/// parse is an error, not an empty pin set.
fn read_disk_pins(root: &Path) -> Result<Option<PinMap>, Error> {
    let path = root.join(PROVISIONAL_PINS_FILE);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(Error::Io { path, source }),
    };
    let malformed = |message: String| Error::TufFormat {
        path: path.clone(),
        message,
    };
    let doc: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| malformed(e.to_string()))?;
    let pins = doc
        .get("pins")
        .and_then(|p| p.as_object())
        .ok_or_else(|| malformed("no \"pins\" object".into()))?;
    let mut out = BTreeMap::new();
    for (name, entry) in pins {
        let (Some(v), Some(r)) = (
            entry.get("version").and_then(|x| x.as_str()),
            entry.get("release").and_then(|x| x.as_u64()),
        ) else {
            return Err(malformed(format!("pin {name:?} has no version and release")));
        };
        out.insert(name.clone(), (v.to_string(), r));
    }
    Ok(Some(out))
}

/// The current pkg-meta target set = every `archive` entry whose parsed key
/// matches a pinned name at its exact `(version, release)` (all subpkgs/arches
/// at that N-V-R). A pin naming an N-V-R absent from `archive` (unbuilt)
/// contributes nothing -- it is simply not current here.
fn current_targets_from_pins(
    archive: &BTreeMap<String, TargetFile>,
    pins: &PinMap,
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

/// The resolution-index entries for `current`, in canonical order.
///
/// Incremental against the index already on disk (v2 first, else v1): an entry is carried over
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
) -> Vec<Manifest> {
    let read = |file: &str, decode: DecodeIndex| {
        std::fs::read(root.join(file)).ok().and_then(|b| decode(&b)).map(|(m, _)| m)
    };
    let mut reusable = read(RESOLVE_INDEX_V2_FILE, decode_v2)
        .or_else(|| read(RESOLVE_INDEX_FILE, decode_v1))
        .map(index_by_key)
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
    entries
}

/// Resolve-index entries by the `pkgs/` target key they summarize. Both the
/// builder and the validator key by this, so they cannot disagree about it.
/// An entry that forms no key keeps its error as a key no target can match,
/// so the validator still counts it.
fn index_by_key(entries: Vec<Manifest>) -> BTreeMap<String, Manifest> {
    entries
        .into_iter()
        .map(|m| {
            let key = repo_layout::pkgs_target_key(
                &m.package.name,
                &m.package.subpkg,
                &m.package.version,
                m.package.release.into(),
                &m.package.arch,
            )
            .unwrap_or_else(|e| e.to_string());
            (key, m)
        })
        .collect()
}

fn pinset_to_map(pins: &PinSet) -> PinMap {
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

fn data_path_for(root: &Path, item: &PublishItem) -> Result<PathBuf, Error> {
    repo_layout::data_path(root, &item.claimed_sha256).map_err(|_| Error::UnsafePathComponent {
        field: "sha256".to_string(),
        value: item.claimed_sha256.clone(),
    })
}

/// Copy `src` into the blob at `dst`, hashing what is copied: a payload
/// rewritten after pass 1 hashed it must not land under the old name.
fn copy_verified(src: &Path, dst: &Path, sha256: &str) -> Result<(), Error> {
    struct Hashing<R> {
        inner: R,
        hash: Sha256,
    }
    impl<R: std::io::Read> std::io::Read for Hashing<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.hash.update(&buf[..n]);
            Ok(n)
        }
    }
    repo_layout::atomic_write_streamed(dst, |f| {
        let mut r = Hashing {
            inner: std::fs::File::open(src)?,
            hash: Sha256::new(),
        };
        std::io::copy(&mut r, f)?;
        let got = hex::encode(r.hash.finalize());
        if got != sha256 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} changed while it was copied: now hashes to {got}", src.display()),
            ));
        }
        Ok(())
    })
    .map_err(|source| Error::Io {
        path: dst.to_path_buf(),
        source,
    })
}

/// Why `item` cannot be published while v1 is: its manifest is above schema 1.
fn needs_index_v1_retired(item: &PublishItem, pkgs_p: &Path, derive: fn(&Manifest) -> u32) -> Result<Option<String>, Error> {
    let m = pkg_format::parse(&item.manifest_bytes).map_err(|e| Error::Manifest {
        path: pkgs_p.to_path_buf(),
        source: Box::new(e),
    })?;
    let schema = derive(&m);
    Ok((schema > 1).then(|| {
        format!(
            "{}: manifest schema {schema}, but this repo still publishes the v1 resolution index, which \
             cannot express it; retire v1 first (Repo::without_index_v1)",
            artifact_label(item)
        )
    }))
}

/// Why `item` and its manifest name different packages, if they do. The
/// path and current set go by the item, and the resolve index by the
/// manifest. Our own builders make both from one manifest, so this is a
/// sanity check, not a field-by-field audit.
fn manifest_disagrees(item: &PublishItem, pkgs_p: &Path) -> Result<Option<String>, Error> {
    let m = pkg_format::parse(&item.manifest_bytes).map_err(|e| Error::Manifest {
        path: pkgs_p.to_path_buf(),
        source: Box::new(e),
    })?;
    let p = &m.package;
    let ours = repo_layout::pkgs_target_key(&item.name, &item.subpkg, &item.version, item.release, &item.arch)
        .map_err(layout_error)?;
    let theirs = match repo_layout::pkgs_target_key(&p.name, &p.subpkg, &p.version, p.release.into(), &p.arch) {
        Ok(k) => k,
        Err(e) => return Ok(Some(format!("{}: the manifest's {e}", artifact_label(item)))),
    };
    Ok(if theirs != ours {
        Some(format!("{}: the manifest is {theirs}", artifact_label(item)))
    } else if m.payload.sha256 != item.claimed_sha256 {
        Some(format!("{}: the manifest's payload is {}", artifact_label(item), m.payload.sha256))
    } else {
        None
    })
}

fn pkgs_path_for(root: &Path, item: &PublishItem) -> Result<PathBuf, Error> {
    repo_layout::pkgs_path(
        root,
        &item.name,
        &item.subpkg,
        &item.version,
        item.release,
        &item.arch,
    )
    .map_err(layout_error)
}

fn layout_error(e: repo_layout::LayoutError) -> Error {
    match e {
        repo_layout::LayoutError::UnsafeComponent { field, value } => Error::UnsafePathComponent {
            field: field.to_string(),
            value,
        },
        repo_layout::LayoutError::InvalidSha256(value) => Error::UnsafePathComponent {
            field: "sha256".to_string(),
            value,
        },
    }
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
    fn acquire(lock_path: &Path) -> std::io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lock_path)?;
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)?;
        Ok(MetadataLock { _file: file })
    }
}

/// Acquire the repo's single advisory lock (`<root>/.repo.lock`).
/// Publish, retract, and gc all take this one lock so their data/ and
/// pkgs/ mutations cannot interleave. The repo root already exists.
fn lock_repo(root: &Path) -> Result<MetadataLock, Error> {
    let path = root.join(".repo.lock");
    MetadataLock::acquire(&path).map_err(|source| Error::Io { path, source })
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
    freshness: Freshness,
    index_v1: bool,
) -> Result<(), Error> {
    let meta_dir = root.join("metadata");
    std::fs::create_dir_all(&meta_dir).map_err(|source| Error::Io {
        path: meta_dir.clone(),
        source,
    })?;
    ensure_root_json(&meta_dir, signer)?;

    let targets_path = meta_dir.join("targets.json");
    let mut targets = read_targets_or_init(&targets_path)?;

    // --- current/archive split (docs/design/repo.md) ---
    // History (archive.json) accumulates every pkg-meta; current.json carries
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
    let previous = load_current(root, &targets)?;
    let previous_current = current_hashes(&previous);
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
        )
        .map_err(layout_error)?;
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
        Some(p) => Some(pinset_to_map(p)),
        None => read_disk_pins(root)?,
    };

    // Record the current-version pointer as a hash-pinned target when supplied.
    if let Some(pins) = pins {
        let bytes = provisional_pins_bytes(pins, &resolve_facts(root, pins));
        write_pinned(root, &mut targets, PROVISIONAL_PINS_FILE, &bytes)?;
    }

    // Rebuild the bounded current pkg-meta set from the pins. It goes to
    // current.json alone: the fold above already moved every pkgs/ key out of
    // targets.json into the archive and nothing puts them back, so the first
    // roll under this code is what drops the transitional duplicates and takes
    // targets.json from 4.25 MiB to its handful of metadata entries.
    // No pins at all (a backfilled pre-split repo) carries the set forward;
    // rebuilding it from nothing would publish an empty repo.
    let current = match &pin_map {
        Some(m) => current_targets_from_pins(&archive, m),
        None => previous,
    };

    // archive.json is a single cold target inside the signed targets.json, so
    // it inherits integrity + freshness from the roll.
    write_pinned(root, &mut targets, ARCHIVE_FILE, &archive_bytes(&archive)?)?;

    // Preserve the registry-authored sets pointer as a hash-pinned target
    // across every roll, so a later pkg-meta/pins roll that does not restate
    // sets never drops it from targets.json. Its contents are written by
    // publish_sets (registry-sourced, ungated); re-hashing the on-disk file
    // keeps it signed and current without repo-server owning what it says.
    if let Ok(bytes) = std::fs::read(root.join(SETS_FILE)) {
        pin_target(&mut targets, SETS_FILE, &bytes);
    }

    commit_targets(root, signer, targets, &current, &previous_current, freshness, index_v1)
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
    expiry: &Expiry,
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
    let mut snapshot =
        read_signed_or_init::<Snapshot>(&snapshot_path, || Snapshot::new(0, far_future_expires()))?;
    snapshot.version += 1;
    snapshot.expires = expiry.metadata.clone();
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
    let mut timestamp = read_signed_or_init::<Timestamp>(&timestamp_path, || {
        Timestamp::new(0, far_future_expires())
    })?;
    timestamp.version += 1;
    timestamp.expires = expiry.timestamp.clone();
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
    let Ok(ts) = read_signed::<Timestamp>(&meta_dir.join("timestamp.json")) else {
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
    let Ok(snapshot) = read_signed::<Snapshot>(&snapshot_path) else {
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
    let Ok(targets) = read_signed::<Targets>(&targets_path) else {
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

fn read_signed<T: pkg_tuf::Role>(path: &Path) -> Result<T, Error> {
    let bytes = std::fs::read(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let signed: Signed<T> = Signed::parse(&bytes).map_err(Error::tuf)?;
    Ok(signed.signed)
}

/// The role at `path`, or `init()` (version 0) when absent; the caller bumps
/// the version before signing.
fn read_signed_or_init<T: pkg_tuf::Role>(path: &Path, init: impl Fn() -> T) -> Result<T, Error> {
    if !path.exists() {
        return Ok(init());
    }
    read_signed(path)
}

fn read_targets_or_init(path: &Path) -> Result<Targets, Error> {
    read_signed_or_init(path, || Targets::new(0, far_future_expires()))
}

/// What an internal repo's metadata, and a bootstrapped root, expire at.
fn far_future_expires() -> String {
    "2099-01-01T00:00:00Z".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_verified_refuses_bytes_that_do_not_hash_to_the_name() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("payload");
        std::fs::write(&src, b"rewritten after pass 1").unwrap();
        let claimed = sha256_hex(b"what pass 1 hashed");
        let dst = repo_layout::data_path(tmp.path(), &claimed).unwrap();

        let err = copy_verified(&src, &dst, &claimed).unwrap_err();
        assert!(err.to_string().contains("changed while it was copied"), "{err}");
        assert!(!dst.exists());
        let left: Vec<_> = std::fs::read_dir(dst.parent().unwrap()).unwrap().flatten().collect();
        assert!(left.is_empty(), "tmp left behind: {left:?}");

        let good = repo_layout::data_path(tmp.path(), &sha256_hex(b"rewritten after pass 1")).unwrap();
        copy_verified(&src, &good, &sha256_hex(b"rewritten after pass 1")).unwrap();
        assert_eq!(std::fs::read(&good).unwrap(), b"rewritten after pass 1");
    }

    fn published() -> (tempfile::TempDir, Repo) {
        published_as(&[("a", "bin"), ("b", "bin")])
    }

    /// A repo rolled once with each `(name, subpkg)` at 1-1, all pinned.
    fn published_as(ids: &[(&str, &str)]) -> (tempfile::TempDir, Repo) {
        let tmp = tempfile::tempdir().unwrap();
        let mut items = Vec::new();
        let mut pins = PinSet::default();
        for &(name, subpkg) in ids {
            let payload = tmp.path().join(format!("{name}.{}.payload", subpkg.replace('/', "_")));
            let body = format!("{name}/{subpkg}");
            std::fs::write(&payload, &body).unwrap();
            let m = pkg_format::parse(
                format!(
                    "[package]\narch = \"x86_64\"\nname = \"{name}\"\nrelease = 1\nsubpkg = \"{subpkg}\"\nversion = \"1\"\n\n\
                     [payload]\nalgorithm = \"tar.zst\"\nsha256 = \"{}\"\nsize = 1\n\n\
                     [license]\nspdx = \"MIT\"\n\n\
                     [signature]\nalgorithm = \"ed25519\"\npublic_key = \"{}\"\nvalue = \"{}\"\n",
                    sha256_hex(body.as_bytes()),
                    "00".repeat(32),
                    "00".repeat(64)
                )
                .as_bytes(),
            )
            .unwrap();
            items.push(PublishItem {
                name: name.into(),
                subpkg: subpkg.into(),
                version: "1".into(),
                release: 1,
                arch: "x86_64".into(),
                claimed_sha256: sha256_hex(body.as_bytes()),
                manifest_bytes: pkg_format::canonical_bytes(&m),
                payload_path: payload,
            });
            pins.current.insert(name.into(), Nvr { version: "1".into(), release: 1 });
        }
        let (_, key) = pkg_sign::generate();
        let signer = pkg_tuf::Signer::new(key).unwrap();
        let repo = Repo::open(tmp.path()).unwrap();
        repo.publish_layer(&items, Some(&pins), Some(&signer)).unwrap();
        (tmp, repo)
    }

    fn a_key() -> String {
        repo_layout::pkgs_target_key("a", "bin", "1", 1, "x86_64").unwrap()
    }

    #[test]
    fn v1_is_published_only_while_every_entry_is_schema_1() {
        let (_tmp, repo) = published();
        let entries = pkg_format::index::decode(&std::fs::read(repo.root().join(RESOLVE_INDEX_FILE)).unwrap()).unwrap();
        let (v1, v2) = encode_resolve_index(&entries, pkg_format::schema_of);
        assert_eq!(v1.as_deref().map(pkg_format::index::decode), Some(Some(entries.clone())));
        assert_eq!(pkg_format::index::decode_v2(&v2).unwrap().manifests, entries);
        let (v1, _) = encode_resolve_index(&entries, |m| if m.package.name == "b" { 2 } else { 1 });
        assert!(v1.is_none(), "one schema-2 entry withdraws v1 rather than encoding it partially");
    }

    // While v1 is published, an entry it cannot express is refused rather
    // than withdrawn around: a v1 reader would upgrade around it.
    #[test]
    fn with_v1_published_an_entry_above_schema_1_is_refused_and_v1_kept() {
        let (_tmp, repo) = published();
        let root = repo.root();
        let mut targets: Targets = read_signed(&root.join("metadata/targets.json")).unwrap();
        let before = targets.targets[RESOLVE_INDEX_FILE].clone();
        let current = load_current(root, &targets).unwrap();
        let previous = current_hashes(&current);

        let err = sync_resolve_index(root, &mut targets, &current, &previous, |_| 2, derive_floor, true).unwrap_err();
        assert!(err.to_string().contains("retire v1 first"), "{err}");
        assert_eq!(targets.targets[RESOLVE_INDEX_FILE], before, "v1 still pinned at its bytes");
        assert!(root.join(RESOLVE_INDEX_FILE).exists());
    }

    #[test]
    fn with_v1_retired_only_v2_is_published_and_v1_removed() {
        let (_tmp, repo) = published();
        let root = repo.root();
        let mut targets: Targets = read_signed(&root.join("metadata/targets.json")).unwrap();
        assert!(targets.targets.contains_key(RESOLVE_INDEX_FILE));
        let current = load_current(root, &targets).unwrap();
        let previous = current_hashes(&current);

        for derive in [pkg_format::schema_of as fn(&Manifest) -> u32, |_| 2] {
            sync_resolve_index(root, &mut targets, &current, &previous, derive, derive_floor, false).unwrap();
            assert!(!targets.targets.contains_key(RESOLVE_INDEX_FILE), "v1 unpinned");
            assert!(!root.join(RESOLVE_INDEX_FILE).exists(), "and its file gone");
            let v2 = std::fs::read(root.join(RESOLVE_INDEX_V2_FILE)).unwrap();
            assert_eq!(targets.targets[RESOLVE_INDEX_V2_FILE].hashes["sha256"], sha256_hex(&v2));
        }
    }

    #[test]
    fn publishing_above_schema_1_needs_v1_retired() {
        let (_tmp, repo) = published();
        let key = repo_layout::pkgs_target_key("a", "bin", "1", 1, "x86_64").unwrap();
        let bytes = std::fs::read(repo.root().join(&key)).unwrap();
        let m = pkg_format::parse(&bytes).unwrap();
        let item = PublishItem {
            name: "a".into(),
            subpkg: "bin".into(),
            version: "1".into(),
            release: 1,
            arch: "x86_64".into(),
            claimed_sha256: m.payload.sha256.clone(),
            manifest_bytes: bytes,
            payload_path: PathBuf::new(),
        };
        let path = repo.root().join(&key);
        assert_eq!(needs_index_v1_retired(&item, &path, pkg_format::schema_of).unwrap(), None);
        let why = needs_index_v1_retired(&item, &path, |_| 2).unwrap().expect("refused");
        assert!(why.contains("manifest schema 2") && why.contains("retire v1 first"), "{why}");
    }

    // The cheap tier reads only the pin file, so the schema a name needs rides
    // there -- and only while it is above 1, so a schema-1 repo's pin file is
    // the bytes it always was.
    #[test]
    fn a_name_above_schema_1_carries_its_schema_in_the_pin_file() {
        let (_tmp, repo) = published();
        let root = repo.root();
        let original = std::fs::read(root.join(PROVISIONAL_PINS_FILE)).unwrap();
        let mut targets: Targets = read_signed(&root.join("metadata/targets.json")).unwrap();
        let current = load_current(root, &targets).unwrap();
        let previous = current_hashes(&current);

        sync_resolve_index(root, &mut targets, &current, &previous, |m| if m.package.name == "b" { 3 } else { 1 }, derive_floor, false)
            .unwrap();
        let bytes = std::fs::read(root.join(PROVISIONAL_PINS_FILE)).unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(doc["pins"]["b"]["schema"], 3);
        assert!(doc["pins"]["a"].get("schema").is_none());
        assert_eq!(doc["pins"]["b"]["version"], "1", "the pin itself is untouched");
        assert_eq!(targets.targets[PROVISIONAL_PINS_FILE].hashes["sha256"], sha256_hex(&bytes));

        sync_resolve_index(root, &mut targets, &current, &previous, pkg_format::schema_of, derive_floor, false).unwrap();
        assert_eq!(std::fs::read(root.join(PROVISIONAL_PINS_FILE)).unwrap(), original);
        assert_eq!(targets.targets[PROVISIONAL_PINS_FILE].hashes["sha256"], sha256_hex(&original));
    }

    // Through a real roll and the real table: a locale subpkg relies on the
    // 0.0.84 expansion rule, and a repo publishing none states no floor.
    #[test]
    fn a_roll_writes_the_floor_its_content_derives() {
        let floor_of = |repo: &Repo| {
            let bytes = std::fs::read(repo.root().join(PROVISIONAL_PINS_FILE)).unwrap();
            let targets: Targets = read_signed(&repo.root().join("metadata/targets.json")).unwrap();
            assert_eq!(targets.targets[PROVISIONAL_PINS_FILE].hashes["sha256"], sha256_hex(&bytes), "signed at its bytes");
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap().get("min_pkg").cloned()
        };
        let (_tmp, plain) = published();
        assert_eq!(floor_of(&plain), None, "nothing relies on a client-rule change");
        let (_tmp, locales) = published_as(&[("a", "bin"), ("glibc", "lib"), ("glibc", "locale/af")]);
        assert_eq!(floor_of(&locales), Some(serde_json::json!("0.0.84")));
    }

    // The floor is derived afresh each roll: it comes and goes with the
    // content, and a repo without one is the bytes it always was.
    #[test]
    fn the_floor_follows_the_content_and_leaves_no_trace() {
        let (_tmp, repo) = published();
        let root = repo.root();
        let original = std::fs::read(root.join(PROVISIONAL_PINS_FILE)).unwrap();
        let mut targets: Targets = read_signed(&root.join("metadata/targets.json")).unwrap();
        let current = load_current(root, &targets).unwrap();
        let previous = current_hashes(&current);

        let raised: FloorFn = |_| Some(pkg_format::floor::Version(1, 1, 0));
        sync_resolve_index(root, &mut targets, &current, &previous, pkg_format::schema_of, raised, false).unwrap();
        let bytes = std::fs::read(root.join(PROVISIONAL_PINS_FILE)).unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(doc["min_pkg"], "1.1.0");
        assert_eq!(doc["pins"]["a"]["version"], "1", "the pins are untouched");
        assert_eq!(targets.targets[PROVISIONAL_PINS_FILE].hashes["sha256"], sha256_hex(&bytes));

        sync_resolve_index(root, &mut targets, &current, &previous, pkg_format::schema_of, derive_floor, false).unwrap();
        assert_eq!(std::fs::read(root.join(PROVISIONAL_PINS_FILE)).unwrap(), original);
        assert_eq!(targets.targets[PROVISIONAL_PINS_FILE].hashes["sha256"], sha256_hex(&original));
    }

    #[test]
    fn a_names_pin_schema_is_the_highest_of_its_subpkgs() {
        let (_tmp, repo) = published();
        let mut entries = pkg_format::index::decode(&std::fs::read(repo.root().join(RESOLVE_INDEX_FILE)).unwrap()).unwrap();
        let mut b_lib = entries.iter().find(|m| m.package.name == "b").unwrap().clone();
        b_lib.package.subpkg = "lib".into();
        entries.push(b_lib);
        let got = pin_schemas(&entries, |m| match (m.package.name.as_str(), m.package.subpkg.as_str()) {
            ("b", "lib") => 4,
            ("b", _) => 2,
            _ => 1,
        });
        assert_eq!(got.into_iter().collect::<Vec<_>>(), vec![("b".to_string(), 4)]);
    }

    #[test]
    fn remove_if_present_is_quiet_only_about_absence() {
        let tmp = tempfile::tempdir().unwrap();
        remove_if_present(&tmp.path().join("absent")).unwrap();
        let dir = tmp.path().join("a-dir");
        std::fs::create_dir(&dir).unwrap();
        assert!(matches!(remove_if_present(&dir), Err(Error::Io { .. })));
    }

    fn decode_with_a_as_stub(bytes: &[u8]) -> Option<(Vec<Manifest>, Vec<pkg_format::index::Stub>)> {
        let (manifests, _) = decode_v2(bytes)?;
        let (a, rest): (Vec<_>, Vec<_>) = manifests.into_iter().partition(|m| m.package.name == "a");
        let stubs = a
            .into_iter()
            .map(|m| pkg_format::index::Stub {
                package: m.package,
                schema: 9,
                reason: pkg_format::index::StubReason::TooNew,
            })
            .collect();
        Some((rest, stubs))
    }

    #[test]
    fn validate_reports_a_v2_stub_as_unreadable_not_missing() {
        let (_tmp, repo) = published();
        let check = repo.check_resolve_index(RESOLVE_INDEX_V2_FILE, decode_with_a_as_stub).unwrap();
        assert_eq!((check.entries, check.current), (2, 2));
        assert_eq!(check.unreadable, vec![a_key()]);
        assert!(check.missing.is_empty() && check.mismatched.is_empty() && check.unexpected.is_empty(), "{check:?}");
    }

    #[test]
    fn write_hashed_target_refuses_bytes_that_miss_their_pin() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("sets.json"), b"{}").unwrap();
        let mut targets = Targets::new(1, far_future_expires());
        pin_target(&mut targets, SETS_FILE, b"{\"other\":1}");

        let err = write_hashed_target(tmp.path(), SETS_FILE, &targets.targets[SETS_FILE]).unwrap_err();
        assert!(err.to_string().contains("do not hash to the pinned"), "{err}");
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    #[test]
    fn write_pinned_pins_the_bytes_it_wrote() {
        let tmp = tempfile::tempdir().unwrap();
        let mut targets = Targets::new(1, far_future_expires());
        write_pinned(tmp.path(), &mut targets, SETS_FILE, b"{}").unwrap();
        let on_disk = std::fs::read(tmp.path().join(SETS_FILE)).unwrap();
        let tf = &targets.targets[SETS_FILE];
        assert_eq!(tf.length, on_disk.len() as u64);
        assert_eq!(tf.hashes["sha256"], sha256_hex(&on_disk));
        assert!(tf.custom.is_none());
    }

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
