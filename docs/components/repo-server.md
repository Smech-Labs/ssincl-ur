# repo-server

**Layer:** Ops infrastructure
**Status:** MVP (~79%); `api_stable = false`. See [`STATUS.toml`](../../repo-server/STATUS.toml).

## Purpose

The single component that writes the canonical static-files repo
layout from [`design/repo.md`](../design/repo.md) and rolls TUF
metadata forward on every publish. The same on-disk shape backs
both the stage repo
([`design/stage-repo.md`](../design/stage-repo.md)) and the release
repo ([`design/repo.md`](../design/repo.md)); the difference is who
calls in, with which trust root, and at what cadence.

## Why one component

The on-disk shape is the contract that crosses every consumer:
clients verify it via `pkg-tuf`, mirrors `rsync` it, pkg-cli reads
it via [`pkg-fetch-blob`](pkg-fetch-blob.md) over HTTP or the
filesystem store. If the stage-side writer and the release-side
writer were separate crates, the on-disk-shape rules
(path-immutability, atomic-rename for `timestamp.json`,
content-addressed dedup on `data/`) would drift between them. One
crate, two trust-root configurations, lowers the audit surface.

The trust roots stay separate -- the stage hot key cannot sign
release artifacts. That separation is enforced by the caller
configuring the right signer; the path-layer code does not know
the difference.

## Position in architecture

```
                        +---------------------+
                        |     repo-server     |
                        |  (static-files +    |
                        |   TUF roll-forward) |
                        +----+--------+-------+
                             ^        ^
              stage publish  |        |  release publish (promote)
                             |        |  -- not built
        +--------------------+--+   +-+--------------------+
        |   dispatcher          |   |  signing-farm-       |
        |   (stage hot key)     |   |  controller          |
        |                       |   |  (release key)       |
        +-----------------------+   +----------------------+
```

- **Depends on:** [`repo-layout`](repo-layout.md) (path + target-key
  helpers, `atomic_write`), `pkg-format` (manifest parse, the
  resolution-index format), `pkg-tuf` (roles, `Signer`, `current_set`),
  `pkg-set` (`SetsJson` for `sets.json`). Notable externals:
  `rustix` (`flock`), `sha2`, `serde_json`, `toml`.
- **Depended on by:** `dispatcher` (`publisher_fs.rs` is a thin
  marshaller over `Repo`; `pin_reconcile.rs`, `sets_reconcile.rs`,
  `base_sync.rs`), `pkg-cli` (`pkg build` publishes into a local
  output repo), `dispatch-tui` (retract and verify ops). `pkg-fetch-blob`
  and `pkg-cli` also use it as a dev-dependency to build fixture repos.
  `signing-farm-controller` is still in design and does not depend on
  it.
- **Read by:** `pkg-cli` via `pkg-fetch-blob` (HTTP) or `pkg-cli`'s
  `FilesystemStore` (local FS). The reader contract is the on-disk
  shape itself, not this crate's API.

## Public API surface

```rust
pub struct Repo { /* root: PathBuf, freshness; no cached FS state */ }

impl Repo {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, Error>;
    /// The TTLs a public repo's rolls sign with; open() uses the default.
    pub fn with_freshness(self, freshness: Freshness) -> Self;
    pub fn root(&self) -> &Path;

    /// Publish items and roll TUF. `signer = None` writes data/ and
    /// pkgs/ only (no metadata). `pins = Some` records the pointer; an
    /// empty `items` with pins + signer is the pin-change reconcile.
    pub fn publish_layer(&self, items: &[PublishItem],
                         pins: Option<&PinSet>,
                         signer: Option<&pkg_tuf::Signer>)
        -> Result<PublishOutcome, Error>;

    /// Drop every pkg-meta matching pkgs/<name>/*/<v>/<r>/<arch>/ from
    /// disk, archive.json and current.json; re-roll the chain.
    pub fn retract_package_nvra(&self, signer: &pkg_tuf::Signer,
                                name: &str, version: &str,
                                release: u64, arch: &str)
        -> Result<RetractOutcome, Error>;

    /// Mark whole builds evicted in archive.json (custom.evicted) and
    /// re-roll once; pkg-meta, stubs and records stay. Refuses a current
    /// key or one the archive does not hold; an already-evicted key is a
    /// no-op. gc then reaps the payloads (docs/design/repo.md,
    /// "Retention: payload eviction").
    pub fn evict(&self, signer: &pkg_tuf::Signer, builds: &[BuildId])
        -> Result<EvictOutcome, Error>;
    /// Which builds a policy would evict, oldest first, within its budget,
    /// with what the next gc would free. `protected` are payload shas
    /// another repo's current builds take as inputs.
    pub fn retention_plan(&self, policy: &RetentionPolicy,
                          protected: &BTreeSet<String>)
        -> Result<RetentionPlan, Error>;
    /// Payload shas the current builds' records take as `[[input]]` from
    /// a repo named in `from` (the cross-repo guard for that repo's plan).
    pub fn current_inputs(&self, from: &[&str]) -> Result<BTreeSet<String>, Error>;

    // Free functions shared by dispatch-tui's retain and the dispatcher's
    // retention timer, so both make the same plan.
    /// The targets keys only roots before `before_root` enroll, from the
    /// verified root chain under `meta`.
    pub fn retired_targets_keys(meta: &Path, before_root: u64)
        -> Result<BTreeSet<String>, Error>;
    /// Every `others` repo's current_inputs naming `repo`, by its full
    /// name or its short name after the first `-`.
    pub fn protected_inputs(repo: &str, others: &[&Path])
        -> Result<BTreeSet<String>, Error>;
    /// `50G`, `500M`, `1T`, `200builds`.
    pub fn parse_budget(s: &str) -> Result<Budget, Error>;
    /// The timer's `retention.json`: the timer as configured and its
    /// passes. `record` replaces the timer, appends, keeps the newest 200
    /// and writes through a rename; an absent file reads as empty.
    impl RetentionLog { fn read(path) -> Result<Self, Error>;
                        fn last(&self, repo) -> Option<&RetentionPass>;
                        fn record(path, timer, passes) -> Result<(), Error>; }

    pub fn validate(&self) -> Result<ValidateReport, Error>;
    pub fn gc(&self, min_age: Duration) -> Result<GcStats, Error>;
    pub fn gc_with_source_retention(&self, min_age: Duration,
                                    sources_copyleft: Duration,
                                    sources_other: Duration)
        -> Result<GcStats, Error>;
    // What gc would do, per store, without deleting.
    pub fn gc_plan(&self, min_age: Duration) -> Result<Vec<GcStore>, Error>;

    /// Write metadata/sets.json and re-roll; Ok(false) if unchanged.
    pub fn publish_sets(&self, sets: &pkg_set::SetsJson,
                        signer: &pkg_tuf::Signer) -> Result<bool, Error>;

    /// Install a ceremony-signed `N+1.root.json` (or `1.root.json` on a
    /// repo with none) and re-sign the chain under it with `signer`, which
    /// the new root must enroll for targets, snapshot and timestamp.
    /// Refused, with nothing written, otherwise.
    pub fn install_root(&self, bytes: &[u8], signer: &pkg_tuf::Signer)
        -> Result<u64, Error>;

    /// The heartbeat: re-sign timestamp.json, or roll everything when
    /// targets or snapshot have under half their TTL left. A no-op on an
    /// internal repo.
    pub fn refresh(&self, signer: &pkg_tuf::Signer) -> Result<Refreshed, Error>;
}

/// docs/design/trust.md, "Freshness". Default: timestamp 4 days,
/// targets and snapshot 365 days.
pub struct Freshness { pub timestamp_ttl: Duration, pub metadata_ttl: Duration }

pub struct Refreshed {
    pub kind: RefreshKind,          // Internal | Timestamp | Full
    pub timestamp_expires: String,  // as now signed
    pub root_expires: String,       // the newest root's, for the ceremony warning
}

/// Whether `signer` signs `root`'s repo as a clerk under a separate root
/// key: the definition of a public repo.
pub fn is_public(root: &pkg_tuf::Root, signer: &pkg_tuf::Signer) -> bool;

/// The newest root, walked 1..N.root.json as a client walks it.
pub fn latest_trusted_root(meta_dir: &Path) -> Result<pkg_tuf::Root, Error>;

pub struct PublishItem {
    pub name: String, pub subpkg: String, pub version: String,
    pub release: u64, pub arch: String,
    pub claimed_sha256: String,
    pub manifest_bytes: Vec<u8>,
    pub payload_path: PathBuf,   // streamed into data/, never held in memory
}

pub struct PinSet {
    pub current: BTreeMap<String, Nvr>,   // name -> current N-V-R
    pub consumes: Option<Vec<String>>,    // None keeps last roll's value
    pub stream: Option<String>,           // Some("") clears
    pub name: Option<String>,
}
pub struct Nvr { pub version: String, pub release: u64 }

pub enum PublishOutcome {
    Committed { artefacts: usize },
    NoOp,
    Rejected { reason: String },
}
pub struct RetractOutcome { pub removed_target_keys: Vec<String>,
                            pub removed_files: Vec<PathBuf> }

// validate/gc reporting: ValidateReport (manifests, blobs, orphan and
// missing payloads, provenance records, sources, aux stores
// recipes/ license-refs/ policies/, resolve-index check), GcStats, GcStore,
// OrphanBlob, MissingBlob, MissingRecord, MissingSource, MissingOutput,
// AuxStoreReport, ResolveIndexCheck, BackfillOutcome, ArchiveBackfill.

pub const PROVISIONAL_PINS_FILE: &str = "metadata/provisional_pins.json";
pub const ARCHIVE_FILE: &str        = "metadata/archive.json";
pub const CURRENT_FILE: &str        = "metadata/current.json";
pub const SETS_FILE: &str           = "metadata/sets.json";
pub const RESOLVE_INDEX_FILE: &str  = "metadata/resolve-index";
pub const RESOLVE_INDEX_V2_FILE: &str = "metadata/resolve-index.v2";
pub const METADATA_RETENTION: Duration;       // 1 h
pub const DEFAULT_SOURCES_COPYLEFT: Duration; // ~2 y
pub const DEFAULT_SOURCES_OTHER: Duration;    // ~6 months

pub enum Error { Io, Manifest, RootMissing,
                 DataBlobShaMismatch, PayloadShaMismatch,
                 UnsafePathComponent, TufMetadataMissing,
                 RetractNoMatch, Tuf, SignerNotEnrolled, GcRefused,
                 TufFormat, RootRefused }
```

No binary. The push to a mirror is `repo-sync`, kept in its own
repository (`design/repo.md`, "Mirroring"); the `dispatch-repo-mirror`
binary and `pub mod mirror` it replaced were removed on 2026-10-20. The
one-time `repo-backfill-custom` and `repo-backfill-archive` migrations
were retired on 2026-09-27, once every repo had been migrated.

Expiry: a roll signs with real TTLs only on a public repo -- one whose
newest root names a root key other than the signer. Every other repo keeps
`2099-01-01T00:00:00Z`, so an internal repo never goes stale for want of a
heartbeat.

Not implemented: `TrustConfig` (the signer is a per-call argument; a repo
with no root bootstraps a self-signed single-key `1.root.json` on its first
roll unless `install_root` gave it one), `promote_from`,
and the curated release-key `pins.json`. `retract_package` became
`retract_package_nvra`; `validate` returns a report rather than
failing on dangling references. `PublishItem` carries its own
identity fields; there is no `ArtifactRef` in `repo-layout`.

## Key invariants

- **Paths come from `repo-layout`.** `pkgs/` paths and target keys
  are computed there; every caller-supplied path component (name,
  subpkg, version, arch) is checked for empty, control-byte and
  traversal segments before any write (`UnsafePathComponent`).
- **`timestamp.json` is the visibility commit point.** Within a
  `publish_layer` call, every `data/<sha>` and then every `pkg-meta`
  is written via `repo_layout::atomic_write` (sibling
  `<path>.tmp.<pid>`, fsync, rename, parent-dir fsync) before the
  TUF roll, and `timestamp.json` is renamed last.
- **Pass-1 checks run before any write.** Payload must hash to
  `claimed_sha256` (`PayloadShaMismatch`); the manifest must parse
  (`Manifest`) and name the item's package and payload (`Rejected`), a
  sanity check since both come from one builder; an existing `data/` blob
  must hash to its sha (`DataBlobShaMismatch`); a divergent same-path
  `pkg-meta`, on disk or earlier in the same layer, returns `Rejected`
  and writes nothing. Pass 2 hashes the payload again as it copies it,
  so bytes changed since pass 1 never land under the claimed name.
- **`data/` deduplication holds across packages.** Two manifests
  that reference the same `sha256` share one blob; refcount is
  derived by walking `pkgs/` (and provenance records) on every gc,
  never persisted, so it cannot drift.
- **Path immutability.** Same name-addressed path with different
  bytes is rejected. Re-publishing a byte-identical manifest is a
  no-op (idempotent).
- **One repo lock.** Publish, retract, gc and `publish_sets` all
  take an exclusive `flock` on `<root>/.repo.lock`, so
  concurrent writers (including gc against publish) serialise.
- **TUF metadata is the only signed surface.** `pkg-meta`
  contents carry their own signature (pkg-sign), but the repo's
  trust root operates only on TUF targets/snapshot/timestamp.
- **History is cold; the current set is its own target.** Every
  `pkg-meta` ever published lives in `archive.json`; the pinned
  current set (every archive entry at a pinned name's exact
  `(version, release)`) lives in `current.json`. Both are hash-pinned
  targets of `targets.json`, which after a repo's first roll under
  this code carries no `pkgs/` keys at all -- only the `metadata/`
  targets (pins, archive, current, resolve-index, sets). See
  `design/repo.md`, "`current.json`".
- **The pin is recorded, never derived.** `provisional_pins.json`
  is the caller's `PinSet` verbatim, including a pin naming an
  unbuilt N-V-R; this crate never picks a version by max-over-repo
  and never gates on built-ness. An unbuilt pin simply contributes
  nothing to `current.json`. A roll without a `PinSet` rebuilds the
  current set from the pins already on disk, or carries it forward
  unchanged when the repo has no pins file; a pins file that does not
  parse fails the roll.
- **The resolution index is derived from the current set.**
  `metadata/resolve-index` (v1) and `metadata/resolve-index.v2` are
  rebuilt on every roll from the same entries, reusing those whose
  target hash did not move (from v2, else v1); an unreadable manifest
  costs its entry, not the index. v1 is published until retired by
  `Repo::without_index_v1`; until then `publish_layer` rejects an item
  above schema 1 and the index build refuses one, so v1 is never
  written partially or withdrawn around a newer manifest; once retired,
  v2 alone is published and an old v1 is unpinned and removed (see
  `design/manifest-schema.md`). `validate`
  re-derives and compares both (`resolve_index`, `resolve_index_v2`);
  a v2 stub is reported as `unreadable`, not missing. The same roll
  records `"schema": N` on each pin in `provisional_pins.json` whose
  current manifests derive above schema 1, and removes it from every
  other pin, and records the floor those manifests derive from the
  client-rule table (`pkg_format::floor::derive`) as the file's
  top-level `"min_pkg"`, removing it when they derive none
  (`design/manifest-schema-register.md`, "Deriving the floor"); the
  file is rewritten only when that changes it.
- **Consistent snapshots.** `timestamp.json` is the only file
  rewritten in place. Snapshot and targets are written as
  `<V>.snapshot.json` / `<V>.targets.json`, every `metadata/` target
  as `metadata/<sha256>.<basename>`, all write-once (different bytes
  under an existing name is refused), all before the
  `timestamp.json` rename. Legacy unprefixed copies are written too
  until they are retired. See `design/repo.md`, "Consistent
  snapshots".
- **Every roll prunes superseded metadata.** Write-once files the
  new chain does not pin and that were last written or superseded
  more than `METADATA_RETENTION` ago. Never the current chain, a
  root, a legacy name or a tmp file. Pruning never fails the roll.
- **Every signing path checks enrollment.** Once a repo has a root,
  publish, retract and `publish_sets` refuse, before any write, a
  signer the newest root (walked `1..N.root.json`, each verifying
  against its predecessor) does not enroll for targets, snapshot and
  timestamp (`SignerNotEnrolled`). A fresh repo is still bootstrapped
  by its first roll.
- **gc fails closed.** While `validate` reports an unreadable
  provenance record or stub, gc reaps nothing (`GcRefused`): what they
  pin would otherwise look unreferenced.
- **Trust roots stay separate.** The signer is a per-call argument;
  this crate does not see across repos.

## Tests required

- **Unit:** `publish_layer` happy path; path-immutability
  rejection; sha-collision rejection; idempotent re-publish.
- **Property-based:** random sequences of publish + retract + gc
  preserve invariants -- no orphan blobs after gc, no missing
  references after publish, layout still validates.
- **Crash recovery:** SIGKILL between each atomic write inside
  `publish_layer`; reopen and verify state is coherent (no
  partial layer visible via TUF).
- **Promotion:** copy + re-sign from a stage-shaped source into a
  release-shaped destination; signature verifies against release
  root only, not stage root.
- **Integration:** push the on-disk tree to a local static-files
  HTTP server (`rsync` into a tempdir, serve via any plain HTTP
  daemon), fetch via `pkg-fetch-blob`, install via pkg-cli;
  end-to-end loop with both trust roots in play. The release
  repo is a static-files tree; the integration test does not
  need an S3-compatible backend to prove the on-disk shape
  works. If the operator wants to additionally exercise the
  S3-shaped deployment path locally, any S3-compatible server
  (Garage is the Rust-native option; SeaweedFS, R2, B2, plain
  S3 all also speak the API) drops in without changing this
  crate.

Today: unit and integration tests under `tests/` cover publish,
retract, pins, sets, current/archive, resolve-index, consistent
snapshots, validate/gc and concurrent publishes. No property-based or
crash-recovery tests exist yet, and nothing exercises promotion.

## Acceptance criteria for stage-repo MVP

- [x] Stage publish path matches the contract in
      `design/stage-repo.md`.
- [x] Atomic TUF metadata rotation.
- [ ] `data/` deduplication works under property-based testing.
      (Dedup is tested by example only.)
- [x] Path-immutability enforcement: divergent same-path manifest
      surfaces `PublishOutcome::Rejected`.
- [x] `publish_layer` records the supplied `PinSet`: current set =
      built pins only (now in `current.json`), `archive.json` carries
      full history and is hash-pinned into `targets.json`,
      `provisional_pins.json` = the supplied map (stage key).
- [x] Empty-`items` reconcile: a changed `PinSet` alone re-points
      the current set (upgrade and downgrade symmetric) with no new
      artifact.
- [ ] Coverage >=90%. Measured 2026-09-24: 79.6% lines overall;
      `lib.rs` 83.4% (before the mirror was removed).
- [x] dispatcher's `FilesystemPublisher` migrated onto this crate;
      `publisher_fs.rs` is now a thin marshaller over `Repo`.

## Acceptance criteria for release-repo MVP

- [ ] Promotion takes stage artifacts and emits release-trust
      artifacts; release-root TUF verifies the output.
- [ ] Promotion writes the curated `pins.json` under the release
      key and folds superseded keys into `archive.json`; a client
      preferring `pins.json` over `provisional_pins.json` resolves
      the release-curated current set.
- [x] `gc(min_age)` removes orphan `data/` blobs older than the
      configured window; never touches a referenced blob. (Also
      sweeps `provenance/`, `sources/` with license-tiered windows,
      and `recipes/`, `license-refs/`, `policies/`.)
- [ ] `validate()` rejects a tree with any of: missing pkg-meta
      for a target listed in `targets.json`, dangling `data/`
      reference, sha-content drift. (It reports dangling `data/`
      references and orphans; it does not check targets against
      `pkgs/` or re-hash blobs, and rejects nothing but an
      unparseable manifest.)
- [x] Consistent-snapshot layout written on every roll; a reader
      holding an older timestamp resolves its whole chain across
      later rolls (example test, not a property test).
- [ ] Output `rsync`-able to a static-files HTTP server and
      (optionally) any S3-compatible object store; HTTPS-fetchable
      via `pkg-fetch-blob`. The Ur Project does NOT depend on any
      specific S3-compatible implementation -- the on-disk
      layout is the contract, transport is unconstrained. (rsync
      push is done; no end-to-end HTTPS fetch test lives here.)

## Migration path

The dispatcher used to carry a `FilesystemPublisher` in
`dispatcher/src/publisher_fs.rs` that did the stage-repo publish
inline. Steps, smallest first:

1. **`repo-layout` scaffold.** Done.
2. **`repo-server` scaffold** (`publish_layer`,
   `retract_package_nvra`, TUF roll-forward). Done.
2a. **Current/archive split + provisional pins.** Done, and carried
   further: the current set moved out of `targets.json` into
   `current.json`; pre-split repos were migrated by a one-time
   backfill, since retired.
3. **Dispatcher cutover.** Done. The `StageRepoPublisher` trait
   stays in dispatcher.
4. **`Repo::gc` + `Repo::validate`.** Done (see the `validate`
   gap above).
5. **`Repo::promote_from`** (release-side proper). Not started;
   waits on `signing-farm-controller`.

## Anti-patterns

- **Backend-specific writers in this crate.** repo-server writes
  static files and pushes them with plain `rsync`; S3-compatible
  exposure / HTTP serving / object-store push live one layer up (a
  static HTTP daemon, an `s3` / `mc` / `garage` CLI, a CDN config).
  Embedding object-store SDKs here would bloat the trust-boundary
  surface and tie the on-disk shape to a vendor.
- **Inventing a promotion side-channel.** Promotion copies bytes
  + re-signs targets. It must not delegate trust from the stage's
  signer to the release signer.
- **Deriving the current pin by max-over-repo.** The current
  `N-V-R` is an authoritative named pointer supplied by the
  caller, not the highest version present. A repo may hold
  `2.4.0-3` while the registry deliberately pins the name at
  `2.3.2`; picking the max would publish the wrong current set and
  make downgrades impossible. repo-server records the supplied
  `PinSet` and nothing more.
- **Treating `runs/` as part of the trust chain.** Run records
  live in the stage repo for provenance; they are not signed by
  the TUF root. The release-side promotion may carry forward
  provenance into a `[provenance]` block on the release
  `pkg-meta`, but `runs/` itself does not cross.
- **Running gc outside the repo lock.** gc takes `.repo.lock` like
  publish; anything else that deletes from `data/` must too, or it
  can sweep a freshly written blob whose manifest commit has not
  landed.
- **Scheduling retraction without a retention policy.** The policy
  is eviction (`design/repo.md`, "Retention: payload eviction"), whose
  `keep` is the revert guarantee. Removing old builds any other way --
  a loop of `retract_package_nvra`, a script deleting `data/` -- drops
  the metadata too, rolls the chain once per build, and skips the
  cross-repo input guard.

## Open questions (carried from stage-repo.md)

These ride along with the stage-repo design and are tracked
there in detail: promotion mechanics, post-promotion provenance,
stage hot key delegation ceremony, per-host vs per-cluster stage
repos, GC interaction with in-flight readers, stage-repo
discovery.
