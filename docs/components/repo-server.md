# repo-server

**Layer:** Ops infrastructure
**Sizing:** M (~3 weeks for stage-repo MVP; release-side promotion + push
mechanics add another ~2 weeks once the static-files surface is stable)
**Status:** Not started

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
                             |        |
        +--------------------+--+   +-+--------------------+
        |   dispatcher /        |   |  signing-farm-       |
        |   autobuilder-core    |   |  controller          |
        |   (stage hot key)     |   |  (release key)       |
        +-----------------------+   +----------------------+
```

- **Depends on:** [`repo-layout`](repo-layout.md) (pure path +
  atomic-write helpers), `pkg-format`, `pkg-tuf`.
- **Depended on by:** `dispatcher` (stage repo publishes),
  `signing-farm-controller` (release repo publishes; future).
- **Read by:** `pkg-cli` via `pkg-fetch-blob` (HTTP) or
  `pkg-cli`'s `FilesystemStore` (local FS). The reader contract is
  the on-disk shape itself, not this crate's API.

## Public API surface (planned)

```rust
pub struct Repo {
    pub root: PathBuf,
    pub trust: TrustConfig,
}

pub struct TrustConfig {
    /// TUF signer for this repo's targets / snapshot / timestamp.
    /// In stage repos, a hot key rotated by the orchestrator.
    /// In release repos, a key held by signing-farm-controller.
    pub signer: pkg_tuf::Signer,
    /// Optional path to an already-signed `1.root.json`. If
    /// `None`, `open` self-signs a single-key root using `signer`
    /// (v0 bootstrap; production-release will replace with an
    /// offline-held root).
    pub root_json: Option<PathBuf>,
}

pub fn open(root: &Path, trust: TrustConfig) -> Result<Repo, Error>;

impl Repo {
    /// Publish a layer atomically and reconcile the current set:
    /// every artifact in `items` is either visible or none of them
    /// is, and the caller-supplied `pins` become the repo's current
    /// pointer. `timestamp.json` is the visibility commit point.
    ///
    /// `pins` is the dispatcher-supplied `name -> N-V-R` current
    /// map (see `design/repo.md`, "Pins, the current set, and the
    /// archive split"). repo-server RECORDS it -- it never derives
    /// versions by max-over-repo. Effect per call:
    /// - Every item lands in `pkgs/` + `data/` and is enumerated in
    ///   `archive.json` (full history; hash-pinned into targets).
    /// - `targets.json` (the signed current set) is rebuilt to
    ///   exactly the `pins`-named `N-V-R` that have a build present.
    /// - `provisional_pins.json` is written to `pins` under the
    ///   stage key.
    /// An empty `items` with a changed `pins` is a valid call: the
    /// registry-pin-change reconcile (re-point current with no new
    /// build), symmetric for upgrade and downgrade.
    ///
    /// Per-item invariants are enforced before any write:
    /// - `payload_bytes` must hash to `artifact.sha256`.
    /// - If a `pkg-meta` already exists at the artifact's
    ///   name-addressed path, its bytes must byte-match
    ///   `manifest_bytes` (path immutability). A divergent same-
    ///   path manifest is the "recipe must bump release" case and
    ///   surfaces as `Outcome::Rejected`.
    /// - A `data/<sha>` blob that already exists is left in place;
    ///   if its content sha differs from `artifact.sha256`, that
    ///   is a hard error (sha collision sanity check).
    /// - The `pins` map is recorded verbatim -- repo-server does not
    ///   check built-ness. Built-ness gating (never advertise an
    ///   N-V-R the repo has not built) is the producer's job, applied
    ///   before the map arrives here; see design/repo.md "Producing
    ///   the provisional set".
    pub fn publish_layer(&mut self, items: &[PublishItem],
                         pins: &PinSet)
        -> Result<Outcome, Error>;

    /// Retract a published package (signed). Removes its pkg-meta
    /// from `pkgs/` and from `targets.json`, re-rolls snapshot +
    /// timestamp, leaves the `data/` blob in place (deferred to
    /// GC). Used by stage-repo lifecycle; on the release side this
    /// is an exception path and gates on a maintainer policy.
    pub fn retract_package(&mut self, id: &PackageId, version: &str,
                           release: u64, arch: &str)
        -> Result<RetractOutcome, Error>;

    /// Sweep `data/` blobs no longer referenced by any pkg-meta in
    /// `pkgs/**`. Optional `min_age` keeps a recently-orphaned
    /// blob alive long enough for slow in-flight downloads to
    /// finish. Idempotent.
    pub fn gc(&mut self, min_age: Duration) -> Result<GcStats, Error>;

    /// Promote a set of stage-repo artifacts into a release repo
    /// by copying bytes + re-signing manifests under this repo's
    /// trust root. The stage repo is read-only from this call's
    /// perspective; mutation is wholly on this `Repo`. Rolls the
    /// release-side current set for the promoted names, folds any
    /// superseded keys into `archive.json`, and updates the curated
    /// `pins.json` under the RELEASE key (the release-side authority
    /// that `provisional_pins.json` is only a stage-tier fallback
    /// for).
    pub fn promote_from(&mut self, source: &Path,
                        items: &[PackageRef])
        -> Result<Outcome, Error>;

    /// Walk pkgs/ + data/ and verify layout invariants without
    /// writing. Used by release-repo CI to ensure a candidate root
    /// is shippable before rsync.
    pub fn validate(&self) -> Result<RepoStats, Error>;
}

pub struct PublishItem {
    pub artifact: ArtifactRef,
    pub manifest_bytes: Vec<u8>,
    pub payload_bytes: Vec<u8>,
}

pub struct PinSet {
    /// name -> current N-V-R, authoritative from the dispatcher's
    /// registry context and already built-ness-gated by it (the
    /// dispatcher clamps to a built N-V-R / omits unbuilt names). One
    /// pin per name; no `consume_from` resolution (pins never cross
    /// repos). repo-server records whatever it is given.
    pub current: BTreeMap<String, Nvr>,
}

pub enum Outcome {
    Committed { artefacts: usize },
    NoOp,
    Rejected { reason: String },
}
```

The `ArtifactRef` type lives in [`repo-layout`](repo-layout.md) so
both writers and readers (`pkg-cli`'s FS walker) agree on the path
shape.

## Key invariants

- **Output strictly conforms to the documented layout.**
  No extra files, no missing files. `repo-layout` is the single
  source of path computations; this crate does not invent paths.
- **`timestamp.json` is the visibility commit point.** Within a
  `publish_layer` call, every `pkg-meta` and `data/<sha>` is
  written via tmp+rename + fsync before `timestamp.json` rolls.
  A crash before that rename leaves a coherent prior state.
- **`data/` deduplication holds across packages.** Two manifests
  that reference the same `sha256` share one blob; refcount is
  derived by walking `pkgs/`, never persisted, so it cannot drift.
- **Path immutability.** Same name-addressed path with different
  bytes is rejected. Re-publishing a byte-identical manifest is a
  no-op (idempotent).
- **TUF metadata is the only signed surface.** `pkg-meta`
  contents carry their own signature (pkg-sign), but the repo's
  trust root operates only on TUF targets/snapshot/timestamp.
- **`targets.json` is the bounded current set; history is cold.**
  `targets.json` enumerates only the pinned current `N-V-R` per
  `(name, subpkg, arch)`; the full `N-V-R` history lives in
  `archive.json`, demoted to a single hash-pinned target inside
  `targets.json`. A release bump replaces a name's current keys;
  it does not append to the signed hot path. See `design/repo.md`,
  "`targets.json` (current) vs `archive.json` (history)".
- **The pin is recorded, never derived or gated.** The current set
  and `provisional_pins.json` come from the caller-supplied `PinSet`
  verbatim; this crate never picks a version by max-over-repo and
  never checks built-ness. Built-ness gating (clamp to a built
  N-V-R, omit unbuilt names) is the producer's responsibility,
  applied before the map reaches this crate.
- **Atomic TUF metadata rotation.** `metadata/.tmp/` writes
  complete + fsync first, then atomic rename onto
  `metadata/<role>.json`.
- **Consistent snapshots.** `timestamp.json` is the only file
  rewritten in place. Snapshot and targets are written as
  `<V>.snapshot.json` / `<V>.targets.json`, every `metadata/` target
  as `metadata/<sha256>.<basename>`, all write-once, all before the
  `timestamp.json` rename. Legacy unprefixed copies are written too
  until they are retired. See `design/repo.md`, "Consistent
  snapshots".
- **`gc(min_age)` also collects superseded metadata.** Old
  `<V>.snapshot.json` / `<V>.targets.json` and hash-named targets no
  retained targets version references, once older than `min_age`.
  Never the current chain, never a root.
- **Trust roots stay separate.** Stage hot key and release key are
  configured per-`Repo`; this crate does not see across them.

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

## Acceptance criteria for stage-repo MVP

- [ ] Stage publish path matches the contract in
      `design/stage-repo.md`.
- [ ] Atomic TUF metadata rotation.
- [ ] `data/` deduplication works under property-based testing.
- [ ] Path-immutability enforcement: divergent same-path manifest
      surfaces `Outcome::Rejected`.
- [ ] `publish_layer` records the supplied `PinSet`: current
      `targets.json` = built pins only, `archive.json` carries full
      history and is hash-pinned into `targets.json`,
      `provisional_pins.json` = the supplied map (stage key).
- [ ] Empty-`items` reconcile: a changed `PinSet` alone re-points
      the current set (upgrade and downgrade symmetric) with no new
      artifact.
- [ ] Coverage >=90%.
- [ ] dispatcher's existing `FilesystemPublisher` migrates onto
      this crate (deletes ~600 lines of duplicated path /
      atomic-write / TUF roll-forward logic; see "Migration
      path" below).

## Acceptance criteria for release-repo MVP

- [ ] Promotion takes stage artifacts and emits release-trust
      artifacts; release-root TUF verifies the output.
- [ ] Promotion writes the curated `pins.json` under the release
      key and folds superseded keys into `archive.json`; a client
      preferring `pins.json` over `provisional_pins.json` resolves
      the release-curated current set.
- [ ] `gc(min_age)` removes orphan `data/` blobs older than the
      configured window; never touches a referenced blob.
- [ ] `validate()` rejects a tree with any of: missing pkg-meta
      for a target listed in `targets.json`, dangling `data/`
      reference, sha-content drift.
- [ ] Consistent-snapshot layout written on every roll; a reader
      holding any timestamp inside `min_age` resolves its whole chain
      across later rolls (property test).
- [ ] `repo-mirror` binary implements the push procedure in
      `design/repo.md`, "Mirroring" (freeze, content, verify, flip,
      delete); integration test pushes while a publisher rolls and a
      reader refreshes in a loop, with zero chain failures.
- [ ] Output `rsync`-able to a static-files HTTP server and
      (optionally) any S3-compatible object store; HTTPS-fetchable
      via `pkg-fetch-blob`. The Ur Project does NOT depend on any
      specific S3-compatible implementation -- the on-disk
      layout is the contract, transport is unconstrained.

## Migration path

Today, the dispatcher carries a `FilesystemPublisher` in
`dispatcher/src/publisher_fs.rs` that does the stage-repo publish
inline (~656 lines covering path helpers, atomic write, TUF
roll-forward, retract). The shape is correct; the home is wrong.
Migration steps, smallest first:

1. **`repo-layout` scaffold** (this slice). Extract pure path
   helpers (`data_path`, `pkgs_path`, `atomic_write`, `tmp_path`,
   `relative_to_root`) into a new tiny crate. dispatcher and
   pkg-cli both depend on it. No policy change.

2. **`repo-server` scaffold** (next slice). New crate
   implementing `Repo::publish_layer` and `Repo::retract_package`
   using `repo-layout`. Bring across the TUF roll-forward logic
   verbatim. Tests + STATUS go on this side.

2a. **Current/archive split + provisional pins** (follows the
   scaffold). This is new logic, not a lift from the dispatcher's
   flat `targets.json`: `publish_layer` gains the `PinSet` arg,
   splits the signed target set into a bounded current
   `targets.json` + hash-pinned `archive.json`, and writes
   `provisional_pins.json` under the stage key. Land it before the
   dispatcher cutover so the cutover targets the final signature.
   See `design/repo.md` and `design/stage-repo.md`.

3. **Dispatcher cutover** (next slice). dispatcher's
   `FilesystemPublisher` becomes a thin adapter over `repo-server`
   -- maps `StageRepoName` to a `Repo`, calls `publish_layer`. The
   old inline logic deletes. The `StageRepoPublisher` trait stays
   in dispatcher (it is a dispatcher API surface, not a repo-server
   concern).

4. **`Repo::gc` + `Repo::validate`** (release-side prep). Pure
   reads + filesystem deletes. Needed before promotion is useful.

5. **`Repo::promote_from`** (release-side proper). Drives a
   stage->release copy + re-sign. Becomes the integration point
   for `signing-farm-controller`.

This is sequenced so the workspace stays green between each step
and no single commit churns more than one crate's lane.

## Anti-patterns

- **Backend-specific writers in this crate.** repo-server writes
  static files; S3-compatible exposure / HTTP serving / object-
  store push live one layer up (an `rsync` job, a static HTTP
  daemon, an `s3` / `mc` / `garage` CLI, a CDN config).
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
- **Single-process assumption for `gc`.** Run advisory-locked,
  in a maintenance window, or behind the stage repo's existing
  publish lock. Concurrent gc + publish can sweep a freshly
  written data blob whose manifest commit hasn't landed.

## Open questions (carried from stage-repo.md)

These ride along with the stage-repo design and are tracked
there in detail: promotion mechanics, post-promotion provenance,
stage hot key delegation ceremony, per-host vs per-cluster stage
repos, GC interaction with in-flight readers, stage-repo
discovery.
