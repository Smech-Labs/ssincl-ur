# pkg-install

**Layer:** Install
**Sizing:** L (~8 weeks)
**Status:** MVP (100%); consumed by pkg-cli and the composition backends

## Purpose

The transaction engine for install / remove / upgrade. Coordinates resolver output, payload extraction, trigger invocation, and state commit. Drops (sysusers, tmpfiles, preset, factory) are not applied here directly: they take effect through the default trigger ruleset this crate dispatches after commit.

## Position in architecture

- **Depends on:** pkg-format, pkg-state, pkg-resolve, pkg-gc, pkg-payload, triggers-core, triggers-runner.
- **Depended on by:** compose-fhs, pkg-cli.

## Public API surface

```rust
pub struct Engine<'r, 's> {
    state: State,
    repo: &'r RepoIndex,
    manifests: &'r dyn ManifestSource,
    store: &'s dyn PayloadStore,
    rootfs: PathBuf,
    proc_dir: PathBuf,
}

/// Online: rootfs `/`, proc `/proc`, complete manifests from `repo`.
pub fn open<'r, 's>(
    state_root: &Path,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> Result<Engine<'r, 's>, Error>;

/// `open`, for a caller that resolved against a head-only index
/// (`Facet::Resolve`) and fetches complete manifests elsewhere.
pub fn open_with_manifests<'r, 's>(
    state_root: &Path,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
    manifests: &'r dyn ManifestSource,
) -> Result<Engine<'r, 's>, Error>;

/// Where the engine gets a complete manifest (file list included) for a
/// package it acts on: the canonical hash, payload verification and the
/// state record all need one, so it never reads a file list off the
/// resolution index. `None` when it cannot produce the whole manifest,
/// never a partial one. `RepoIndex` implements it.
pub trait ManifestSource {
    fn full(&self, selected: &Selected) -> Option<Cow<'_, Manifest>>;

    /// Every package a plan is about to ask `full` for, once, before the
    /// first ask, so a remote source can fetch them together rather than
    /// one round trip at a time. A hint: the default does nothing, and
    /// `full` must answer the same whether or not it ran.
    fn prefetch(&self, _wanted: &[&Selected]) {}
}

impl<'r, 's> Engine<'r, 's> {
    /// Explicit rootfs and proc paths (an alternate root, tests).
    pub fn open_with(state_root: &Path, repo: &'r RepoIndex,
        store: &'s dyn PayloadStore, rootfs: PathBuf, proc_dir: PathBuf)
        -> Result<Self, Error>;
    /// `open_with` with an explicit `ManifestSource`.
    pub fn open_full(state_root: &Path, repo: &'r RepoIndex,
        manifests: &'r dyn ManifestSource, store: &'s dyn PayloadStore,
        rootfs: PathBuf, proc_dir: PathBuf) -> Result<Self, Error>;

    pub fn plan(&self, goals: &[Goal]) -> Result<Plan, Error>;

    /// `plan` with resolution knobs. `PlanOptions { force: true }`
    /// resolves via `Resolver::resolve_forced`, so a dependency edge
    /// nothing can satisfy is dropped instead of refusing the whole
    /// plan; what was dropped lands in `Plan.relaxed`. `--force` is one
    /// flag spanning both phases, so a caller honoring it at apply time
    /// must pass it here too.
    pub fn plan_with(&self, goals: &[Goal], opts: PlanOptions)
        -> Result<Plan, Error>;

    /// Plan from a closure resolved elsewhere -- typically by
    /// compose-core at recipe-build time -- without re-running
    /// resolution, but *with* the same pre-flight GC scan `plan` does.
    /// The system-install composition path routes through here so the
    /// GC safety net (`RunningProcessHolds`, `KernelModuleHolds`, the
    /// upgrade-old scan) stays in play.
    ///
    /// `Plan::from_closure` below is the pure no-GC constructor, for
    /// callers with no live `Engine`: buildroot materialization, and
    /// slice / OCI / disk-image composition, where there is no `/proc`
    /// to scan and no installed state to check against.
    pub fn plan_from_closure(&self, closure: Closure) -> Result<Plan, Error>;

    pub fn apply(&mut self, plan: Plan) -> Result<TxResult, Error>;
    pub fn apply_with(&mut self, plan: Plan, opts: ApplyOptions)
        -> Result<TxResult, Error>;
}

pub struct Plan {
    pub closure: Closure,
    pub fetches: Vec<FetchSpec>,    // (.pkg-meta, .pkg-data) pairs to fetch
    pub gc_checks: Vec<RemoveBlocker>,  // pre-flight blockers if any
    pub estimated_disk: u64,
    /// Resolution refusals `PlanOptions { force: true }` overrode:
    /// the dependency edges dropped to make this closure. Empty for
    /// every strict plan. Callers must show these before applying --
    /// they are the damage the operator is agreeing to.
    pub relaxed: Vec<ResolutionError>,
}

impl Plan {
    /// Build a Plan from a pre-resolved Closure without re-running
    /// resolution. fetches and estimated_disk are derived from the
    /// closure against `repo`; gc_checks is left empty (the scanner
    /// needs a live State which this constructor does not take).
    ///
    /// Intended consumer: the composition backends. compose-core
    /// hands them a Closure, not Goals; re-resolving would risk
    /// drift and invalidate compose-core's signature verification.
    pub fn from_closure(repo: &RepoIndex, closure: Closure) -> Result<Plan, Error>;
}

/// The blocker list as operator prose, capped, for an error message or
/// a confirm prompt.
pub fn describe_blockers(blockers: &[RemoveBlocker]) -> String;

#[derive(Default)]
pub struct PlanOptions {
    /// Resolve with dependency-edge refusals downgraded to warnings
    /// (`Resolver::resolve_forced`); the overridden refusals land in
    /// `Plan.relaxed`. The plan-time half of `--force`; the apply-time
    /// half is `ApplyOptions::force`. Operator-facing callers pass the
    /// same flag to both.
    pub force: bool,
}

#[derive(Default)]
pub struct ApplyOptions {
    /// Proceed past the apply-time GC blockers and file collisions.
    /// What was bypassed is recorded on `TxResult.overridden_blockers`
    /// and `TxResult.overridden_conflicts`, never silently dropped.
    pub force: bool,

    /// Skip the post-commit trigger dispatch entirely. Metadata
    /// commit still happens; `TxResult.triggers_run` is empty.
    /// Intended consumer: composition backends materializing into a
    /// staged tree (buildroot, slice, OCI layer, disk-image
    /// partition) where the default trigger rules would otherwise
    /// dispatch live commands against non-`/` paths. Online installs
    /// leave this false.
    pub skip_triggers: bool,

    /// When extracted payload bytes are made durable. Neither policy
    /// fsyncs per file -- on a rotating disk that was one journal commit
    /// and cache flush per file, and dominated an install's wall time.
    /// `Barrier` (the default) issues a `syncfs(2)` on the staged tree
    /// before the first promote rename, so no live path is replaced by a
    /// file whose bytes are not yet on disk, and another on the target
    /// root after promotion, before the metadata commit, so nothing is
    /// declared installed whose rename could still be lost. `Once` keeps
    /// only the second, for composition into a tree nothing observes
    /// until the transaction returns (buildroot, image staging). Both
    /// also sync, once each, every other filesystem a promote crossed
    /// into (the ESP on `/boot`): `syncfs` on the target root does not
    /// reach it, and the copy there is renamed into place after its own
    /// fsync.
    pub sync: SyncPolicy,

    /// Who and what this transaction is, for its history record and its
    /// `/var/log/pkg.log` line ([`docs/design/history.md`](../design/history.md)).
    /// The default is `kind = "apply"` with no command or user, timed by
    /// `SOURCE_DATE_EPOCH` when set and the wall clock otherwise. A
    /// composer passes `kind = "compose"` and the compose epoch.
    pub context: pkg_state::TxnContext,

    /// Selection-root changes that commit with this transaction, not after
    /// it. Applied to the roots pkg-state re-reads under its lock, so a
    /// concurrent roots writer is not lost. Empty for a composer.
    pub roots: pkg_state::RootsEdit,

    /// Run after the payloads are promoted and the transaction is begun,
    /// immediately before the commit, with the sequence number the commit
    /// will record and the context it records, which it may amend. An `Err`
    /// (`Error::BeforeCommit`) abandons the commit as a failed commit
    /// would: the promoted files stay, the installed set does not change.
    /// Intended consumer: `pkg rollback`, which writes
    /// `/etc/pkg/pins.d/rollback-<seq>.toml` here so a committed rollback
    /// is never left without its pins.
    pub before_commit: Option<BeforeCommit>,
}

pub struct BeforeCommit(pub Box<dyn FnOnce(u64, &mut pkg_state::TxnContext) -> Result<(), String>>);

/// `<rootfs>/var/log/pkg.log`, relative to the rootfs.
pub const LOG_PATH: &str = "var/log/pkg.log";

#[derive(Default)]
pub enum SyncPolicy {
    #[default]
    Barrier,
    Once,
}

pub struct TxResult {
    /// The history record this transaction wrote; `None` when it changed
    /// nothing and so took no number.
    pub seq: Option<u64>,
    /// The `pkg.log` append (or backfill) failed. The transaction stands.
    pub log_failure: Option<String>,
    pub installed: Vec<PackageId>,
    pub removed: Vec<PackageId>,
    pub triggers_run: Vec<TriggerResult>,
    pub needs_restart: Vec<NeedsRestart>,
    /// Loaded kernel modules whose `.ko` this transaction overwrote in
    /// place. `needs_restart` one level down: the module goes on
    /// executing the code already in memory, and the new file takes
    /// effect at the next boot.
    pub needs_reboot: Vec<NeedsReboot>,
    /// Blockers that `apply_with(force=true)` overrode. Empty when
    /// strict `apply` was called or when there were none.
    pub overridden_blockers: Vec<RemoveBlocker>,
    /// File collisions `apply_with(force=true)` overrode: an incoming
    /// package replaced a file another package ships.
    pub overridden_conflicts: Vec<FileConflict>,
    /// Edited `/etc` files an upgrade kept, each with the `.pkgnew`
    /// path the incoming default landed at instead.
    pub pkg_new: Vec<PkgNew>,
    /// Edited `/etc` files a removal (or an upgrade that stopped
    /// shipping them) left in place, now unowned.
    pub config_kept: Vec<PathBuf>,
    /// Post-commit unlinks that failed for a reason other than the file
    /// already being gone (EPERM on an immutable file, EROFS). The
    /// transaction stands; each is an orphan the operator should know of.
    pub unlink_failures: Vec<UnlinkFailure>,
}

pub struct PkgNew { pub path: PathBuf, pub pkgnew: PathBuf }

pub struct FileConflict {
    pub path: String,          // manifest spelling of the incoming entry
    pub incoming: PackageId,
    pub owner: PackageId,      // staying package, or another incoming one
}

pub struct UnlinkFailure { pub path: PathBuf, pub source: std::io::Error }

pub trait PayloadStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>>;
}
```

`PayloadStore` is the seam between pkg-install and the byte-transport
layer. pkg-install never touches the network or a cache directory: it
asks the store, by content hash, for a streaming `Read`. Concrete
impls live elsewhere -- pkg-cli ships a local-cache impl; tests pass
an in-memory map. The trait keeps `apply(plan)` single-arg per the
two-phase-install contract.

## Key invariants

- Two-phase: plan, then apply. Plan is observable, reviewable, dry-runnable.
- **Plan previews; apply verifies.** `Plan.gc_checks` is a snapshot from
  planning time and is never what `apply` gates on. `apply` re-runs the GC
  scan against live state and gates on that result, so a blocker that
  appeared in the window between the two -- a process that started, a module
  that loaded -- still stops the removal. `--force` records the blockers live
  at apply time, not the stale planning-time set.
- All fetches verified before any state mutation.
- All payload extraction verified before commit.
- **A same-digest upgrade pair is metadata-only.** The resolver emits one
  when a pin moved a package to a label whose payload reproduced byte for
  byte ([`pkg-resolve.md`](pkg-resolve.md)). No `FetchSpec` is derived for
  it, so nothing downloads, extracts or promotes; it adds nothing to
  `estimated_disk`; and its old side is excluded from the GC candidate set,
  because no file is going away and a process holding one must not block a
  manifest rewrite (the [`install.md`](../design/install.md) "replacement is
  not removal" line, in its strongest form -- here the replacement is the
  same bytes). It still travels the ordinary remove+add commit path, and the
  post-commit unlink walk skips every file because the manifest committed a
  moment earlier still owns it. What lands is the new label.
- **The manifest written into installed state is the artifact the closure
  named, label included.** A `ManifestSource` resolving a `Selected` must
  match on `(id, version, release, digest)` before falling back to the
  digest alone: two candidates sharing a payload is exactly the case that
  produces these pairs, and answering with the other one silently re-records
  the label the resolver rejected.
- **A path that changes type is decided before anything moves.** After
  extraction and before the first rename, apply walks staging against
  rootfs and collects every path whose type changes (directory <->
  non-directory). If what a change would delete is not the leaving
  packages' to give up -- a file a staying package ships, or a file no
  package owns -- apply returns `Error::Obstructed { path, obstruction,
  reason }` with rootfs and state untouched. `--force` does not override
  it. A changed path is promoted with `RENAME_EXCHANGE` (clear-then-rename
  where unsupported), and the unlink walk and `/etc` diversion skip
  everything below it. A staged directory over a symlink to a directory
  that is not leaving merges through the link. Rationale in
  [`install.md`](../design/install.md) "A path that changes type".
- **One apply per rootfs at a time.** `apply` takes an exclusive `flock` on
  the rootfs directory before anything else and holds it until it returns:
  every apply stages under `<rootfs>/.pkg-install-staging`, and a second
  one would wipe the first's staged files. It is not pkg-state's store
  lock, which the commit takes on its own fd. The plan and the engine's
  installed-state snapshot are still read before the lock.
- **Every rootfs path resolves inside the root.** Promote, divert and the
  unlink walk follow directory symlinks with chroot semantics -- an
  absolute target restarts at rootfs, `..` stops there -- so an alternate
  root's `etc/ssl/certs -> /etc/pki/tls/certs` never reaches the host.
  The unlink walk skips a file the post-state ships under either spelling
  of a directory alias (`/usr/lib64 -> lib`).
- **A file another package ships is a collision.** Before extraction,
  apply checks every incoming non-directory path against the staying
  packages and the other incoming ones, through directory aliases.
  Without `--force` it returns `Error::FileConflicts`; with it, the
  collisions land on `TxResult.overridden_conflicts`. Rule in
  [`install.md`](../design/install.md) "Two packages, one path".
- **Edited `/etc` files survive.** An upgrade diverts the incoming default
  to `<path>.pkgnew` (`TxResult.pkg_new`); a removal, or an upgrade that
  stops shipping the path, leaves the edited file in place
  (`TxResult.config_kept`). Rule in [`install.md`](../design/install.md)
  "Edited configuration in `/etc`".
- **A directory an incoming manifest lists takes its mode**, even when it
  already exists; unlisted and shared directories keep theirs.
- Triggers run after commit; trigger failures are surfaced as warnings but don't roll back.
- **Every commit is history.** The commit carries `ApplyOptions.context`
  and `ApplyOptions.roots`, so pkg-state writes the record, snapshot and
  roots in the same transaction as the manifests. `TxResult.seq` is the
  record's number, `None` only when the transaction changed nothing.
- **One `pkg.log` line per committed transaction**, appended to
  `<rootfs>/var/log/pkg.log` after the commit, in the format
  [`history.md`](../design/history.md) "The log" fixes. Before appending,
  apply backfills every record newer than the `#seq` on the log's last
  line, so a crash between commit and append costs no line. An absent or
  empty log starts fresh, never replays history. A failed append is
  `TxResult.log_failure`, a warning, and the transaction stands. The log is
  written only while apply holds its rootfs lock, so two applies cannot
  interleave lines.
- `--force` (via `apply_with` + `ApplyOptions { force: true }`) is the only way to override GC blockers; overridden blockers are recorded on `TxResult.overridden_blockers`, never silenced.
- **`--force` spans both phases.** It is one operator flag with one meaning (["The one override"](../design/install.md)), and the two phases refuse for different reasons: resolution refuses over the dependency graph, apply refuses over live GC state. A caller passing `ApplyOptions { force }` must pass the same `PlanOptions { force }`, or the operator gets a refusal their flag was supposed to cover. Both halves report what they overrode -- `Plan.relaxed` before the prompt, `TxResult.overridden_blockers` after the fact.

## Test requirements

- **Unit:** plan generation across various goal shapes, including a
  same-digest upgrade pair: zero fetches, zero `estimated_disk`, no GC
  candidate, and an apply against an empty payload store that still moves
  the label and leaves the files untouched.
- **Path type transformations:** the full matrix. Seven shapes -- absent,
  regular file, symlink to a file, symlink to a directory, dangling
  symlink, empty directory, populated directory -- on each side of the
  transaction, every pair except absent -> absent, each as a same-package
  upgrade and as a two-package hand-off, under `/usr` and under `/etc`.
  Each cell asserts rootfs equals the incoming manifest exactly: nothing
  left over, nothing lost. A guard test fails when a shape pair has no
  cell. Plus the refusals (rootfs and state untouched) and merge-through
  for a staying and an unowned symlink.
- **Image integration** (ur-test): real install/remove/upgrade on a published image.
- **Crash recovery:** SIGKILL at every transition point; verify state recovers to a coherent point.
- **History and log:** each apply leaves exactly one record and one log
  line with matching `#seq`; a no-op apply leaves neither; a roots edit
  lands in the record and in `roots.toml` together; a crash between commit
  and append is backfilled by the next apply, in order; an absent log is not
  backfilled from history; a `before_commit` error abandons the commit and leaves no
  record.
- **Property-based:** random goal sequences, upgrades and downgrades included, over a shared directory and a directory alias: the whole rootfs equals the installed manifests, and `owner_of` stays consistent.

## Acceptance criteria for MVP

- [x] End-to-end install of a hand-rolled `.pkg-meta` + `.pkg-data` works on a real system.
- [x] Remove with GC checks blocks correctly; `--force` overrides.
- [x] Upgrade preserves invariants; needs-restart reports correctly.
- [x] Crash mid-transaction recovers cleanly.
- [x] Coverage >=90% (engine.rs 90.1% of lines, 2026-09-27).
- [ ] Image integration through ur-test (test-vm is retired).
