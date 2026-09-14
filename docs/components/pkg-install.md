# pkg-install

**Layer:** Install
**Sizing:** L (~8 weeks)
**Status:** MVP (100%); consumed by pkg-cli and the composition backends

## Purpose

The transaction engine for install / remove / upgrade. Coordinates resolver output, payload extraction, drop application (sysusers/tmpfiles/preset/factory), trigger invocation, and state commit.

## Position in architecture

- **Depends on:** pkg-format, pkg-state, pkg-resolve, pkg-gc, pkg-payload, triggers-runner.
- **Depended on by:** compose-fhs, pkg-cli.

## Public API surface

```rust
pub struct Engine<'r, 's> {
    state: State,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
    rootfs: PathBuf,
    proc_dir: PathBuf,
}

pub fn open<'r, 's>(
    state_root: &Path,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> Result<Engine<'r, 's>, Error>;

impl<'r, 's> Engine<'r, 's> {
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
    pub fn from_closure(repo: &RepoIndex, closure: Closure) -> Plan;
}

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
    /// Override `Plan.gc_checks` -- proceed even if the GC scan
    /// flagged removals as unsafe. Bypassed blockers are recorded on
    /// `TxResult.overridden_blockers`, never silently dropped.
    pub force: bool,

    /// Skip the post-commit trigger dispatch entirely. Metadata
    /// commit still happens; `TxResult.triggers_run` is empty.
    /// Intended consumer: composition backends materializing into a
    /// staged tree (buildroot, slice, OCI layer, disk-image
    /// partition) where the default trigger rules would otherwise
    /// dispatch live commands against non-`/` paths. Online installs
    /// leave this false.
    pub skip_triggers: bool,

    /// When extracted payload bytes are made durable. `PerFile` fsyncs
    /// every file as it lands. `Once` skips per-file fsync and issues a
    /// single `syncfs(2)` on the target root after promotion, before
    /// the metadata commit -- one journal flush instead of one per file.
    /// Intended consumer: composition into a tree nothing observes
    /// until the transaction returns (buildroot, image staging). Online
    /// installs leave the default. A file promoted across a mount
    /// boundary is still fsynced on its own, since `syncfs` on the
    /// target root does not reach another filesystem.
    pub sync: SyncPolicy,
}

#[derive(Default)]
pub enum SyncPolicy {
    #[default]
    PerFile,
    Once,
}

pub struct TxResult {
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
}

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
- Triggers run after commit; trigger failures are surfaced as warnings but don't roll back.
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
- **VM integration:** real install/remove/upgrade on a Fedora VM with hand-rolled packages.
- **Crash recovery:** SIGKILL at every transition point; verify state recovers to a coherent point.
- **Property-based:** random goal sequences preserve invariants (no orphaned files, no dangling state).

## Acceptance criteria for MVP

- [x] End-to-end install of a hand-rolled `.pkg-meta` + `.pkg-data` works on a Fedora VM.
- [x] Remove with GC checks blocks correctly; `--force` overrides.
- [x] Upgrade preserves invariants; needs-restart reports correctly.
- [x] Crash mid-transaction recovers cleanly.
- [x] Coverage >=90%; VM integration in CI.
