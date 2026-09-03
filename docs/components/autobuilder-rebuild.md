# autobuilder-rebuild

**Layer:** Autobuilder
**Sizing:** S (~2 weeks)
**Status:** Not started

## Purpose

Detect ABI breaks in newly-built packages, enumerate the affected
downstream consumers from the stage repo's reverse-dep index, and
emit `recipe-rebuild` jobs for those consumers. Implements the
policy specified in [`design/abi-rebuild.md`](../design/abi-rebuild.md).

The component runs after every successful publish to a stage repo.
Pure metadata operation: it reads manifests and recipe registries,
diffs sonames, walks the reverse-dep index, and emits jobs. No
sandboxing, no tarball fetches, no actual building.

Kept separate from `autobuilder-deps` because:

- `autobuilder-deps` answers "given this recipe set, what is the
  build order?" -- a pure DAG computation over recipe metadata.
- `autobuilder-rebuild` answers "given this just-built artifact,
  what *additional* rebuilds does it trigger?" -- a different
  question, with different inputs (built manifests, not just
  recipes) and different outputs (rebuild jobs, not a topo order).
- Mixing them would force `autobuilder-deps` to depend on the
  stage-repo schema, which it currently does not.

## Position in architecture

- **Depends on:** pkg-format (manifest schema, soname types),
  autobuilder-deps (recipe registry loading), repo-server (stage
  repo's reverse-dep index, or its schema).
- **Depended on by:** dispatcher (consumes the emitted rebuild
  jobs), signing-farm-controller (reads the cascade graph to gate
  promotions).
- **Live consumer:** `designer` is the first realized caller of
  `propagate()`. It supplies a concrete `ReverseDepIndex` over the
  stage repo (`designer/src/abi_index.rs`), invokes the trigger when
  a closure build drops a soname (`runner.rs::cascade_abi_rebuilds`),
  and enforces the promotion gate two-phase in `promote.rs`. See
  [`design/abi-rebuild.md`](../design/abi-rebuild.md) "Realization in
  the Ur Project (designer model)".

## Symbol-filter integration point

A near-term follow-on component, `autobuilder-abi-symbols`, will
plug in as a precision filter between this crate's job emission and
the dispatcher. The hook is shaped like:

```rust
pub trait AbiSymbolsFilter {
    /// Inspect a proposed rebuild job. Return Some(job) to keep it,
    /// None to drop it (the parent's ABI change does not actually
    /// affect this consumer). The default impl in this crate is the
    /// identity function -- every job passes through unchanged.
    fn filter(&self, job: &RebuildJob, ctx: &FilterCtx) -> Option<RebuildJob>;
}
```

`propagate()` accepts an `Option<&dyn AbiSymbolsFilter>`. The crate
ships a no-op default so the conservative behaviour works without
the filter component built; landing `autobuilder-abi-symbols` later
is a drop-in.

## Public API surface (planned)

```rust
/// The diff between two consecutive builds of the same package.
/// Inputs are full manifests; the diff is pure metadata.
pub struct AbiDiff {
    pub recipe: RecipeName,
    pub old_version: String,
    pub new_version: String,
    pub sonames_added: Vec<Soname>,
    pub sonames_removed: Vec<Soname>,
    pub sonames_major_bumped: Vec<(Soname, Soname)>, // (old, new)
    pub force_rebuild_consumers: bool,                // from recipe
}

/// Compute the ABI diff between the previous published manifest and
/// the new candidate manifest. Pure function.
pub fn diff_abi(
    previous: Option<&Manifest>,
    candidate: &Manifest,
    recipe: &RecipeRef,
) -> AbiDiff;

/// Predicate: does this diff trigger downstream rebuilds?
pub fn is_abi_break(diff: &AbiDiff) -> bool;

/// The set of consumer packages whose Requires[soname] referenced
/// any of the broken sonames. Sourced from the stage repo's
/// reverse-dep index.
pub struct AffectedConsumers {
    pub by_soname: BTreeMap<Soname, Vec<PackageName>>,
    pub all_packages: BTreeSet<PackageName>,
    pub recipes: BTreeSet<RecipeName>, // recipes that built those packages
}

pub trait ReverseDepIndex {
    fn consumers_of(&self, soname: &Soname) -> Vec<PackageName>;
    fn recipe_of(&self, pkg: &PackageName) -> Option<RecipeName>;
}

pub fn affected_consumers(
    diff: &AbiDiff,
    index: &dyn ReverseDepIndex,
) -> AffectedConsumers;

/// The rebuild jobs to dispatch. Same shape as operator-initiated
/// recipe-rebuild jobs; the `cause` and `triggered_by` fields make
/// the propagation auditable.
pub struct RebuildJob {
    pub recipe: RecipeName,
    pub cause: String,           // "abi-rebuild-of: <parent>@<ver>"
    pub triggered_by: JobId,     // parent build's id
    pub depth: u32,              // cascade depth, 1 for first rebuild
}

pub fn rebuild_jobs(
    affected: &AffectedConsumers,
    parent_job: JobId,
    parent_recipe: &RecipeName,
    parent_version: &str,
    depth: u32,
) -> Vec<RebuildJob>;

/// Top-level entry: given a just-built manifest and its build
/// context, return the rebuild jobs to dispatch (possibly empty).
pub fn propagate(
    candidate: &Manifest,
    recipe: &RecipeRef,
    previous: Option<&Manifest>,
    index: &dyn ReverseDepIndex,
    parent_job: JobId,
    depth: u32,
    symbols_filter: Option<&dyn AbiSymbolsFilter>,
) -> Vec<RebuildJob>;
```

`ReverseDepIndex` is a trait so this crate doesn't link `repo-server`
directly; the dispatcher provides a concrete implementation backed
by the stage repo it manages.

## Key invariants

- **Pure metadata.** Never reads tarballs, never invokes a sandbox,
  never touches the build farm. Inputs are manifests + recipe refs;
  outputs are rebuild-job structs.
- **Deterministic.** Same inputs -> identical `Vec<RebuildJob>`
  byte-for-byte (jobs sorted by recipe name, sonames sorted within
  diffs).
- **Conservative MVP trigger.** Soname removal, soname major bump,
  and the `force_rebuild_consumers` knob are the only triggers in
  the first cut. Correctness invariant: no false negatives. The
  follow-on `autobuilder-abi-symbols` filter (see design doc) plugs
  in to *reduce* the rebuild set; the trigger logic in this crate
  doesn't change to accommodate it.
- **No cycle detection here.** Cycles surface as cascade-depth
  overflow at the dispatcher. This crate just emits jobs; the
  dispatcher caps cascade depth (default 8 -- ClearLinux observed
  legitimate depths up to 5; 8 gives headroom) and refuses jobs
  beyond it.
- **No promotion logic.** This crate emits rebuilds; the
  `signing-farm-controller` decides when a library can be promoted
  out of the stage repo based on whether the propagated rebuilds
  have all completed.
- **Idempotent job emission.** `(recipe, parent_recipe, parent_version)`
  uniquely identifies a rebuild job; callers can dedupe.

## Test requirements

- **Unit:**
  - `diff_abi`: soname added / removed / major bumped / unchanged;
    multi-soname providers; first build (previous = None).
  - `is_abi_break`: each trigger predicate, plus the
    `force_rebuild_consumers` knob.
  - `affected_consumers`: zero / one / many consumers per soname;
    consumer appearing under multiple broken sonames is collapsed.
  - `rebuild_jobs`: cause/triggered_by/depth fields populated
    correctly; output sorted deterministically.
- **Integration:**
  - Fixture: a 5-recipe synthetic registry with libB consumed by A,
    C, D. Bump libB's soname. Assert the produced jobs cover
    exactly {A, C, D}, with correct `cause` strings.
  - `force_rebuild_consumers = true` fixture: libstdc++ rebuild
    enumerates every consumer regardless of soname state.
  - Empty diff (rebuild of an unchanged package) emits zero jobs.
- **Property:**
  - For randomly-generated (manifest, reverse-dep index) pairs:
    every job emitted corresponds to a consumer of at least one
    broken soname (no false positives).
  - For each broken soname, every consumer of it appears in
    at least one job (no false negatives).

## Acceptance criteria for MVP

- [ ] `diff_abi` correctly classifies all four cases (added,
      removed, major-bumped, unchanged sonames).
- [ ] `affected_consumers` round-trips against a fixture reverse-dep
      index.
- [ ] `propagate` end-to-end emits the expected job set for the
      synthetic-bootstrap fixture.
- [ ] `force_rebuild_consumers` recipe knob honoured.
- [ ] Coverage >=90%.
- [ ] Reproducibility: identical inputs -> identical output bytes.

## Out of scope

- **Symbol-level ABI analysis** (abidiff, libabigail, in-tree ELF
  reader). Lives in the planned follow-on `autobuilder-abi-symbols`
  crate, which plugs into this component via the
  `AbiSymbolsFilter` hook. Not deferred indefinitely -- expected as
  a near-term follow-on once MVP propagation is wired.
- **Promotion gating.** That's `signing-farm-controller`'s job;
  this crate only emits rebuilds, doesn't decide when libraries can
  ship.
- **Cascade-cycle detection.** The dispatcher enforces the cascade
  depth cap; this crate doesn't know about ancestors.
- **Cross-channel propagation.** A stable-channel library never
  triggers stage-channel rebuilds or vice versa; the index passed
  in is always scoped to the channel being published to.
- **Inter-distro propagation.** Out of scope at the project level.
