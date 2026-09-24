# autobuilder-rebuild

**Layer:** Autobuilder
**Status:** MVP (~100%); `api_stable = false`. See [`STATUS.toml`](../../autobuilder-rebuild/STATUS.toml).

## Purpose

Detect ABI breaks in newly-built packages, enumerate the affected
downstream consumers from a reverse-dep index over the stage repo,
and emit `RebuildJob` records for those consumers. Implements the
trigger half of the policy specified in
[`design/abi-rebuild.md`](../design/abi-rebuild.md).

Pure metadata operation: it reads manifests, diffs the ABI
capabilities they provide, walks a caller-supplied reverse-dep
index, and emits jobs. No sandboxing, no tarball fetches, no
actual building.

"ABI capability" here is broader than a soname. The crate tracks
three namespaces through `AbiCap` (namespace, base, token):

- `soname` -- `libhogweed.so.6` -> base `libhogweed`, token `6`.
- `rustlib` -- base the crate name, token the rustc metadata hash
  (the provide's `abi` attribute; the require's constraint value).
- `perlapi` -- base the constant `perl`, token the interpreter
  version.

A same-base, different-token pair is a bump. The crate is
deliberately namespace-blind: whether a given namespace's drift
should seed rebuilds (soname, perlapi) or only be reported
(rustlib, per the design doc) is policy for the caller.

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

- **Depends on:** `pkg-format` (the `Manifest` type and its
  `Deps::provides` / `Deps::requires` keys). Externals: `serde`,
  `thiserror`. It does *not* depend on `autobuilder-deps` or
  `repo-server`: `RecipeName` / `PackageName` / `JobId` are local
  `#[serde(transparent)]` string newtypes (pulling
  `autobuilder-deps` would drag in the build pipeline), and the
  stage repo is reached only through the `ReverseDepIndex` trait.
- **Depended on by:**
  - `designer` -- the live caller of `propagate()`. It supplies a
    concrete `ReverseDepIndex` over the stage repo
    (`designer/src/abi_index.rs`, `StageRepoIndex`), invokes the
    trigger when a closure build drops a capability
    (`runner.rs::cascade_abi_rebuilds`), and enforces the promotion
    gate two-phase in `promote.rs`. See
    [`design/abi-rebuild.md`](../design/abi-rebuild.md)
    "Realization in the Ur Project (designer model)".
  - `bump-watcher` -- uses `AbiCap`, `classify_provides_caps` and
    `classify_requires_caps` for its drift scan; it does not call
    `propagate()`.
- The originally planned consumers (dispatcher consuming emitted
  jobs, signing-farm-controller reading the cascade graph) do not
  use this crate; the designer model took both roles.

## Symbol-filter integration point

The hook for a symbol-level precision filter
(`autobuilder-abi-symbols`, see
[`autobuilder-abi-symbols.md`](autobuilder-abi-symbols.md)) is in
place:

```rust
pub trait AbiSymbolsFilter {
    fn filter(&self, job: &RebuildJob, ctx: &FilterCtx<'_>) -> Option<RebuildJob>;
}

#[non_exhaustive]
pub struct FilterCtx<'a> { pub diff: &'a AbiDiff, pub consumer_recipe: &'a RecipeName }

pub struct NoopFilter; // identity: every job passes through
```

`propagate()` takes `Option<&dyn AbiSymbolsFilter>`; `None` keeps
every job. No concrete filter exists yet -- the
`autobuilder-abi-symbols` crate is not implemented, and `designer`
passes `None`.

## Public API surface

```rust
/// Namespaced ABI capability. Ord/Hash/Serialize.
pub struct AbiCap { pub namespace: String, pub base: String, pub token: String }
impl AbiCap {
    pub fn soname(wire: &str) -> Self;
    pub fn rustlib(crate_name: &str, token: &str) -> Self;
    pub fn perlapi(version: &str) -> Self;
    pub fn base_key(&self) -> (String, String);  // (namespace, base)
    pub fn wire(&self) -> String;                // libfoo.so.6 | perlapi:5.44.0 | rustlib:serde@<hash>
}
pub fn classify_provides_caps(m: &Manifest) -> BTreeSet<AbiCap>;
pub fn classify_requires_caps(m: &Manifest) -> BTreeSet<AbiCap>;

/// Soname-only view, kept alongside AbiCap. Sorted output.
pub struct Soname(pub String);
pub fn classify_provides(m: &Manifest) -> Vec<Soname>;
pub fn classify_requires(m: &Manifest) -> Vec<Soname>;

pub struct RecipeName(pub String);
pub struct PackageName(pub String);   // conventionally "name/subpkg"
pub struct JobId(pub String);

pub struct AbiDiff {
    pub recipe: RecipeName,
    pub old_version: String,
    pub new_version: String,
    pub caps_removed: Vec<AbiCap>,   // the trigger; sorted
    pub caps_added: Vec<AbiCap>,     // audit only; sorted
    pub force_rebuild_consumers: bool,
}
pub fn diff_abi(
    previous: Option<&Manifest>,
    candidate: &Manifest,
    recipe: RecipeName,
    force_rebuild_consumers: bool,
) -> Result<AbiDiff, Error>;
pub fn is_abi_break(diff: &AbiDiff) -> bool; // !caps_removed.is_empty() || force

pub trait ReverseDepIndex {
    fn consumers_of(&self, cap: &AbiCap) -> Vec<PackageName>;
    fn recipe_of(&self, pkg: &PackageName) -> Option<RecipeName>;
    fn all_packages(&self) -> Vec<PackageName>;  // force-rebuild blast radius
}
pub struct AffectedConsumers {
    pub by_cap: BTreeMap<AbiCap, Vec<PackageName>>,
    pub all_packages: BTreeSet<PackageName>,
    pub recipes: BTreeSet<RecipeName>,
}
pub fn affected_consumers(diff: &AbiDiff, index: &dyn ReverseDepIndex) -> AffectedConsumers;

/// Serialized as {"recipe","cause","triggered_by","depth"}.
pub struct RebuildJob {
    pub recipe: RecipeName,
    pub cause: String,        // "abi-rebuild-of: <parent>@<ver>"
    pub triggered_by: JobId,
    pub depth: u32,
}
pub fn rebuild_jobs(
    affected: &AffectedConsumers,
    parent_job: JobId,
    parent_recipe: &RecipeName,
    parent_version: &str,
    depth: u32,
) -> Vec<RebuildJob>;

pub fn propagate(
    candidate: &Manifest,
    parent_recipe: &RecipeName,
    previous: Option<&Manifest>,
    force_rebuild_consumers: bool,
    index: &dyn ReverseDepIndex,
    parent_job: JobId,
    depth: u32,
    symbols_filter: Option<&dyn AbiSymbolsFilter>,
) -> Result<Vec<RebuildJob>, Error>;

pub enum Error { NameMismatch { candidate: String, previous: String } }
```

Differences from the original plan:

- `AbiDiff` carries `caps_removed` / `caps_added` over `AbiCap`
  rather than `sonames_added` / `sonames_removed` /
  `sonames_major_bumped`. A major bump shows up as one removed plus
  one added capability; there is no separate major-bump field.
- `force_rebuild_consumers` is a `bool` argument, not read from a
  `RecipeRef`. The recipe knob itself lives on
  `autobuilder-deps::RecipeAbi` (`[abi] force_rebuild_consumers`);
  the caller passes it through. `designer` currently passes `false`.
- `diff_abi` and `propagate` return `Result`: a previous/candidate
  package-name mismatch is `Error::NameMismatch`.
- `ReverseDepIndex` is keyed by `AbiCap`, and gained
  `all_packages()` for the force-rebuild case.

## Key invariants

- **Pure metadata.** Never reads tarballs, never invokes a sandbox,
  never touches the build farm. Inputs are manifests + an index;
  outputs are `RebuildJob` structs.
- **Deterministic.** Same inputs -> identical `Vec<RebuildJob>` and
  identical JSON bytes. Capability lists are sorted, consumers are
  sorted and deduped, jobs are sorted by recipe name, regardless of
  the order the index returns.
- **Conservative trigger.** A removed provided capability (any
  namespace) or `force_rebuild_consumers` is a break; added
  capabilities never are. First build (`previous = None`) is never a
  break. Correctness invariant: no false negatives against the
  index. A symbols filter may only *reduce* the job set.
- **Force-rebuild blasts the whole index.** With the knob set,
  every package `all_packages()` returns is affected; `by_cap` is
  empty.
- **One job per recipe.** Packages collapse to recipes via
  `recipe_of`; a package with no recipe is dropped silently. All
  jobs of one `propagate` call share `cause` and `triggered_by`.
- **Namespace-blind.** The crate does not decide which namespaces
  seed rebuilds. A rustlib hash change lands in `caps_removed` like
  a soname drop; gating rustlib drift to report-only is the
  caller's job.
- **No cycle detection or depth cap here.** `depth` is copied
  through verbatim; the crate does not know about ancestors. Any
  cascade-depth cap is the caller's responsibility (`designer`
  passes `depth = 1` and seeds consumers into the same closure).
- **No promotion logic.** This crate emits rebuilds; deciding when
  a library can leave the stage repo is the caller's (in practice
  `designer/src/promote.rs`).
- **Idempotent job emission.** `(recipe, parent_recipe,
  parent_version)` uniquely identifies a rebuild job; callers can
  dedupe.

## Test requirements

- **Unit:** `is_soname` accept/reject corpus; `AbiCap`
  construction, `wire()`, `base_key()` for soname, rustlib and
  perlapi; hashless rustlib provides skipped.
- **Integration (`tests/`):**
  - `diff.rs`: first build, unchanged, added-only, removed, major
    bump (removed + added), force-rebuild, package keys not misread
    as sonames, name mismatch, determinism.
  - `index.rs`: empty diff, one soname with three consumers,
    multi-soname collapse, multi-package one-recipe collapse,
    force-rebuild blast, package with no recipe.
  - `jobs_and_filter.rs`: sorting and uniqueness, empty case,
    `NoopFilter` identity, `propagate` short-circuit, end-to-end,
    drop-all filter, force-rebuild propagate, determinism.
  - `reproducibility.rs`: byte-identical JSON, round-trip, pinned
    wire shape, input-order independence.
- **Property (`proptest_propagate.rs`):** random library/consumer
  worlds with one removed soname -- emitted set equals the expected
  set (no false positives, no false negatives), sorted, unique,
  deterministic; force-rebuild covers every indexed recipe.
- **Deferred:** the synthetic-bootstrap cascade fixture under
  `test-corpus`. The live `designer` wiring (abi_index, cascade and
  promote-gate tests) covers realistic integration instead.

## Acceptance criteria for MVP

- [x] `diff_abi` correctly classifies all four cases (added,
      removed, major-bumped, unchanged sonames).
- [x] `affected_consumers` round-trips against a fixture reverse-dep
      index.
- [x] `propagate` end-to-end emits the expected job set for a
      synthetic fixture (`propagate_end_to_end_emits_jobs_for_consumers`
      plus the proptest). The larger synthetic-bootstrap fixture is
      deferred (see above).
- [x] `force_rebuild_consumers` knob honoured (as an argument; the
      caller reads the recipe's `[abi]` block).
- [x] Coverage >=90% (98.3% lines, 98.4% regions via
      `cargo llvm-cov -p autobuilder-rebuild`).
- [x] Reproducibility: identical inputs -> identical output bytes.

## Out of scope

- **Symbol-level ABI analysis** (abidiff, libabigail, in-tree ELF
  reader). Belongs in the planned `autobuilder-abi-symbols` crate,
  which plugs in via `AbiSymbolsFilter`. Not implemented.
- **Promotion gating.** The caller's job; this crate only emits
  rebuilds.
- **Cascade-cycle detection.** This crate doesn't know about
  ancestors.
- **Namespace policy** (which capability namespaces seed rebuilds
  versus report only). The caller's job.
- **Cross-channel propagation.** The index passed in is always
  scoped to the channel being published to.
- **Inter-distro propagation.** Out of scope at the project level.
