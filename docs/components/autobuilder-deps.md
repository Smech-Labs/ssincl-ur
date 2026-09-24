# autobuilder-deps

**Layer:** Autobuilder
**Status:** MVP (~95%); `api_stable = true`. See [`STATUS.toml`](../../autobuilder-deps/STATUS.toml).

## Purpose

Given a [recipe registry](../design/recipes.md), produce a topologically
ordered, parallel-layer-grouped build plan. Pure DAG over recipe
metadata; no I/O on tarballs, no probes, no builds.

This is the component that turns "here are N recipes" into "here is
the order they must be built in, with each parallel layer named." The
runner (the `dispatch` daemon / a batch driver) consumes the output
and dispatches per-recipe builds to `autobuilder-core` accordingly.

Kept as a separate crate (rather than a `mod deps` inside
`autobuilder-core`) because:

- The runner needs the DAG without ever invoking the build pipeline
  (e.g., to plan capacity, render a dependency graph, or dry-run a
  registry). Folding it into `autobuilder-core` would force the
  runner to pull in pkg-build, pkg-sandbox, all probes, etc., for
  what is fundamentally a graph computation.
- Test surface is much smaller. Inputs are TOML strings; outputs are
  vectors of recipe names. No filesystem, no sandbox, no probes.

## Position in architecture

- **Depends on:** autobuilder-core (parses each recipe's TOML, so the
  schema has one source of truth), pkg-set (package set definitions).
- **Depended on by:** dispatcher, dispatch-web.

## Public API surface

```rust
pub struct Registry {
    pub root: PathBuf,
    pub manifest: RegistryToml,          // [registry] + [[recipe]] entries
    pub recipes: BTreeMap<RecipeName, RecipeRef>,
}

pub struct RecipeRef {
    pub name: RecipeName,
    pub version: String,
    pub release: u64,
    pub sha256: String,
    pub tree: UpstreamTree,              // from autobuilder-core
    pub build_deps_needed: Vec<RecipeName>,
    pub build_deps_host_only: Vec<RecipeName>,
    pub stage_min: Stage,
    pub stage_max: Stage,
    pub abi: RecipeAbi,                  // consumed by autobuilder-rebuild
}

pub enum Stage { Stage0, Stage1, Stage2, Native }   // totally ordered

/// Load a registry: read registry.toml, parse each recipe's
/// `recipe.toml`, cross-check `[[recipe]]` version/sha256 pins when
/// `require_pins` is set, and enforce `required_in_closure` when set.
pub fn load(root: &Path) -> Result<Registry, Error>;

/// One recipe's identity card without the registry walk (the
/// dispatcher's scratch-build and publish paths).
pub fn read_recipe_toml(recipe_dir: &Path) -> Result<RecipeToml, Error>;

/// The registry's `sets/*.toml`, validated: unique set names, no
/// collision with a recipe name, no local reference cycle. A member no
/// recipe here builds is a warning, not an error.
pub fn load_sets(registry: &Registry) -> Result<LoadedSets, Error>;

/// Parallel build layers for `stage`. Errors: cycle, unknown dep,
/// stage_max < stage_min on a recipe, and a dep excluded at `stage`
/// (StageIncompatible names the stage and the dep's range).
pub fn order(registry: &Registry, stage: Stage) -> Result<BuildOrder, Error>;
pub struct BuildOrder { pub layers: Vec<Vec<RecipeName>> }

/// Transitive build-time closure of one recipe, through a resolver.
pub fn closure(registry: &Registry, recipe: &RecipeName, resolver: &dyn ClosureResolver)
    -> Result<Vec<ManifestRef>, Error>;

/// Every non-stage0 recipe's closure is producible from within the
/// registry; violations are listed as ClosureEscape.
pub fn check_closed(registry: &Registry, resolver: &dyn ClosureResolver) -> Result<(), Error>;
```

`ClosureResolver` is a trait implemented by `pkg-resolve` (or a test
double); `autobuilder-deps` does not link `pkg-resolve` directly so
that the registry-only consumers (e.g., a `--graph` CLI flag) can
skip the resolver entirely.

## Key invariants

- **DAG-shape only in `order()`.** It errors on any cycle, including
  one made only of `host_only` edges. The relaxation
  [`dependency-kinds.md`](../design/dependency-kinds.md) describes for
  self-hosting toolchains (rust `host_only` on rust) lives in the
  dispatcher's convergence path, which never calls `order()`. Only the
  manual full-registry dispatch does, so a registry with such a cycle
  cannot be ordered that way.
- **Deterministic layering.** Same registry input -> identical
  `BuildOrder.layers` byte-for-byte (recipe names sorted within each
  layer). Reproducibility of build orchestration is as load-bearing as
  reproducibility of build outputs.
- **Edges from both `needed` and `host_only`.** In `order()` they differ
  in Requires emission, not in ordering.
- **Stage compatibility.** Every dep of a recipe built at stage S must
  itself build at S (`stage_min <= S <= stage_max`). A violation is a
  clear error, not a silent reordering.
- **Closure enforcement, registry-driven.** When the registry
  declares `required_in_closure = "<name>"`, every non-bootstrap
  recipe must have `<name>` reachable through its transitive
  build_deps closure. The mechanism reads the name from the
  registry; it is not hardcoded in Rust source. A different distro
  with a different bootstrap shape declares a different name. This
  catches a non-bootstrap recipe with `needed = []` (or with deps
  that don't transitively reach the required recipe) at registry
  load -- not when its pkg-meta later collides at compose time.
- **No build-step knowledge.** The crate never invokes autobuilder-
  core, never spawns sandboxes, never reads tarballs. It reads TOML
  and computes a graph.

## Test requirements

- **Unit:**
  - Topological sort: linear chains, diamonds, multi-source DAGs.
  - Cycle detection (recipe A needs B needs A).
  - Cross-check failures (registry pin != recipe.toml version /
    primary `[[source]].sha256`).
  - Stage compatibility errors.
  - Deterministic layer ordering.
  - `required_in_closure` enforcement: absent-field back-compat,
    satisfied via direct / transitive / host_only deps, missing
    with offender list (sorted, multi-offender case), named-recipe
    self-exclusion, stage0 exemption, named-recipe-not-in-registry
    error.
- **Integration:**
  - Load a fixture registry from `test-corpus` (a 10-recipe synthetic
    bootstrap) and assert the produced `BuildOrder` matches a golden.
  - Closure expansion against a stub `ClosureResolver`.
- **Property:**
  - Random DAG generation; assert layering is correct (every recipe
    in layer N has all its deps in layers < N) and acyclic-equivalent
    to the input.

## Acceptance criteria for MVP

- [x] `load()` round-trips a registry tree without loss.
- [x] `order()` produces deterministic layers and rejects cycles.
- [x] `closure()` is correct against a stub resolver.
- [x] Stage compatibility checked.
- [x] `required_in_closure` enforced when set; absent-field
      back-compat preserved.
- [x] Coverage >=90% (96.4% lines, 2026-09-24).
- [x] Reproducibility: identical input -> identical output bytes
      (`tests/reproducibility.rs`).
- [ ] A golden `BuildOrder` for a `test-corpus` fixture registry. The
      order tests build their registries in memory instead.

## Out of scope

- **Build dispatch.** The runner owns that; `autobuilder-deps` only
  emits the order.
- **Manifest resolution.** That's `pkg-resolve`'s job, surfaced
  through the `ClosureResolver` trait.
- **Recipe authoring helpers.** A skeleton-generator that creates a
  near-empty recipe directory belongs in `pkg-cli`, not here.
- **Stage promotion logic.** Comparing stage1 manifests vs stage2
  manifests for the fixed-point proof belongs in the runner or a
  separate `test-bootstrap` component.
