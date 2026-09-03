# autobuilder-deps

**Layer:** Autobuilder
**Sizing:** S (~2 weeks)
**Status:** Not started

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

- **Depends on:** pkg-format (manifest name semantics),
  autobuilder-core (parses individual recipe TOML; reused so the schema
  has one source of truth).
- **Depended on by:** dispatcher, signing-farm-controller.

## Public API surface (planned)

```rust
pub struct Registry {
    pub root: PathBuf,
    pub manifest: RegistryToml,
    pub recipes: BTreeMap<RecipeName, RecipeRef>,
}

pub struct RecipeRef {
    pub name: RecipeName,
    pub version: String,
    pub sha256: String,
    pub tree: UpstreamTree,           // from autobuilder-core
    pub build_deps_needed: Vec<RecipeName>,
    pub build_deps_host_only: Vec<RecipeName>,
    pub stage_min: Stage,
    pub stage_max: Stage,
}

pub enum Stage {
    Stage0,
    Stage1,
    Stage2,
    Native,
}

/// Load a registry from disk: read registry.toml, parse each
/// recipe's single `recipe.toml` (via autobuilder-core's unified
/// parser), and (when `registry.require_pins` is true) cross-check
/// the registry's `[[recipe]]` version + sha256 pins against the
/// recipe's own `[recipe]` block and primary `[[source]]`.
/// Mismatch is a hard error.
///
/// When `[registry].required_in_closure` is set (typical Ur Project
/// value: `"filesystem"`), `load()` also asserts that every non-
/// bootstrap recipe's transitive build_deps closure reaches the
/// named recipe. Exempt: the named recipe itself (self-exclusion),
/// and recipes whose `stage_max == stage0` (pure-bootstrap; they
/// only ever build against the seed sysroot). Violators surface as
/// `RequiredInClosureMissing { required, offenders }`. See "Closure
/// enforcement" under Key invariants and `data/recipes/DESIGN.md`
/// for the rationale.
pub fn load(root: &Path) -> Result<Registry, Error>;

/// A topologically ordered partition of the registry's recipes.
/// Recipes in the same layer have no build-dep edge between them
/// and can be dispatched in parallel.
pub struct BuildOrder {
    pub layers: Vec<Vec<RecipeName>>,
}

/// Build the DAG and partition it. Errors:
/// - cycle in build_deps
/// - reference to a recipe not in the registry
/// - stage_max < stage_min on the same recipe
/// - stage incompatibility on an edge (e.g., stage2 recipe needing
///   a stage1-only-pinned dep)
pub fn order(registry: &Registry, stage: Stage) -> Result<BuildOrder, Error>;

/// Compute the closure of build-time deps for a single recipe,
/// expanding through pkg-resolve. Returns the full transitive set
/// the runner must install in the sandbox before invoking
/// autobuilder-core.
pub fn closure(
    registry: &Registry,
    recipe: &RecipeName,
    resolver: &dyn ClosureResolver,
) -> Result<Vec<ManifestRef>, Error>;
```

`ClosureResolver` is a trait implemented by `pkg-resolve` (or a test
double); `autobuilder-deps` does not link `pkg-resolve` directly so
that the registry-only consumers (e.g., a `--graph` CLI flag) can
skip the resolver entirely.

## Key invariants

- **DAG-shape only.** Errors out on cycles. The DAG is the bootstrap's
  invariant; any cycle is a recipe bug.
- **Deterministic layering.** Same registry input -> identical
  `BuildOrder.layers` byte-for-byte (recipe names sorted within each
  layer). Reproducibility of build orchestration is as load-bearing as
  reproducibility of build outputs.
- **Edges from both `needed` and `host_only`.** They differ in
  Requires emission, not in ordering.
- **Stage compatibility.** A `stage2`-pinned recipe cannot depend on a
  recipe whose `stage_max < stage2`. Surfaces as a clear error, not a
  silent reordering.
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

- [ ] `load()` round-trips a registry tree without loss.
- [ ] `order()` produces deterministic layers and rejects cycles.
- [ ] `closure()` is correct against a stub resolver.
- [ ] Stage compatibility checked.
- [ ] `required_in_closure` enforced when set; absent-field
      back-compat preserved.
- [ ] Coverage >=90%.
- [ ] Reproducibility: identical input -> identical output bytes (the
      layer vectors round-trip through serialization byte-identically).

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
