# autobuilder-deps

**Layer:** Autobuilder
**Status:** MVP (~95%); `api_stable = true`. See [`STATUS.toml`](../../autobuilder-deps/STATUS.toml).

## Purpose

Load and validate a [recipe registry](../design/recipes.md) and answer
build-time closure questions over its declared build deps. Pure graph
work over recipe metadata; no I/O on tarballs, no probes, no builds.

This is the component that turns "here is a registry directory" into
a validated `Registry` value: every recipe parsed, pins cross-checked,
`required_in_closure` enforced, package sets checked. The runner (the
`dispatch` daemon) consumes it to plan convergence, validate a
single-recipe dispatch, and assert the registry is closed.

It does not order a registry for building. Convergence decides what is
buildable from current stage-repo state each pass, and relaxes
`host_only` edges for self-hosting toolchains, so a whole-registry
topological order has no consumer; the ordering API that produced one
(`order()`) was removed on 2026-09-24.

Kept as a separate crate (rather than a `mod deps` inside
`autobuilder-core`) because:

- The runner needs registry-level validation and closure checks
  without ever invoking the build pipeline. Folding this into
  `autobuilder-core` would force the runner to pull in pkg-build,
  pkg-sandbox, all probes, etc., for what is fundamentally a graph
  computation.
- Test surface is much smaller. Inputs are TOML strings; outputs are
  validated values and manifest lists. No sandbox, no probes.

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
  - Cross-check failures (registry pin != recipe.toml version /
    primary `[[source]].sha256`).
  - Stage bound parsing (unknown `[stage]` value is an error).
  - `required_in_closure` enforcement: absent-field back-compat,
    satisfied via direct / transitive / host_only deps, missing
    with offender list (sorted, multi-offender case), named-recipe
    self-exclusion, stage0 exemption, named-recipe-not-in-registry
    error.
  - `check_closed()`: a resolved build-closure manifest that no
    registry recipe produces is a `ClosureEscape`.
- **Integration:**
  - Load fixture registries from temp directories.
  - Closure expansion against a stub `ClosureResolver`.

## Acceptance criteria for MVP

- [x] `load()` round-trips a registry tree without loss.
- [x] `closure()` is correct against a stub resolver.
- [x] `required_in_closure` enforced when set; absent-field
      back-compat preserved.
- [x] Coverage >=90% (96.4% lines, 2026-09-24, measured before the
      `order()` removal).

## Out of scope

- **Build dispatch and build ordering.** The runner owns both;
  `autobuilder-deps` only loads, validates, and answers closure queries.
- **Manifest resolution.** That's `pkg-resolve`'s job, surfaced
  through the `ClosureResolver` trait.
- **Recipe authoring helpers.** A skeleton-generator that creates a
  near-empty recipe directory belongs in `pkg-cli`, not here.
- **Stage promotion logic.** Comparing stage1 manifests vs stage2
  manifests for the fixed-point proof belongs in the runner or a
  separate `test-bootstrap` component.
