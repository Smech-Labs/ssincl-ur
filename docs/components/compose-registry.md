# compose-registry

**Layer:** Composition
**Sizing:** S (~2 weeks)
**Status:** Not started

## Purpose

Given an [image registry](../design/images.md), produce a topologically
ordered, parallel-layer-grouped set of `CompositionJob`s the runner
dispatches to the `compose-*` backends. Pure planner over image metadata
plus a `pkg-resolve` closure call per image; no filesystem mutation, no
backend invocation.

This is the composition-side peer to [`autobuilder-deps`](autobuilder-deps.md):
turns "here are N images" into "here is the order they compose in, with
each parallel layer named and each image's closure pre-resolved." The
runner consumes the output and dispatches per-image compositions to the
appropriate `compose-*` backend.

Kept as a separate crate (rather than a `mod registry` inside
`compose-core`) because:

- Image-registry walking is one of two consumers of the registry schema;
  the CLI (`pkg compose registry ...` -- planned) is the other. Folding
  it into `compose-core` would force every consumer of the trait surface
  to pull in TOML parsing, registry git-fetching, and `pkg-resolve`.
- Test surface is small. Inputs are TOML strings + a stub resolver;
  outputs are vectors of typed jobs. No filesystem, no backend
  invocation.
- Reusable. The same crate plans for the orchestrator, for `pkg-cli`,
  for a future `--graph` dry-run, and for a UI that wants to render
  "what would this registry compose."

## Position in architecture

- **Depends on:** pkg-format (manifest name semantics), pkg-resolve
  (closure expansion), pkg-tuf (repo snapshot resolution),
  compose-core (`Closure`, `BackendConfig` shape).
- **Depended on by:** pr-autobuilder-runner, pkg-cli, the orchestrator
  (catalog walker).

## Public API surface (planned)

```rust
pub struct Registry {
    pub root: PathBuf,
    pub manifest: RegistryToml,
    pub images: BTreeMap<ImageName, ImageRef>,
}

pub struct ImageRef {
    pub name:               ImageName,
    pub version:            String,
    pub kind:               ImageKind,
    pub arch:               Arch,
    pub packages_needed:    Vec<PackageName>,
    pub packages_excluded:  Vec<PackageName>,
    pub backend:            BackendConfig,
    pub tree:               ImageTree,   // raw directory contents (triggers.d/, firstboot.d/)
}

pub enum ImageKind { Slice, Disk, Oci, Pkgtar, Fhs }

pub enum BackendConfig {
    Slice(SliceConfig),
    Disk(DiskConfig),
    Oci(OciConfig),
    Pkgtar(PkgtarConfig),
    Fhs(FhsConfig),
}

pub struct SliceConfig {
    pub mode: SliceMode,                 // Base | Additive { base: ImageName }
}

// DiskConfig / OciConfig / PkgtarConfig / FhsConfig: see images.md.

/// Load a registry from disk: read registry.toml, parse each image's
/// image.toml, cross-check version+name against the registry manifest.
/// Validates the one-shape-per-registry rule and rejects mixed
/// local/federated entries.
pub fn load(root: &Path) -> Result<Registry, Error>;

pub struct ResolvedImage {
    pub image:    ImageName,
    pub closure:  Closure,               // from pkg-resolve
    pub backend:  BackendConfig,
}

/// Expand every image's [packages].needed into a Closure against the
/// registry's repo_snapshot. Subtracts [packages].excluded. Errors:
/// - missing package in snapshot
/// - unresolvable Requires
/// - package both in needed and excluded
/// - excluded package is still a hard Requires of something in needed
pub fn resolve(
    registry:  &Registry,
    snapshot:  &dyn RepoSnapshot,
    resolver:  &dyn ClosureResolver,
) -> Result<BTreeMap<ImageName, ResolvedImage>, Error>;

/// A topologically ordered partition of the registry's images.
/// Images in the same layer have no inter-image dependency and can
/// compose in parallel.
pub struct ComposeOrder {
    pub layers: Vec<Vec<ImageName>>,
}

/// Build the dependency graph and partition it. Only additive slices
/// introduce edges (base -> additive). Errors:
/// - additive references a missing base
/// - additive references a base in a different registry
/// - cycle (only possible via broken additive chains, but checked)
pub fn order(registry: &Registry) -> Result<ComposeOrder, Error>;

pub struct CompositionJob {
    pub image:         ImageName,
    pub version:       String,
    pub registry_sha:  String,
    pub kind:          ImageKind,
    pub closure:       Closure,
    pub backend:       BackendConfig,
    pub output_dir:    PathBuf,
}

/// Materialize jobs from a resolved registry + order. Pure
/// transformation -- no I/O, no dispatch. The runner takes the
/// returned Vec and feeds each job to the right compose-* Composer.
pub fn jobs(
    resolved:    &BTreeMap<ImageName, ResolvedImage>,
    order:       &ComposeOrder,
    output_root: &Path,
) -> Result<Vec<CompositionJob>, Error>;
```

`RepoSnapshot` and `ClosureResolver` are traits implemented by `pkg-tuf`
and `pkg-resolve` (or test doubles); `compose-registry` does not link
either directly, so registry-only consumers (e.g., a `--graph` flag
that doesn't need real closures) can stub them.

## Key invariants

- **No backend invocation.** The crate never instantiates a `Composer`,
  never writes a staging tree, never calls erofs-utils. It plans; the
  runner dispatches.
- **DAG shape only.** Cycles are an error. The only edges come from
  additive slices' `base` references; other kinds (`disk`, `oci`,
  `pkgtar`, `fhs`) introduce no edges.
- **Deterministic layering.** Same registry input + same resolver
  output -> identical `ComposeOrder.layers` byte-for-byte (image names
  sorted within each layer). Reproducibility of composition planning is
  as load-bearing as reproducibility of composition output.
- **Closure resolution against the pinned snapshot.** `resolve()` walks
  `pkg-resolve` against the exact `repo_snapshot` declared in
  `registry.toml`. No floating "latest" interpretation.
- **One shape per registry.** Mixed local + federated `[[image]]`
  entries are rejected at `load()`, matching the rule in images.md and
  recipes.md.
- **Schema mismatch is fatal.** A registry whose schema doesn't match
  the crate's compiled-in expectation fails to load; partial-load is
  not a state the crate emits.

## Test requirements

- **Unit:**
  - TOML parsing for every backend's config (`[slice]`, `[disk]`,
    `[oci]`, `[pkgtar]`, `[fhs]`).
  - Topological sort: linear additive chains, multi-base diamonds, no
    additives (flat sets).
  - Cycle detection (additive A bases on additive B bases on A).
  - Cross-check failures (registry version != image.toml version).
  - One-shape-per-registry violations.
  - Excluded-but-still-required detection.
  - Deterministic layer ordering.
- **Integration:**
  - Load a fixture registry from `test-corpus` (a 5-image synthetic
    set: one base slice, two additives on top, one disk image, one
    pkgtar) and assert `ComposeOrder` matches a golden.
  - Closure expansion against a stub `ClosureResolver` that exposes
    a small synthetic repo index.
  - End-to-end `load -> resolve -> order -> jobs` round-trip with all
    five backend kinds present.
- **Property:**
  - Random additive-DAG generation; assert layering is correct (every
    additive in layer N has its base in layers < N) and the output is
    acyclic-equivalent to the input.

## Acceptance criteria for MVP

- [ ] `load()` round-trips a registry tree without loss for all five
      backend kinds.
- [ ] `resolve()` correctly expands closures against a stub resolver
      and surfaces all four documented error modes.
- [ ] `order()` produces deterministic layers and rejects cycles.
- [ ] `jobs()` emits one `CompositionJob` per image with the right
      backend config variant populated.
- [ ] Coverage >=90%.
- [ ] Reproducibility: identical input -> identical output bytes
      (layer vectors and job vectors round-trip through serialization
      byte-identically).

## Out of scope

- **Composition dispatch.** The runner owns that; `compose-registry`
  only emits the jobs.
- **Backend execution.** Calling `Composer::write_files` etc. is the
  runner's responsibility, against `compose-*` directly.
- **Manifest fetch.** `pkg-resolve` (via `ClosureResolver`) walks the
  closure; payload fetch is the backend's responsibility per
  compose-core.md.
- **Repo snapshot verification.** `pkg-tuf` (via `RepoSnapshot`) verifies
  the TUF chain; compose-registry only asks "is this snapshot
  resolvable" and "does this package exist in it."
- **Cross-registry stacking.** Additive slices referencing bases in a
  different registry are rejected. Cross-registry composition is
  deferred per images.md.
- **Image authoring helpers.** A skeleton-generator that creates a
  near-empty image directory belongs in `pkg-cli`, not here.
- **Promotion of composed artifacts.** Signing, mirroring, retention
  of disk/oci/slice/pkgtar outputs is a downstream concern; this crate
  hands the runner a job and stops.
