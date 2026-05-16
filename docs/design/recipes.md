# Recipes

A **recipe** is a per-upstream git tree that tells the autobuilder how to
build one source. A **recipe registry** is a named, ordered collection of
recipes that an automated runner walks to produce a coherent build set
(e.g., the bootstrap closure, a stage1 rebuild, a stable channel).

This document covers two things `autobuilder.md` does not:

1. Build-time dependency declarations on a recipe (`overrides.toml
   [build_deps]`) -- the input that lets a runner order builds.
2. Recipe-registry shape -- how the runner enumerates N recipes and which
   stage of the distro each is pinned to.

Anything about the per-recipe directory shape itself
(`sources.toml`, `overrides.toml`, `patches/series`, `overrides.lua`)
lives in [`autobuilder.md`](autobuilder.md). That doc is authoritative
for the per-tree schema; this doc extends it.

## Per-recipe additions to overrides.toml

### `[build_deps]`

Declares what must be installed in the sandbox rootfs before this
recipe's probes run.

```toml
[build_deps]
# Names match the `name` field of the manifests this depends on.
# Versions are not pinned at the recipe level -- the runner resolves
# against the registry's pin set (see "Resolution" below).
needed = [
    "gcc",
    "binutils",
    "make",
    "glibc-devel",
    "m4",
]

# Optional. Build-time tools that must be installed in the sandbox
# rootfs but must NOT propagate as Requires on the produced
# manifests. Use sparingly -- almost everything belongs in `needed`.
# Canonical example: autoreconf-generation tools used to regenerate
# configure before the build phase. The configure output is in the
# tarball, so the produced binaries don't link to autotools, and
# autotools should not become an install-time Requires.
host_only = [
    "autoconf",
    "automake",
    "libtool",
]
```

Semantics:

- `needed` is a flat list of urlinux package names. Subpackage selection
  is implicit -- the runner pulls `main` plus any subpackage required
  to satisfy DT_NEEDED / probe-input expectations (see `pkg-resolve`
  for the resolution algorithm; recipes do not specify subpackages).
- `host_only` is also a flat list of urlinux package names. Identical
  staging behavior to `needed`; the difference is purely manifest-side.
  The autobuilder must NOT emit Requires entries for `host_only` deps.
- An empty or missing `[build_deps]` table means "no urlinux build-time
  deps." This is rare in practice (even `make` needs `cc` somewhere)
  but valid for leaf bootstrap targets that the seed sysroot provides.
- The recipe declares the *minimal* set. The runner expands it by
  walking pkg-resolve closures of the listed packages.
- DAG edges are drawn from both `needed` and `host_only`. The
  distinction is only about *runtime* deps on the produced output, not
  about build ordering.

### `[stage]`

Optional. Pins the recipe to a stage in the bootstrap chain.

```toml
[stage]
min = "stage0"   # built only against seed (or later) sysroot
max = "stage2"   # rebuild stops here; stage3 doesn't re-run unless changed
```

Defaults: `min = "stage0"`, `max = "native"`. Most recipes leave this
unset. Only the toolchain core (binutils, gcc, glibc, libstdc++) needs
explicit stage pinning, because those are the recipes that close the
fixed-point proof (stage1 == stage2). See
[`bootstrap.md`](bootstrap.md) if/when written -- for now the stage
model is documented inline here.

Allowed values, increasing: `stage0` (seed-sysroot only), `stage1`
(seed-built native), `stage2` (stage1-built native, used for fixed-point
comparison), `native` (steady-state; everything past stage2).

## Recipe registry

A registry is a directory of recipes plus a single manifest file
declaring which recipes participate, in what versions, against what
stage.

```
<registry-root>/
+-- registry.toml          # the manifest
+-- recipes/
|   +-- m4/                # one recipe per directory
|   |   +-- sources.toml
|   |   +-- overrides.toml
|   |   +-- patches/
|   |   +-- STATUS.toml
|   +-- make/
|   +-- binutils/
|   +-- gcc/
|   +-- glibc/
|   +-- ...
+-- seed/                  # optional: pinned seed sysroot reference
    +-- bootstrap-assets.toml
```

`registry.toml`:

```toml
[registry]
name        = "urlinux-bootstrap"
description = "Self-rebuilding bootstrap closure, fc43-seed -> stage1"
seed        = "bootstrap-assets@2026-05-15"  # or a sha
stage_max   = "stage2"

[[recipe]]
name    = "m4"
path    = "recipes/m4"
version = "1.4.21"          # pinned upstream version (cross-checked vs sources.toml)
sha256  = "..."             # cross-checked vs sources.toml's primary source

[[recipe]]
name    = "make"
path    = "recipes/make"
version = "4.4.1"
sha256  = "..."

# ... one entry per recipe in this registry
```

Why a registry manifest (vs. just "every dir under `recipes/`"):

- Inclusion is explicit. A half-finished recipe sitting in `recipes/`
  doesn't get pulled into a build just because someone forgot to gitignore
  it.
- Versions and hashes are cross-checked across two sources of truth
  (recipe `sources.toml` vs registry `registry.toml`). Drift surfaces as
  a registry-validation error.
- The registry can pin against a specific seed sysroot, so the build
  set is reproducible end-to-end.

Two registry shapes:

| Shape | Layout | Use |
|---|---|---|
| **Local** | One git repo containing both `registry.toml` and `recipes/` | Bootstrap work; small curated sets; this is what the urlinux bootstrap uses. |
| **Federated** | `registry.toml` lives in one repo; each `[[recipe]]` points to a polyrepo URL + ref | Steady-state; scales to thousands of upstreams maintained independently. See [`source-layout.md`](source-layout.md). |

The recipe directory shape is identical in both cases. The federated
shape just resolves each recipe to a remote ref + clone instead of a
local subdirectory. The runner (`pr-autobuilder-runner` /
`signing-farm-controller`) is registry-shape-agnostic.

A single registry must not mix `path = "..."` (local) and
`git_url = "..."` (federated) entries -- one shape per registry.
Mixing makes validation harder for no real benefit, and the runner's
registry-shape detection is per-registry, not per-entry.

## Resolution

Given a registry, the runner produces a build set by:

1. **Parse** every recipe's `sources.toml` and `overrides.toml`.
   Cross-check against `registry.toml`.
2. **Build the DAG.** Edges come from `overrides.toml [build_deps].needed`.
   Cycles are an error.
3. **Topo-sort** into parallel layers. Recipes in the same layer have no
   inter-recipe build dependency and can build in parallel.
4. **Per-layer:** invoke `autobuilder-core` once per recipe. Inputs:
   the recipe tree, the seed sysroot (for stage0) or the layer-prior
   manifests + payloads. Output: signed `.pkg-meta` + `.pkg-data`
   files.
5. **Publish** layer outputs to the stage repo before starting the
   next layer.

Step 2-3 is the responsibility of a new component:
[`autobuilder-deps`](../components/autobuilder-deps.md).
Step 4-5 is the responsibility of the runner (existing
`pr-autobuilder-runner`, extended).

## Skeleton recipe

Empty recipes are not interesting; near-empty ones are. The skeleton:

```
recipes/<name>/
+-- sources.toml         # one [[source]] block with TODO url + sha256
+-- overrides.toml       # empty tables: [build_deps], [package], [classify]
+-- patches/series       # empty file
+-- STATUS.toml          # phase = "scaffolded"
```

`sources.toml` skeleton:

```toml
[[source]]
name      = "main"
url       = "TODO"
sha256    = "TODO"
unpack_to = "."
```

`overrides.toml` skeleton:

```toml
# Built-time package deps. Leave empty for leaf targets satisfied by
# the seed sysroot alone.
[build_deps]
needed = []

# Override package identity if URL parsing or tree-basename inference
# misses. Leave commented out unless needed.
# [package]
# name    = "<name>"
# version = "<version>"

# Per-probe argument injection.
[probe_args]
# autotools = ["--disable-static"]
# cmake     = ["-DBUILD_TESTING=OFF"]

# Classify overrides -- rarely needed.
# [classify]
```

A generator tool (out of scope for this doc; nicely fits into `pkg-cli`)
populates this skeleton from an upstream URL + sha256 pair, optionally
seeded from an existing fc43 `.spec` file's `BuildRequires:` lines.

## Anti-patterns

- **Versions in `[build_deps]`.** Resolution against the registry's pin
  set is the answer. Pinning at the recipe level fragments the build
  graph and prevents coherent rebuilds.
- **Recipes referencing other recipes by path.** Recipes name urlinux
  package names; the runner translates names -> manifests -> sandbox
  rootfs. A recipe must not need to know where another recipe's tree
  lives on disk.
- **Stage pins on non-toolchain recipes.** The stage system exists to
  close the toolchain fixed point. Pinning a leaf application to a
  stage is almost always wrong; if you think you need it, the answer is
  probably a build-deps fix.
- **A registry that lists recipes by glob.** Explicit `[[recipe]]`
  entries with name + version + sha256 keep the build set
  deterministic.
- **Mixing local and federated entries in one registry.** Each
  `[[recipe]]` must be one shape; mixing breaks the runner's
  shape detection and makes registry validation harder for no real
  benefit. Mirrored by the same rule for image registries.

## Relationship to bootstrap-assets

`bootstrap-assets` produces the seed sysroot from fc43 RPMs. The
recipe registry consumes that as the stage0 sandbox rootfs. Once
stage1 closes the toolchain core and produces native urlinux manifests
for binutils + gcc + glibc, the registry's `seed` field can pivot from
`bootstrap-assets@<sha>` to `urlinux-stage1@<sha>` -- and from that
point the fc43-derived seed is only needed to bisect old failures or
re-prove the bootstrap from scratch.

## What's deliberately not here

- **Inter-stage caching.** Stage1 builds against the seed; stage2
  rebuilds from stage1 outputs; stage3 from stage2. Bytes vs bytes
  comparison stage2 == stage3 is the fixed-point proof. Mechanism
  belongs in the runner doc, not here.
- **Patch authoring conventions.** `autobuilder-patch` owns patch
  series semantics; this doc only points at the directory.
- **License-data registries.** `autobuilder-license` owns aggregation;
  no recipe-level license overrides are spec'd here (per-source SPDX
  hints land via `overrides.toml [license]` in a later iteration if
  needed).
