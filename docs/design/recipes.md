# Recipes

A **recipe** is a self-describing build description for one source.
A **recipe registry** is a named, ordered collection of recipes that
an automated runner walks to produce a coherent build set (e.g., the
bootstrap closure, a stage1 rebuild, a stable channel).

Two design rules drive the shape of this doc:

1. **A recipe answers "what am I" on its own.** Its name, version,
   release, build-time dependencies, and stage pin live inside the
   recipe directory. A recipe can be built without any registry
   context -- a designer drops a recipe tree anywhere on disk and the
   dispatcher can build it directly.
2. **A registry is curation policy, not definition.** The registry
   says "I include these recipes," optionally pinning each one at a
   specific version + content sha. Pinning is *required* for signed
   registries (so the signature attests to the exact build set);
   *optional* for dev/scratch registries (so iteration is cheap).

Anything about source-fetch + patches + Lua scripting lives in
[`autobuilder.md`](autobuilder.md). That doc is authoritative for
`sources.toml`, `patches/series`, and `overrides.lua`; this doc owns
`recipe.toml` (recipe-level identity + deps + stage) and the
registry shape.

## Recipe layout

```
<recipe-dir>/
+-- recipe.toml          # identity + build_deps + stage
+-- sources.toml         # how to fetch sources (autobuilder.md)
+-- overrides.toml       # probe_args, build, classify, license overrides
+-- patches/series       # patch ordering (autobuilder.md)
+-- overrides.lua        # optional Lua hook (autobuilder.md)
+-- STATUS.toml          # recipe lifecycle status (optional in dev)
```

A directory matching this layout is a recipe. No registry membership
is required to build it -- see [Scratch builds](#scratch-builds)
below. Registries (next section) reference recipes by path and
optionally pin them.

## `recipe.toml`

The recipe's identity card.

```toml
[recipe]
name    = "hello"
version = "1.0.0"
release = 1

# Optional: short human description. Not used by the build system.
description = "GNU hello, the world's most overengineered greeter"

# Required: SPDX license expression. The recipe must declare
# something up front -- an unlicensed stub is rejected by
# autobuilder-deps' loader. autobuilder-license still scans the
# source tree on every build and may emit a refinement proposal
# (e.g. spotting an LGPL bundle inside a BSD-declared recipe);
# the hint is the operator-authoritative starting point.
license_hint = "GPL-3.0-or-later"

[build_deps]
# Names match the `name` field of the manifests this depends on.
# Versions are NOT pinned at the recipe level -- the runner resolves
# against the registry's pin set (or the scratch closure).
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

# Optional. Pins the recipe to a stage in the bootstrap chain.
# Most recipes leave this unset.
[stage]
min = "stage0"   # built only against seed (or later) sysroot
max = "stage2"   # rebuild stops here; stage3 doesn't re-run unless changed

# Optional. Operator-declared ABI-rebuild override. Consumed by
# autobuilder-rebuild per `docs/design/abi-rebuild.md`. Default is
# false; setting it true forces every downstream consumer to be
# rebuilt regardless of soname state (used for non-soname ABI
# breaks: C++ STL flips, Rust crate metadata changes, header-only
# library updates).
[abi]
force_rebuild_consumers = true
reason = "C++ STL ABI flip; see upstream NEWS for 14.0.0"
```

### `[recipe]` semantics

- `name`, `version`, `release` are the recipe's identity. They appear
  verbatim on the produced pkg-meta manifests' `[package]` block.
- `release` is an integer that increments when the recipe changes
  without an upstream version bump (the same convention as RPM's
  Release tag).
- `description` is advisory; `license_hint` is required (the
  loader rejects a recipe with the field missing or empty).

### `[build_deps]` semantics

- `needed` is a flat list of urlinux package names. Subpackage
  selection is implicit -- the runner pulls `main` plus any subpackage
  required to satisfy DT_NEEDED / probe-input expectations (see
  `pkg-resolve` for the resolution algorithm; recipes do not specify
  subpackages).
- `host_only` is identical in *staging* behaviour to `needed`; the
  difference is purely manifest-side. The autobuilder must NOT emit
  `Requires` entries for `host_only` deps.
- An empty or missing `[build_deps]` table means "no urlinux
  build-time deps." This is rare in practice (even `make` needs `cc`
  somewhere) but valid for leaf bootstrap targets that the seed
  sysroot provides.
- The recipe declares the *minimal* set. The runner expands it by
  walking pkg-resolve closures of the listed packages.
- DAG edges are drawn from both `needed` and `host_only`. The
  distinction is only about *runtime* deps on the produced output,
  not about build ordering.

### `[stage]` semantics

- Defaults: `min = "stage0"`, `max = "native"`. Most recipes leave
  this unset.
- Only the toolchain core (binutils, gcc, glibc, libstdc++) needs
  explicit stage pinning, because those are the recipes that close
  the fixed-point proof (stage1 == stage2). See
  [`bootstrap.md`](bootstrap.md) if/when written.
- Allowed values, increasing: `stage0` (seed-sysroot only), `stage1`
  (seed-built native), `stage2` (stage1-built native, used for
  fixed-point comparison), `native` (steady-state; everything past
  stage2).

### `[abi]` semantics

- `force_rebuild_consumers` defaults to `false`. The conservative
  soname-based trigger in `autobuilder-rebuild` covers the common
  case; setting this `true` says "every consumer of any soname I
  provide must rebuild even though the soname is unchanged."
- Use only for non-soname ABI breaks: C++ STL ABI flips, Rust
  crate-metadata changes, header-only library updates, kernel
  module ABI breaks, Python C-extension ABI shifts. These are
  cases where the binary contract changed but the soname is the
  same name.
- `reason` is a short free-form string recorded verbatim in the
  rebuild jobs' audit trail (`cause` field). Helpful for
  operators reviewing later: a `force_rebuild_consumers = true`
  with no `reason` is a discoverability problem.
- The recipe-level knob is intentionally blunt. The planned
  follow-on `autobuilder-abi-symbols` filter prunes the blast
  radius by inspecting which symbols a given consumer actually
  references; see [`abi-rebuild.md`](abi-rebuild.md).

## Recipe registry

A registry is a curated list of recipes plus a manifest declaring
which recipes participate, optionally pinned at specific versions
and content shas.

```
<registry-root>/
+-- registry.toml          # the manifest
+-- recipes/
|   +-- m4/                # one recipe per directory (or remote ref)
|   |   +-- recipe.toml
|   |   +-- sources.toml
|   |   +-- overrides.toml
|   |   +-- patches/
|   +-- make/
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

# Whether `[[recipe]]` entries must carry `version + sha256` pins.
# Signed registries require it; dev/scratch registries don't.
require_pins = true

[[recipe]]
path    = "recipes/m4"
# Required when `require_pins = true`; optional otherwise.
# When present, the runner cross-checks against the recipe's
# `recipe.toml` (version) and `sources.toml`'s primary `sha256`.
# Mismatch is a hard error.
version = "1.4.21"
sha256  = "..."

[[recipe]]
path    = "recipes/make"
version = "4.4.1"
sha256  = "..."
```

The `[[recipe]]` entries name only `path` (the location of the
recipe within or referenced by this registry). All other identity
fields come from the recipe's own `recipe.toml`. The optional
`version` / `sha256` fields are **pins**: the registry attests
"I expect this recipe at exactly this version and these source
bytes." If `require_pins = true`, the registry refuses to validate
without them.

### Pinning discipline

| Context | `require_pins` | Why |
|---|---|---|
| **Signed production registry** | `true` | The signature attests to the exact build set. Pinning makes "tampered recipe" surface as a hash mismatch rather than a silent rebuild. |
| **Dev / scratch registry** | `false` | The designer iterates on `recipe.toml`'s version mid-flight; forcing pin updates per save is friction. |
| **Federated registry** (polyrepo) | `true` (typically) | A federated registry resolves each recipe to a git ref; the pin doubles up the ref to harden against tag rewrites. |

Why a registry manifest at all (vs. just "every dir under
`recipes/`"):

- **Inclusion is explicit.** A half-finished recipe sitting in
  `recipes/` doesn't get pulled into a build just because someone
  forgot to gitignore it.
- **Pinning** (when enabled). The registry cross-checks recipe
  identity and source bytes against its `[[recipe]]` block, so a
  mismatch surfaces at validation time, before the build runs.
- **Seed pinning.** The registry pins the seed sysroot, so the
  whole build set is reproducible end-to-end.

Two registry shapes:

| Shape | Layout | Use |
|---|---|---|
| **Local** | One git repo containing both `registry.toml` and `recipes/` | Bootstrap work; small curated sets; this is what the urlinux bootstrap uses. |
| **Federated** | `registry.toml` lives in one repo; each `[[recipe]]` points to a polyrepo URL + ref | Steady-state; scales to thousands of upstreams maintained independently. See [`source-layout.md`](source-layout.md). |

The recipe directory shape is identical in both cases. The federated
shape just resolves each recipe to a remote ref + clone instead of a
local subdirectory. The runner (the `dispatch` daemon /
`signing-farm-controller`) is registry-shape-agnostic.

A single registry must not mix `path = "..."` (local) and
`git_url = "..."` (federated) entries -- one shape per registry.

## Scratch builds

A recipe directory is buildable on its own. The dispatcher accepts
a "build this path" request that requires no registry context:

```
dispatch-cli submit --recipe-path /home/me/wherever/my-recipe
```

The daemon reads `recipe.toml` in that directory, resolves
`[build_deps]` against an operator-configured scratch stage repo
(or refuses to resolve, depending on policy), and dispatches a
single-recipe build. Outputs go to the scratch stage repo --
clearly labelled as scratch so they don't get promoted into a
release stream by accident.

Scratch builds:

- **Skip pin validation.** There is no registry to pin against.
- **Skip closure resolution.** Only this one recipe is built. Its
  `[build_deps]` must already be available in the scratch stage
  repo's prior contents; if they aren't, the build fails fast with
  a clear "missing build dep" error.
- **Are unsigned by default**, or signed with a scratch-only key
  whose trust root is local. They do not get a signature from a
  production stage repo's signer.

The lifecycle is "designer iterates on the recipe -> drops it into
a real registry once it's good." Scratch outputs are not promoted.

## Resolution

Given a registry, the runner produces a build set by:

1. **Parse** every recipe's `recipe.toml` and `sources.toml`.
   When `require_pins = true`, cross-check the pinned `version` /
   `sha256` in each registry `[[recipe]]` entry against the
   recipe's own files. Mismatch is a hard error.
2. **Build the DAG.** Edges come from `recipe.toml [build_deps]`
   (both `needed` and `host_only`). Cycles are an error.
3. **Topo-sort** into parallel layers. Recipes in the same layer
   have no inter-recipe build dependency and can build in parallel.
4. **Per-layer:** invoke `autobuilder-core` once per recipe.
   Inputs: the recipe tree, the seed sysroot (for stage0) or the
   layer-prior manifests + payloads. Output: signed `.pkg-meta` +
   `.pkg-data` files.
5. **Publish** layer outputs to the stage repo before starting
   the next layer.

For a scratch build, steps 2-3 collapse: the build set is one
recipe. Step 1's pin cross-check is skipped (no registry). Step 4
resolves `[build_deps]` against the scratch stage repo's existing
contents; missing deps fail fast.

Step 2-3 is the responsibility of [`autobuilder-deps`](../components/autobuilder-deps.md).
Step 4-5 is the responsibility of the runner (the existing
`dispatcher` crate).

## Skeleton recipe

Empty recipes are not interesting; near-empty ones are. The
skeleton:

```
recipes/<name>/
+-- recipe.toml          # name + version + release + (empty) build_deps
+-- sources.toml         # one [[source]] block with TODO url + sha256
+-- overrides.toml       # empty tables: [probe_args], [classify]
+-- patches/series       # empty file
+-- STATUS.toml          # phase = "scaffolded" (optional in dev)
```

`recipe.toml` skeleton:

```toml
[recipe]
name    = "<name>"
version = "<upstream-version>"
release = 1

# Built-time package deps. Leave empty for leaf targets satisfied
# by the seed sysroot alone.
[build_deps]
needed = []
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
# Per-probe argument injection.
[probe_args]
# autotools = ["--disable-static"]
# cmake     = ["-DBUILD_TESTING=OFF"]

# Build-system knobs.
# [build]
# serial       = true     # omit -jN, run the build sequentially
# timeout_secs = 172800   # raise pkg-build's per-phase wall-clock cap

# Classify overrides -- rarely needed.
# [classify]

# Per-source SPDX hints -- rarely needed.
# [license]
```

The `[build]` table tunes how probes drive the underlying build
system. `serial` (default false) forces probes to omit `-jN` and
build sequentially; the autobuilder flips it on a `FailRepro`
verdict to test whether parallel make caused the non-determinism.
`timeout_secs` overrides pkg-build's per-phase wall-clock cap (a 2h
default; the sandbox SIGKILLs the phase when it expires). Omit it
unless a recipe's build phase legitimately outruns the default --
gcc's full 3-stage bootstrap, which compares stage2 against stage3
serially, needs hours. A zero value is rejected at parse time. The
cap applies to every phase, not just build.

A generator tool (out of scope for this doc; nicely fits into
`pkg-cli`) populates this skeleton from an upstream URL + sha256
pair, optionally seeded from an existing fc43 `.spec` file's
`BuildRequires:` lines.

## Anti-patterns

- **Putting `name` / `version` / `release` in the registry
  manifest instead of `recipe.toml`.** The recipe owns its
  identity. The registry only references and (optionally) pins.
- **Versions in `[build_deps]`.** Resolution against the
  registry's pin set is the answer. Pinning at the recipe level
  fragments the build graph and prevents coherent rebuilds.
- **Recipes referencing other recipes by path.** Recipes name
  urlinux package names; the runner translates names -> manifests
  -> sandbox rootfs. A recipe must not need to know where another
  recipe's tree lives on disk.
- **Stage pins on non-toolchain recipes.** The stage system
  exists to close the toolchain fixed point. Pinning a leaf
  application to a stage is almost always wrong; if you think you
  need it, the answer is probably a build-deps fix.
- **A registry that lists recipes by glob.** Explicit
  `[[recipe]]` entries keep inclusion explicit and surface
  half-finished recipes at registry-validation time.
- **Promoting scratch outputs into a production stage repo.**
  Scratch builds are local-trust artefacts; their signing key (if
  any) is not on the production trust root. Surface the
  separation in the stage repo naming and tooling, not in
  operator discipline.
- **Mixing local and federated entries in one registry.** Each
  `[[recipe]]` must be one shape; mixing breaks the runner's
  shape detection and makes registry validation harder for no
  real benefit. Mirrored by the same rule for image registries.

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
