# Glossary

Terminology used across Ur Linux design and code.

| Term | Meaning |
|---|---|
| **autobuilder** | The pipeline that consumes an upstream tarball + nudges and produces signed `.pkg-meta` manifests. Replaces hand-written specs entirely. |
| **base** / **`Base`** | The recipe registry (`base`, lowercase) and stage repo (`Base`, capitalized) for the whole distribution -- the base operating system. Built against the current native base (`Buildroot-N.5`); `kind = native`. Naming convention across the project: registries are lowercase, repos capitalized; an imported-not-built repo (e.g. `Seed`) has no registry. |
| **`build_metrics`** | Designer-journal SQLite table mirroring per-build test results, keyed by `(recipe_name, version, release, arch, closure_id)`. Powers the cross-closure test-result diff. Local-only, never in an artifact. See [`design/package-testing.md`](design/package-testing.md). |
| **buildroot** | (1) The directory tree that becomes `/` for one `pkg-build` invocation -- the build-dep closure, torn down after; see [`design/buildroot.md`](design/buildroot.md). (2) The `buildroot` recipe registry and `Buildroot-N.M` repos (sense below): the self-hosting subset that forges the native base. |
| **`Buildroot-N.M`** | The versioned native base repos: round `M` of generation `N` of the self-hosting buildroot, forged by the `buildroot` registry. The converged round (normally `.5`, where `.3 == .4 == .5` are byte-identical -- the triple-double fixed point) is the blessed native base everything builds against. A re-bless wave forges `Buildroot-(N+1).1..5` against `Buildroot-N.5`, then `base` repoints. `kind = native` (curated floor). See [`design/bootstrap-rebuild.md`](design/bootstrap-rebuild.md). |
| **capability** | A namespaced provides/requires token, `namespace:name` (e.g. `soname:libc.so.6`, `pkgconfig:zlib`, `interp:/usr/bin/perl`). Manifests carry `[deps.provides]` / `[deps.requires]` tables keyed by capability; `pkg-resolve` and `repo-search` match against them. The namespace partitions the matching domain so a soname never collides with a pkg-config name. |
| **check phase** | The package's own test suite (`make check`, `cargo test`, ctest, meson test) run as a separate non-fatal stage after the reproducibility gate, against the built tree. Distinct from the inner build phases; its pass/fail/skip result is recorded locally but never gates the build. See [`design/package-testing.md`](design/package-testing.md). |
| **classify rules** | Path-glob -> subpackage rules that turn build output into multiple subpackages (bin/lib/dev/doc/etc.). |
| **composition** | The phase that turns raw `.pkg-meta` + `.pkg-data` artifacts into a deployable shape (FHS install, slice, OCI image, disk image). |
| **DT_NEEDED** | ELF dynamic-section entry naming a required shared library. The basis of GC-style remove safety. |
| **erofs** | Read-only filesystem (kernel-mainline since 5.4) used as the on-disk format for slices. |
| **FHS** | Filesystem Hierarchy Standard. Files live at standard paths (`/usr/bin`, `/usr/lib`, etc.). |
| **GC** (in remove context) | Reference-counted removal safety: refuse to remove libraries while installed binaries, running processes, or loaded modules still need them. |
| **kind** (stage repo) | A stage repo's floor discipline when used as a buildroot: `seed` (wholesale -- the entire repo becomes the build floor, for the externally-imported Fedora-named `Seed`) or `native` (curated -- the floor is `[floor].base`, for our-named repos). Replaces the historical magic on the name `"stage0"`. |
| **manifest** | The TOML document inside `.pkg-meta`. Names, versions, deps, drops, per-file hashes, signature. |
| **`.pkg-data`** | Payload tarball (tar.zst) for a package. Bound to manifest by SHA. |
| **`.pkg-meta`** | TOML manifest + Ed25519 signature. Standalone after payload strip; becomes installed-state record. |
| **`.pkgtar`** | Offline bundle: tar wrapping `pkg-meta` files, `data/` blobs, and a frozen TUF metadata snapshot. Self-verifying. |
| **probe** | Build-system detector. Identifies cargo / cmake / meson / etc. and emits build-phase plan + claimed file set. |
| **recipe** | A per-upstream git tree telling the autobuilder how to build one source. A single `recipe.toml` carries everything -- identity, `[[source]]`, `[[patch]]`, build deps, stage, overrides -- alongside sidecar blobs (`patches/*.patch`, optional `overrides.lua` / `upstream-key.asc`). See [`design/recipes.md`](design/recipes.md). |
| **recipe registry** | A `registry.toml` plus a directory of recipes that an automated runner walks to produce a coherent build set (e.g., the bootstrap closure). Local or federated shapes; see [`design/recipes.md`](design/recipes.md). |
| **release** | Monotonic integer suffix on a version. Bumped when the same upstream tarball is repackaged with patches/template fixes. |
| **repo-search** | The FTS5 search index over a host's packages and recipes. Indexes file paths, capabilities, source URLs, and recipe content (flags, patches) as kind-faceted documents; the dispatcher is the sole writer, dispatch-web and a CLI read it. A derived cache, regenerable from on-disk artifacts. See [`components/repo-search.md`](components/repo-search.md). |
| **`Seed`** | The cold-start stage repo: a one-time conversion of pinned Fedora RPMs (`bootstrap-assets`), the single external trust root. `kind = seed` (wholesale floor). Used only to forge the first native base (`Buildroot-1.x`); every re-bless wave thereafter is native-on-native, never touching `Seed`. Never published live; reviewed/bumped on the Fedora cadence. |
| **stage** (recipe pin) | A per-recipe `[stage]` pin (`stage0`/`stage1`/`stage2`/`native`) declaring which step of the bootstrap chain a toolchain-core recipe belongs to (the fixed-point closure). Distinct from the stage *repos* (`Seed`, `Buildroot-N.M`, `Base`): the pin gates recipe build-ordering; the repos are where artifacts land. |
| **slice** | An immutable, signed erofs artifact composed from a closure of packages. Mountable directly; stackable. |
| **subpackage** | A path-component subdivision of a package (e.g., `gcc/bin`, `gcc/lib`, `gcc/dev`). Every name describes contents; the catch-all is `data`. The subpkg path slot is never elided. |
| **trigger ruleset** | A fixed, system-owned set of (path-watched -> command) rules that regenerate caches after package changes. Replaces RPM scriptlets that did the same. |
| **TUF** | The Update Framework. Specification for signed repository metadata supporting key rotation, role delegation, freshness guarantees. |
