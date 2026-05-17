# Autobuilder

The autobuilder consumes an upstream tarball (or several, plus nudges) and emits a signed `.pkg-meta` manifest. Replaces hand-written specs entirely. Inspired by Clear Linux's autospec but Rust-native, template-driven, and without the Python-jungle problem.

This document covers the **per-package** pipeline (one tarball in, one signed manifest out). The orchestration around it -- multi-package DAG dispatch, trigger model, worker supervision, reproducibility gate, signing service, API, auth, and UI surfaces -- lives in [`autobuilder-pipeline.md`](autobuilder-pipeline.md).

## Per-upstream git tree

Each upstream package lives in its own git repo with this layout:

```
<upstream>/
+-- recipe.toml          # identity (name/version/release) + build_deps + stage
+-- sources.toml         # list of N sources (URLs + sha256 + unpack_to)
+-- overrides.toml       # deltas: probe args, classify, license hints
+-- patches/
|   +-- series           # ordered list of patches with stage annotations
|   +-- 0001-fix-cfg.patch
|   +-- 0002-flaky.patch
|   +-- ...
+-- overrides.lua        # optional Lua escape hatch (see below)
```

This doc is authoritative for `sources.toml`, `patches/series`, and
`overrides.lua`. `recipe.toml` (recipe identity + build deps + stage)
and the registry shape live in [`recipes.md`](recipes.md). The split
keeps "how do I fetch and patch sources" (here) separate from "what
am I" (recipes.md).

`sources.toml`:

```toml
[[source]]
name      = "main"
url       = "https://ftp.gnu.org/gnu/gcc/gcc-13.2.0/gcc-13.2.0.tar.xz"
sha256    = "..."
unpack_to = "."

[[source]]
name      = "gmp"
url       = "https://gmplib.org/download/gmp/gmp-6.3.0.tar.xz"
sha256    = "..."
unpack_to = "gcc-13.2.0/gmp"
```

Multi-source first-class: equal footing, no "primary + extras" asymmetry.

## Pipeline

```
fetch sources -> verify sha256 -> unpack -> apply pre-probe patches ->
  detect build systems (probes) -> apply build patches ->
    run probes' build plans (sandboxed) -> apply post-build patches ->
      classify staging output -> emit signed .pkg-meta files
```

## Probes

Build-system probes (one Rust crate each): autotools, cmake, meson, cargo, go, setuptools, pep517, npm, yarn, maven, gradle.

Each probe answers `(applies?, owned_files: Set<Path>, build_plan: BuildPlan)` against an unpacked source tree. **Always autodiscover** -- every probe runs, multiple can apply. Their owned-file sets must not overlap; overlap is a compose-time error that an `overrides.toml` entry resolves.

Polyglot projects (Cargo workspace + Python wrapper + C library + docs) light up multiple probes and produce subpackages spanning all of them, automatically.

## Functional split

Default classify rules turn the staging tree into subpackages:

```
/usr/lib*/lib*.so.*               -> <name>/libs
/usr/include/**                   -> <name>/devel
/usr/lib*/lib*.a                  -> <name>/static
/usr/lib*/pkgconfig/**            -> <name>/devel
/usr/share/man/**                 -> <name>/doc
/usr/share/locale/<L>/**          -> <name>/lang/<L>
/usr/bin/*, /usr/sbin/*           -> <name>/main
default                           -> <name>/main
```

Per-package overrides can replace specific rules. Nested subpackages (`lang/de_DE`, `tests/integration`) fall out of the path-component scheme for free.

## Patches

Three stages, declared per-patch in `patches/series`:

```toml
[[patches]]
file = "0001-fix-configure.patch"
stage = "pre-probe"    # before probe detection; can retarget build system

[[patches]]
file = "0002-disable-flaky-test.patch"
stage = "build"        # after detection, before build phase (default)

[[patches]]
file = "0003-install-fix.patch"
stage = "post-build"   # between build and install
```

Default unannotated patches are `build`. Series order preserved within each stage.

## Lua escape hatch

For long-tail oddities (~5% of upstreams) that don't fit pure declarative templates, a per-package `overrides.lua` can run small scripts in the lua-5.4 sandbox. The Rust->Lua surface is fixed and small (see [`build.md`](build.md)). Strict per-package size budget -- fail builds if any single Lua file exceeds N lines without explicit override. Aggressive default classify rules so most packages need zero Lua.

## License discovery

Per-file SPDX matching via askalono. Aggregated to package-level SPDX expression. Conflicts surface as warnings. Manifest carries both aggregate and per-file map.

## Upstream tracking

A separate service (the `upstream-watcher` component) polls release-monitoring.org, GitHub/GitLab releases, FTP indices, RSS feeds. On detected new version: open a PR against the per-upstream git tree bumping `sources.toml`. CI runs the autobuilder; the manifest-diff UI shows what would change. Maintainer reviews, merges, signing farm publishes.

## Anti-patterns to avoid

- Lua scripts that grow into per-package mini-DSLs. Rust owns the pipeline; Lua only declares facts.
- Probes that "almost work" -- a probe should be precisely correct or explicitly inapplicable. False-positive matches cause silent overlap conflicts.
- Per-package classify overrides that drift from the default. Default ruleset evolution is the answer; per-package overrides are escape hatches, not normal practice.
