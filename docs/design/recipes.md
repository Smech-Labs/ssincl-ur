# Recipes

A **recipe** is a self-describing build description for one source.
A **recipe registry** is a named, ordered collection of recipes that
an automated runner walks to produce a coherent build set (e.g., the
bootstrap closure, a stage1 rebuild, a stable channel).

Two design rules drive the shape of this doc:

1. **A recipe answers "what am I" on its own.** Everything the build
   needs -- identity, sources, patches, build deps, overrides --
   lives in a single `recipe.toml` in the recipe
   directory. A recipe can be built without any registry context: a
   designer drops a recipe tree anywhere on disk and the dispatcher
   builds it directly.
2. **A registry is curation policy, not definition.** The registry
   says "I include these recipes," optionally pinning each one at a
   specific version + content sha. Pinning is *required* for signed
   registries (so the signature attests to the exact build set);
   *optional* for dev/scratch registries (so iteration is cheap).

This doc is authoritative for the entire `recipe.toml` format --
identity, sources, patches, deps, and overrides. The
autobuilder's runtime semantics (fetch, probes, classify, the Lua
escape hatch) live in [`autobuilder.md`](autobuilder.md); that doc
describes *what the fields mean to the pipeline*, this one describes
*the file*. The distribution-wide build-flag policy that the per-recipe
`[probe_args]` / `[env]` / `[build]` overrides layer onto lives in
[`probe-config.md`](probe-config.md).

## Recipe layout

A recipe is one TOML file plus a small set of sidecar blobs:

```
<recipe-dir>/
+-- recipe.toml          # the entire recipe: identity + sources +
|                        #   patches + deps + overrides
+-- patches/             # patch blobs referenced by [[patch]] (optional)
|   +-- 0001-fix.patch
|   +-- 0002-portability.patch
+-- overrides.lua        # optional Lua escape hatch (autobuilder.md)
+-- upstream-key.asc     # optional OpenPGP pubkey for source sig verify
+-- STATUS.toml          # recipe lifecycle status (optional in dev)
```

Only `recipe.toml` is required. The sidecars are non-TOML content
(patch diffs, a Lua script, an armored pubkey) or per-recipe
lifecycle state -- none of it belongs inside the recipe document.
A directory containing a `recipe.toml` is a recipe; no registry
membership is required to build it (see [Scratch builds](#scratch-builds)).

This is a deliberate consolidation. Earlier iterations split the
recipe across `recipe.toml` + `sources.toml` + `overrides.toml` +
`patches/series`, inheriting autospec's multi-file shape. That split
cut along a "what am I vs how to fetch" axis that cross-cut the real
churn boundary, duplicated identity across files (`[package]` in
`overrides.toml` shadowed `[recipe]`), and forced the
upstream-watcher bot and the recipe generator to edit several files
per version bump. One file, with a strict section order that pins
the churn to the top, replaces all of it.

## `recipe.toml`

### Strict section order

Sections appear in exactly this order, top to bottom:

```
1. [recipe]      identity (name, version, release, license)
2. [[source]]    where the bytes come from               <- churn
3. [[patch]]     patch series, in apply order             <- churn
4. the rest      [build_deps], [rust], [deps], [probes],
                 [probe_args], [build], [check],
                 [classify], [[permissions]], [package], [env]  -- stable
```

The order is not cosmetic; four rules make it load-bearing:

- **R1 -- Fixed order, every writer.** Both the `pkg-cli` generator
  and the `upstream-watcher` bot emit sections in this order. A
  version bump then produces a small contiguous diff at the top of
  the file instead of a reshuffle, and the reproducibility gate has
  a single canonical serialization to check against.
- **R2 -- No top-level bare keys.** Every field sits under a table
  header (`[recipe]`, `[build_deps]`, ...). This is what makes R1
  safe: `[[source]]` and `[[patch]]` are arrays-of-tables sitting in
  the *middle* of the file, and in TOML a bare key written after an
  array-of-tables silently attaches to the last array element rather
  than to where the author meant it. With no top-level bare keys
  anywhere, a following `[table]` header always starts a fresh table
  and nothing can be captured. The loader rejects a top-level bare
  key outright.
- **R3 -- Each array-of-tables is one contiguous run.** All
  `[[source]]` blocks together, then all `[[patch]]` blocks together.
  TOML appends every `[[source]]` it sees to the same array
  regardless of distance, so interleaving them with other sections is
  legal but corrupts intent; the format forbids it.
- **R4 -- `[[patch]]` array index is apply order.** Position is
  semantically real here (it is the only place in the file where it
  is). Writers append; they never reorder. Stage is a *filter* over
  this ordering, not a sort key.

Churn lives in sections 1-3: `version`/`release` in `[recipe]`, the
source `url`/`sha256` in `[[source]]`, and the occasional patch
rebase in `[[patch]]`. Section 4 is what a human authored once and
rarely revisits.

### Canonical formatting

R1-R4 fix the *order of sections*. A second, purely lexical layer
fixes how each section is *written*, so every writer (the generator,
the `upstream-watcher` bot, the designer's promote step) emits
byte-identical TOML and the reproducibility gate has one
serialization to check against. `designer fmt <recipe-dir>` rewrites
a recipe into this form; `designer fmt --check` (alias `designer
lint`) reports deviations and exits non-zero without writing.

- **F1 -- Key order within a section.** Three sections pin a key
  prefix; any remaining keys keep their existing relative order
  after it:
  - `[recipe]`: `name`, `version`, `release`, `description`,
    `homepage`, `license_hint`, `summary`, then the rest (e.g.
    `arch`). `summary` pins last in the prefix: it is the only
    multi-line value, so everything single-line reads first.
  - `[[source]]`: `name`, `url`, `sha256`, then the rest
    (`unpack_to`, or `path` for an in-tree source).
  - `[[patch]]`: `file`, `strip`, `stage`, then the rest.

  Every other table keeps its authored key order. This pins identity
  and the churn-heavy source/patch keys to a fixed shape while
  leaving the stable tables (whose keys a human authored once) alone.
- **F2 -- One space around `=`.** No alignment padding, ever. A key
  rename never reflows the keys around it. `name = "m4"`, never
  `name      = "m4"`.
- **F3 -- Flush keys, indented nesting.** Keys sit flush-left under
  their `[header]`. Only the *elements* of a multiline value are
  indented -- 4 spaces per level.
- **F4 -- String arrays are one-per-line.** Every string-array value,
  in any table, renders one entry per line, 4-space indented, each with
  a trailing comma. This covers the dependency arrays in `[build_deps]`
  and any `[*_deps]` table (`needed`, `host_only`, `extra_requires`,
  `extra_conflicts`) as well as the longer argument lists elsewhere
  (e.g. `make`, `meson`, `autotools` in `[probe_args]`): no list ever
  collapses onto one comma-packed line. An empty array stays inline as
  `[]`. A one-line add/remove then produces a one-line diff.
  Non-string arrays (e.g. integer lists) are left inline.
- **F5 -- One blank line between sections.** Exactly one, never two;
  none between keys within a section (a comment line is not a blank
  line).
- **F6 -- Comments are preserved.** Formatting reorders and
  respaces; it never drops a comment. A comment travels with the
  section or key it immediately precedes.
- **F7 -- Defaults are not spelled out.** A key whose value is the
  loader's default says nothing, so the formatter drops it:
  - `[[source]]`: `unpack_to = "."`.
  - `[[patch]]`: `strip = 1`, `stage = "build"`.
  - `[build_deps]`: an empty `needed` or `host_only`.
  - `[rust]`: an empty `features`.
  - `[deps]`: an empty `extra_requires` or `extra_conflicts`.
  - `[check]`: `enabled = true`.

  Any of those tables left with no keys goes too.

  A comment on the key, or on a table being dropped, keeps it (F6).

```toml
[recipe]
name = "hello"
version = "2.12.3"
release = 1
description = "GNU hello, the world's most overengineered greeter"
license_hint = "GPL-3.0-or-later"

[[patch]]
file = "0001-fix.patch"

[build_deps]
needed = [
    "filesystem",
    "gcc",
]
```

### Lint checks

F1-F7 fix how a recipe is *written*; a recipe can be byte-canonical
and still be *wrong* -- name a patch file that isn't there, bump the
version but not the url, carry a `TODO` the generator left behind. The lint
layer catches those. It is a separate pass from the formatter: its
findings are diagnostics, not rewrites (nothing here is auto-fixable),
and several checks read the recipe *directory* (the `patches/` blobs,
`upstream-key.asc`), not just `recipe.toml`. `designer fmt` and
`designer lint` run it alongside the format pass; `designer-mcp`'s
`recipe_lint` tool surfaces it for a `path` argument.

Three severities, and the rule is **errors gate, warnings advise,
infos note**:

- an **error** fails `designer lint` (exit non-zero) in either mode,
  and the promote step refuses a candidate that trips one -- a recipe
  with a lint error never lands in the canonical tree;
- a **warning** prints but does not gate. It flags a likely mistake
  that is occasionally intentional.
- an **info** prints but does not gate and does not imply a mistake.
  It surfaces an improvable gap (missing optional metadata). Info is
  also the parking severity for a check during a transition: a check
  can be born info while the tree catches up, then graduate to
  warning once the gap is closed.

The checks scope deliberately to what the loader does *not* already
reject. The `autobuilder-core` loader hard-rejects an empty `name`, a
mis-shaped `sha256`, a source carrying both `url` and `path`, a
reserved `[env]` key, and the rest of the schema's invariants; those
fail the build outright, so the lint layer does not re-check them. It
covers the gaps -- cross-file consistency the loader can't see (it
only ever reads `recipe.toml`), and fields the loader accepts as
free-form. L16 is the one deliberate repeat.

- **L1 -- patch-missing (error).** Every `[[patch]].file` must resolve
  to a blob under `patches/`. A typo'd filename otherwise fails only
  deep in a sandbox build.
- **L2 -- patch-orphan (warning).** A `patches/*.patch` blob that no
  `[[patch]]` references -- a patch removed from the series but left
  on disk, or one added but never wired in.
- **L3, L4** -- retired with the per-recipe `[stage]` table. The
  bootstrap is ordered by distro rounds
  ([`bootstrap-rebuild.md`](bootstrap-rebuild.md)), and a recipe that
  still carries `[stage]` fails the parse as an unknown field. The
  numbers are not reused.
- **L5 -- version-drift (warning).** `[recipe].version` should appear
  in at least one remote source `url`. The classic half-done bump:
  the version field changed, the tarball url did not (or vice versa).
  Silent when every source is in-tree.
- **L6 -- placeholder (warning).** A source still carrying a `TODO`
  `url` or `sha256` -- the skeleton's placeholders, committed by
  accident.
- **L7 -- key-armor (warning).** A present `upstream-key.asc` must be
  an armored PGP public-key block.
- **L8 -- key-orphan (warning).** An `upstream-key.asc` alongside a
  recipe whose every source is in-tree: nothing is fetched, so the key
  verifies nothing.
- **L9 -- homepage-missing (warning).** `[recipe].homepage` absent or
  empty. Silent when every source is in-tree: an Ur Project-own packaging
  construct (`filesystem`, `os-release`, `sysusers`) has no upstream
  project to point at. Missing `summary` is deliberately not linted --
  it is genuinely optional. (Born at info severity during the
  2026-06 metadata seeding transition; graduated to warning once the
  wave landed.)
- **L10 -- description-missing (warning).** `[recipe].description`
  absent or empty. Unlike `homepage`, every scaffold has written the
  field since day one, so this warns immediately -- no transition
  parking.
- **L11 -- description-provenance (warning).** The description reads
  like provenance or build notes instead of end-user text: a
  signature-verification note ("GPG-verified", "GOODSIG"), a checksum
  mention (`sha256`/`sha512`), "TOFU", a key fingerprint, a wave
  label ("Wave E"), dependency rationale ("cmake dep"), or the
  "canonical X release of Y" tautology. Heuristic, hence a warning,
  but every match in the 2026-06 tree audit was a real misfile. The
  content contract lives under `[recipe]` below.
- **L12 -- license-invalid-spdx (warning).** `[recipe].license_hint`
  is present but does not parse as a valid SPDX expression (validated
  with the `spdx` crate, the canonical validator). Only fires on a
  non-empty value -- the loader already hard-rejects a missing or
  empty hint -- so the trigger is a typo (`mit`), a deprecated id
  (`GPL-3.0`, `LGPL-2.1+`), or a free-string. The SPDX
  `LicenseRef-<id>` escape hatch (and the cross-document
  `DocumentRef-<id>:LicenseRef-<id>` form) parses cleanly and is the
  right way to name a license the SPDX list cannot. A warning, not an
  error: the manifest carries the author's hint verbatim regardless,
  and the back-catalogue cannot re-declare overnight -- this is the
  authoring-time half of the "validate in publisher tooling, check at
  consumer" split (autobuilder-core cross-checks the same field at
  build time; the pkg-format manifest parser is the lenient consumer).
- **L15 -- deps-restates-floor (warning).** A `[build_deps]` `needed`
  or `host_only` entry that stages nothing the build floor does not
  already stage: a floor tool the build only runs, or a floor package
  whose every build-relevant subpackage the floor already carries. A
  floor library named for its `dev` or `staticdev` (headers, `pkg.m4`,
  `liby.a`) is not flagged -- a bare floor entry stages only
  bin/data/lib. The only check that reads live state: it asks the
  dispatcher's `GET /api/v1/buildroot/floor`, so it runs from
  designer-api (`recipe_lint`) and `designer lint`, not from the
  promote gate, and is skipped with an info `floor-unavailable` (a
  stderr line from the CLI) when the floor cannot be read. Exempt: the
  recipe's own name (a bootstrap self-pin) and a wholesale floor.
- **L16 -- source-name-duplicate (error).** Two `[[source]]` blocks
  share a `name`; an unnamed source counts as `main`. The loader
  rejects this too, but it only runs inside a build, so without the
  lint the mistake costs a failed attempt instead of failing lint and
  promote.

### `[recipe]` -- identity

```toml
[recipe]
name = "hello"
version = "2.12.3"
release = 1
description = "GNU hello, the world's most overengineered greeter"
homepage = "https://www.gnu.org/software/hello/"
license_hint = "GPL-3.0-or-later"
summary = """
The GNU Hello program produces a familiar, friendly greeting. It
allows non-programmers to use a classic computer science tool which
would otherwise be unavailable to them.
"""
```

- `name`, `version`, `release` are the recipe's identity. They appear
  verbatim on the produced pkg-meta manifests' `[package]` block.
- `name` is `[A-Za-z0-9_+-]`: no `.`, which would split it as a bare
  TOML key. A name that carries a version spells it with a dash
  (`pkg-repo-buildroot-6-4`, not `pkg-repo-buildroot-6.4`).
- `release` is an integer that increments when the recipe changes
  without an upstream version bump (same convention as RPM's Release).
- `description` is one line of **end-user text**. It answers "what
  does this package do for me" for someone reading `pkg info` or
  `pkg search` output -- pkg-cli renders `[meta]` verbatim (see
  [`../components/pkg-cli.md`](../components/pkg-cli.md)).
  Functionality is the content: say what the thing does, plainly.
  Good: `"GNU Compiler Collection"`, `"Linux kernel module loading
  utilities (modprobe, insmod, rmmod, depmod, lsmod)"`. Not
  descriptions: provenance ("canonical GNU release of foo"), the
  verification trail ("GPG-verified <fingerprint>", "sha256 TOFU
  2026-06-05"), dependency rationale ("cmake dep", "Wave E"), or
  release-bump history ("r2: + gmp build dep"). The verification
  trail belongs in a TOML comment next to the `[[source]]` it
  verifies; the rest belongs in the proposal note or commit message.
  L10/L11 above lint the field. `description` propagates verbatim
  into the `[meta]` table of every pkg-meta manifest the build emits
  (see [`format.md`](format.md)). `license_hint` is required (a SPDX
  expression; the loader rejects a recipe with the field missing or
  empty, and L12 above warns when a present value is not valid SPDX).
  A custom license the SPDX list cannot name uses the standard
  `LicenseRef-<id>` escape hatch -- this is part of SPDX, not a
  workaround. autobuilder-license still scans the source tree on every
  build and may emit a refinement proposal; the hint is the
  operator-authoritative starting point.
- `homepage` is optional: the project's landing page as an absolute
  `http(s)` URL -- distinct from any tarball `url` in `[[source]]`.
  Propagates to `[meta]` like `description`.
- `summary` is optional: longer multi-line prose (a TOML multi-line
  string), the package's "extended description". Same audience and
  content contract as `description` -- end-user functionality, never
  provenance or build notes. Propagates to `[meta]` like
  `description`. ASCII only, as everywhere.
- `arch` is an optional override (string). Omit it -- the pipeline
  resolves architecture from the build target. Set it only for a
  recipe that is genuinely arch-locked.

### `[[source]]` -- where the bytes come from

An array-of-tables; order is the fetch + unpack order. Multi-source
is first-class -- no "primary + extras" asymmetry. Each source is
either **remote** (fetched + hash-verified) or **in-tree** (copied
out of the recipe directory, no network).

```toml
# Remote source: fetched, verified against sha256, unpacked.
[[source]]
name = "main"
url = "https://ftp.gnu.org/gnu/hello/hello-2.12.3.tar.gz"
sha256 = "0d5f60154382fee10b114a1c34e785d8b1f492073ae2d3a6f7b147687b366aa0"

# A second remote source unpacked into a subdirectory.
[[source]]
name = "gmp"
url = "https://gmplib.org/download/gmp/gmp-6.3.0.tar.xz"
sha256 = "a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898"
unpack_to = "gmp"
```

```toml
# In-tree source: copied from a recipe-relative directory. No fetch,
# no fake URL, no primed cache. The path every "virtual" package
# (filesystem, os-release, sysusers, ...) takes.
[[source]]
name = "main"
path = "source"
```

- `name` (optional, default `"main"`) -- a dedup/diagnostic label.
- `unpack_to` (optional, default `"."`) -- relative path inside the
  source root the bytes land at.
- A remote source carries `url` + `sha256`; an in-tree source carries
  `path` (relative to the recipe root). A source declares one shape
  or the other, never both.

### `[[patch]]` -- patch series

An array-of-tables, one block per patch, in apply order (R4). Omit
the section entirely for a recipe that ships no patches.

```toml
[[patch]]
file = "0001-add-bootstrap-makefile.patch"
stage = "pre-probe"

[[patch]]
file = "0002-portability.patch"
```

- `file` -- the patch filename, resolved relative to the recipe's
  `patches/` directory. (`file = "0001-x.patch"` is
  `<recipe>/patches/0001-x.patch`.) Blobs stay cornered under
  `patches/`; the recipe document references them by name.
- `strip` (default `1`) -- the `patch -p<N>` strip count.
- `stage` (default `"build"`) -- one of `pre-probe` (before
  build-system autodetect), `build` (between probe and build phase),
  `post-build` (after build). Within a stage, patches apply in array
  order.

A single patch failure is a hard error: any patches already applied
in that stage are reverse-applied so the source tree is left in its
pre-call state. Patch authoring conventions are owned by
[`autobuilder-patch`](../components/autobuilder-patch.md); this doc
owns only the declaration shape.

### The stable tables

Everything below is section 4 -- authored once, rarely touched on a
version bump. All tables are optional; order among them is fixed per
R1 as listed here.

For the full model of how `needed` vs `host_only` differ (DAG edges,
Requires emission, and the counter-intuitive sysroot rule that
host_only *does* pull `dev`), how they relate to the buildroot floor
and probe tools, and the closure pin overlay that picks versions, see
[`dependency-kinds.md`](dependency-kinds.md).

```toml
[build_deps]
# Ur Project package names installed in the sandbox rootfs before probes
# run. `needed` also surfaces as Requires on the produced manifests;
# `host_only` does not (build-time tools that must not propagate --
# e.g. autoreconf-generation tools). DAG edges are drawn from both.
needed = [
    "filesystem",
    "gcc",
    "binutils",
    "make",
]
host_only = [
    "autoconf",
    "automake",
    "libtool",
]

[rust]
# Rust crate build controls (see rust-packaging.md). Only Rust recipes
# (crate packages and Rust tools) set this. `crate_overrides` pins or
# excludes a specific crate version away from what the resolved Cargo.lock
# would otherwise pick -- the escape hatch when newest-compatible is wrong
# (a yanked crate, a CVE fix ahead of the lock, an incompatible bump). The
# engine applies each override at lock-resolution time; `reason` is retained
# for audit. The recipe linter checks each override names a real dependency.
crate_overrides = [
    { name = "openssl", version = "0.10.66", reason = "RUSTSEC-2026-xxxx" },
]

[deps]
# Extra runtime relationships the autodep pass cannot infer.
# Use sparingly -- prefer letting ELF-NEEDED autodep do the work.
# `extra_conflicts` applies to every subpackage. `extra_requires` applies
# to every runtime subpackage: it is skipped on `lang/*`, `doc`, `man`,
# `info`, `license`, `source`, `debug`, `debugsrc`, `dev` and
# `staticdev`, so a translation or header package installed alone does
# not drag the daemons the program talks to. Recipe-defined buckets
# inherit it. Reach an excluded bucket through
# `[deps.subpackage_requires]`. Each
# token is a `package` capability and MUST be a `name/subpkg` coordinate
# (format.md): `"expect/bin"`, not a bare `"expect"`. A bare name emits
# `package:expect`, which nothing provides -- the edge is silently
# unsatisfiable in both the build-dep closure and at install. The
# recipe linter (deps-bare-package) rejects bare tokens; the primary
# runnable of a package is conventionally its `bin` subpkg.
extra_requires = []
extra_conflicts = []

# Per-subpackage runtime requires, keyed by subpackage name. Unlike
# `extra_requires` (which seeds every runtime subpackage identically), an entry
# here lands only on the named subpackage -- the way to express an edge
# like "-source Requires -dev" (a module-build-subset overlay) without
# pinning it onto unrelated subpackages. A bare token targets a sibling
# subpackage of this recipe, expanding to `<name>/<token>` pinned
# `={version}` (like the implicit bin -> data edge); a token containing
# `/` is a literal external package capability, unpinned.
[deps.subpackage_requires]
source = ["dev"]
bin = ["data", "other-pkg/lib"]

[probes]
# preferred: force this probe to win even when a higher-precedence one
#   also applies. It must still apply: if it does not, or it is listed
#   in `disabled` below, the build is a hard error rather than a
#   fallback to precedence -- a silent fallback would defeat the point,
#   which is usually to dodge a green-but-wrong default. An empty
#   string is rejected at parse time.
# disabled: probe names to skip even when their applies() predicate is
#   true on this tree; the next-highest applying probe wins. Names
#   matching no applying probe are silently ignored.
preferred = "make"
disabled = ["autotools"]

[probe_args]
# Per-probe extra arguments, appended verbatim to that probe's
# Configure-phase command. Keyed by probe name.
autotools = ["--disable-multilib", "--enable-languages=c,c++"]

[build]
# serial (default false): omit -jN, build sequentially. The designer
#   flips this on a FailRepro verdict to test whether parallel make
#   caused the non-determinism.
# timeout_secs: raise pkg-build's per-phase wall-clock cap (2h
#   default). Applies to every phase. Zero is rejected at parse time.
# hardening (default true): apply the toolchain-flags.md SECURITY floor
#   (FORTIFY, stack/clash protection, relro/now) for the C/C++ probes.
#   Set false ONLY for the bootstrap toolchain core (glibc cannot
#   FORTIFY itself); the explicit, reviewed exception
#   toolchain-flags.md anticipates, not a per-package convenience. Two
#   things are NOT affected: the ISA/opt baseline (-march=x86-64-v2
#   etc.) and the link contract (-fcf-protection=full), whose ELF
#   property AND-merges across the link and so is never package-scoped.
# lto (default false): append the probes.toml [env.lto] tier
#   (-flto=auto -ffat-lto-objects) for the C/C++ probes. Independent of
#   hardening. See toolchain-flags.md.
# subdir: build a subdirectory of the unpacked source instead of its
#   root (e.g. `subdir = "pkg-cli"`). Probe selection, the crate/build
#   root, and license discovery all target `<source>/<subdir>`; the
#   sandbox mount, staging, and DESTDIR stay anchored at the source root.
#   Must be a relative path with no `..` components. The escape hatch for
#   a workspace/monorepo tarball whose root is a virtual manifest: one
#   shared source archive, one member crate per recipe (Model R packages
#   every internal Ur Project crate from the single ur-<ver>.tar.gz).
# seccomp ("fatal" | "softgap" | "errno"): per-recipe override of what a
#   sandbox-blocked syscall does. Omitted defers to the dispatch.toml
#   fleet default (seccomp_deny_action). "fatal" kills the child with
#   SIGSYS (a coredump); "softgap" keeps that for the dangerous deny set
#   but returns ENOSYS for the unclassified gap tail (no coredump);
#   "errno" returns ENOSYS for everything blocked. Pin "fatal" on a
#   recipe whose configure probes must fail loudly (a silent ENOSYS would
#   misdetect a feature -- the libgcrypt-without-mlock class); pin
#   "softgap"/"errno" on a noisy test suite that would otherwise flood the
#   host with coredumps. See pkg-sandbox's SeccompDenyAction.
# post_install (array of shell snippets, default empty): extra install
#   phases appended AFTER the winning probe's own build+install. Each
#   entry runs `sh -c <snippet>` in the sandbox at the source root
#   (`/build`), with the network off and `DESTDIR` set to the staging
#   tree -- so a snippet can drop files into the package that the probe
#   does not itself produce. The orchestrator runs the strings verbatim
#   and learns nothing about their content: the escape hatch for
#   orchestrating a SECOND tool alongside the probe without teaching a
#   probe about it. Canonical use: run `meson setup` config-only to emit
#   C headers and a pkg-config `.pc` next to a rustcrate-built cdylib,
#   e.g. `install -Dm644 _b/.../foo.pc "$DESTDIR/usr/lib/pkgconfig/foo.pc"`.
#   Reproducibility still applies -- a snippet that bakes host paths or
#   timestamps into delivered files fails the repro gate like any other
#   build step. Blank entries are rejected at parse time.
# strip_exclude (array of globs over install paths, default empty): ELF
#   files the strip pass leaves byte-for-byte as installed -- no debugedit
#   comp-dir rewrite, no debug split, no `.gnu_debuglink`, no `.debug` in
#   the `debug` subpackage, no recorded build-id (the same treatment as the
#   built-in rustlib/firmware exemptions, see debuginfo.md). For an object
#   that a rewrite breaks: rr's librrpage.so has its section header table
#   placed at a fixed offset after link, which eu-strip undoes. Same glob
#   alphabet as `[package] exclude` (`*` within a segment, `**` across
#   segments). A pattern that matches no ELF file fails the build, so a
#   typo or an upstream rename cannot silently strip the file again.
#   Blank entries are rejected at parse time.
serial = true
timeout_secs = 172800
hardening = false
seccomp = "softgap"
strip_exclude = ["/usr/lib/rr/librrpage.so"]

[check]
# Per-package control of the post-gate test suite (`make check` and the
# per-probe equivalents). The check pass runs ONCE after the
# reproducibility gate, against the built tree, and is non-fatal: its
# pass/fail/skip result is recorded locally but never blocks the build.
# See package-testing.md. Most recipes omit this table entirely.
#
# enabled (default true): false skips the check pass for a suite that is
#   hopelessly flaky, hangs, or is wrong to run in a hermetic sandbox.
# required (default false): RESERVED. A future opt-in where a specific
#   package's suite gates promotion. Off by default and during bring-up.
# command / args: override the probe's default check command.
# cwd: working directory for an override command. Omit to inherit the
#   probe's own check cwd (typically `$build_dir`), so the override runs
#   where the default check would; `$build_dir`/`$src` resolve as in a
#   phase. No effect without command.
# runner: force-pick the test runner instead of auto-detecting it from the
#   built tree. One of make/autotools/cmake/ctest/meson/cargo/autotest/
#   dejagnu/gtest/prove/tap. Names the result parser; `gtest` also runs the
#   detected GoogleTest binaries instead of the build system's check. Omit
#   to auto-detect (gtest binaries -> gtest, else the build probe default).
enabled = true
required = false
command = "make"
args = ["check"]
cwd = "$build_dir"
runner = "gtest"

[classify]
# Prepend classify rules ahead of the defaults. Each rule routes a
# path pattern to a subpackage target. Rarely needed.
prepend = [
    { pattern = "usr/lib/foo/plugins/*.so", target = "plugins" },
]
# Globs whose files carry an architecture object's magic bytes but are
# payload this host never executes: a device firmware image, a prebuilt
# sample or test binary the tarball ships verbatim. Matching files stop
# counting toward the `[elf]` routing rules and toward per-subpackage
# arch detection, so one stray blob cannot stamp a noarch tree with the
# build target. `/usr/lib/firmware/**` is already a default. A pattern
# that matches no staged regular file is a hard build error, never a
# silent no-op. See docs/design/arch.md.
arch_neutral = [
    "/usr/share/doc/foo/examples/prebuilt-probe.exe",
]
# The converse: globs whose files carry none of the magic detection
# keys on, but are built for one machine and nothing else -- a kernel
# packed inside an erofs/squashfs/cpio image, a bare bzImage. Matching
# files count toward per-subpackage arch detection, so the subpackage
# takes the target arch instead of being stamped noarch. NOT a mirror
# of arch_neutral: this touches arch detection only and never the
# `[elf]` routing rules, because a file with no arch magic was never in
# the arch-object set to begin with. Route it with `prepend`. Empty by
# default. A pattern that matches no staged regular file is a hard
# build error. See docs/design/arch.md.
arch_specific = [
    "/usr/lib/kernels/*.erofs",
]

# [[permissions]] -- force the mode of a staged file at manifest emit,
# independent of what `make install` produced. This is the setuid/setgid
# `%attr` analogue: every reference distro declares privileged bits in
# packaging rather than trusting the install step, because an upstream's
# setuid install often couples the bit with a `chown root` and silently
# yields a plain 0755 in a hermetic/DESTDIR build. Declare the intended
# mode here and it wins.
#
# path: absolute staged path (exact match, after [package].exclude).
# mode: octal string in 0..=7777; an optional `0o` prefix is accepted, so
#   setuid/setgid/sticky are expressible ("4111", "4755", "2755", "1777").
# A path that matches no staged regular file is a hard build error (a
# typo or an uninstalled/excluded file), never a silent no-op.
[[permissions]]
path = "/usr/bin/sudo"
mode = "4111"

[[permissions]]
path = "/usr/bin/mount"
mode = "4755"

[env]
# Build environment overrides. Each entry is EITHER a scalar (replace)
# or an ops table (edit). Reproducibility-reserved keys (LANG, TZ, PATH,
# HOME, PWD, DESTDIR, RANLIB, SOURCE_DATE_EPOCH) are rejected at parse
# time in both forms.
#
# Scalar form -- REPLACES (does not append to) the value the probe would
# otherwise set, so re-state the probe's defaults you want to keep. An
# empty string clears the recipe/probe contribution (but not the floors;
# see below).
CFLAGS = "-ffile-prefix-map=/build=. -g -O2 -Wno-error=incompatible-pointer-types"

# Ops-table form -- EDITS the inherited value instead of replacing it.
# Three operations, applied in a FIXED order regardless of how they are
# written: `erase` (drop matching whole, space-separated tokens), then
# `prepend`, then `append`. Values are verbatim -- no `$var` expansion.
# Token matching for `erase` is exact: `erase = "-g"` drops `-g` and
# leaves `-g3`/`-ggdb` untouched. Use the dotted or inline-table form.
CXXFLAGS = { erase = "-g", append = "-gg" }
LDFLAGS.append = "-Wl,--as-needed"
```

A key uses one form or the other -- TOML cannot express both a scalar
and an ops sub-table for the same key at once.

The "inherited value" an ops table edits is the probe's default
contribution for that key. For the compiler-flag triple
(`CFLAGS`/`CXXFLAGS`/`LDFLAGS`) that is the repro default tail; for any
other key it is whatever the probe set (empty if the probe sets
nothing, so `append` then behaves as a plain set and `erase` as a
no-op).

Ops cannot touch the floors. The ISA `baseline`, the `contract` link
set and the `hardening` security set are appended AFTER both the scalar
and the ops form and always win -- an `erase` aimed at a floor token
(e.g. `-march=...`, `-D_FORTIFY_SOURCE=3`) is a no-op. Relaxing the
hardening floor stays `[build] hardening = false`; the baseline and the
contract are non-negotiable.
Consequently `CFLAGS = ""` empties only the recipe/probe contribution,
not the floors that ride after it.

`[env]` is a plain table (keyed `KEY = ...` pairs), not an
array-of-tables: env vars are keyed and order-independent, so keeping
it a table leaves `[[patch]]` as the only array-of-tables whose
ordering carries meaning.

### A complete complex recipe

```toml
[recipe]
name = "gcc"
version = "14.2.0"
release = 2
description = "GNU Compiler Collection"
homepage = "https://gcc.gnu.org/"
license_hint = "GPL-3.0-or-later WITH GCC-exception-3.1"
summary = """
The GNU Compiler Collection includes front ends for C, C++, Fortran,
Ada, Go, and D, as well as libraries for these languages.
"""

[[source]]
name = "gcc"
url = "https://ftp.gnu.org/gnu/gcc/gcc-14.2.0/gcc-14.2.0.tar.xz"
sha256 = "a7b3c1f2e0c1bf3b1cd619d9c8b1a8a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4"

[[patch]]
file = "0001-usr-native-dynamic-linker.patch"
stage = "pre-probe"

[[patch]]
file = "0002-deterministic-ar.patch"

[build_deps]
needed = [
    "filesystem",
    "binutils",
    "gmp",
    "mpfr",
    "mpc",
    "isl",
]
host_only = [
    "autoconf",
    "automake",
    "libtool",
]

[probe_args]
autotools = ["--disable-multilib", "--enable-languages=c,c++"]

[build]
serial = true
timeout_secs = 172800

[env]
CFLAGS = "-ffile-prefix-map=/build=. -g -O2"
```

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
|   |   +-- patches/
|   +-- make/
|   +-- ...
```

`registry.toml`:

```toml
[registry]
name        = "base"
description = "Recipes for the buildroot and adjacent functionality"

# Whether [[recipe]] entries must carry version + sha256 pins.
# Signed registries require it; dev/scratch registries don't.
require_pins = true

[[recipe]]
path    = "recipes/m4"
# Required when require_pins = true; optional otherwise. When present,
# the runner cross-checks against the recipe's recipe.toml: `version`
# against [recipe].version, `sha256` against the recipe's primary
# source (the [[source]] named "main", or the sole source).
# Mismatch is a hard error.
version = "1.4.21"
sha256  = "..."

[[recipe]]
path    = "recipes/make"
version = "4.4.1"
sha256  = "..."
```

The `[[recipe]]` entries name only `path` (the location of the recipe
within or referenced by this registry). All identity fields come from
the recipe's own `recipe.toml`. The optional `version` / `sha256`
fields are **pins**: the registry attests "I expect this recipe at
exactly this version and these source bytes." If `require_pins = true`,
the registry refuses to validate without them.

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

A registry does not name its build floor. The floor comes from the
stage repo the registry publishes into and that repo's `kind` (see
[`bootstrap-rebuild.md`](bootstrap-rebuild.md)); the retired
`[registry].seed` and `[registry].stage_max` keys are ignored if
present.

Two registry shapes:

| Shape | Layout | Use |
|---|---|---|
| **Local** | One git repo containing both `registry.toml` and `recipes/` | Bootstrap work; small curated sets; this is what the Ur Project bootstrap uses. |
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
dispatch-cli submit --recipe-path /var/lib/dispatcher/recipes/scratch/my-recipe --stage-repo Dev
```

The daemon, running as `dispatch`, reads `recipe.toml` in that
directory, so it must be somewhere that account can read -- not a home
directory. It resolves `[build_deps]` against the floor of the named
stage repo and dispatches a single-recipe build. Outputs are published
to a per-job scratch repo,
`/var/cache/dispatcher/scratch-repos/<job-id>/`, never to the named
stage repo, so they cannot be promoted into a release stream by
accident. `dispatch-cli job <job-id>` lists them.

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

1. **Parse** every recipe's `recipe.toml`. When `require_pins = true`,
   cross-check the pinned `version` / `sha256` in each registry
   `[[recipe]]` entry against the recipe's own `[recipe]` and primary
   `[[source]]`. Mismatch is a hard error.
2. **Build the DAG.** Edges come from `[build_deps]` (both `needed`
   and `host_only`). Cycles are an error.
3. **Dispatch** each recipe whose build-deps are all built as its own
   one-job run (convergence; see [`rebuilds.md`](rebuilds.md)). There
   is no precomputed build order.
4. **Per recipe:** invoke `autobuilder-core`. Inputs: the recipe tree,
   the seed sysroot (for stage0) or the published manifests + payloads
   of its deps. Output: signed `.pkg-meta` + `.pkg-data`.
5. **Publish** the outputs to the stage repo; the next convergence pass
   picks up the consumers this made buildable.

For a scratch build, steps 2-3 collapse: the build set is one recipe.
Step 1's pin cross-check is skipped (no registry). Step 4 resolves
`[build_deps]` against the scratch stage repo's existing contents;
missing deps fail fast.

Step 2-3 is the responsibility of [`autobuilder-deps`](../components/autobuilder-deps.md).
Step 4-5 is the responsibility of the runner (the existing
`dispatcher` crate).

## Skeleton recipe

A generator (out of scope here; fits `pkg-cli`) populates this from an
upstream URL + sha256, optionally seeded from an existing fc43 `.spec`
file's `BuildRequires:` lines.

```toml
[recipe]
name = "<name>"
version = "<upstream-version>"
release = 1
license_hint = "<SPDX-expression>"

[[source]]
name = "main"
url = "TODO"
sha256 = "TODO"
```

A leaf recipe satisfied entirely by the seed sysroot can stop there:
no `[[patch]]`, no overrides, an empty or near-empty `[build_deps]`.

## Anti-patterns

- **Putting `name` / `version` / `release` in the registry manifest
  instead of `recipe.toml`.** The recipe owns its identity. The
  registry only references and (optionally) pins.
- **A second identity table.** There is exactly one identity block,
  `[recipe]`. Do not reintroduce a `[package]` table -- that
  duplication is the leak the single-file consolidation removed.
- **Versions in `[build_deps]`.** Resolution against the registry's
  pin set is the answer. Pinning at the recipe level fragments the
  build graph and prevents coherent rebuilds.
- **Top-level bare keys.** Every field under a header (R2). A bare
  key is a parse-time rejection; left unchecked it would silently
  attach to the preceding `[[source]]` or `[[patch]]`.
- **Reordering `[[patch]]` to "tidy" a diff.** Array order is apply
  order (R4). Reordering changes build behaviour.
- **Sections out of the canonical order (R1).** Even though TOML
  tolerates it, the generator and bot emit one order; an
  out-of-order file produces noisy diffs and trips the repro gate's
  serialization check.
- **Hand-formatting against the canonical layer (F1-F7).** Aligning
  `=` into columns, reordering `[recipe]` to alphabetical, collapsing
  `[build_deps]` onto one line -- all of it gets reverted by
  `designer fmt`. Run the formatter instead of fighting it; `designer
  lint` is the gate that catches a drifted recipe.
- **Recipes referencing other recipes by path.** Recipes name Ur Project
  package names; the runner translates names -> manifests -> sandbox
  rootfs. A recipe must not need to know where another recipe's tree
  lives on disk.
- **A registry that lists recipes by glob.** Explicit `[[recipe]]`
  entries keep inclusion explicit and surface half-finished recipes
  at registry-validation time.
- **Promoting scratch outputs into a production stage repo.** Scratch
  builds are local-trust artefacts; their signing key (if any) is not
  on the production trust root.
- **Mixing local and federated entries in one registry.** Each
  `[[recipe]]` must be one shape; mixing breaks the runner's shape
  detection.

## Relationship to bootstrap-assets

`bootstrap-assets` produces the `Seed` stage repo from fc43 RPMs.
`Seed` is used only to forge the first native base; every build after
that floors on a native `Buildroot-N.R`, so the fc43-derived seed is
only needed to bisect old failures or re-prove the bootstrap from
scratch.

## What's deliberately not here

- **Inter-stage caching.** Stage1 builds against the seed; stage2
  rebuilds from stage1 outputs; stage3 from stage2. Bytes-vs-bytes
  comparison stage2 == stage3 is the fixed-point proof. Mechanism
  belongs in the runner doc, not here.
- **Patch authoring conventions.** `autobuilder-patch` owns patch
  series apply semantics; this doc owns only the `[[patch]]`
  declaration shape.
- **The Lua escape hatch.** `overrides.lua` stays a sidecar script
  file; its Rust->Lua surface and size budget are owned by
  [`autobuilder.md`](autobuilder.md).
- **License-data registries.** `autobuilder-license` owns aggregation.
  A `[license]` table for per-source SPDX hints is reserved for a
  later iteration and is not part of the live schema yet.
</content>
