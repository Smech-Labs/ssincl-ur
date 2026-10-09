# Rust crate packaging (compiled `.rlib` model)

How the Ur Project builds, packages, and reuses Rust library crates -- and how a
change to a crate propagates a rebuild to everything that links it.

This document supersedes `cargo-vendoring.md`. That earlier design pinned
each crate as a per-application source and recompiled the whole dependency
graph, from source, inside every consumer's build sandbox (transient
vendoring). That model shipped nothing reusable: the same `serde` was
fetched, verified, and recompiled once per Rust package in the distro, and
the packaging layer could not name, track, or rebuild a crate as a
first-class thing. This document replaces it with **compiled crate
packages**: a crate is built once to a `.rlib`/`.rmeta` artifact, packaged,
and *linked* by every downstream crate.

## Principle: a crate is a build-time library package

A crate package is the Rust analogue of a C `-devel` package's link
surface, except the linked artifact is a compiled Rust library
(`.rlib` + `.rmeta`), not a header + `.so` stub. It is:

- **Compiled once, reused everywhere.** `serde` is built to
  `libserde-<hash>.rlib` once; ca-trust, designer, and every other Rust
  tool link that same artifact rather than each recompiling serde from
  source.
- **Build-time only.** The `.rlib`/`.rmeta` are link inputs for *other*
  builds. A shipped Rust binary is statically linked and carries no crate
  at runtime, so crate packages never install on an end-user system. They
  live in a dedicated `rustlib` subpackage that the build sysroot pulls and
  runtime images drop (like `dev`/`staticdev`; see
  [`autobuilder-classify`](../components/autobuilder-classify.md)).
- **Content-addressed by an ABI hash.** rustc stamps every `.rlib`/`.rmeta`
  with a strict-version-hash over the exact rustc version, the crate
  source, the compile flags, and the *hashes of its own dependencies*. That
  hash is the crate's ABI identity (see [The metadata hash is the
  ABI](#the-metadata-hash-is-the-abi)).

This is the model Bazel `rules_rust`, Buck2, and Nix
`crate2nix`/`buildRustCrate` use: resolve the dependency graph from
`Cargo.lock`, then drive `rustc` directly per crate, **not** `cargo build`
per project. Cargo remains the resolver (it produces the lockfile and, in
v0, the feature resolution); it is not the build driver.

## Why compiled, not source

The rejected alternative (Fedora rust2rpm / Debian: ship crate *source*,
let every consumer's `cargo build` recompile it) is simpler but recompiles
the identical crate graph inside every Rust package's build -- N packages
times M crates of wasted, unshared compilation, and no first-class crate
artifact to track. Compiled packages amortize each crate to one build
action shared across the whole distro epoch. The cost -- a rustc bump
invalidates every crate at once -- is acceptable: the farm rebuilds
mechanically, and the invalidation is *detectable* rather than silent (see
[The rustc epoch](#the-rustc-epoch)).

The other rejected alternative (a farm-level compiler cache, sccache-style)
gets the reuse but produces opaque cache blobs, not packages, and cannot
answer "which packages link the vulnerable crate" at package granularity.

## The metadata hash is the ABI

Rust has no stable ABI. A `.rlib` is valid only against the exact rustc
that built it and the exact dependency artifacts it was compiled against.
rustc encodes this as the metadata hash -- the `8e10780bb61636e1` suffix on
`libserde-8e10780bb61636e1.rlib`. It is a hash over:

- the rustc version,
- the crate name + version + source,
- the enabled feature set and compile flags,
- the metadata hashes of every dependency (transitively).

This is exactly the shape of an ABI token, so it rides in the existing
`ProvideAttrs.abi` field that already carries libtool soname interface
tokens (see [`format.md`](format.md)). Two consequences fall out for free:

- **A leaf change ripples upward.** Bump a leaf crate and its hash changes;
  every crate that links it recompiles to a new hash; the ripple climbs the
  graph to the final binaries. The hash *is* the Merkle root of the
  subgraph beneath it.
- **Obsolete linkage is a graph fact.** A consumer records
  `requires rustlib:serde` at `abi=<hash>`. The instant no crate package
  provides that hash, the consumer's linkage is stale -- detectable by the
  same reverse-dependency drift scan that catches soname breaks. See
  [`rustlib-capability.md`](rustlib-capability.md) and
  [`abi-rebuild.md`](abi-rebuild.md).

## The build engine

A crate build engine (an Ur Project build-time tool) turns a `Cargo.lock` into
compiled crate artifacts:

1. **Resolve.** Parse `Cargo.lock` (and, in v0, `cargo metadata` for
   feature resolution). Registry (crates.io) sources only; a `git+` or
   `path` lock entry is a hard error naming the offending crate -- a
   deliberate later extension, not a silent gap. Topo-order the graph.
2. **Per crate, in order:**
   - Gather the resolved dependencies' `.rlib`/`.rmeta` from the build
     sysroot (staged from their `rustlib` packages via the build-dep
     closure).
   - Resolve the enabled feature set.
   - If the crate has a `build.rs`, compile it (with its build-deps) and
     run it in the hermetic sandbox (no network), capturing its `cargo::`
     directives into `--cfg` flags, env, and link args.
   - Compile proc-macro crates as host dynamic libraries, consumed by
     dependents via `--extern`.
   - Invoke `rustc --crate-type=lib|proc-macro -C metadata=<pin>
     --remap-path-prefix /build=. --extern <dep>=<path>.rlib
     -L dependency=<dir> --cfg ...` to emit `.rlib` + `.rmeta`.
3. **Emit capabilities.** `provides rustlib:<name>=<version>` with
   `abi=<metadata-hash>`; `requires rustlib:<dep>` with `abi=<dep-hash>`
   for each resolved dependency.
4. **Package.** Stage `.rlib`/`.rmeta` under
   `/usr/lib/rustlib/<target>/lib/` into the `rustlib` subpackage.

A crate package's `[build_deps]` are its dependency crates' packages plus
the rust toolchain -- nothing else; crates have no runtime deps of their
own.

### Determinism

The metadata hash must be byte-reproducible or both the reproducibility
gate and the ABI token break. The engine pins `-C metadata`, applies
`--remap-path-prefix` to erase build paths, honors `SOURCE_DATE_EPOCH`,
sorts inputs, and forbids the ambient path/host leakage that otherwise
makes a default rustc hash vary between builds. A crate built twice from
the same pinned inputs produces byte-identical `.rlib`/`.rmeta`.

### Feature sets

A crate's `.rlib` is specific to its enabled feature set: `serde` with
`derive` is a different artifact -- different hash -- from `serde` without.
The hash disambiguates them, so two consumers needing different feature
sets get two crate builds; consumers whose feature sets match share one.
Crate packages are therefore feature-set-qualified (the package identity
encodes the variant), the way `crate2nix`/`rules_rust` resolve features per
build target. The exact naming of the feature variant is settled in the
implementation.

## The rustc epoch

A rustc upgrade changes the rustc-version input to every metadata hash, so
every crate `.rlib` in the distro is invalidated at once -- a new "epoch."
The toolchain is not the only trigger: `autobuilder-crate`'s `TOKEN_FORMAT`
is the token's first input, so bumping it invalidates every `.rlib` just as
completely, and one wave can be both at once -- 1.98.1 -> 1.99.0 landed
together with format 2.

It is repaired by an epoch re-plan wave, not a consumer cascade: every Rust
root is re-planned through `rust_plan` against the new toolchain, and each
plan files its whole crate closure, ordered dependencies-first by the pinned
`Cargo.lock` graph (see [A plan is a diff you read](#a-plan-is-a-diff-you-read)).
The `rustlib:` drift scan reports every crate the epoch left stale -- the
signal that the wave is due -- but seeds nothing (see
[`abi-rebuild.md`, "Rust: detect, do not auto-seed"](abi-rebuild.md#rust-detect-do-not-auto-seed)).
There is no recipe-level force-rebuild knob on the `rust` recipe.

**`rebuild_all` does not close an epoch on its own.** It re-files every crate
in the lock it is planning, plus every registry package that links one of
those. A *leaf* crate that lives only in another root's lock, and whose own
dependencies are untouched, is reached by neither rule and keeps its stale
`.rlib`; its consumers then fail `E0514` against a provider nothing re-filed.
The complete set is "every registry package that provides a `rustlib`",
diffed against wave membership -- on the 1.99.0 wave that was 90 of 730.
File the remainder through `rust_plan` on the roots whose locks carry them,
not with `candidate_submit`: a hand-filed candidate carries no `plan_id`, and
the promotion gate refuses a provider whose consumers sit in a different plan
(see [`staged-promotion.md`](staged-promotion.md)).

## Consumers: the Ur Project Rust tools

An Ur Project Rust *tool* (ca-trust's splitter, designer, the crate build
engine itself) is just the top crate of such a graph -- a `crate-type=bin`.
It declares its dependency crate packages in `[build_deps]`, links their
prebuilt `.rlib`s, ships its binary in the `bin` subpackage, and records
its compiled-in `rustlib:` requires (with hashes) as **build-provenance**
in its pkg-meta. Those requires drive the rebuild graph but never gate
*install* -- the binary is statically linked and needs no crate at run time
(see [`rustlib-capability.md`](rustlib-capability.md)).

### Internal crates: the workspace hub

An Ur Project tool is rarely one crate. `pkg` is the `pkg-cli` member of a
48-crate workspace, and every sibling it links is a *path* dependency with
no crates.io release behind it. The planner treats those as **internal**
crates:

- They all share the app's **one release tarball** as their source
  (`[[source]] name = "ur"`, no `unpack_to` -- the tarball is the whole
  workspace), and each recipe selects its crate with
  `[build] subdir = <workspace-relative dir>`.
- They state `[rust] crate_type` explicitly. The probe cannot infer it: the
  unpacked tree is the entire app, not one crate.
- They **never take a semver line suffix**. A workspace member is versioned
  in lockstep with the app, so exactly one of it exists -- whereas cargo's
  rule that every `0.0.x` patch is incompatible would otherwise mint
  `rust-pkg-format-0_0` beside the published `rust-pkg-format`.
- They are **not supersedable**. An internal crate's version *is* the app's
  version; it rides with the root rather than being compared against
  canonical on its own, for the same reason the root is exempt.
- They declare no `homepage` (nothing publishes them), so the operator
  supplies the project URL once per plan.

A **lib+bin root splits into two packages**: the binary package, and
`rust-<crate>` for the library half the binary links. The topo sort then
orders the library ahead of it. A root with no library half files the
binary package alone.

How the binary package is named depends on how many `[[bin]]` targets the
root declares. **One** target names the package after that target, which is
not always the package name -- `pkg-cli` ships `pkg`. **Several** name it
after the crate, and that single package carries every executable the crate
builds: `designer` ships `designer`, `designer-mcp` and `designer-api`.
Naming a multi-bin package after a target would pick an arbitrary one --
`cargo metadata` reports targets alphabetically, not in manifest order, so
`cve-mcp` would file as `cve-api` -- and leave its siblings unreachable at
any recipe name.

`git+` dependencies, and path dependencies pointing outside the workspace,
remain hard errors: there is no tarball to build them from.

## Version freshness and overrides

Interior crate packages (the `rust-<crate>` libraries) are **not**
independently version-bumped. An interior crate has no meaningful "latest":
its correct version is whatever a consumer *root* application's `Cargo.lock`
resolves, and two roots may legitimately pin different versions of the same
crate (ca-trust pins `generic-array 0.14.7`; another tool may pin `1.x`).
Bumping an interior crate to crates.io `max_stable` on reputation produces a
version no consumer asked for -- and, across a coordinated ecosystem move
(e.g. the RustCrypto 0.10 -> 0.11 series), a whole semver-incompatible
closure the roots cannot use.

Interior crates are therefore **root-derived**. The
[`upstream-watcher`](../components/upstream-watcher.md) marks every `rust-*`
recipe *rust-managed* -- it is never polled or reputation-bumped. Versions
flow from the roots: when a root application (a `crate-type=bin` tool with
its own `Cargo.lock`) ships a new release, the watcher regenerates that
root's entire crate closure through the designer `rust_plan` engine:
designer-mcp runs `cargo metadata` over the new lock under pkg-sandbox, and
the engine re-emits each `rust-<crate>` recipe at the lock-pinned version
and feature set. A consumer adopts a newer
crate only by advancing its own lock; the hash ripple then keeps the
transitive graph consistent.

Two roots that pin *semver-incompatible* versions of one crate need two
packages, because they are two packages: nothing links both. The planner
resolves that on the **version** axis by giving each semver line its own
recipe name.

- A line's compatibility key is cargo's: `1.2.3 -> 1`, `0.6.4 -> 0.6`,
  `0.0.7 -> 0.0.7`. Same key = same package.
- **The live registry is authoritative for names.** A line the registry
  already names keeps that name, so re-planning never renames a published
  recipe. Only an unnamed line is minted, and it takes the bare
  `rust-<crate>` only when no other line holds it; otherwise it becomes
  `rust-<crate>-<maj>_<min>` (`rust-getrandom-0_2` beside `rust-getrandom`).
- **A lock is a lower bound, not a ceiling.** Within one line, if the
  registry already carries an equal-or-newer version the planner does not
  file the crate at all -- it reports it as *superseded* and the closure
  resolves it from canonical. Filing the older one would downgrade a package
  every other consumer links, which is what "the second version is rejected"
  used to mean in practice.
- **Release never goes backwards.** Re-filing a version the registry already
  carries advances past its release; a same-N-V-R refile would collide with
  the canonical build and violate reproducibility-as-identity. This covers
  the app root too, which is a plain recipe rather than a `rust-*` one: the
  planner indexes the whole registry, not just the crate lines.

What is *not* resolved here is the feature axis: two roots that need the same
version of a crate with incompatible feature sets still collide on one
recipe. That remains the feature-set-qualified package problem noted under
[Feature sets](#feature-sets) above.

### A plan is a diff you read

`rust_plan` is **dry-run by default**. Without `apply=true` it writes
nothing, creates no closure, and returns every planned crate classified
against the registry it would file into:

| class | filed | meaning |
| --- | --- | --- |
| `new` | yes | the registry carries no recipe for this crate |
| `new-line` | yes | new name, but another semver line of this crate is published -- this adds a coexisting package |
| `version-up` | yes | the registry has this line at an older version |
| `release-up` | yes | same version as the registry, re-filed at `release + 1` |
| `feature-up` | yes | same version as the registry, but its canonical `[rust] features` lack some the lock resolves -- re-cut at `release + 1` with the union, canonical `[build_deps]` unioned in |
| `abi-up` | yes | a registry package linking a `feature-up` -- a crate library directly or transitively, or a binary, whose rustlib requires name the exact hash too -- its canonical recipe re-filed verbatim at `release + 1`, because the feature change moved the token it links |
| `downgrade` | yes | older than the registry, filed anyway -- only ever the operator-provided root |
| `unchanged` | no | the registry is already at exactly this version, with every feature the lock needs |
| `superseded` | no | the registry carries this line at a newer version |

A plan of a settled closure is a couple of hundred `unchanged` lines and a
handful that matter, so `unchanged` entries are counted but not listed unless
`show_unchanged=true`. `superseded` always lists: declining to file something
the lock asked for is a decision the reviewer must see.

The classification is the *same* code that decides what gets written -- a
dry run and the apply that follows it cannot disagree.

The dry run also returns a `digest` over the classified entries **and the
registry versions they were classified against**. Passing it back as
`expect_digest` on the apply refuses the run if the registry moved in
between, so an operator never lands a diff other than the one they read.

This exists because the unit of change in Model R is the whole lock closure
while designer's unit of proposal is one recipe: a plan that files N targets
sight-unseen turns one bad assumption into N withdrawn proposals. Reading the
diff is the cheap place to catch it. Promotion remains human-gated
regardless.

### A plan lands all-or-none

Applying stamps every filed target with `plan_id = rustplan:<digest>` and
creates the closure with stage mode already on. From there the set is the
unit of landing, not the recipe:

- a plan member never flushes on accept -- it waits for the explicit,
  rollback-ledgered flush;
- a flush holds the whole plan until every member is decided (`Accepted` or
  already `Promoted`); an `Abandoned` member is decided, not missing;
- plans do not hold each other or unplanned targets in the same closure.

So the review is still per recipe -- that gate does not move -- but the
*landing* is one atomic step over the reviewed set. A half-landed lock
closure publishes packages whose own `rustlib:` requires no provider
satisfies, which the promotion gate in
[abi-rebuild.md](abi-rebuild.md#the-promotion-gate) would then refuse to
repair one recipe at a time. Mechanics in
[staged-promotion.md](staged-promotion.md#planned-sets).

`closure_status` reports per-plan progress (`members`, `decided`,
`abandoned`, `complete`, `waiting_on`), which is the number that says
whether a flush would write anything -- a per-state count over the whole
closure does not.

Interior-crate CVE fixes flow the same way -- through a root advancing its
lock past the fixed version, never by editing a lock or bumping the crate
directly.

A recipe pins or excludes a specific crate version with a recorded
override:

```toml
[rust]
crate_overrides = [
    { name = "openssl", version = "0.10.66", reason = "RUSTSEC-2026-xxxx" },
]
```

The engine applies overrides when resolving the lock; the `reason` is
retained for audit. A recipe lint checks that an override names a real
dependency.

## Bootstrap

The crate build engine is itself a Rust tool with crate dependencies, so it
cannot build crate packages until it exists. It is bootstrapped the
interim way -- a maintainer-hosted pre-vendored tarball pinned by
`url` + `sha256`, the path ca-trust uses today -- then rebuilt against
crate packages once those exist (self-hosting). A rustc bump must rebuild
the engine before the crates the engine must then rebuild.

## Relationship to existing components

- [`pkg-format`](../components/pkg-format.md) -- the generic capability
  namespace carries `rustlib:`; the metadata hash rides in the existing
  `ProvideAttrs.abi`.
- [`pkg-resolve`](../components/pkg-resolve.md) -- matches a `rustlib:`
  require against a provider by exact hash; the install/runtime resolver
  ignores `rustlib:` entirely.
- [`autobuilder-classify`](../components/autobuilder-classify.md) -- routes
  `/usr/lib/rustlib/<target>/lib/**` to the `rustlib` subpackage.
- [`autobuilder-rebuild`](../components/autobuilder-rebuild.md) and
  `bump-watcher` -- the generalized (soname + rustlib) drift scan detects
  obsolete `.rlib` linkage and rebuilds consumers.
- [`upstream-watcher`](../components/upstream-watcher.md) -- marks `rust-*`
  interior crates rust-managed (never reputation-bumped) and regenerates a
  root's crate closure via `rust_plan` on a new root release.
- [`pkg-sandbox`](../components/pkg-sandbox.md) -- crate compiles and
  `build.rs` execution run under `NetMode::None`.

## What this is not

- **Not** a runtime crate registry. Crate packages are build inputs; they
  never install on end-user systems.
- **Not** a way to ship two ABIs of one crate simultaneously to consumers.
  A consumer links exactly one crate build (one hash); the rebuild cascade
  keeps the graph consistent rather than keeping old artifacts alive.
- **Not** per-crate packaging of the toolchain's own std. std ships whole
  in `rust-std-static`, versioned lockstep with its rustc, with no external
  consumers to package for.
