# The `rustlib:` dependency capability

`rustlib:` is the capability namespace for compiled Rust crate libraries,
alongside `soname:`, `package:`, and `interp:` (see
[`format.md`](format.md)). It lets the reverse-dependency machinery track
which crate artifacts a build linked, and rebuild that build when the
artifact it linked goes stale. This document specifies the namespace; the
packaging model that produces it is [`rust-packaging.md`](rust-packaging.md).

## Shape

A crate package **provides** its compiled library:

```
provides:  rustlib:serde = 1.0.200   (abi 8e10780bb61636e1)
```

- `name` (after the `rustlib:` prefix) is the crate name.
- the version constraint value is the crate version, for human legibility
  and coarse queries.
- the `abi` attribute (`ProvideAttrs.abi`, the same field a versioned
  soname uses for its libtool interface token) carries rustc's metadata
  hash -- the strict-version-hash over rustc version + crate source +
  flags + feature set + transitive dependency hashes. This hash, not the
  version, is the crate's ABI identity.

A consumer -- another crate, or a final Rust binary -- **requires** each
crate it linked, at the exact hash it linked:

```
requires:  rustlib:serde   (abi = 8e10780bb61636e1)
```

## Exact-hash matching (not a floor)

Rust has no partial-ABI compatibility: a `.rlib` either matches the exact
metadata hash a consumer was compiled against, or it is unusable. So
`rustlib:` matching is **exact hash equality**, unlike the soname
namespace, whose `abi` token is a `>=` interface floor. `pkg-resolve`'s
`provides()` gains a `rustlib` arm that compares the require's hash against
the provider's `ProvideAttrs.abi` for equality (contrast the soname arm's
`constraint.matches` floor). A provider satisfies a `rustlib:` require iff
their hashes are identical.

## Build-time only, never install-gating

This is the load-bearing rule. A shipped Rust binary is statically linked:
it contains the crate code and needs no crate artifact at run time.
`rustlib:` requires are therefore **build-provenance** -- recorded so the
rebuild graph can walk them, but never resolved at install time:

- The **build closure** (the sandbox sysroot assembly in
  `dispatcher/src/worker_pipeline.rs`) honors `rustlib:` requires **on a
  crate-library package** -- one that itself provides a `rustlib:`
  capability -- staging each required crate's `.rlib`/`.rmeta` so the
  compile can link them. It does **not** honor the `rustlib:` requires of a
  **shipped binary** (a `bin` subpackage that provides no `rustlib:`): those
  are pure provenance, the binary is statically linked, and forcing its
  exact build-time crate abis into a consumer's buildroot is unsatisfiable
  the moment an overlay carries a different crate version. So a build tool
  (cbindgen) installs into a buildroot to run without dragging its
  compiled-in crates. The gate is `provides_rustlib` in `pkg-resolve`.
- The **install/runtime resolver** (`pkg-resolve`, `enqueue_requires`)
  **skips** `rustlib:` requires entirely. A user installing a Rust binary
  pulls no crate packages.

A crate package's `.rlib`/`.rmeta` live in a dedicated `rustlib` subpackage
that is build-relevant but not a runtime/host subpackage, so the split
holds mechanically at the subpackage layer too (see
[`autobuilder-classify`](../components/autobuilder-classify.md) and
[`dependency-kinds.md`](dependency-kinds.md)).

## Drift, ripple, and the rustc epoch

Because the hash includes every transitive dependency's hash, three
distinct changes all surface as the same graph fact -- "a required hash is
no longer provided" -- and all trigger the same rebuild:

- **Crate bump.** A crate's own source/version changes -> new hash -> its
  direct consumers' required hash is unprovided -> rebuild.
- **Dependency ripple.** A leaf bump changes a mid-graph crate's hash even
  though that crate's own source is unchanged -> its consumers go stale ->
  rebuild, climbing to the final binaries.
- **rustc epoch.** A rustc upgrade changes the rustc-version input to every
  hash at once -> the entire graph is stale. Modeled as
  `[abi] force_rebuild_consumers` on the `rust` recipe; the `rustlib:`
  graph propagates it leaves-first.

The reverse-dependency drift scan that catches soname breaks catches these
identically (see [`abi-rebuild.md`](abi-rebuild.md) and the `bump-watcher`
component). For `rustlib:` the drift test is exact-hash: a consumer
requiring `rustlib:serde` at abi `H` is stale the moment no repo winner
provides `serde` at abi `H`.

Detection is shared; **repair is not**. `rustlib:` drift is report-only --
the reconciler seeds release-bumped rebuilds for `soname:` drift only, and
Rust rebuilds come from re-planning the lock closure instead. The three
listed causes above are all whole-graph events, not per-edge ones, and
`rustlib:` never gates an install (it is build-provenance only), so there is
nothing shipped to repair urgently. Rationale and the measured fan-out are
in [abi-rebuild.md, "Rust: detect, do not auto-seed"](abi-rebuild.md#rust-detect-do-not-auto-seed).

Report-only does not mean unenforced. The same scan runs as a **promotion
gate**: accepting a crate library whose hash differs from the one the target
registry's consumers linked is refused, naming them, because that promotion
is the moment the staleness becomes a missing provider rather than a note.
Consumers accepted into the same closure flush alongside and are exempt. See
[abi-rebuild.md, "The promotion gate"](abi-rebuild.md#the-promotion-gate).

## Producer

Nothing derives `rustlib:` from ELF (crates carry no soname). The crate
build engine (see [`rust-packaging.md`](rust-packaging.md)) emits both
sides directly from the resolved crate graph, the way
`autobuilder-core/src/pipeline.rs` emits `soname:` from `DT_SONAME` /
`DT_NEEDED`. Provides come from what the engine compiled; requires come
from the crate's resolved dependency set.

## Relationship to `[abi] force_rebuild_consumers`

`force_rebuild_consumers` (see [`abi-rebuild.md`](abi-rebuild.md)) remains
the blunt operator override for ABI breaks with no capability signal at
all. `rustlib:` makes the common Rust cases -- crate bumps and rustc
epochs -- precise and automatic instead, so the blunt knob is reserved for
genuine non-capability breaks. A rustc epoch is the one case that still
uses the knob (on the `rust` recipe), because "every hash changed" has no
finer signal than "rebuild everything downstream."
