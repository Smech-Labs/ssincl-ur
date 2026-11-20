# Dependency kinds: how a build gets what it needs

## Status

Design note and author's guide. Consolidates the several distinct mechanisms
that put a package into a build environment -- `[build_deps]` needed vs
host_only, the buildroot floor, probe tools, and the closure pin overlay --
because their differences are subtle and only obvious after being bitten.
Companion to [`recipes.md`](recipes.md) (the recipe.toml format),
[`buildroot.md`](buildroot.md) (how the buildroot is assembled), and
[`closure-resolution.md`](closure-resolution.md) (the named-pointer pin model).
Where this doc and those disagree, the specific doc wins for its topic; this one
is the map that ties them together.

## The one-paragraph model

A build sees a single assembled sysroot. That sysroot is built up in layers, in
this order, each shadowing the ones before it:

1. **The floor** -- the base build environment (compiler, libc, shell, coreutils
   ...). Either the whole prior stage (wholesale) or a curated set. Config, not
   recipe-authored.
2. **Cross-recipe build deps** -- everything in `[build_deps].needed` and
   `[build_deps].host_only`, merged, with their `dev` (headers/link stubs), plus
   the `.pc` modules those `dev` files declare `Requires:` on (Axis 4).
3. **A host_only-only pass** -- the run bits of `host_only` names again, to
   guarantee a heavy prior-stage tool lands even when the curated floor omits it.
4. **Probe tools** -- build-system tools (cmake, meson ...) the winning probe
   maps to. Config-driven, usually inert.

Which *version* of each package a layer picks is governed by a separate
**pin overlay** (the closure `pins.toml`), not by the layers themselves.

Only layer 2's names are authored in `recipe.toml`. The floor, probe-tool map,
and pins live elsewhere (see [Boundaries](#boundaries-what-lives-where)).

## Decision table: "I need package X at build time"

| Situation | Use | Effect |
|---|---|---|
| X is a library/tool this recipe compiles or links against, from the registry | `[build_deps].needed` | In sysroot (incl. `dev`); becomes a runtime Requires; hard DAG edge (X must build first) |
| X is a tool the build only *executes* (codegen, a bootstrap compiler), must not leak into runtime Requires | `[build_deps].host_only` | In sysroot (incl. `dev` via the merged pass); NOT a runtime Requires; DAG edge that a dependency cycle can relax |
| X is part of the universal base every build needs (libc, gcc, make) | `[floor].base` in `buildroot.toml` | Permanent floor; do not list per-recipe unless the build uses what X keeps in `dev`/`staticdev` (headers, `pkg.m4`, `liby.a`) -- a bare floor entry stages only bin/data/lib. `build_floor` says what naming X would add |
| X is the build system itself (cmake/meson) for the detected probe | `[probe_tools]` in `buildroot.toml` | Injected when that probe wins; usually already in the floor |
| X is this recipe itself, as a bootstrap snapshot (rust needs a prior rustc/cargo) | `[build_deps].host_only = ["<self>"]` | Cycle-relaxed DAG edge; the self-pin is dropped at resolution so the prior seed is used |

### Rust crate deps are a build-closure-only capability

A Rust recipe's crate dependencies are a fifth shape that does not fit the
table above: they are staged into the build sysroot (their `.rlib`/`.rmeta`
must be present to link) but must never become a runtime Requires or reach
an end-user system, because a shipped Rust binary is statically linked. They
are carried by the `rustlib:` capability, whose requires the **build closure
honors** (to stage the linked crate artifacts) and the **install/runtime
resolver skips**. Their `.rlib`/`.rmeta` live in a build-relevant-but-not-
runtime `rustlib` subpackage. See [`rust-packaging.md`](rust-packaging.md)
and [`rustlib-capability.md`](rustlib-capability.md); the subpackage routing
is [`autobuilder-classify`](../components/autobuilder-classify.md).

## `needed` vs `host_only`: the four axes

Both are `Vec<String>` of Ur Project recipe names under `[build_deps]`
(`autobuilder-core/src/recipe.rs`, `RawBuildDeps`). They differ on three axes
and are identical on a fourth that surprises people.

### Axis 1 -- buildability / DAG (they DIFFER)

The convergence planner (`dispatcher/src/convergence.rs`) treats them
differently:

- A `needed` edge is **hard**: the target is not buildable until every `needed`
  dep has built. Never relaxed.
- A `host_only` edge is **relaxable**: satisfied if the dep has built, OR if the
  dep transitively depends back on this target (a cycle). In the cycle case the
  edge is dropped and the seed copy of the tool stands in. This is what lets a
  self-hosting toolchain bootstrap (rust host_only-depends on rust; libxcrypt
  host-needs perl while perl links libxcrypt).

### Axis 2 -- runtime Requires emission (they DIFFER)

`needed` names surface as runtime Requires on the produced package (the thing
you built needs them at run time too). `host_only` names do NOT -- they are
build-time-only tools that must not propagate to installed systems. This is the
whole reason the two lists exist rather than one.

### Axis 3 -- sysroot assembly (they are MOSTLY IDENTICAL)

This is the counter-intuitive part. For putting files in the build sysroot,
`needed` and `host_only` are **merged into one set** and installed together with
the build-relevant subpackage filter -- which **includes `dev`**
(`worker_pipeline.rs`, `collect_registry_closure` -> `merge_build_dep_names` ->
`build_dep_install_specs` with `is_build_relevant_subpkg`). So:

> A `host_only` dep DOES get its `dev` (headers, link stubs) into the sysroot,
> via the merged cross-recipe pass. "host_only means no dev" is a common and
> wrong mental model.

`host_only` then gets one *extra* pass (`worker_pipeline.rs`, the host_only
block) that installs only its run bits (`host_subpkg`: bin/data/lib/main, never
dev). That pass adds nothing new when the cross pass already ran; its purpose is
to guarantee a heavy prior-stage tool lands from the buildroot when a curated
floor would otherwise drop it -- and it is where the self-pin is dropped
(see [Pins](#the-pin-overlay-which-version)).

| Dep kind | subpackages pulled into sysroot | dev? | runtime Requires? | DAG edge |
|---|---|---|---|---|
| `needed` | bin/lib/dev/data/... | yes | yes | hard |
| `host_only` | bin/lib/dev/data/... (merged) + bin/data/lib (extra pass) | yes | no | cycle-relaxable |

### Axis 4 -- transitivity and resolution chain (identical)

Declared `[build_deps]` names are direct only, but **two** separate closures are
computed over them at assembly time. Both apply to `needed` and `host_only`
alike.

- **The runtime closure** (`runtime_closure_specs`): the declared set is closed
  under each package's runtime Requires (`package:` / `soname:`) against the
  pinned chain snapshot, staging providers the floor lacks (the
  dejagnu -> expect -> tcl case).
- **The pkg-config closure** (`pkg_sysroot::inherited_pkgconfig_reqs` feeding
  `pkg_sysroot::pkgconfig_closure`, called by the farm worker and `pkg build`
  alike): a `.pc` module's `Requires:` line is a *build*
  edge, because `pkg-config --cflags gdk-pixbuf-2.0` fails outright when
  `libjpeg.pc` is absent. The `pkgconfig:` requires of the manifests staged for
  the declared deps are harvested, every module already provided by something
  staged is subtracted, and the remainder resolves in `ResolveMode::SysBuild` --
  which follows each provider's own `.pc` requires onward. So naming
  `gdk-pixbuf` stages libjpeg-turbo and libtiff without restating what the `.pc`
  already records. Staging a `.pc`-shipping `dev` subpackage pulls its `lib`
  along the ordinary `soname:` edge, so no link-time symlink dangles.
- **Precedence:** overlay repos highest-first (per-closure store, then
  stage-dev), the buildroot floor last. A freshly rebuilt dep in the overlay
  shadows the seed copy in the floor.

The pkg-config closure is seeded from the **declared deps alone** -- never the
floor, the injected probe tools, or the runtime closure above. `elfutils/dev`
requires `pkgconfig:liblzma`, and following requires reachable from injected
state is exactly the leak `ResolveMode::Build` exists to prevent. A recipe that
wants liblzma's `.pc` chain names `elfutils` itself.

## Floor vs build_deps (scope, not just contents)

The floor and `[build_deps]` resolve against different repo sets, and that
difference is the whole point:

- `[floor].base` (in `buildroot.toml`) resolves **against the buildroot repo
  only**. It is the permanent base. Adding a name there does nothing until the
  next buildroot generation is cut. Bare names expand to host subpackages
  (bin/data/lib, never dev); an explicit `name/subpkg` is taken verbatim (the
  escape hatch for `glibc/dev`, `gcc/dev`). An empty `base` means the floor is
  *wholesale* -- the entire prior stage.
- `[build_deps]` resolves against the **full overlay + floor chain**. It is the
  "unbreak this one build now" lever.

Wholesale vs curated is keyed on the buildroot repo's `kind`
(`worker_pipeline.rs`: `StageRepoKind::Seed` floors wholesale; a native repo
floors on curated `[floor].base`), not on its name.

## Probe knobs

- `[probes].disabled` -- names of build-system probes to drop. Unknown names are
  ignored silently.
- `[probes].preferred` -- force a probe to win if it applies; if set but not
  applying, that is a hard error (`PreferredProbeNotApplying`).
- `[probe_args]` -- extra args appended to a named probe's configure command.
- `[build].makefile` -- forces the make probe to apply and drives both phases
  with `make -f <name>`; replaces bootstrap-Makefile patches. Note: the peel it
  performs breaks version-prefixed patch paths, so recheck a patch series when
  you add it.

`preferred` exists and is tested in code but was historically undocumented
in `recipes.md`; it is a real knob. There is no multi-probe mode: exactly one
probe runs per build.

The global precedence used when no `preferred` is set comes from the fleet
`ProbePolicy` `[order]` table -- that is **config, not recipe.toml**
(`autobuilder-core/src/probe_policy.rs`; see [`probe-config.md`](probe-config.md)).

## The pin overlay: which version

Layers decide *which packages*; the closure `pins.toml` decides *which build*
of each. It is a designer-stamped sidecar in the closure store, not authored in
a recipe (`designer/src/runner.rs`, `write_closure_pins`; read by
`worker_pipeline.rs`, `load_closure_pins`).

- **Stamping:** one base registry pointer per recipe, overridden by each
  in-flight closure member's current candidate N-V-R. A member that is
  *promoted-and-already-in-canonical* or *abandoned* does NOT override -- it
  defers to the base pointer (mirrors how the store evicts it).
- **Honoring:** with a pin, subpackages are enumerated at *exactly* that
  `(version, release)`; if absent, the chain falls through to the next repo.
  Unpinned, newest-build-wins. Scratch/closure builds treat pins as **hard**
  (a pinned N-V-R nowhere on the chain is a fatal `PackageNotFound`); canonical
  registry builds treat them as **soft** (fall back to max-over-available).

### The self-pin trap (worked example: rust)

rust bootstraps from a prior rustc+cargo, declared `host_only = ["rust"]`. The
closure stamps `rust = <rust's own target N-V-R>` -- because rust is an
in-flight member of that closure. That target build does not exist yet (it is
the thing being built). If the host_only resolution honors that pin, it looks
for a rust that has never been built, finds nothing, the fall-through to the
prior seed (e.g. `1.95.0-11`) is defeated, and the sysroot ends up with no
cargo. The bootstrap dies with `no cargo executable found`.

The fix: in the host_only pass, drop the pin whose name equals the recipe's own
name before resolving -- both for enumeration and for the assembler, which must
agree. A self-bootstrapping `host_only` then falls through to the newest
available seed. Other `host_only` names keep their legitimate pins. See
`worker_pipeline.rs`, the host_only block.

The general rule this encodes: a pin expresses "compile against this exact
in-flight build," which is meaningful for a *sibling* consumer but nonsensical
for a package's dependency on *itself*. The producer (designer) cannot know a
given consumer is self-referential, so the filter lives at the consumer's
resolution site.

## Boundaries: what lives where

Not everything that governs build-time dependency resolution is a `recipe.toml`
key. Keep these straight:

| Surface | Where authored | Examples |
|---|---|---|
| `recipe.toml` | the recipe | `[build_deps]` needed/host_only, `[probes]`, `[probe_args]`, `[deps]`, `[build].makefile` |
| `buildroot.toml` | fleet config | `[floor].base`, `[probe_tools]` |
| `ProbePolicy` config | fleet config | probe `[order]`, per-probe `[probe.*]` |
| `pins.toml` | designer sidecar (closure store) | the named-pointer version overlay |

If a build resolves to the wrong package or the wrong version, the layer that
did it is one of these four -- identify which before reaching for a recipe edit.
