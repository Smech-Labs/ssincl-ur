# autobuilder-probe-* (build-system probes)

**Layer:** Autobuilder
**Sizing:** S (~1-2 weeks each, ~12 probes)
**Status:** Not started

This document covers all `autobuilder-probe-*` crates as a group; they share template, interface, and acceptance pattern. Each is its own crate so they can be developed and assigned independently.

## Purpose

A probe identifies whether its build system applies to a given source tree, claims the file-set it owns, and emits a build plan (sequence of phase commands for `pkg-build`). Multiple probes can apply to one source tree; their owned-file sets must not overlap.

## Probes (one crate each)

| Crate | Build system |
|---|---|
| `autobuilder-probe-autotools` | autoconf / automake (`./configure && make`) |
| `autobuilder-probe-cmake` | CMake |
| `autobuilder-probe-meson` | Meson + Ninja |
| `autobuilder-probe-cargo` | Cargo (Rust) |
| `autobuilder-probe-go` | Go modules / `go build` |
| `autobuilder-probe-setuptools` | Python setuptools (`setup.py`) |
| `autobuilder-probe-pep517` | PEP 517 backend (modern Python) |
| `autobuilder-probe-npm` | Node / npm |
| `autobuilder-probe-yarn` | Node / yarn |
| `autobuilder-probe-maven` | Java / Maven |
| `autobuilder-probe-gradle` | Java / Gradle |

## Position in architecture

- **Depends on:** pkg-format, pkg-build (for BuildPlan type), autobuilder-core (for the Probe trait).
- **Depended on by:** autobuilder-core dispatches to probes.

## Public API surface (the Probe trait, defined in autobuilder-core)

```rust
pub trait Probe: Send + Sync {
    fn name(&self) -> &str;

    /// Does this probe apply to the source tree?
    fn applies(&self, source_tree: &Path) -> bool;

    /// Which files does this probe claim ownership of after build?
    /// (used for non-overlap checking)
    fn owned_files(&self, source_tree: &Path) -> Vec<PathPattern>;

    /// Build plan for this source tree.
    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan;
}
```

Each probe crate exports a `pub fn probe() -> impl Probe`.

## Key invariants

- `applies()` is precise: if a probe says it applies, its build plan must succeed for that source tree (modulo upstream bugs).
- `owned_files()` declares ownership conservatively. Overlap with another applying probe must be a deliberate, documented design decision (not silent).
- `build_plan()` produces hermetic-friendly commands: deterministic, no network unless declared, `SOURCE_DATE_EPOCH`-aware.
- **libdir is read from `BuildEnv`, never hardcoded.** Probes thread
  `env.libdir` into their `--libdir` / `-DCMAKE_INSTALL_LIBDIR` /
  equivalent flags (autotools: `--libdir=/usr/{libdir}`, cmake:
  `-DCMAKE_INSTALL_LIBDIR={libdir}`, meson: `--libdir={libdir}`).
  The pipeline populates `env.libdir` from `detect_libdir(sysroot)`
  before invoking probes -- which means the `filesystem` recipe's
  on-disk layout (which of `/usr/lib`, `/usr/lib64` is a real dir)
  decides the value. A probe that hardcodes `lib` or `lib64`
  breaks distros whose filesystem recipe disagrees.

## Test requirements (per probe)

- **Per-probe corpus:** >=10 real upstream projects that should match. Detection precision: should match all 10.
- **False-positive corpus:** >=10 source trees that should NOT match. Detection: must reject all 10.
- **End-to-end:** for >=3 of the matching projects, run probe -> build -> emit, verify a sensible manifest comes out.
- **Reproducibility:** running the probe twice on the same source produces byte-identical build plans.

## Acceptance criteria for MVP (per probe)

- [ ] `applies()` precision/recall >=99% on the corpus.
- [ ] Build plan is reproducible.
- [ ] At least 3 end-to-end builds succeed and produce sensible manifests.
- [ ] Coverage >=90%.

## Probe priority for Phase 3 MVP

The first four probes (covering ~70% of common upstreams):

1. **autotools** -- most ubiquitous on Linux.
2. **cmake** -- second most common, especially in C++.
3. **meson** -- modern C/C++ default.
4. **cargo** -- needed for the toolchain itself.

The other 7 follow once the autobuilder is operational with the first four.

**make** -- plain top-level `Makefile` only (no autoconf, cmake, meson, cargo, or go marker). The probe backs off when any more-specific marker is present, so the more-specific probes own those trees. Primary customers in the urlinux dev registry are tiny installer-style recipes (`filesystem`, `sysusers`, `os-release`) that author the Makefile directly and just need DESTDIR-based file placement; upstream Makefile-only projects (rare but real) also match.

## No-probe handling

The dispatcher hard-errors when no probe applies to a recipe's source tree (`"no probe applied to <name> source tree -- pipeline produced 0 artefacts"`). Prior to that change, the runner silently fell through to a "demo synthesis" path that emitted an empty placeholder pkg-meta -- a footgun that masked recipes producing zero files. With the make probe shipped, the no-probe case should be rare; recipes that legitimately need a build mechanism we don't have should add a new probe rather than rely on a fallback.
