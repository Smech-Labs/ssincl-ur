# autobuilder-probe-* (build-system probes)

**Layer:** Autobuilder
**Status:** Implementing (~100%); `api_stable = true`. See [`STATUS.toml`](../../autobuilder-probes/STATUS.toml).

This document covers all `autobuilder-probe-*` crates as a group; they share template, interface, and acceptance pattern. Each is its own crate so they can be developed and assigned independently. It also covers `autobuilder-probes`, the aggregator crate that assembles the canonical probe set (the status line above is the aggregator's; each probe crate carries its own `STATUS.toml`).

## Purpose

A probe identifies whether its build system applies to a given source tree and emits a build plan (sequence of phase commands for `pkg-build`). More than one probe's `applies()` can be true for a single source tree (a package shipping both `configure` and `CMakeLists.txt`); when that happens, **best-probe-wins**: exactly one probe runs, chosen by the global precedence order (see [Probe precedence](#probe-precedence-best-probe-wins)). There is no mode that runs several probes against one tree.

## Probes (one crate each)

| Crate | Build system |
|---|---|
| `autobuilder-probe-autotools` | autoconf / automake (`./configure && make`) |
| `autobuilder-probe-cmake` | CMake |
| `autobuilder-probe-meson` | Meson + Ninja |
| `autobuilder-probe-cargo` | Cargo (Rust binaries) |
| `autobuilder-probe-rustcrate` | Rust library, bin and cdylib crates, compiled with `rustc` directly (see [rust-packaging](../design/rust-packaging.md)) |
| `autobuilder-probe-go` | Go modules / `go build` |
| `autobuilder-probe-setuptools` | Python setuptools: `setup.py` with no `pyproject.toml` (`setup.py install`) |
| `autobuilder-probe-pep517` | PEP 517 backend (modern Python): `pyproject.toml` with a `[build-system]` table, or a tool-only `pyproject.toml` beside `setup.py` (pip builds it through the legacy setuptools backend); a tool-only `pyproject.toml` without `setup.py` is declined |
| `autobuilder-probe-perl` | Perl ExtUtils::MakeMaker (`Makefile.PL`) |
| `autobuilder-probe-npm` | Node / npm |
| `autobuilder-probe-yarn` | Node / yarn |
| `autobuilder-probe-maven` | Java / Maven |
| `autobuilder-probe-gradle` | Java / Gradle |
| `autobuilder-probe-gem` | RubyGems: a released `.gem`, which unpack lays out as its payload plus the top-level `metadata.gz` spec; repacked and installed with `gem install --build-root` |
| `autobuilder-probe-make` | plain top-level `GNUmakefile` / `makefile` / `Makefile` with an install rule (catch-all, lowest precedence) |

## Position in architecture

- **Probe crates depend on:** autobuilder-core (the `Probe` trait, `BuildEnv`, `ProbePolicy`), pkg-build (`BuildPlan`). `autobuilder-probe-rustcrate` also depends on autobuilder-crate (the single-crate rustc planner).
- **`autobuilder-probes` depends on:** autobuilder-core and all 15 `autobuilder-probe-*` crates. No external dependencies.
- **Depended on by:** `autobuilder-probes` is consumed by dispatcher (the worker; `dispatcher::default_probes()` delegates to it) and pkg-cli (`pkg build` offline-repro verifier and provenance checks). Both pass the set to `autobuilder_core::run` / `detect`, which select and run the winner.

The aggregator exists to break a cycle: every probe crate depends on autobuilder-core for the trait, so the code that instantiates them all cannot live in autobuilder-core. Keeping one list shared by producer (dispatcher) and verifier (`pkg build`) is what guarantees both detect with the identical set and pick the same winner on replay.

## Public API surface

`autobuilder-probes` exports one function:

```rust
pub fn default_probes() -> Vec<Box<dyn autobuilder_core::Probe>>;
```

It returns all 15 probes (autotools, cmake, meson, cargo, rustcrate, go, setuptools, pep517, perl, npm, yarn, maven, gradle, gem, make). List position is not precedence; precedence comes from the policy `order` key (below).

The `Probe` trait, defined in autobuilder-core:

```rust
pub trait Probe: Send + Sync {
    fn name(&self) -> &str;
    fn applies(&self, source_tree: &Path) -> bool;
    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan;
    /// Dynamic check command for a probe whose test harness cannot be static config (rustcrate).
    fn check_command(&self, _source_tree: &Path, _env: &BuildEnv) -> Option<Command> { None }
}
```

Each probe crate exports `pub fn probe() -> <Name>Probe` (a concrete unit struct implementing `Probe`). The config-driven probes do only detection in code; `build_plan()` delegates to `ProbePolicy::active().build_plan_for("<name>", ...)`, so the actual configure/build/install argv lives in the policy file. rustcrate builds its rustc argv in code.

## Key invariants

- Probe names are unique across the set. `detect_applying` rejects a duplicate `name()` with `ProbeDuplicateName` before any `applies()` runs; the aggregator's unit test also asserts it.
- `applies()` is precise: if a probe says it applies, its build plan must succeed for that source tree (modulo upstream bugs). This is a contract on implementors, not something the pipeline checks.
- `build_plan()` produces hermetic-friendly commands: deterministic, no network unless declared, `SOURCE_DATE_EPOCH`-aware (the policy's `[env.always]` emits `SOURCE_DATE_EPOCH` for every probe).
- **libdir is read from `BuildEnv`, never hardcoded.** The policy file
  interpolates `$libdir` (from `env.libdir`) into the libdir flags
  (autotools: `--libdir=$prefix/$libdir`, cmake:
  `-DCMAKE_INSTALL_LIBDIR=$libdir`, meson: `--libdir=$libdir`).
  The pipeline populates `env.libdir` from `detect_libdir(sysroot)`
  before invoking probes -- which means the `filesystem` recipe's
  on-disk layout (which of `/usr/lib`, `/usr/lib64` is a real dir)
  decides the value. A probe that hardcodes `lib` or `lib64`
  breaks distros whose filesystem recipe disagrees.

## Test requirements

- **Shared real-manifest corpus (all probes).** One corpus serves every probe: `autobuilder-core/tests/probe-corpus/`, driven by `autobuilder-core/tests/probe_corpus.rs` (`cargo test -p autobuilder-core --test probe_corpus`). Each tree is the build-system skeleton of a source tarball the live farm built: marker files a probe reads (makefiles and their literal includes, `Cargo.toml`, `pyproject.toml`, `package.json`, `go.mod`, gradle files) are kept verbatim, `yarn.lock` only its header lines; files a probe only tests for existence (`configure`, `CMakeLists.txt`, `meson.build`, `Cargo.lock`, `setup.py`, `Makefile.PL`, `src/lib.rs`, `vendor/`, ...) are empty placeholders. `index.toml` records each case's provenance (package, version, source URL and sha256), the farm's choice (`live_probe`, and `live_applying` from the build log's `probe selected:` line where one survives), the recipe's probe overrides, and the expectation.
- **What the harness checks.** For every case: the set of default probes whose `applies()` is true at the build root; the winner through the real selection path (`autobuilder_core::detect`, with the recipe's `preferred` / `disabled` / `makefile` / `crate_type` / `subdir` replayed); that the winner's `build_plan()` is non-empty and byte-identical across two calls; and that the result agrees with the farm (a deliberate difference carries a `note`).
- **>=10 positives and >=10 negatives per probe**, met by the shared corpus and enforced by its count test. go, gradle, maven, npm, setuptools and yarn are exempt from the positive minimum only: too few live packages build with them, so their positives remain the synthetic trees in each crate's `tests/applies.rs`.
- **Adding a case.** Copy the marker files of a tarball the farm built into `probe-corpus/<package>-<version>/` (verbatim when a probe reads the content, empty when it only checks existence), add a `[[case]]` with provenance, `live_probe` and the recipe's overrides, and run the test: a case without `applying` / `winner` fails and prints what it observed. Check that against the farm before committing it. A probe change that moves a case lands with the index update; a change not landed yet is recorded as `pending = "<probe>"` and runs in the ignored `corpus_pending_<probe>` test.
- **End-to-end:** the build farm is the end-to-end signal. A probe that claims a tree it cannot build shows up as FailCompile, a nondeterministic plan as FailRepro, on real packages; there is no per-probe e2e build test.
- **Reproducibility:** running the probe twice on the same source produces byte-identical build plans (each probe crate's determinism test, and the corpus for every winner).

## Acceptance criteria for MVP (per probe)

- [x] `applies()` and selection match the farm's choice on every case of the shared corpus.
- [x] Build plan is reproducible. (Each probe crate has a determinism test for its plan; the corpus repeats it for every winning probe.)
- [x] End-to-end builds: covered by the live build farm (FailCompile / FailRepro), not a per-probe test.
- [ ] Coverage >=90%. (Unmeasured: the packaged rustc has no profiler runtime for `cargo llvm-cov`.)

For the aggregator: [x] `default_probes()` returns 14 uniquely-named probes with `make` last (unit test in `autobuilder-probes/src/lib.rs`; the dispatcher's `tests/worker_pipeline.rs` pins the exact set).

## Probe precedence (best-probe-wins)

When more than one probe's `applies()` is true for a single source tree, exactly one wins and runs; the rest are ignored. The winner is the highest-precedence applying probe, where precedence is a fixed global total order carried by the `order` key in the `ProbePolicy` file (`autobuilder-core/contrib/factory/probes.toml`; tmpfiles seeds it once to `/etc/dispatcher/probes.toml`, which the distro owns thereafter):

```toml
order = [
    "gem", "cargo", "meson", "cmake", "autotools", "go", "perl",
    "pep517", "setuptools", "gradle", "maven", "yarn", "npm", "make",
]
```

Array index is precedence; index 0 is highest. The bias is "prefer the modern, ecosystem-native build system." The rungs that actually fire are `meson > cmake > autotools` (the C/C++ trio), `pep517 > setuptools` and `yarn > npm` (modern beats legacy within an ecosystem), `C trio > perl > make`, and `make` last -- the `Makefile` catch-all backs off to every more-specific marker. Cross-ecosystem ranks (cargo vs meson, go vs cmake, ...) never co-apply in practice and are fixed only for determinism.

`rustcrate` is deliberately absent from `order` (it has no `[probe.rustcrate]` table; it reads only `[env.repro] rustflags_prepend` from the policy). An applying probe missing from `order` ranks below every ranked probe, ties broken by input position. For a `[rust] crate_type = "lib"` recipe the pipeline drops `cargo` from the applying set (`filter_lib_recipe`), so rustcrate builds the library instead of cargo outranking it.

The `perl` rung is placed deliberately. Below the C trio, because a `Makefile.PL` sitting beside a `configure` / `CMakeLists.txt` / `meson.build` is a C project that also builds perl bindings, not a CPAN distribution -- the C build system is the one that owns the tree. Above `make`, because a distribution that happens to ship a `Makefile` of its own must still go through `Makefile.PL`, which is what generates the real one. A distribution needing the opposite answer says `[probes] preferred = "perl"`.

The `gem` rung is first. A released `.gem` is a plain tar of `metadata.gz` (the gzipped YAML `Gem::Specification`), `data.tar.gz` (the gem's files) and optional checksums and signatures; unpack extracts `data.tar.gz` in place and keeps only `metadata.gz` beside it, so the source tree is the gem's own files -- what the license, malware and CVE scans read and what a recipe patch edits. Those files can carry any other ecosystem's marker (a `Rakefile`-driving `Makefile`, a `Cargo.toml` for a Rust extension, a vendored `configure`), and none of them is how a gem builds, while the marker -- a top-level `metadata.gz` that decompresses to a `Gem::Specification` -- is never an accident. The probe deliberately builds from the released `.gem`, not from an upstream checkout's `*.gemspec`: a gemspec commonly computes `files` with `git ls-files`, which in a sandbox without git yields a silently empty gem.

The policy is baked into autobuilder-core (via `include_str!`, exposed as `ProbePolicy::builtin()`) so a missing on-disk file never bricks the pipeline; the dispatcher loads `/etc/dispatcher/probes.toml` at startup and installs it with the set-once `ProbePolicy::set_active`, which means a distro can reorder precedence without a recompile. A malformed `/etc` copy is a hard error, never a silent fallback to the builtin. On load, `ProbePolicy::parse` asserts `order` names exactly its own set of `[probe.*]` tables -- an unranked probe table, or an order entry with no matching table, is a hard error. Adding a probe to the policy without ranking it fails loudly rather than silently producing an undefined winner.

### Per-recipe overrides

A recipe's `[probes]` table overrides the global default for that one source tree:

- `disabled = ["cmake"]` -- remove a probe from contention; the next-highest applying probe wins. Use when the front-runner is a broken or wrong build system for this package.
- `preferred = "autotools"` -- force a specific probe to win if it applies; if the named probe does not apply (or was disabled) that is a hard error (`PreferredProbeNotApplying`), not a fall back to precedence. Use when the global precedence picks a green-but-wrong build system, e.g. an autotools-canonical C library that also ships a secondary `CMakeLists.txt`. (The `cmake > autotools` rung is where this override is expected to recur.)

A package that needs a second build system beside the winner runs it from `[build] post_install` snippets after the winning probe's install (see [`recipes.md`](../design/recipes.md)); the pipeline never runs two probes.

The **make** probe is the lowest-precedence catch-all. Its `applies()` needs all three of:

- **A top-level makefile**, looked up in GNU make's own order -- `GNUmakefile`, then `makefile`, then `Makefile` -- and the first one found is the one scanned, because it is the one `make` reads.
- **No more-specific marker** at the build root: `configure`, `configure.ac`, `configure.in`, `CMakeLists.txt`, `meson.build`, `Cargo.toml` or `go.mod`. A tree carrying one belongs to that probe even when it also ships a makefile.
- **An install rule.** The probe scans the makefile for `install` as a rule target or a `.PHONY` prerequisite, and follows literal `include` / `-include` / `sinclude` lines (paths relative to the source root) up to depth 4. Tab-indented lines are recipe shell text, never rules or includes, so a recipe line that happens to read `include x` is not followed. Target names and `.PHONY` prerequisites first expand simple variables (`VAR =`, `:=`, `::=`) defined earlier in the same makefile, so `$(BIN): $(OBJS)` with no install rule declines.

The install scan is **fail-open**: it answers "no" only when every reachable makefile was read and none names `install`. Anything static analysis cannot settle -- a computed (`$`) or globbed include, a target or phony name still unresolved after expansion (`?=`, `+=`, `!=`, conditional, `define`, `export`/`override` or computed-name assignments, functions, variables from another file), a pattern or `.DEFAULT` rule that could match `install`, an include that is missing or not a regular file, or the depth limit -- counts as applying, and `make install` itself decides at build time (a tree with no install rule after all fails as FailCompile on the farm). Primary customers in the Ur Project dev registry are tiny installer-style recipes (`filesystem`, `sysusers`, `os-release`) that author the Makefile directly and just need DESTDIR-based file placement; upstream Makefile-only projects (`atop`, `iw`, `lz4`, `mdadm`, ... in the corpus) also match. A tree whose own makefile has no install rule, or one owned by another build system, reaches the make probe only through `[build] makefile` (below).


### Custom makefile (`[build] makefile`)

Some packages need a recipe-supplied makefile but ship one of their own (or generate one -- glibc/kernel-headers carry an in-tree `Makefile`; perl's `Configure` writes one). Overwriting it via patch is fragile and collides. Instead, a patch adds the recipe's makefile under a non-colliding name (e.g. `Makefile.custom`) and the recipe points the make probe at it:

```toml
[build]
makefile = "Makefile.custom"
```

This does two things:

- **Threads `-f <name>` into both make phases.** The build phase runs `make ... -f Makefile.custom`; the install phase runs `make -f Makefile.custom ... install`. Internally the flag is prepended to the make probe's `$probe_args`; the install phase re-extracts just the makefile-selection flag via the `$probe_args_files` splat (the sibling of `$probe_args_vars`, which propagates only `VAR=value` assignments). So `make install` runs the same custom makefile rather than the in-tree default.
- **Forces the make probe to run.** The make probe normally backs off when a more-specific marker (`configure`, `CMakeLists.txt`, ...) is present, so it would never be *selected* on a tree like glibc's. Setting `makefile` opts the make probe back into contention (even past a back-off or a `disabled` entry) and implies `preferred = "make"`, so it wins selection. The custom makefile can therefore sit beside an in-tree build system without conflict.

The same install-phase propagation also applies to a hand-written `[probe_args] make = ["-f", "X"]` -- the `makefile` knob is the ergonomic, discoverable form and is additionally the signal that forces selection.

## No-probe handling

The dispatcher worker hard-errors when no probe applies to a recipe's source tree (`"no probe applied to <name> source tree -- pipeline produced 0 artefacts. ..."`). Prior to that change, the runner silently fell through to a "demo synthesis" path that emitted an empty placeholder pkg-meta -- a footgun that masked recipes producing zero files. With the make probe shipped, the no-probe case should be rare; recipes that legitimately need a build mechanism we don't have should add a new probe rather than rely on a fallback.
