# Build model

The build layer is hermetic, reproducible, and Rust-native.

## Sandbox

Builds run inside a sandbox enforced by:

- **userns** -- unprivileged user namespace; build runs as a fake-root without actual root capability.
- **pivot_root (hermetic builds)** -- when the build is given a buildroot, the sandbox pivot_roots into it inside the userns before landlock applies. See [`buildroot.md`](buildroot.md) for the full lifecycle.
- **landlock** -- declared filesystem allowlist; the build can read the source tree, write a staging dir, and nothing else.
- **seccomp** -- declared syscall allowlist; network calls and dangerous syscalls (mount, ptrace, etc.) are blocked by default.

No external dependency on bubblewrap. Rust crates: `rust-landlock`, `nix`, `seccompiler`. The sandbox lives in the `pkg-sandbox` crate.

## Build phases

Fixed phase sequence:

1. **configure** -- autotools `./configure`, cmake configure, meson setup, etc.
2. **build** -- make, ninja, cargo build.
3. **install** -- install into the staging directory under `DESTDIR=/`.

Each phase is sandboxed independently. Phase commands come from the build-system probe (autotools probe says `./configure --prefix=/usr`, cmake probe says `cmake -DCMAKE_INSTALL_PREFIX=/usr`, etc.). Per-package overrides can replace any phase. Any non-zero phase exit is a hard build failure.

A package's own test suite (`make check`, `cargo test`, ctest, meson test) is **not** one of these phases: it runs as a separate, non-fatal stage after the reproducibility gate, against the retained build tree, and its result is recorded but never blocks the build. See [`package-testing.md`](package-testing.md).

## Reproducibility

Reproducibility-as-CI-gate: every test build runs N times, byte-compared. Drift blocks merge.

Common sources of nondeterminism to fight:

- Timestamps in build output (overrides via `SOURCE_DATE_EPOCH`).
- RNG-seeded outputs (sphinx, javadoc, jar timestamps).
- Parallel-build determinism (`make -j` ordering effects).
- Locale leaks. Pin `LC_ALL=C.UTF-8` (overrides any `LC_*`/`LANG` a
  recipe or upstream Makefile sets; `C.UTF-8` keeps C collation with a
  UTF-8 charset, avoiding the ASCII corruption of plain `LC_ALL=C`).
- Kernel UID-namespace differences between builders.

### Build-path canonicalization

The primary mechanism is the sandbox **`/build` pivot**: `pkg-sandbox`
pivots the host scratch dir so every build sees a constant `/build`
regardless of where the worker placed it. `__FILE__`, debug paths, and
embedded `getcwd` results are therefore already constant across machines
without any per-toolchain flag plumbing -- the pivot is recipe- and
build-system-agnostic (cargo, meson, cmake, autotools alike). test-repro
deliberately varies the *host* scratch dir to catch paths that escape the
pivot (`/tmp`, sysroot, anything resolved before the pivot).

The GCC `-ffile-prefix-map` / `-fdebug-prefix-map` / `-fmacro-prefix-map`
family is therefore **complementary, not load-bearing**: useful only to
normalize the constant `/build` to a neutral string or to cover the rare
tool that records a non-pivoted absolute path. `-frandom-seed` is
independent of paths (it pins GCC/LTO random symbol names) and is
derived deterministically from the recipe name and version (see
[`toolchain-flags.md`](toolchain-flags.md)). Inject any of
these by *appending* to recipe `CFLAGS`/`CXXFLAGS`/`RUSTFLAGS`, never by
reserving the whole variable.

### Source-date epoch

`SOURCE_DATE_EPOCH` is **derived deterministically from the recipe NVR**,
much as `-frandom-seed` is (above) -- never stored, never an mtime.

The value is a pure function `epoch(name, version, release)`: a fixed
non-zero floor plus a bounded offset hashed from the `name-version-release`
string. Properties that fall out:

- **Recoverable offline.** Any reproducer has the NVR -- it *is* the
  package identity -- and recomputes the identical epoch. No field to
  read, no tarball to parse, no `git log`. This is what "trivially
  recovered by any user doing a reproducible build" requires.
- **Uniform across source kinds.** NVR exists for tarball, git,
  multi-source, and synthetic/source-less packages alike. The
  filesystem floor (no upstream archive) gets an epoch the same way
  groff does. A source-derived rule (newest tarball mtime, git committer
  date) cannot answer the source-less case and is rejected for that
  reason.
- **No bookkeeping on top of `release`.** The epoch is not a stored fact
  to curate; it rides the `release` bump you already make. Same NVR in,
  same epoch out, stable across reproductions; a `release` bump (a
  rebuild that is *allowed* to differ) rolls the epoch with it. There is
  no second field to increment.

**Must be non-zero.** Many tools gate their reproducible branch on a
truthy check, e.g. gropdf's `if ($ENV{SOURCE_DATE_EPOCH})` -- in Perl the
string `"0"` is false, so `SOURCE_DATE_EPOCH=0` silently falls back to
wall-clock and the build is non-reproducible (this is exactly how the
groff `doc` subpackage's generated PDFs drifted). The floor guarantees
`epoch > 0`; pinning `0` is treated as a bug, not a valid date.

Wiring: this replaces the placeholder `BuildEnv::source_date_epoch = 0`.
The value is injected as the reproducibility-reserved `SOURCE_DATE_EPOCH`
env var (recipes cannot set it via `[env]`; `probe_policy` exports it and
probes propagate it verbatim into `BuildPlan::env`).

### Package identity

The same NVR that derives the epoch is also exported verbatim, as
`DISTRO_PKG_NAME` / `DISTRO_PKG_VERSION` / `DISTRO_PKG_RELEASE`, to every build.

The epoch is a *hash* of the identity: it changes when the identity
changes, which is what a timestamp needs, but a build cannot read the
identity back out of it. A package that has to bake its own release
into an artifact -- the kernel, whose `CONFIG_LOCALVERSION` becomes
`uname -r`, and whose consumers key on that string -- needs the
release itself.

Every property claimed for the epoch above holds here unchanged, and
more simply: the values *are* the package identity, so there is
nothing to recompute, nothing stored, and nothing to curate on top of
`release`. Uniform across source kinds for the same reason -- an NVR
exists for a source-less package as much as for a tarball.

Reserved in `[env]` like `SOURCE_DATE_EPOCH`: a recipe that could
override them could make a build claim an identity that is not the one
it is published under. Wiring and the policy-version consequence are
in [`probe-config.md`](probe-config.md).

Debian's reproducible-builds project is a decade of evidence on what fails. Inherit their patches and methodology.

## Lua-5.4 escape hatch

For probes and overrides that need real logic, lua-5.4 is embedded via hand-bound C API (lives in `pkg-lua`). NOT via mlua -- direct binding gives smaller dep surface and full sandbox control.

The Rust->Lua API surface is small and audited:

```
source_tree() -> table              -- read-only file listing
detected_systems() -> table          -- list of probe names that applied
emit_package(name, files, deps, ...)
emit_warning(msg)
emit_license(spdx, files...)
```

Hand-rolled bindings against `lua_State*`, ~few hundred lines, fully auditable. Sandbox is direct: register only those functions, don't open `io` / `os` / `debug` / `package` / `require`. `lua_setallocf` for memory cap. Debug hook for instruction count.

Standardizing on lua-5.4 specifically (not 5.1, not 5.3, not luajit) sidesteps the version-drift footgun every Lua-embedding project hits.

## Inputs and outputs

Inputs:

- Source tree (one or more upstream tarballs, unpacked).
- Build dependencies, materialized into a buildroot. See [`buildroot.md`](buildroot.md) for the full model: `pkg-resolve` produces the closure, `compose-fhs` materializes it under a tmpdir target, `pkg-sandbox` pivot_roots into that tmpdir before landlock applies, `pkg-build` orchestrates. The very first buildroot (before Ur Project-native packages exist) is produced by `bootstrap-assets`, which converts upstream RPMs into the Ur Project format.
- Build phase plan (from probe).

Outputs:

- A staging directory tree containing the would-be-installed files.
- Per-file metadata (mode, size, hash) for manifest emission.
- Reproducibility artifacts (build log, environment hash, source hash).

The autobuilder's classify pass turns the staging tree into one or more subpackages by applying glob rules.
