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
3. **check** -- make check, cargo test (run by default; can be disabled per-package).
4. **install** -- install into the staging directory under `DESTDIR=/`.

Each phase is sandboxed independently. Phase commands come from the build-system probe (autotools probe says `./configure --prefix=/usr`, cmake probe says `cmake -DCMAKE_INSTALL_PREFIX=/usr`, etc.). Per-package overrides can replace any phase.

## Reproducibility

Reproducibility-as-CI-gate: every test build runs N times, byte-compared. Drift blocks merge.

Common sources of nondeterminism to fight:

- Timestamps in build output (overrides via `SOURCE_DATE_EPOCH`).
- RNG-seeded outputs (sphinx, javadoc, jar timestamps).
- Parallel-build determinism (`make -j` ordering effects).
- Locale leaks (`LANG=C.UTF-8` always).
- Kernel UID-namespace differences between builders.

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
- Build dependencies, materialized into a buildroot. See [`buildroot.md`](buildroot.md) for the full model: `pkg-resolve` produces the closure, `compose-fhs` materializes it under a tmpdir target, `pkg-sandbox` pivot_roots into that tmpdir before landlock applies, `pkg-build` orchestrates. The very first buildroot (before urlinux-native packages exist) is produced by `bootstrap-assets`, which converts upstream RPMs into urlinux format.
- Build phase plan (from probe).

Outputs:

- A staging directory tree containing the would-be-installed files.
- Per-file metadata (mode, size, hash) for manifest emission.
- Reproducibility artifacts (build log, environment hash, source hash).

The autobuilder's classify pass turns the staging tree into one or more subpackages by applying glob rules.
