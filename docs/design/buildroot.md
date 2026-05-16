# Buildroot

The buildroot is the directory tree that becomes `/` for the duration of one `pkg-build` invocation. It contains the build-dependency closure (compiler, headers, libraries, build tools) and nothing else, and is torn down at the end of the build.

[`build.md`](build.md) lists "build dependencies (other packages installed in the build environment)" as an input to `pkg-build` but is otherwise silent on where those packages live and how the build sees them. This document fills that gap.

## Why a separate concept

A buildroot looks identical to an FHS install -- a tree of packages materialized under a path. The difference is lifecycle, not layout:

- A **system install** is the target of `compose-fhs` at `/`; persistent state mutated over time by install transactions.
- A **buildroot** is the target of `compose-fhs` at `/tmp/buildroot-XXXX`; ephemeral, created from a closure on each build, torn down after.

Treating them as one materialization primitive with different target paths is deliberate. Spinning a parallel `pkg-buildroot` crate that duplicates the materializer would be the "almost the same" cross-crate logic anti-pattern (see workspace `CLAUDE.md`).

## Ownership

| Concern | Owner |
|---|---|
| Compute the build-dep closure | `pkg-resolve` |
| Materialize a closure into a directory | `compose-fhs` (with `target_root` parameter) |
| Pivot the sandbox into that directory | `pkg-sandbox` (with `root_dir` option on `SandboxSpec`) |
| Orchestrate the full lifecycle for one build | `pkg-build` |
| Provide the first buildroot before urlinux-native packages exist | `bootstrap-assets` (a build-asset component) |

There is no new `pkg-buildroot` Cargo crate. The orchestration is a small pipeline inside `pkg-build`.

## Lifecycle

```
Recipe declares build-deps
  -> pkg-resolve.closure(build_deps) -> Vec<PackageRef>
    -> create tmpdir as $BUILDROOT
      -> compose-fhs.open_at(state_root, $BUILDROOT)
                   .install_closure(closure)
        -> for each phase in [configure, build, check, install]:
             pkg-sandbox.spawn_command(SandboxSpec {
               root_dir: Some($BUILDROOT),
               fs_allow: [/build, /staging, ...],   // post-pivot paths
               syscall_allow: SyscallProfile::Build,
               net: NetMode::None,
               ...
             }, phase_command)
      -> tear down $BUILDROOT
```

The buildroot tmpdir lives on the host filesystem in a location chosen by `pkg-build`. It is owned by the unprivileged builder user; the sandbox userns maps that uid to fake-root inside.

## Pivot order inside the sandbox

When `SandboxSpec.root_dir = Some(path)`, `pkg-sandbox` performs pivot_root inside the unprivileged userns **before** landlock applies. The required order is:

1. Fork into the userns; set up uid/gid maps; mark mounts private (`mount(NULL, "/", NULL, MS_REC|MS_PRIVATE, NULL)`).
2. Bind-mount `root_dir` to itself with `MS_BIND | MS_REC` (pivot_root requires the new root to be a mount point distinct from its parent).
3. `pivot_root(root_dir, root_dir/.oldroot)`; `chdir("/")`.
4. `umount2("/.oldroot", MNT_DETACH)`; `rmdir("/.oldroot")`.
5. Apply landlock ruleset (paths are now relative to the pivoted view).
6. `PR_SET_NO_NEW_PRIVS`.
7. Apply seccomp BPF filter.
8. `execve` the build command.

Landlock paths must be expressed in the post-pivot view, not the host view -- attempting to allow a host path post-pivot would either resolve into the buildroot (silently mis-granting) or fail to resolve at all. The `pkg-sandbox` API treats `FsRule` paths as relative to `root_dir` when `root_dir` is set, and validates resolution at spec-build time.

Network namespace and seccomp are independent of the pivot; they apply equally whether or not `root_dir` is set.

The `pivot_root`, `mount`, and `umount2` syscalls are required for the setup itself, before seccomp engages. They are not part of `SyscallProfile::Build`; they happen between the userns clone and the seccomp install. The Build profile remains unchanged.

## Reproducibility

A buildroot materialized from a fixed closure of reproducible packages is itself reproducible -- the same closure materialized twice produces a byte-identical tree (modulo filesystem-level metadata noise like atime, which is excluded from the manifest). This composes cleanly with `pkg-build`'s reproducibility-as-CI-gate: the gate runs the full pipeline twice (materialize buildroot + run all phases + capture staging), the buildroot is identical both times, and the staging tree's reproducibility is the load-bearing claim.

If the closure resolves differently across runs (version drift), the buildroot drifts. Closures are pinned by `pkg-resolve` against the same repository snapshot used by the recipe -- not against "latest available."

## Stage0 bootstrap: literal RPMs

The first urlinux-native buildroot cannot be built by `pkg-build` because `pkg-build` needs a buildroot to run. This is the standard distro bootstrap problem. The solution is a build-asset component, `bootstrap-assets/`, that produces a set of urlinux-format packages by **converting upstream RPMs** from a pinned Fedora release.

Why RPMs specifically:

- The conversion is purely transformational. `rpm2cpio` is deterministic; the cpio stream is repacked into a urlinux `tar.zst` and a manifest is synthesized from the rpm's file list and content hashes. No build is performed.
- Fedora RPMs are signed by a well-known Fedora release key. Trust is rooted by the human who runs the conversion verifying that signature once, then signing the converted urlinux package with a stage0 key.
- The set required to bootstrap a Rust toolchain + glibc + binutils + autotools + cmake + meson is small enough (~50-100 packages) to enumerate by hand.

The output of `bootstrap-assets` is a directory of urlinux-format packages that `compose-fhs` can materialize like any other closure. From that point onward, `pkg-build` runs hermetically; the rebuilt versions of those same packages (now urlinux-native, built from upstream source by `pkg-build` itself) replace the stage0 set, and the stage0 imports are retired.

The conversion pipeline is reproducible (`rpm2cpio` + `tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@$SOURCE_DATE_EPOCH | zstd --long`). It is gated by the same N-times-byte-identical CI check as every other build-asset recipe per [`testing.md`](testing.md) -- no carve-out for stage0.

`bootstrap-assets/` follows the standard build-asset shape from [`build-assets.md`](build-assets.md): `STATUS.toml`, `hashes.toml`, `recipes/<pkg>.toml` per converted RPM, `scripts/build.sh` and `scripts/verify.sh`, `keys/` for the stage0 signing key, `out/` gitignored.

The full stage0 -> stage1 -> stage2 -> native progression and the fixed-point check that proves urlinux is self-hosting live in [`bootstrap-rebuild.md`](bootstrap-rebuild.md). This document only specifies the seed (stage0) and the buildroot mechanics; how the autobuilder pipeline chains the stages and proves convergence is specified there.

## Dependency-graph impact

`pkg-build`'s core (sandbox + phase runner) stays at Tier 1 -- it depends only on `pkg-format` and `pkg-sandbox`. The hermetic-mode wiring depends on `pkg-resolve` (Tier 1) and `compose-fhs` (Tier 4), so the hermetic path comes online at Tier 5. Until then, `pkg-build` runs against either:

- a pre-built buildroot path supplied by the caller (the `bootstrap-assets` stage0 use case, or an integration test that hands `pkg-build` a fixture path), or
- the host sysroot, with landlock allowlisting toolchain paths under `/usr/bin`, `/usr/lib`, etc. -- explicitly non-hermetic, for early testing only.

`pkg-build`'s MVP definition is "the sandboxed phase runner with a working configure/build/check/install loop." It does not require hermetic buildroots. The **hermetic milestone** is a separate, later checkpoint: "the same loop runs against a buildroot whose hash is pinned by `pkg-resolve` and materialized by `compose-fhs`, with no host paths in the landlock allowlist."

This split keeps `pkg-build` shippable as a unit and prevents the build path from blocking behind `compose-fhs`.

## API contract summary

- `compose-fhs::FhsComposer::open_at(state_root: &Path, target_root: &Path) -> Result<FhsComposer, Error>` -- materialize at `target_root` instead of `/`. The current `open(state_root)` becomes equivalent to `open_at(state_root, Path::new("/"))`.
- `pkg-sandbox::SandboxSpec.root_dir: Option<PathBuf>` -- if `Some`, pivot_root into that directory before landlock applies. Note: `pkg-sandbox` is currently `api_stable = true`; this addition is additive at the type level (new field, defaults to `None`), but breaks any existing struct-literal construction. Use `#[non_exhaustive]` or a builder pattern; mark the change in the component's CHANGELOG.
- `pkg-build::BuildPlan.buildroot: Option<PathBuf>` -- if `Some`, `pkg-build` pivots the sandbox into that path; if `None`, the build runs against the host (landlock-restricted) sysroot. Hermetic-mode wiring -- closure resolution and materialization -- happens above the `BuildPlan` level (a higher-level `pkg-build::build_hermetic(recipe, repo_snapshot)` helper), so `BuildPlan` itself sees only a directory.

## What this is NOT

- Not a new `pkg-buildroot` Cargo crate. The orchestration lives in `pkg-build`; the materialization lives in `compose-fhs`.
- Not a chroot helper. The pivot belongs to `pkg-sandbox` because it is part of the same userns + pivot + landlock + seccomp sequence.
- Not a substitute for `compose-fhs`. The buildroot uses `compose-fhs` at a different target path; it does not replicate the materializer.
- Not negotiable on reproducibility. The buildroot is reproducible because its inputs are; the stage0 RPM-conversion pipeline is reproducible because its transformations are.

## See also

- [`build.md`](build.md) -- build phases and sandbox model.
- [`build-assets.md`](build-assets.md) -- generic build-asset component lifecycle.
- [`testing.md`](testing.md) -- reproducibility-as-CI-gate, real-kernel escape tests.
- [`../components/pkg-build.md`](../components/pkg-build.md) -- buildroot orchestration role.
- [`../components/pkg-sandbox.md`](../components/pkg-sandbox.md) -- `root_dir` field and pivot order.
- [`../components/compose-fhs.md`](../components/compose-fhs.md) -- `target_root` parameter.
- [`../components/pkg-resolve.md`](../components/pkg-resolve.md) -- closure computation for build-deps.
- `../bootstrap-assets/README.md` -- stage0 RPM-conversion pipeline.
