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
| Overlay that closure and pivot to a canonical build path | `pkg-sandbox` (`sysroot` + `work_dir` options on `SandboxSpec`) |
| Orchestrate the full lifecycle for one build | `pkg-build` |
| Provide the first buildroot before Ur Project-native packages exist | `bootstrap-assets` (a build-asset component) |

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
               sysroot: Some($BUILDROOT),       // bind the closure's /usr,/etc over the child's
               work_dir: Some($BUILD_SCRATCH),  // source/build tree, surfaced at the fixed /build
               fs_allow: [/build, /usr, ...],   // landlock rules in the post-setup view
               syscall_allow: SyscallProfile::Build,
               net: NetMode::None,
               ...
             }, phase_command)
      -> tear down $BUILDROOT
```

The buildroot tmpdir lives on the host filesystem in a location chosen by `pkg-build`. It is owned by the unprivileged builder user; the sandbox userns maps that uid to fake-root inside.

### The closure is over runtime Requires, not just the declared names

`pkg-resolve.closure(build_deps)` is a **transitive runtime closure**, not a flat expansion of the recipe's `[build_deps]` names. A build tool must be able to *run*, so the buildroot must carry each build dep **and every package its runtime `Requires` reach** -- `package:` coordinate edges and `soname:` capabilities alike. Concretely: a recipe with `host_only = ["dejagnu"]` gets not only `dejagnu`, but `dejagnu`'s `extra_requires` (`expect/bin`), and `expect`'s `soname:libtcl8.6.so` provider (`tcl/lib`). Omit any hop and `runtest` fails to exec with a missing-library or missing-interpreter error, even though the provider exists in the registry. Selection is by named pointer (an exact N-V-R per name, [`closure-resolution.md`](closure-resolution.md)), so the closure is reproducible.

The dispatcher's worker realizes this outside the `compose-fhs` path above: it materializes a floor (wholesale seed or curated `[floor].base`), layers the recipe's direct `needed`/`host_only`/probe-tool deps, then runs `pkg-resolve` to close that seed set under runtime `Requires` against the pinned overlay+floor chain -- staging any provider the floor does not already carry, with the floor treated as already-installed state (so floor-provided deps are never restaged). A provider that cannot be resolved is a hard error, never a silent omission. A build dep declared with a bare (non-coordinate) `package` capability is unsatisfiable here; the recipe linter (`deps-bare-package`) rejects it at authoring time (see [`recipes.md`](recipes.md), [`format.md`](format.md)).

A contributor's `pkg build` cannot read the dispatcher's `buildroot.toml`, so the floor reaches it as a published set: `+build` carries `[floor].base`, and `+build-<probe>` carries a probe's `[probe_tools]` entry. The client resolves floor, probe tools and the recipe's build deps as one closure against its configured chain and composes it with compose-fhs ([`pkg-cli.md`](../components/pkg-cli.md), "Local builds"). Until the dispatcher reads its floor from the same sets, `buildroot.toml` and the sets are kept in step by hand.

### Floor vs build deps: two levers, different scopes

`[floor].base` and a recipe's `[build_deps]` are not interchangeable, and the difference is a scope difference by design:

- **`[floor].base` resolves against the FLOOR CHAIN ONLY** -- the target repo's `buildroot_repo`, then that repo's own `buildroot_repo`, transitively, nearest-first; never the overlay's registry output for *this* build, never the closure store. It is the *permanent* compile-time base every build floors on, so its provenance must root in blessed, signed, non-churning bytes -- which every chain member is, being a published repo that was itself built and signed before this build started. A name added to `[floor].base` therefore does nothing until that name exists somewhere in the chain, which usually means forging the next buildroot generation (`Buildroot-(N+1).x` wave). `[floor].base` is not a hotfix lever.

  The chain matters because a buildroot repo is not always a complete buildroot. A bootstrap round's leg floors on one *complete* prior leg, so its chain resolves entirely at the nearest member and the deeper members are never consulted. A federated consumer node is the layered case: its `stage-dev` floors on `Common`, which floors on `Base`, which floors on `Buildroot-N.R`, and `Common` carries only its own layer -- no `glibc`, no `gcc`, no `bash`. Resolving `[floor].base` against the nearest member alone yields an EMPTY floor there: every entry warn-and-skips, the sysroot has no `/etc/passwd`, and every build dies at publish. Each installed package's actual origin repo is named in the assembled-sysroot listing (`+ Base:glibc/lib-...`), so a fall-through to a lower layer is visible in the build log rather than silent.

- **`[build_deps].needed`/`host_only` resolve against the full overlay+floor chain** (`[closure store, <this repo>, <floor-chain repos nearest-first...>]`). For the `base` registry that is `[closure store, Base, Buildroot-N.R]`; a repo that floors on another (e.g. `Common` flooring on `Base`, see [`catalog.md`](catalog.md)) inserts the deeper floor-chain repos above the floor, nearest-first, so a build there resolves a dep a lower floor-chain repo provides without rebuilding it. The floor chain is the same mechanism on every node, bootstrap or layered: the repos reached by transitive `buildroot_repo` edges supply the overlay closure. This is the lever for "a specific build needs a package the frozen base does not carry yet": declare it per-recipe and it is pulled from the overlay today, no new buildroot generation required.

So: *unbreak a build now* -> declare a `[build_deps]`; *add to the permanent base* -> it lands in the next buildroot generation. A bare `[floor].base` entry no chain member carries (or one whose only subpackages are build-irrelevant) contributes nothing and is skipped with a stderr warning naming the whole chain that was consulted -- the same warn-and-skip the explicit `name/subpkg` form gets on a miss -- so a premature or stale entry is visible, not a silent no-op.

What the floor stages is readable without the config: `GET /api/v1/buildroot/floor[?repo=<stage repo>]` (Viewer) answers the floor repo the target resolves to, whether it floors wholesale, each `[floor].base` entry expanded to the subpackages it stages (a bare name: `bin`/`data`/`lib`, pkg-sysroot's needed-host rule; a `name/subpkg` coordinate: itself), the build-relevant subpackages the chain carries for each floor package, and `[probe_tools]`. The difference between the last two is what a recipe gains by naming a floor package in `[build_deps]` -- typically `dev`/`staticdev`: headers, `pkg.m4`, `ltdl.m4`, `liby.a`. Designer serves it to recipe agents as the `build_floor` tool, and its lint warns `deps-restates-floor` on a `[build_deps]` entry that gains nothing ([`recipes.md`](recipes.md)).

## NSS tables: `/etc/passwd` and `/etc/group`

The sandbox binds `<buildroot>/etc` over the child's `/etc`, so name-based lookups during a build (`chgrp tty`, `install -o mail`, `getgrnam`) resolve against the buildroot's own `/etc/group` and `/etc/passwd` -- not the host's. A self-hosted floor ships no such tables (only the Fedora stage0 seed's `setup` package did, which used to mask their absence). Instead they are generated, on the host and outside the sandbox, from the floor's own `usr/lib/sysusers.d/*.conf`:

```
systemd-sysusers --root=$BUILDROOT
```

run once after the closure is materialized and before the sandbox launches. `--root` prefixes both systemd-sysusers' config search paths and its output paths, so it reads the floor's snippets (e.g. systemd's `basic.conf`, which declares `g tty 5`) and writes `<buildroot>/etc/{passwd,group,shadow,gshadow}`. The pass is idempotent and additive -- safe on a floor that already carries an `/etc/group` -- and is the build-layer analogue of `compose-core`'s `apply_drops` (see [`composition.md`](composition.md)). A self-hosted floor ships `/etc/{shadow,gshadow}` at mode 0000; systemd-sysusers must open them to merge new entries, but the unprivileged builder cannot open a 0000 file (only `CAP_DAC_OVERRIDE` bypasses the bits). The pass therefore runs under `unshare --map-root-user`, mapping the builder to root in a user namespace so the open succeeds; sysusers rewrites the tables back at 0000. The host systemd-sysusers is used deliberately -- a floor need not ship systemd at all. Host requirement: the build host must provide both `systemd-sysusers` and the util-linux `unshare` (alongside the `/etc/subuid`/`/etc/subgid` requirement for multi-range userns); the systemd-sysusers binary path may be overridden with `UR_SYSUSERS_BIN`.

The pass then appends a `build-operator` row for uid/gid 1000 to both tables, the fixed id every non-install phase runs as (`pkg_build::BUILD_UID`), so a `getpwuid(getuid())` self-check (openssh, gpg-error's tests) resolves instead of fatal-exiting. Both steps are one function, `pkg_build::build_users`, which the dispatcher's worker, `pkg build` and `pkg provenance rebuild` all call: a replay sees the tables its build saw.

## Filesystem setup inside the sandbox

`pkg-sandbox` does not pivot into the buildroot directory itself. Instead two independent knobs shape the child's filesystem (full mechanics in [`../components/pkg-sandbox.md`](../components/pkg-sandbox.md)), and the build always runs at a fixed, host-invariant `/build` path:

- **`sysroot: Some($BUILDROOT)`** -- in a fresh, private mount namespace, bind-mount the closure's `<buildroot>/usr` -> `/usr` and `<buildroot>/etc` -> `/etc` over the child's view, so the build sees the materialized toolchain rather than the host's. On usrmerged hosts the `/bin`, `/sbin`, `/lib`, `/lib64` symlinks follow into the bound `/usr`.
- **`work_dir: Some($BUILD_SCRATCH)`** -- `pivot_root` into a fresh tmpfs root that exposes the source/build tree at `/build`, so embedded build paths are byte-identical across hosts and across the repro gate's two attempts.

The pivot happens inside the unprivileged userns **before** landlock and seccomp. The required order in `pre_exec` is: set up uid/gid maps, mark mounts private, build the new tmpfs root (mkdir `/usr` `/etc` `/proc` `/dev` `/tmp` `/build` `/oldroot`; bind `/usr` `/etc` `/dev` -- from `sysroot` when set; fresh `proc` and `tmpfs`; bind `$BUILD_SCRATCH` -> `/build`), `pivot_root` and detach `/oldroot`, then apply landlock, `PR_SET_NO_NEW_PRIVS`, seccomp, and `execve`.

Landlock `fs_allow` rules take effect in this post-setup view (e.g. `/build`, `/usr`). `pkg-sandbox` does not rebase or reject host-form paths -- the caller supplies paths valid in the pivoted view; `validate()` checks only that each is absolute, NUL-free, and unique.

Network namespace and seccomp are independent of the filesystem setup; they apply equally whether or not `sysroot`/`work_dir` are set.

The `pivot_root`, `mount`, and `umount2` syscalls are required for the setup itself, before seccomp engages. They are not part of `SyscallProfile::Build`; they happen between the userns clone and the seccomp install. The Build profile remains unchanged.

## Reproducibility

A buildroot materialized from a fixed closure of reproducible packages is itself reproducible -- the same closure materialized twice produces a byte-identical tree (modulo filesystem-level metadata noise like atime, which is excluded from the manifest). This composes cleanly with `pkg-build`'s reproducibility-as-CI-gate: the gate runs the full pipeline twice (materialize buildroot + run all phases + capture staging), the buildroot is identical both times, and the staging tree's reproducibility is the load-bearing claim.

If the closure resolves differently across runs (version drift), the buildroot drifts. Closures are pinned by `pkg-resolve` against the same repository snapshot used by the recipe -- not against "latest available."

## The `Seed`: literal RPMs (cold-start)

The first Ur Project-native buildroot cannot be built by `pkg-build` because `pkg-build` needs a buildroot to run. This is the standard distro bootstrap problem. The solution is a build-asset component, `bootstrap-assets/`, that produces the `Seed` repo: a set of Ur Project-format packages by **converting upstream RPMs** from a pinned Fedora release.

Why RPMs specifically:

- The conversion is purely transformational. `rpm2cpio` is deterministic; the cpio stream is repacked into an Ur Project `tar.zst` and a manifest is synthesized from the rpm's file list and content hashes. No build is performed.
- Fedora RPMs are signed by a well-known Fedora release key. Trust is rooted by the human who runs the conversion verifying that signature once, then signing the converted Ur Project package with the `Seed` hot key.
- The set required to bootstrap a Rust toolchain + glibc + binutils + autotools + cmake + meson is small enough (~50-100 packages) to enumerate by hand.

The output of `bootstrap-assets` is the `Seed` repo (`kind = seed`): a directory of Ur Project-format packages that `compose-fhs` can materialize like any other closure. Because its package names are Fedora-named (`ncurses-libs`, not our `ncurses`), `Seed` is floored *wholesale* -- the whole repo becomes the build floor -- whereas a native repo floors on the curated `[floor].base`. From `Seed`, `pkg-build` forges the first native base (`Buildroot-1.x` wave); the rebuilt, Ur Project-native versions of those same packages then *are* the native base, and `Seed` is demoted to cold-start only.

The conversion pipeline is reproducible (`rpm2cpio` + `tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@$SOURCE_DATE_EPOCH | zstd --long`). It is gated by the same N-times-byte-identical CI check as every other build-asset recipe per [`testing.md`](testing.md) -- no carve-out for the seed.

`bootstrap-assets/` follows the standard build-asset shape from [`build-assets.md`](build-assets.md): `STATUS.toml`, `hashes.toml`, `recipes/<pkg>.toml` per converted RPM, `scripts/build.sh` and `scripts/verify.sh`, `keys/` for the `Seed` signing key, `out/` gitignored.

The full `Seed -> Buildroot-N.M -> base` progression and the fixed-point check that proves the Ur Project is self-hosting live in [`bootstrap-rebuild.md`](bootstrap-rebuild.md). This document only specifies the seed and the buildroot mechanics; how the autobuilder pipeline chains the rounds and proves convergence is specified there.

## Dependency-graph impact

`pkg-build`'s core (sandbox + phase runner) stays at Tier 1 -- it depends only on `pkg-format` and `pkg-sandbox`. The hermetic-mode wiring depends on `pkg-resolve` (Tier 1) and `compose-fhs` (Tier 4), so the hermetic path comes online at Tier 5. Until then, `pkg-build` runs against either:

- a pre-built buildroot path supplied by the caller (the `bootstrap-assets` stage0 use case, or an integration test that hands `pkg-build` a fixture path), or
- the host sysroot, with landlock allowlisting toolchain paths under `/usr/bin`, `/usr/lib`, etc. -- explicitly non-hermetic, for early testing only.

`pkg-build`'s MVP definition is "the sandboxed phase runner with a working configure/build/check/install loop." It does not require hermetic buildroots. The **hermetic milestone** is a separate, later checkpoint: "the same loop runs against a buildroot whose hash is pinned by `pkg-resolve` and materialized by `compose-fhs`, with no host paths in the landlock allowlist."

This split keeps `pkg-build` shippable as a unit and prevents the build path from blocking behind `compose-fhs`.

## API contract summary

- `compose-fhs::FhsComposer::open_at(state_root: &Path, target_root: &Path) -> Result<FhsComposer, Error>` -- materialize at `target_root` instead of `/`. The current `open(state_root)` becomes equivalent to `open_at(state_root, Path::new("/"))`.
- `pkg-sandbox::SandboxSpec.sysroot: Option<PathBuf>` and `SandboxSpec.work_dir: Option<PathBuf>` -- `sysroot` binds the buildroot's `/usr`,`/etc` over the child; `work_dir` pivot_roots into a fresh tmpfs surfacing the build tree at `/build`. Both default to `None` (host root visible, landlock-restricted). These shipped as additive fields on the `api_stable = true` struct.
- `pkg-build::BuildPlan.buildroot: Option<PathBuf>` -- if `Some`, `pkg-build` pivots the sandbox into that path; if `None`, the build runs against the host (landlock-restricted) sysroot. Hermetic-mode wiring -- closure resolution and materialization -- happens above the `BuildPlan` level (a higher-level `pkg-build::build_hermetic(recipe, repo_snapshot)` helper), so `BuildPlan` itself sees only a directory.

## What this is NOT

- Not a new `pkg-buildroot` Cargo crate. The orchestration lives in `pkg-build`; the materialization lives in `compose-fhs`.
- Not a chroot helper. The pivot belongs to `pkg-sandbox` because it is part of the same userns + pivot + landlock + seccomp sequence.
- Not a substitute for `compose-fhs`. The buildroot uses `compose-fhs` at a different target path; it does not replicate the materializer.
- Not negotiable on reproducibility. The buildroot is reproducible because its inputs are; the stage0 RPM-conversion pipeline is reproducible because its transformations are.

## See also

- [`build.md`](build.md) -- build phases and sandbox model.
- [`build-assets.md`](build-assets.md) -- generic build-asset component lifecycle.
- [`buildroot-attestation.md`](buildroot-attestation.md) -- the signed, content-addressed per-build record of exactly which buildroot inputs went into an artifact.
- [`testing.md`](testing.md) -- reproducibility-as-CI-gate, real-kernel escape tests.
- [`../components/pkg-build.md`](../components/pkg-build.md) -- buildroot orchestration role.
- [`../components/pkg-sandbox.md`](../components/pkg-sandbox.md) -- `sysroot`/`work_dir` fields and filesystem setup order.
- [`../components/compose-fhs.md`](../components/compose-fhs.md) -- `target_root` parameter.
- [`../components/pkg-resolve.md`](../components/pkg-resolve.md) -- closure computation for build-deps.
- `../bootstrap-assets/README.md` -- stage0 RPM-conversion pipeline.
