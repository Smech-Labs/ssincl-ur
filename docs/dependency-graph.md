# Component dependency graph

Ordering and parallelism reference for the Ur Project component crates. Read alongside [`ARCHITECTURE.md`](ARCHITECTURE.md) and the per-component specs in [`components/`](components/).

The intent is to make work splittable: identify what blocks what, what can proceed in parallel, and what's safe to delegate first.

## Topological tiers

Components in the same tier can be developed in parallel -- they have no dependencies on each other. Higher-numbered tiers transitively depend on lower ones.

### Tier 0 -- foundations (no internal Rust dependencies)

Can all start on day one, in parallel.

| Component | Notable external dep | Sizing |
|---|---|---|
| `pkg-format` | -- | M (4w) |
| `pkg-sandbox` | rust-landlock, nix, seccompiler | M (4w) |
| `pkg-strip` | object, eu-strip (elfutils, build-time) | S (2w) |
| `pkg-lua` | lua-5.4 (vendored C library) | M (3w) |
| `triggers-core` | -- | M (3w) |
| `autobuilder-patch` | -- | S (2w) |
| `autobuilder-license` | askalono | S (2w) |
| `autobuilder-cve` | rusqlite | S (3w) |
| `autobuilder-malware` | rusqlite | M (4w) |
| `test-vm` | RETIRED -- VM testing moved to the external `ur-test` harness | -- |
| `test-fuzz` | cargo-fuzz | M (3w) |
| `test-corpus` | -- | continuous |
| `test-mutation` | cargo-mutants | S (2w) |
| `test-coverage` | tarpaulin / cargo-llvm-cov | S (1w) |
| `manifest-diff-ui` | RETIRED -- superseded by `dispatch-web` | -- |
| `autobuilder-api` | -- | S (2w) |
| `mcp-stdio` | serde_json | XS (2d) |
| `uds-http` | httparse, deploy-env | S (1w) |
| `uds-http-testserver` | uds-http | XS (test-only) |
| `elf-read` | object | XS (2d) |
| `deploy-env` | -- | XS (1d) |
| `net-proxy` | ureq, url, log | XS (2d) |
| `system-tls` | ureq, rustls, log | XS (1d) |
| `version-stamp` | -- (build-time `git describe`) | XS (1d) |
| `registry-git` | -- (the `git` binary at runtime) | XS (2d) |

### Tier 1 -- depend on Tier 0 only

| Component | Depends on |
|---|---|
| `pkg-sign` | pkg-format |
| `pkg-payload` | pkg-format |
| `pkg-state` | pkg-format |
| `pkg-resolve` | pkg-format |
| `pkg-build` (core) | pkg-format, pkg-sandbox, pkg-strip |
| `triggers-runner` | triggers-core, pkg-sandbox |
| `autobuilder-classify` | pkg-format |
| `repo-search` | pkg-format (+ rusqlite/FTS5) |
| `cve-mcp` | autobuilder-cve, mcp-stdio, dispatch-token |
| `malware-mcp` | autobuilder-malware, mcp-stdio, uds-http, dispatch-token |

`pkg-build`'s core (sandbox + phase runner) is Tier 1. Its **hermetic-build mode** -- which materializes a buildroot via `compose-fhs` from a `pkg-resolve` closure -- requires `compose-fhs` (Tier 4) and so comes online at Tier 5. The component itself doesn't move tiers; the feature does. See [`design/buildroot.md`](design/buildroot.md).

### Tier 2

| Component | Depends on |
|---|---|
| `pkg-tuf` | pkg-format, pkg-sign |
| `pkg-gc` | pkg-state |
| `test-repro` | pkg-build, pkg-sandbox |

### Tier 3

| Component | Depends on |
|---|---|
| `pkg-tar` | pkg-format, pkg-payload, pkg-tuf |
| `pkg-install` | pkg-format, pkg-state, pkg-resolve, pkg-gc, pkg-payload, triggers-runner |
| `autobuilder-core` | pkg-format, pkg-build, pkg-lua, autobuilder-classify, autobuilder-license, autobuilder-patch, triggers-core, net-proxy, system-tls |
| `compose-core` | pkg-format, pkg-payload, pkg-resolve, triggers-runner |
| `repo-server` | pkg-format, pkg-tuf |
| `catalog` | pkg-sign, pkg-tuf, pkg-format |

### Tier 4

| Component | Depends on |
|---|---|
| `compose-fhs` | compose-core, pkg-install |
| `compose-slice` | compose-core, pkg-sign |
| `compose-squashfs` | compose-core, pkg-install, pkg-resolve |
| `autobuilder-probe-*` (x11) | autobuilder-core, pkg-build, pkg-format |
| `autobuilder-deps` | autobuilder-core (recipe parsing), pkg-format |
| `compose-registry` | compose-core, pkg-format, pkg-resolve, pkg-tuf |
| `upstream-watcher` | designer (designer-mcp tool surface) |
| `dispatcher` | autobuilder-core, autobuilder-deps, autobuilder-api, pkg-format, pkg-sign, pkg-tuf, repo-search, net-proxy, system-tls |
| `cve-watcher` | autobuilder-cve, autobuilder-rebuild, repo-server (promoted-set read) |
| `submission-ui` | autobuilder-core, manifest-diff-ui |
| `removal-workflow` | pkg-resolve, repo-server |

### Cross-tier features (modes added to existing components)

Features that activate when a higher-tier dependency comes online, without moving the host component up a tier:

| Feature | Host component | Depends on |
|---|---|---|
| `build_hermetic` -- hermetic buildroot via materialized closure | pkg-build (Tier 1 core) | pkg-resolve (Tier 1), compose-fhs (Tier 4) |

See [`design/buildroot.md`](design/buildroot.md) for the full hermetic-build model.

### Tier 5

| Component | Depends on |
|---|---|
| `compose-oci` | compose-slice |
| `compose-disk` | compose-slice |
| `autobuilder-rebuild` | pkg-format, autobuilder-deps, repo-server (via trait) |
| `signing-farm-controller` | autobuilder-core, autobuilder-rebuild, pkg-build, pkg-tuf, pkg-sign, repo-server |

### Tier 6

| Component | Depends on |
|---|---|
| `autobuilder-abi-symbols` | pkg-format, autobuilder-rebuild, `object` crate |
| `pkg-cli` | (essentially everything) |

## High-level shape

```
                     pkg-format -----------------------------+
                          |                                  |
              +------+----+----+-------+-------+             |
              v      v         v       v       v             |
          pkg-sign  pkg-state  pkg-payload  pkg-resolve       |
              |      |              |       |                |
              v      v              |       |                |
          pkg-tuf   pkg-gc          |       |                |
              |      |              |       |                |
              |      +--+-----------+-------+                |
              |         v                                    |
              |     pkg-install <-- triggers-runner          |
              |         |              ^                     |
              |         |              |                     |
              |         |          triggers-core             |
              |         |                                    |
              |         |        pkg-sandbox, pkg-strip -----+
              |         |                  |                 |
              |         |                  v                 |
              |         |              pkg-build             |
              |         |                  |                 |
              |         |                  |                 |
              |         |      pkg-lua ----+                 |
              |         |      autobuilder-classify ---------+
              |         |      autobuilder-license           |
              |         |      autobuilder-patch ------------+
              |         |                  |                 |
              |         |                  v                 |
              |         |            autobuilder-core ------> autobuilder-probe-* (11)
              |         v                                    |
              |     compose-core <----------------------- pkg-resolve, pkg-payload
              |         |
              |         +--> compose-fhs
              |         +--> compose-squashfs
              |         +--> compose-slice --> compose-oci
              |         |                  +-> compose-disk
              v
          repo-server <-- (signing-farm-controller, removal-workflow)
              |
              v
          pkg-cli (top of the stack)
```

## Critical path (longest chain to a bootable image)

```
pkg-format
  -> pkg-payload, pkg-state, pkg-resolve            (Tier 1; parallel)
  -> pkg-gc                                         (Tier 2)
  -> pkg-install                                    (Tier 3; needs triggers-runner too)
  -> compose-core                                   (Tier 3)
  -> compose-slice                                  (Tier 4)
  -> compose-disk                                   (Tier 5)
  -> pkg-cli image subcommand                       (Tier 6)
```

Roughly 6 dependency tiers between starting and a self-bootable image. With testing investment per [`design/testing.md`](design/testing.md), that's ~30-40 weeks of focused work.

## Independent parallel tracks

Once Tier 0 is stable (~weeks 1-6), these can proceed without blocking each other:

| Track | Components | Notes |
|---|---|---|
| **A. Install path** | pkg-state -> pkg-gc -> pkg-install | Uses pkg-resolve, pkg-payload from Tier 1. |
| **B. Build path** | pkg-build (Tier 1) | Needs pkg-sandbox + pkg-format from Tier 0. |
| **C. Autobuilder shape** | autobuilder-classify / license / patch -> autobuilder-core | Probes come after. |
| **D. Trust + repo** | pkg-tuf -> repo-server | Independent of install/build. |
| **E. Triggers** | triggers-runner | Needs only pkg-sandbox + triggers-core. |
| **F. Frontend** | -- | (`manifest-diff-ui` retired; its review-diff lives in `dispatch-web`.) |
| **G. Test infra** | test-fuzz, test-corpus, test-mutation, test-coverage | Build alongside components they support. (`test-vm` retired; VM testing lives in `ur-test`.) |
| **H. Probes** | autobuilder-probe-* (11 crates) | After autobuilder-core lands. Each is independent -- ideal for distributing across contributors. |

## Suggested solo BDFL order

Compressed from [`design/roadmap.md`](design/roadmap.md), filtered through this dependency graph:

| Weeks | Work |
|---|---|
| 1-6 | Tier 0 foundations: pkg-format, pkg-sandbox, pkg-sign, test-corpus, test-fuzz scaffolding. |
| 6-14 | Tier 1-2 install path: pkg-state, pkg-resolve, pkg-payload, pkg-gc, pkg-install. pkg-tuf in parallel. |
| 14-22 | Tier 1 build: pkg-build, pkg-lua; test-repro reproducibility CI gate. |
| 22-34 | Tier 3 autobuilder: classify, license, patch, autobuilder-core, first 4 probes (autotools, cmake, meson, cargo), autobuilder-deps. |
| 34-40 | Tier 3-5 composition: compose-core, compose-fhs, compose-slice, triggers-core, triggers-runner. |
| 40-43 | Bootstrap dash: no new components; uses what exists to build a self-hosting OS image. |
| Months 11-16 | Repo + ops: repo-server, upstream-watcher, autobuilder-api, dispatcher, autobuilder-rebuild, signing-farm-controller. |
| Months 12+ | Remaining composition (oci, disk), remaining 7 probes, submission-ui, removal-workflow, autobuilder-abi-symbols. |

## Delegation guide

### Components most cleanly delegable

Small, well-defined interfaces; minimal exposure to design churn -- first-contributor friendly:

- `pkg-lua` -- fixed C-API surface, fully spec'd, no design churn risk.
- Individual `autobuilder-probe-*` crates -- the Probe trait is small; each probe independent. Ideal for distributing across many contributors.
- `upstream-watcher` -- straightforward Rust service; clear inputs/outputs.
- `compose-oci` -- well-spec'd output format; develops against fixed input model.
- `test-fuzz`, `test-corpus`, `test-mutation`, `test-coverage` -- bounded scopes, useful early.

### Components to keep close until the design settles

These define the interfaces others build on; breaking changes propagate widely:

- `pkg-format`
- `pkg-install`
- `pkg-build`
- `autobuilder-core`
- `compose-core`
- `triggers-core`

These should stay in BDFL hands through Phase 3 at minimum.
