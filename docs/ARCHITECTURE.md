# Architecture

A one-page tour of the design. Each section here is elaborated in [`design/`](design/) and operationalized in [`components/`](components/).

## Goals

- **Rust-native tooling, no Python in our tools.** The code that *builds* the distribution (pkg-*, autobuilder-*, dispatch, designer) is Rust + lua-5.4 (hand-bound C API), with minor shell/Makefile carve-outs. No Python tail. This is a rule about our tooling, not about distribution *content*: packaging Python itself and Python-ecosystem software is fully in scope. The operative test for content is "no gratuitous Python" -- don't insert a Python script into a recipe unless the package relates to Python packaging.
- **FHS-respecting at the raw layer.** Files install at `/usr/bin/foo`, `/usr/lib/libfoo.so`. Nix-store layouts are rejected.
- **Pure declarative install.** No scriptlets, ever. Install-time effects via systemd primitives (sysusers / tmpfiles / preset / factory) and a fixed system-level trigger ruleset.
- **Reproducible builds enforced from day one.** Same input set -> same output bytes, by construction.
- **Layered architecture.** Build layer produces canonical raw artifacts; composition layer turns them into deployable shapes.
- **Autobuilder authoring.** TOML manifest is the canonical form, but humans don't write it; an autobuilder consumes upstream tarballs and emits the manifest mechanically.

Each of these goals is operationalized as one or more slug-anchored, citable rules in [`design/distribution-principles.md`](design/distribution-principles.md) -- the always-loaded design constitution that recipes, composition decisions, and the designer agent must respect.

## Non-goals

- Hand-authored specs. The TOML schema optimizes for cheap-to-emit, not pleasant-to-write.
- Per-package install scripts. Anything not expressible declaratively belongs upstream or in service first-run logic.
- Atomic FHS install with rollback. If you want bulletproof rollback, compose to a slice and stack it.
- 100% literal line coverage. Effective full coverage (>=90% measured) with proptest + fuzz + VM integration is the target.

## Layered pipeline

```
                upstream tarball + nudges
                          |
                          v
                 +----------------+
                 |  autobuilder   | <- per-upstream git tree
                 +--------+-------+
                          v
              signed .pkg-meta + .pkg-data
                          |
        +-----------------+-----------------+
        v                 v                 v
   FHS install       slice (erofs)      OCI image / disk image
   (live system)     (immutable)        (image-based)
```

Same package set, four composition backends. The build artifact is canonical; the deployment shape is per-target.

### Production topology

The steady-state view, once the distro is self-hosting. One recipe registry feeds many stage repos; trust is tiered and non-transitive (stage0 key -> stage1 key -> stage2 key -> attestation key -> release key); promotion to release is copy + re-sign, never delegation. Routine native builds are soft-gated on a recent bootstrap fixed-point attestation (see [`design/bootstrap-rebuild.md`](design/bootstrap-rebuild.md)).

```
  INPUTS                                              HUMAN / CURATION
  ======                                              ================
+-------------------+  +-----------------------+   +-----------------------+
| Upstream tarballs |  | Recipe registry (git) |   | designer (per registry)|
| + signatures      |  | pinned sha; nudges,   |<--| iterates in its own    |
| (per-recipe trust)|  | patches, build flags  |   | working area           |
+--------+----------+  +----------+------------+   +-----------+-----------+
         |                        |                            | proposes
         |                        |          human-gated       v landings
         |                        |          promotion +-----------------------+
         |                        |                     | dispatch-web + RBAC   |
         |                        |                     | (operator/Curator     |
         |                        |                     |  PASETO token)        |
         v                        v                     +-----------------------+
  +------------------------------------------------------+
  |  AUTOBUILDER PIPELINE  (dispatch orchestrator)       |
  |  convergence: dispatch each buildable recipe         |
  |  per recipe: fetch -> classify -> probe -> patch     |
  |              -> license -> build -> abi/deps         |
  |  +------------------------------------------------+  |
  |  | pkg-build (hermetic sandbox, no network;       |  |
  |  | buildroot = a stage repo closure)              |  |
  |  +------------------------------------------------+  |
  |  reproducibility gate: N-times byte-identical        |
  +----------------------------+-------------------------+
                               | atomic per-build publish
                               v
        +--------------------------------------------+
        | STAGE REPO "native" (release candidate)    |
        | per-stage hot key; bounded retention       |
        +---------------------+----------------------+
                              | soft-gated on a recent
                              | fixed-point attestation;
                              | manual promotion = copy + re-sign
                              v
        +--------------------------------------------+
        | RELEASE REPO                               |
        | offline TUF root; release target key;      |
        | indefinite retention (GC of unref data)    |
        +---------------------+----------------------+
                              v
        +--------------------------------------------+
        | COMPOSITION LAYER (shared compose-core)    |
        | +-----+ +------+ +-----+ +------+           |
        | | FHS | |slice | | OCI | | disk |           |
        | +-----+ +------+ +-----+ +------+           |
        +---------------------+----------------------+
                              v
        +--------------------------------------------+
        | DELIVERY: CDN + rsync mirrors              |
        +---------------------+----------------------+
                              v
        +--------------------------------------------+
        | CLIENTS: pkg install                       |
        | pkg-resolve -> pkg-tuf verify -> payload   |
        | (TUF root + per-file SHA-256)              |
        +--------------------------------------------+
```

## Package format

Two-file tuple per package:

- **`.pkg-meta`** -- TOML manifest + Ed25519 signature. Contains: name, version, deps, declared drops (sysusers/tmpfiles/preset/factory), per-file entries with content hashes. The signed bytes are the canonical-form manifest. Becomes the installed-state record after the payload is stripped.
- **`.pkg-data`** -- payload, tar.zst. Bound to the manifest by SHA -- manifest signature transitively covers payload integrity through per-file hashes.

Strip `.pkg-data` at install time -> installed-state file is byte-identical to the published `.pkg-meta`. Same parser, same verify path everywhere.

For offline distribution: **`.pkgtar`** wraps a closure of pkg-meta + pkg-data + TUF metadata into a single transferable bundle.

## Naming and versioning

Path-component scheme; identity *is* the path. No `-` as separator anywhere.

```
gcc/bin/13.2.0/1/x86_64/pkg-meta
gcc/lib/13.2.0/1/x86_64/pkg-meta
gcc/dev/13.2.0/1/x86_64/pkg-meta
python3-requests/data/2.31.0/1/noarch/pkg-meta
```

`<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`. The subpkg slot is never elided (parser uniformity, no ambiguity between subpkg and version segments); every subpkg name describes contents -- there is no `main` role-package. RPM EVR shape, **epoch dropped** -- rarely used correctly anyway. Comparison via `rpmvercmp` semantics.

## Install model

Pure declarative, no scriptlets ever:

- File placement at FHS paths.
- `sysusers.d` for users/groups.
- `tmpfiles.d` for `/etc` / `/var` population.
- `systemd-preset` for service enable/disable defaults.
- `/usr/share/factory/` for default config templates.
- A **fixed system-level trigger ruleset** (Clear-Linux-style) regenerates caches when watched paths change.

GC-style remove safety: refuse to remove a package whose libraries are still pulled in by:

1. Installed binaries (DT_NEEDED in shipped ELFs).
2. Currently running processes (`/proc/*/maps`).
3. Loaded kernel modules (`lsmod`).

`needs-restart` calculation falls out of the same data.

## Build model

Hermetic via userns + landlock + seccomp (Rust crates: `rust-landlock`, `nix`, `seccompiler` -- no external bubblewrap dep). Phase runner: configure -> build -> check -> install. Lua-5.4 (hand-bound C API, sandboxed) for escape hatches.

Reproducibility verified as a CI gate -- every test build runs N times, byte-compared. Drift blocks merge.

## Autobuilder

Per-upstream git tree -- a single `recipe.toml` plus sidecar blobs.
See [`design/recipes.md`](design/recipes.md) for the format. `recipe.toml` carries, in order:

- `[recipe]` -- identity (name, version, release, license_hint).
- `[[source]]` -- N sources, each remote (`{name, url, sha256, unpack_to?}`) or in-tree (`{name, path, unpack_to?}`).
- `[[patch]]` -- unified diffs (under `patches/`) with declared stage (`pre-probe` / `build` / `post-build`).
- the stable tables -- `[build_deps]` and per-probe / classify / build / env overrides.

Pipeline: fetch -> verify -> unpack -> **probe (always autodiscover; one probe wins)** -> build -> classify outputs into subpackages -> emit signed manifests.

Build-system probes (one Rust crate each): autotools, cmake, meson, cargo, go, setuptools, pep517, npm, yarn, maven, gradle. Multiple probes can apply to the same source; best-probe-wins picks exactly one by policy precedence, and a recipe's `[probes]` preferred/disabled overrides it.

Functional split via path-glob classify rules:

```
/usr/lib*/lib*.so.*               -> <name>/lib
/usr/include/**                   -> <name>/dev
/usr/lib*/lib*.a                  -> <name>/staticdev
/usr/lib*/pkgconfig/**            -> <name>/dev
/usr/share/man/**                 -> <name>/man
/usr/share/info/**                -> <name>/info
/usr/share/doc/**                 -> <name>/doc
/usr/share/locale/<L>/**          -> <name>/lang/<L>
/usr/lib/debug/**                 -> <name>/debug
/usr/bin/*, /usr/sbin/*, /usr/libexec/* -> <name>/bin
default                           -> <name>/data
```

License discovery via askalono. Upstream tracking via release-monitoring.org -> bumped recipe candidates submitted to the designer (designer-mcp) for human-gated promotion.

A **recipe registry** (see [`design/recipes.md`](design/recipes.md)) names N recipes and lets an automated runner walk them in build-time-dep order. Each recipe is self-describing (its `recipe.toml` carries its name, version, release, and `[build_deps]`); the registry just references and optionally pins. The `autobuilder-deps` crate loads and validates the registry; the dispatcher's convergence pass builds whichever recipes have all their build-deps built, one recipe per run.

The **autobuilder pipeline** (see [`design/autobuilder-pipeline.md`](design/autobuilder-pipeline.md)) is the orchestration around the per-package autobuilder: trigger model, DAG dispatch, worker supervision, reproducibility gate, signing, HTTP+SSE API, PASETO-based auth, and the CLI/TUI/web UI surfaces. The `dispatcher` crate (binary: `dispatch`) is the daemon; UIs are thin clients over one wire protocol.

The orchestrator's broader role -- driving both the build pipeline and the composition pipeline from a single signed [`catalog`](design/catalog.md) of recipe registries, image registries, stage repos, release repos, and signing endpoints -- is summarized end-to-end in [`design/orchestration.md`](design/orchestration.md). That doc is the read-this-first tie-in for how recipes, images, the catalog, and the daemon fit together.

## Composition

Common pipeline; per-backend differs in `materialize` / `triggers` / `finalize`:

| Aspect | FHS install | Slice | OCI image | Disk image |
|---|---|---|---|---|
| Atomicity | per-tx | mount swap | layer merge | whole-image swap |
| Triggers | online, post-tx | prebake | prebake | prebake |
| Output sig | per-pkg sigs | Ed25519 over slice manifest | sigstore-compatible | detached |

Slice format: **erofs**. Stackable but conservative -- base + N additive slices, each path owned by exactly one slice (compose-time conflict check). OCI granularity matches source structure: per-slice layer when sourced from slices, merged when flat. Disk image: GPT + ESP + signed erofs `/usr` + writable `/etc` + `/var`. systemd-boot for UEFI, GRUB for BIOS legacy.

## Trust

- **Per-package Ed25519** signatures over canonical-form manifest bytes.
- **TUF** for repo metadata: root, targets, snapshot, timestamp. Threshold = 1 in BDFL phase, designed for multi-key migration without redesign.
- **One offline root key** for every public repo (two encrypted USB sticks plus a printed copy, used only on a machine with no network); brought out only to sign a new `N.root.json` that rotates a repo's online clerk key. Finished buildroots are frozen under a destroyed throwaway key and vouched for by a signed index. See [`design/trust.md`](design/trust.md).
- **Reproducible builds** are the recovery path: anyone can rebuild from source and verify the published bytes.

## Repository layout

Static files only, CDN-natural:

```
repo.example.com/
  metadata/                                    # TUF -- short TTL
    1.root.json
    targets.json
    snapshot.json
    timestamp.json
  pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/
    pkg-meta                                   # immutable; long-cache
  data/<sha[:2]>/<sha[2:4]>/<sha>             # content-addressed; immutable
```

Two-level shard prefix prevents flat-dir blowup. `data/` deduplicates payload across releases that re-include the same bytes. Mirrors are `rsync`. CDN caching: `Cache-Control: immutable` on `pkgs/` and `data/`, short TTL only on `metadata/`.

The same on-disk shape is reused for **stage repos** (see [`design/stage-repo.md`](design/stage-repo.md)): the in-flight artifact store the autobuilder pipeline publishes to between builds. Stage repos differ from the release repo in trust root (per-stage hot key, not the release root), retention (bounded), and v0 exposure (local FS only). Promotion of artifacts from stage to release is a re-sign over the same bytes, not a translate.

## Source code layout

Toolchain lives in this monorepo (single Cargo workspace, all ~48 component crates as siblings). Upstream package recipes live in a polyrepo (one git repo per upstream, naming `ur-pkg-<name>`). No git submodules anywhere. See [`design/source-layout.md`](design/source-layout.md) for the full rationale.

## Governance

BDFL phase. Single committer, single signing key (offline root + day-job key), single TUF threshold. Day-one hooks make the transition cheap when the project is ready: GPL-3.0-or-later license, recoverable-but-offline keys, reproducibility as a non-trust-rooted recovery path, written transition criteria.

## Testing

Extensive testing, effective full coverage (>=90% measured). Per-class requirements:

| Component class | Required categories |
|---|---|
| Format / parsing | Unit + round-trip + cargo-fuzz + conformance vectors |
| State / install | Unit + proptest + VM integration + crash-recovery |
| Sandbox | Real-kernel escape tests (cannot be mocked) |
| Build | Reproducibility-as-CI-gate |
| Probes | Per-probe upstream corpus; precision + false-positive |
| Composition | Round-trip + qemu boot for disk images |
| Crypto | Negative tests + tampering + rotation |
| CLI | Snapshot tests per subcommand |

`cargo-mutants` paired with coverage to catch "covered but logic-deletable."

## Bootstrap roadmap

| Phase | Deliverable | Calendar |
|---|---|---|
| 0. Format & primitives | Parse / sign / verify | weeks 1-6 |
| 1. Resolver, install, GC | Hand-rolled packages install/remove/upgrade | weeks 6-14 |
| 2. Hermetic builder | Reproducible builds | weeks 14-22 |
| 3. Autobuilder MVP | ~70% of common upstreams handled | weeks 22-34 |
| 4. Composition backends | Slice / OCI / disk-image | weeks 34-40 |
| 5. Self-hosting bootstrap | Disk image boots, rebuilds itself | weeks 40-43 |
| 6. Repo & ops infra | Upstream -> CDN end-to-end | months 11-16 |
| 7. Catalog growth | Useful for small audience | year 2+ |
| 8. Governance transition | Maintainer team formed | year 3+ |

Phase 5 (bootstrap) is ~2-3 weeks of focused work *if* the autobuilder is solid by that point. The stage0/1/2/native progression, the fixed-point check that proves the distro is self-hosting, and the orchestration that drives a rebuild round are specified in [`design/bootstrap-rebuild.md`](design/bootstrap-rebuild.md).

## Risks worth naming

See [`design/risks.md`](design/risks.md) for the full list. Headlines:

1. **Build farm economics** -- rebuild storms cost real money at scale.
2. **Security response staffing** -- solo distros routinely sit on critical CVEs for months.
3. **Autobuilder correctness ceiling** -- going from 80% -> 95% probe accuracy is exponentially harder than 0% -> 80%.
