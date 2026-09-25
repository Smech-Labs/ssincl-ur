# Orchestration

This document is the top-level narrative for how the Ur Project's orchestration
plane fits together. Where every other doc in `docs/design/` specifies
one piece in depth, this one ties them into a single mental model:
what feeds what, what owns what, what's trusted by what.

It is deliberately a table-of-contents-with-prose. Detailed schemas,
algorithms, and trust mechanics live in the per-piece docs and are not
duplicated here. If you read only one design doc to understand the
shape of the Ur Project's automation, this is it.

## What orchestration is

The orchestration plane takes three declarative inputs --
**recipes**, **images**, and a **catalog** -- and produces two kinds
of artifact: **packages** (`pkg-meta` + `pkg-data`) and **composed
systems** (slices, OCI images, disk images, offline bundles, or
live-FHS installs). One daemon (`dispatch`, crate `dispatcher`)
drives both pipelines from one signed source of truth.

The plane explicitly does not include:

- Per-package build mechanics (sandbox, probes, classify) -- that's
  [`autobuilder.md`](autobuilder.md) and the `autobuilder-*` crates.
- The composition pipeline internals (write_files, apply_drops,
  triggers, finalize) -- that's [`composition.md`](composition.md)
  and the `compose-*` crates.
- Trust mechanics for the artifacts themselves (TUF metadata, key
  rotation ceremony) -- that's [`stage-repo.md`](stage-repo.md),
  [`repo.md`](repo.md), and [`trust.md`](trust.md).

Orchestration is the wiring around those: how inputs are declared,
how the daemon discovers them, how dependency order is computed, how
jobs are dispatched, and how the whole thing stays auditable.

## The three inputs

### Recipes -- [`recipes.md`](recipes.md)

A **recipe** is a per-upstream git tree (`ur-pkg-<name>`) telling
the autobuilder how to build one source. A **recipe registry** is a
named, ordered collection of recipes the runner walks to produce a
coherent build set (the bootstrap closure, a stable channel, a focused
GNOME rebuild). Two registry shapes -- local (recipes vendored into
the registry repo) and federated (registry references per-upstream
polyrepos by URL + ref) -- coexist; one shape per registry.

### Images -- [`images.md`](images.md)

An **image** is a per-deployment-shape config telling the composition
pipeline what packages to compose, with what backend (slice / disk /
oci / pkgtar / fhs), into what artifact. An **image registry** is a
named collection of images the runner walks to produce a coherent set
of deployable artifacts. Same two-shape model as recipe registries.
An image registry pins a `repo_snapshot` -- the exact stage or
release repo state its closures resolve against -- so its outputs are
deterministic in the same way a recipe build is.

### Catalog -- [`catalog.md`](catalog.md)

A **catalog** is the orchestrator's single source of truth: a signed,
versioned declaration of every recipe registry, image registry, stage
repo, release repo, and signing endpoint the orchestrator consumes,
plus the TUF trust roots that authenticate them. One git repo
(`ur-catalog`), one `catalog.toml`, one detached Ed25519
signature by an offline-held owner key whose fingerprint is compiled
into the daemon. The catalog is the trust pivot: until it loads and
validates, the daemon does nothing.

## The two pipelines

Both pipelines share scheduler / worker / state / API / signing
machinery in `dispatcher`. They differ only in planner, worker
subprocess, and output destination.

| Aspect            | Build pipeline                        | Composition pipeline                  |
| ----------------- | ------------------------------------- | ------------------------------------- |
| Input             | recipe registry                       | image registry                        |
| Planner           | [`autobuilder-deps`](../components/autobuilder-deps.md) | [`compose-registry`](../components/compose-registry.md) |
| Order computed on | recipe `[build_deps]` edges           | additive-slice base edges only        |
| Worker dispatch   | `autobuilder-core` per recipe         | `compose-*` per image (one per kind)  |
| Output            | `pkg-meta` + `pkg-data` to stage repo | terminal artifact in output dir       |
| Atomicity unit    | per-publish TUF roll-forward          | per-image finalize_and_sign           |
| Reproducibility   | gate (two builds byte-compared)       | per-backend (same closure -> bytes)   |

The two pipelines are deliberately decoupled. A build run produces
packages; a composition run consumes packages. The seam between them
is the stage repo (or release repo once promotion lands) -- nothing
links a build job to a compose job at the orchestrator level beyond
that both registries appear in the same catalog.

## End-to-end data flow

```
                  recipe registry ---+
                                     |  (build pipeline)
                                     v
                         autobuilder-deps -> autobuilder-core (per recipe)
                                     |
                                     v
                              stage repo (TUF-signed)
                                     |
                                     v (promote: re-sign, re-host)
                              release repo (TUF-signed, CDN)
                                     |
                                     v  (repo_snapshot pin)
                  image registry ----+
                                     |  (composition pipeline)
                                     v
                       compose-registry -> compose-* (per image)
                                     |
                                     v
                  artifacts: .erofs, disk, oci, .pkgtar, fhs install
```

Above this, the **catalog** declares every named entity in the
diagram -- which stage repos exist, which recipe registries publish to
them, which image registries consume from them, where the signing
farm lives. The orchestrator binds all of those names at startup and
nothing in the diagram resolves until catalog validation succeeds.

## Trust pivots

Three independent trust roots, one trust pivot:

- **Catalog owner key** (offline Ed25519, fingerprint compiled into
  the daemon). Authenticates the catalog. The trust pivot: without it,
  every other root listed below is unauthenticated.
- **Stage repo TUF root** (per stage repo, declared in the catalog).
  Authenticates packages in that stage repo. The orchestrator writes
  to and reads from stage repos through this root.
- **Release repo TUF root** (per release repo, declared in the
  catalog). Authenticates packages in the release repo. Promotion
  rolls bytes from stage to release and re-signs with this root.

A compromised stage hot key cannot sign release artifacts (separate
roots). A compromised release key cannot sign new catalog entries
(separate roots). A compromised catalog owner key can rewrite the
orchestrator's whole world view -- which is why it is offline-held,
rotated through a coordinated release event, and never appears in any
running process's address space.

The signing farm ([`signing-farm-controller`](../components/signing-farm-controller.md))
mediates use of stage and release keys; the catalog declares its
endpoint but not the keys themselves.

## Lifecycle: a package release

```
1. Upstream releases a new tarball.
2. upstream-watcher observes it, downloads + hashes the tarball, and
   submits a bumped recipe.toml candidate to the designer via
   designer-mcp ([recipe] version + [[source]] url/sha256).
3. The designer builds the candidate in a closure (probes, license
   scan gate, rules); the curator reviews in dispatch-web.
4. Human-gated promotion lands the bump in the canonical recipe tree
   and updates the registry (version + sha256).
5. Registry CI notifies the daemon via the API (registry push).
6. Daemon convergence sees the new N-V-R and dispatches each recipe
   whose build-deps are built, one run per recipe.
7. Each build: sources fetch + sandbox + autobuilder-core + repro gate
   + signature request to signing farm.
8. Per-build atomic publish to the stage repo (TUF roll-forward).
9. Promotion (manual in v0) re-signs the artifacts with the release
   key and lands them in the release repo.
10. The release repo's repo_snapshot rolls forward; image registries
    pinning by date pick up the new state on their next walk.
```

## Lifecycle: a composed system release

```
1. Image-registry update lands (curator bumps [packages].needed in an
   image.toml, or the registry's repo_snapshot is rolled forward by a
   bot watching the release repo).
2. Registry CI notifies the daemon (registry push).
3. Daemon calls compose-registry::load, resolves each image's closure
   against the pinned repo_snapshot via pkg-resolve, calls
   compose-registry::order.
4. Per-image worker subprocesses dispatch to the appropriate compose-*
   backend (slice / disk / oci / pkgtar / fhs).
5. Each backend runs the compose-core pipeline (verify -> write_files
   -> apply_drops -> run_triggers -> finalize_and_sign).
6. Composed artifacts land under output_dir; no stage-repo publish
   because composition outputs are terminal.
7. Distribution of composed artifacts (mirror, registry push, ISO
   upload) is out of orchestration scope; see promotion notes in
   stage-repo.md.
```

The two lifecycles are independent except for the shared snapshot.
A recipe bump does not automatically trigger a composition rebuild;
that's a curation decision driven by `repo_snapshot` rolls on the
image registry side.

## Where each piece lives

| Concern                     | Doc                                                 | Component(s)                                         |
| --------------------------- | --------------------------------------------------- | ---------------------------------------------------- |
| Recipe schema               | [`recipes.md`](recipes.md), [`autobuilder.md`](autobuilder.md) | recipe repos (polyrepo)                              |
| Image schema                | [`images.md`](images.md)                            | image repos (polyrepo)                               |
| Catalog schema + trust      | [`catalog.md`](catalog.md)                          | `ur-catalog` repo                               |
| Build-side orchestration    | [`autobuilder-pipeline.md`](autobuilder-pipeline.md) | `dispatcher`                                         |
| Composition orchestration   | [`composition.md`](composition.md), this doc        | `dispatcher` (post-MVP)                              |
| Recipe planner              | [`recipes.md`](recipes.md) section "Resolution"     | [`autobuilder-deps`](../components/autobuilder-deps.md) |
| Image planner               | [`images.md`](images.md) section "Resolution"       | [`compose-registry`](../components/compose-registry.md) |
| Catalog parser              | [`catalog.md`](catalog.md) section "Validation rules" | [`catalog`](../components/catalog.md)                |
| Stage repo                  | [`stage-repo.md`](stage-repo.md)                    | `repo-server`                                        |
| Release repo                | [`repo.md`](repo.md)                                | `repo-server`                                        |
| Signing farm                | TBD                                                 | `signing-farm-controller`                            |
| Upstream watching           | (this doc, lifecycle)                               | `upstream-watcher`                                   |

## Why this shape

Three load-bearing design decisions:

- **Inputs are declarative and signed.** Recipes, images, and the
  catalog are all checked-in TOML the orchestrator parses and
  validates. No imperative config, no environment substitution, no
  runtime mutation. Every orchestrator decision is reproducible from
  the inputs.
- **Trust pivots are separate and tiered.** Catalog -> stage -> release
  is three keys, three rotation cadences, three blast radii. A
  compromise at one layer is recoverable without rebuilding the others.
- **Planners are pure and offline-testable.** `autobuilder-deps`,
  `compose-registry`, and `catalog` all take bytes-on-disk and return
  typed values. None of them spawn, fetch, or sign. The daemon is the
  only piece that does I/O on external systems; everything it
  schedules is computed by code that's trivial to test.

## Anti-patterns

- **Per-host orchestrator config that adds inputs.** The catalog is
  the source of truth. A daemon that reads a stage repo or registry
  not declared in the catalog destroys auditability. Per-host config
  may pin *which* catalog to load and *where* to materialize local
  state, nothing more.
- **Coupling build and compose runs.** A recipe bump must not
  automatically trigger a composition rebuild. Curation lives in the
  image registry; coupling forces a strict cadence the project cannot
  afford at scale.
- **Plugin systems or user-defined jobs.** The DAG is computed from
  declarative inputs. The orchestrator computes jobs; it never
  accepts ad-hoc ones from API clients beyond "rerun this declared
  registry."
- **Cross-registry dependencies in v0.** Each run targets one
  registry. The catalog ties registries together at the orchestrator
  level but does not introduce cross-registry runs.
- **Trust short-circuits.** No "skip signature verification for
  development." Either the catalog signs, validates, and loads, or
  the daemon refuses to start. The dev workaround is a dev-only
  catalog signed by a dev-only key.
- **Inline secrets in the catalog.** Public fingerprints and endpoint
  URLs only. Anything secret lives in the signing farm or per-host
  local config.

## What's deliberately not orchestration

- **Per-package build mechanics.** Sandbox setup, probe selection,
  classify rules, license discovery. Lives in `autobuilder.md` and
  the `autobuilder-*` crates; orchestration just dispatches.
- **Composition backend internals.** erofs construction, OCI layer
  assembly, GPT/ESP layout, trigger sandboxing. Lives in
  `composition.md` and the `compose-*` crates.
- **Per-artifact trust verification.** TUF chains, per-file payload
  hashes, signature schemes. Lives in `pkg-tuf`, `pkg-sign`, and the
  consumer-side install / compose paths.
- **Distribution.** CDN, mirror, rsync, air-gap bundles. Lives in
  `repo.md` and the release-side ops, not orchestration.
- **PR-driven CI.** Per-recipe-repo CI runs `autobuilder-core` as a
  test on a PR diff. That uses orchestration components in a
  one-shot mode but is not orchestration itself.

## Status

The orchestration plane is being built incrementally. Authoritative
status lives in each component's `STATUS.toml`. As of this writing:

- **Build pipeline:** `dispatcher` is in `implementing`
  phase with `api_stable = true`; full-real worker pipeline is the
  remaining MVP gate.
- **Composition pipeline:** spec'd but not implemented.
  `compose-registry` is not started; `compose-core` / `compose-fhs` /
  `compose-slice` are early-stage.
- **Catalog:** spec'd but not implemented; the `catalog` crate is not
  started.

The narrative above is the design intent. Mismatches between this
document and the code are bugs in the code (or in the spec docs the
code follows), not in this doc -- check the per-component status
before assuming a piece is real.
