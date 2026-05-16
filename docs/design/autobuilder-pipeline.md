# Autobuilder pipeline

The autobuilder pipeline is the orchestrated, multi-package, multi-stage build
system that consumes a [recipe registry](recipes.md), dispatches recipe builds
in dependency order, publishes outputs to a [stage repo](stage-repo.md), and feeds
the [composition](composition.md) layer.

Where [`autobuilder.md`](autobuilder.md) specifies the *per-package* pipeline
(one tarball in, one signed manifest out), this document specifies the
*orchestration* around it: trigger model, DAG dispatch, worker supervision,
reproducibility gate, signing integration, API, auth, UI, and failure
semantics.

The orchestrator is a single Rust daemon (`pr-autobuilder-runner`). All UI
surfaces (CLI, TUI, web) are thin clients talking to it over one wire
protocol.

## Goals

- Drive the full bootstrap (stage0 -> stage1 -> stage2 -> native) from a
  recipe registry without human intervention beyond pushing recipe changes.
  See [`bootstrap-rebuild.md`](bootstrap-rebuild.md) for stage definitions
  and the fixed-point check semantics.
- Drive routine package rebuilds the same way (registry push -> closure
  recompute -> layered dispatch -> publish).
- Be operable from a console, a terminal session, and a browser, with the
  same auth model across all three.
- Make reproducibility a build-pass requirement, not a separate audit.

## Non-goals (v0)

- Multi-machine builders. Single-machine x86_64 only. The API is designed
  to grow into a coordinator-plus-workers model without breaking, but the
  v0 implementation runs everything on one host.
- Airgapped release signing. Hot signing only in v0. The signing call
  is already factored through a service interface so the airgap retrofit
  is a backend swap, not an API change.
- Plugin system, parameterised job templates, user-defined jobs. The DAG
  is fully determined by the recipe registry; the orchestrator computes
  jobs, never accepts ad-hoc ones.
- Replacing workspace `cargo test` CI. That is a separate concern; the
  autobuilder pipeline operates on *recipes*, not on the urlinux source
  tree.

## Trigger model

A build run is triggered by exactly one of:

1. **Registry push.** The recipe registry's CI hook (or a watcher) notifies
   the daemon: "registry at <git-sha> changed; affected recipes = [...]".
   Daemon recomputes the closure via `autobuilder-deps`, dispatches every
   recipe in the closure that has changed inputs.
2. **Scheduled rebuild.** Cron-style: weekly full bootstrap (stage0 ->
   stage1 -> stage2 with a fixed-point check), daily curated-set rebuild,
   etc. Configured per-registry.
3. **Manual dispatch.** Operator (via CLI/TUI/web) submits a job: "build
   recipe X (and its closure)" or "redo this layer".

All three paths converge on the same internal job-creation API; the only
difference is provenance (recorded in the audit log).

## DAG dispatch

Given a `BuildOrder { layers: Vec<Vec<RecipeName>> }` from
`autobuilder-deps::order()`:

```
for layer in build_order.layers {
    for recipe in layer {                  # parallel within a layer
        spawn build_subprocess(recipe);
    }
    wait_all();                            # barrier between layers
    publish_layer_to_stage_repo(layer);    # downstream layers fetch from here
}
```

Parallelism within a layer is bounded by `max_parallel_builds` (config,
default = `num_cpus / 2`). The barrier between layers is unconditional in
v0; a future optimisation can start a recipe in layer N+1 as soon as all
its specific deps in layer N complete, but this complicates the failure
semantics and is deferred.

## Worker subprocess model

Each build runs as a separate subprocess: `pr-autobuilder-runner-worker
--job <id>`. The daemon spawns it, captures stdout+stderr to
`<state-dir>/logs/<job-id>.log`, waits for exit. Reasons:

- A panic or OOM in the build path cannot kill the orchestrator.
- The kernel's process accounting (cgroups, rusage) is free.
- Killing a runaway build is `kill -9 <pid>`; no in-process state to
  unwind.
- The worker binary can be swapped independently of the daemon (useful
  during pipeline rollouts; less useful in a single-binary build).

The worker is responsible for: fetching tarballs, invoking
`autobuilder-core`, running the [reproducibility gate](#reproducibility-gate),
producing `.urp` payload + `.pkg-meta` manifest, requesting signatures,
uploading to the stage repo. The daemon only supervises and records state
transitions.

Worker -> daemon communication during a build is one-way: the worker writes
progress events to a per-job event file (`<state-dir>/events/<job-id>.jsonl`,
append-only); the daemon tails it. Avoids RPC; survives daemon restart
without losing in-flight build progress.

## Stage repo handoff

After each layer completes, the daemon publishes every successful build's
outputs to the stage repo (see [`stage-repo.md`](stage-repo.md)) before unblocking the
next layer. Publication is atomic at the layer level: either every output
in a layer is visible to downstream consumers, or none is. This guarantees
that downstream layers never see a partially-published layer.

The stage repo is the source of truth for the orchestrator: it does not
keep an in-memory cache of "built artifacts". Re-asking the stage repo is
always allowed.

## Reproducibility gate

Every build runs twice in the sandbox: first build produces output A,
second build (with the same inputs, fresh sandbox) produces output B. The
worker compares A and B byte-for-byte (per-file SHA-256 against the
manifest's per-file hash map). Divergence is a **build failure**, not a
warning.

Hooks for `diffoscope`-style structured diffs on failure are planned; v0
records the first divergent file path and exits.

This makes "non-reproducible" indistinguishable from "broken" at the
pipeline level, which is the right framing.

Cost: 2x build time per recipe. Acceptable; the alternative is post-hoc
audit which empirically doesn't get done.

## Signing integration

Two key tiers:

- **Per-machine builder key** (hot, lives on the orchestrator host).
  Short-lived (weekly rotation), used to sign every artifact the runner
  emits.
- **Release key** (deferred to airgap retrofit; v0 = same as builder key).

Signing is a service call: worker hands a manifest to the daemon's
signing endpoint, daemon calls `pkg-sign` with the current builder key,
returns the signature. The endpoint exists as a separate interface
specifically so the airgap retrofit can swap the backend (call out to a
signing host over network or hardware token) without API changes.

The signing role is the most privileged role in the system; see
[Auth model](#auth-model).

## API surface

Wire protocol: **HTTP/JSON + Server-Sent Events** (for log/event streams).

Justification: native browser support, single client library serves
CLI/TUI/web, log streaming via SSE is built in, OpenAPI tooling exists for
non-Rust consumers.

Bind address: in v0, Unix domain socket only
(`/run/autobuilder/api.sock`). TCP+TLS deferred until the API has shape.
A reverse proxy can expose TLS externally once that's needed.

Endpoint shape (illustrative; the OpenAPI spec is authoritative):

```
GET    /api/v1/jobs                       # list jobs (with filters)
GET    /api/v1/jobs/{id}                  # job detail
GET    /api/v1/jobs/{id}/log              # SSE stream of log lines
GET    /api/v1/jobs/{id}/events           # SSE stream of event records
POST   /api/v1/jobs                       # submit manual dispatch
DELETE /api/v1/jobs/{id}                  # cancel
GET    /api/v1/registries                 # list known registries
GET    /api/v1/registries/{name}/order    # current BuildOrder
POST   /api/v1/registries/{name}/refresh  # rescan a registry
GET    /api/v1/stage-repo/{name}/index    # stage repo index
GET    /api/v1/audit                      # audit log (admin only)
```

The OpenAPI document is committed as `pr-autobuilder-runner/openapi.yaml`
and is the contract; the Rust client crate is generated from it (or
hand-written and kept in sync; tooling choice deferred).

## Auth model

**Tokens:** PASETO v4 public tokens (`paseto-rs`), signed by a long-lived
admin key. The daemon holds the verification key; the admin key is offline.
Tokens are minted out-of-band by the maintainer and distributed; the daemon
never mints tokens.

**Token claims:** `sub` (subject id), `role`, `scope` (registry/repo
patterns), `exp`, `iat`, `aud` (must = "autobuilder-pipeline").

**Roles (v0):**

| Role     | Capabilities                                                 |
| -------- | ------------------------------------------------------------ |
| viewer   | read jobs, read logs (public), read registries               |
| operator | viewer + submit/cancel jobs, refresh registries              |
| admin    | operator + manage registries, read audit, manage tokens      |
| signer   | sign manifests on behalf of the daemon (machine-only role)   |

Roles are non-overlapping in the token: a token has exactly one role. A
human with multiple roles holds multiple tokens.

**Scopes:** glob patterns over registry names and stage-repo names. A
token can be scoped to "operator on registry=dev-*" or "admin on
everything". v0 supports glob match; ACL extensibility (deny rules,
intersection, attenuated tokens via biscuit) is deferred.

**Audit log:** every privileged action (job submit, job cancel, registry
refresh, token mint) writes to the `audit` table in the state store, with
subject, action, target, timestamp, and the SHA-256 of the bearer token's
claims. Periodically signed by `pkg-sign` so the log is tamper-evident.

**Why not JWT:** algorithm-confusion attacks are well-documented; PASETO
ships with a fixed algorithm per version and no negotiation. No upside
to JWT here.

**Why not OAuth/OIDC:** zero benefit for a single-maintainer system. Can
be added as an additional auth backend later; PASETO tokens remain valid
for machine-to-machine (CLI, workers, CI hooks).

## Failure semantics

Per-dispatch flag: `mode = "bootstrap" | "release"`.

- **Bootstrap mode.** Recipe build failure does not halt the layer. Other
  recipes in the same layer continue; recipes in downstream layers that
  transitively depend on the failed recipe are marked
  `skipped (blocked)`. At end of run, the report enumerates failures and
  skips. Designed for fix-everything-at-once rebuilds where you want full
  damage assessment.
- **Release mode.** First failure in a layer aborts the run. No layer is
  published. Designed for curated releases where a partial result is
  worse than no result.

The mode is recorded on each job and visible in the API.

Reproducibility gate failure is a regular build failure for the purposes
of these rules. There is no "soft" reproducibility mode.

## UI surfaces

All three UIs depend on the same Rust client library (`autobuilder-api`
crate, planned), which wraps the HTTP/JSON+SSE protocol.

**CLI** (`pr-autobuilder-runner` binary, subcommand `client`, or a
separate `pr-autobuilder-cli`): list jobs, tail logs, submit dispatch,
manage tokens (if admin). First UI to land; dogfoods the API.

**TUI** (separate crate, `pr-autobuilder-tui`, using `ratatui`): live
dashboard with current layer state, in-flight jobs, log tail panel.
Second to land; the operator-during-bring-up experience.

**Web** (separate crate, `pr-autobuilder-web`, axum + a static SPA):
public dashboard (job status, build history), authenticated views for
operator actions, admin views. Third to land; in scope of v0 because
build-status visibility for downstream developers is the single highest
leverage UI.

The web UI does not consume the Rust client crate directly; it speaks
the JSON+SSE API from the browser. This keeps the WASM toolchain out of
the critical path.

## State store

SQLite (via `rusqlite` or `sqlx`), one file under
`<state-dir>/orchestrator.db`. Tables (illustrative; migrations live in
`pr-autobuilder-runner/migrations/`):

| Table          | Purpose                                                    |
| -------------- | ---------------------------------------------------------- |
| `runs`         | one row per build run (trigger, registry git sha, mode)    |
| `jobs`         | one row per recipe build within a run (state, timings)     |
| `layer_state`  | per-run-per-layer aggregate (pending/running/done/failed)  |
| `log_pointers` | (job_id, log_file_path, byte_offset, last_seen)            |
| `tokens`       | (token_id, role, scope, exp) -- mirror of issued tokens    |
| `audit`        | append-only audit log                                      |
| `signatures`   | (artifact_sha, signature_bytes, key_id, signed_at)         |

Job logs are *not* stored in SQLite; they live as append-only files under
`<state-dir>/logs/`. The DB stores pointers and byte offsets so log tail
queries don't scan files.

## Crate layout

Minimal change in v0 (defer speculative scaffolding):

- `pr-autobuilder-runner` -- the daemon. Grows from its current minimal
  form into the orchestrator.
- `autobuilder-api` (new) -- protocol types, OpenAPI artifact, Rust client.
  Depends on no daemon code. Consumed by CLI, TUI, and (later) web crates.

Deferred until the UIs actually exist as code:

- `pr-autobuilder-cli`
- `pr-autobuilder-tui`
- `pr-autobuilder-web`

If `pr-autobuilder-runner` grows large enough to warrant splitting, the
natural split is `autobuilder-orchestrator` (daemon) + `autobuilder-worker`
(subprocess binary). Deferred until the daemon is past prototype.

## Anti-patterns to avoid

- **Building toward Jenkins.** The DAG is computed from the registry; jobs
  are not configured. Resist "parameterised builds", "plugin systems",
  "build templates". If something doesn't fit the recipe model, fix the
  recipe model.
- **In-process build execution.** Even if subprocess supervision feels
  heavy, do not run builds inside the daemon. The orchestrator must
  survive any single build's bad day.
- **Mixing the orchestrator's trust domain with the signer's.** A
  compromised orchestrator getting access to release keys is the worst
  outcome the system has. Even with hot signing in v0, the signing
  endpoint must be a separate service interface so the airgap retrofit
  is a clean swap.
- **Bespoke wire protocols per UI.** One protocol, one client library.
  Three UIs talking three protocols is three times the maintenance and
  three times the schema drift.
- **Treating reproducibility as a separate audit pass.** It is the
  build-pass condition. Audit-after-the-fact reliably fails to happen.
- **Storing build logs in SQLite.** Logs are large and append-only; files
  are the right primitive. The DB indexes them; it doesn't contain them.

## Open questions (deferred, tracked here)

- **Multi-builder coordination.** When (and how) does the API grow from
  single-machine to coordinator-plus-workers? Likely shape: workers
  register, daemon dispatches per-job to a worker, worker streams events
  back. Not v0.
- **Stage repo retention policy.** How long do we keep historical builds?
  Disk-usage policy, garbage collection. Deferred to `pkg-gc` discussion.
- **Build cache hit semantics.** If a recipe's inputs are unchanged, does
  the orchestrator skip the build and reuse the prior artifact? Probably
  yes, but the cache-key definition (input set, builder env, sandbox
  config) needs care. Deferred.
- **Cross-registry dependencies.** A recipe in registry A depending on a
  recipe in registry B is plausible (private extensions over a public
  base). `autobuilder-deps` currently scopes to one registry. Deferred.
- **Airgap signing retrofit.** When release signing moves offline, the
  signing endpoint backend swaps from "call `pkg-sign` locally" to
  "submit to an external signing service, poll for completion". API
  unchanged.
- **Web UI auth bootstrap.** PASETO tokens are great for machines but
  awkward for browsers. Likely: short-lived session cookie minted by the
  daemon after a token-in-URL or token-in-header initial request. Not
  blocking v0 web UI scope.
