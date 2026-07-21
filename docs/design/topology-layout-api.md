# Topology layout API -- phase 2 scope

Concrete execution scope for phase 2 of [`topology-store.md`](topology-store.md):
the runtime layout API that mutates registry/repo topology live, with write-time
validation, applied without a dispatcher restart. This is the phase that "kills
the restart pain" ([`buildroot-wave-automation.md`](buildroot-wave-automation.md)
line 100). It does *not* include the sqlite store (phase 3), the node editor
(phase 4), or the routing/trust split (phase 5) -- see "Not in phase 2" below.

Grounded in the dispatcher as it stands today; every reference is a real
call-site.

## Decision: extend the dispatcher, do not build a new service

Decisive, not a toss-up. The dispatcher is already the sole owner of every
ingredient a layout API needs:

- **It holds the only live copy of the topology** -- `AppState.registries` and
  `AppState.stage_repos` (`dispatcher/src/api.rs:63-67`), cloned from `Config`
  at startup. A separate service could not swap these in-memory; only the
  process that owns them can apply a change live.
- **It owns the validator** -- `Config::validate()` (`config.rs:445`) and the
  graph-query functions (`repos_realizing_for`, `primary_repo_for`,
  `consumed_repo_roots_for`, `consume_graph`).
- **It owns the on-disk representation** workers read -- each build subprocess
  re-reads the config file via `load_config` (`worker_pipeline.rs:94`).
- **It owns the state DB, auth, audit, router, and CLI client** -- one
  `Mutex<Connection>` orchestrator.db with positional migrations
  (`state_sqlite.rs:47`), PASETO role auth with an unused `Admin` tier
  (`dispatch-token/src/verify.rs:137`), `audit_action` (`api.rs:237`), the axum
  `routes()` table (`api.rs:88`), and `dispatch-cli` over the same UDS.

A second service would have to duplicate all of this or coordinate a two-writer
handshake -- reintroducing exactly the drift the topology store exists to kill.
The layout API is new routes + a hot-swap on the existing `AppState`, nothing
more.

## Route surface

New routes on `routes()` (`api.rs:88`), following the existing inline
`require_role` + `Json<T>` + `ApiErr` + `audit_action` pattern. Reads are
`Viewer`; every mutation is **`Admin`** (the tier above `Operator`, currently
unused by the dispatcher -- the right gate for changing the shape of the build
graph).

| Method | Path | Role | Effect |
| --- | --- | --- | --- |
| GET | `/api/v1/layout` | Viewer | full topology snapshot (registries + repos + edges + current revision) -- what the node editor loads |
| GET | `/api/v1/layout/audit` | Viewer | layout mutation history (actor, op, before/after) |
| POST | `/api/v1/layout/registries` | Admin | create a registry |
| PATCH | `/api/v1/layout/registries/{name}` | Admin | modify `consumes` / `default_mode` (a registry has no floor) |
| DELETE | `/api/v1/layout/registries/{name}` | Admin | remove a registry (rejected if any repo realizes it) |
| POST | `/api/v1/layout/repos` | Admin | create a stage repo |
| PATCH | `/api/v1/layout/repos/{name}` | Admin | modify `realizes` / `primary` / floor / watch flags / `kind` |
| DELETE | `/api/v1/layout/repos/{name}` | Admin | remove a stage repo (rejected if it is a live floor or the sole primary) |
| POST | `/api/v1/layout/reload-trust` | Admin | re-read the gated signing-key directory and apply it live |

Every mutating route accepts `?override=true` to bypass the converge gate (below).

Every mutation is atomic and returns the resulting full snapshot (same body as
GET `/api/v1/layout`) plus the new revision, so a client never has to re-fetch
to see the applied state. All mutations serialize behind a single layout-write
lock so two concurrent PATCHes cannot race the validate-then-swap.

## Converge gate

A mutation that changes what a build resolves against is refused (`409`) while a
repo in its blast radius is converging -- otherwise in-flight builds resolve the
old topology and fresh ones the new, landing mixed-lineage output in one repo.
The blast radius of a change is: the repos whose own `realizes`/`primary`/floor/
`kind` changed or were removed; every repo that floors on one of those (its
sysroot assembly reads it); and -- for a changed `consumes`/`default_mode` or a
repointed primary -- the affected registry's realizers plus the realizers of
every registry that transitively consumes it. A repo is "converging" when it has
a `Running` or `Pending` job. The `409` names the in-flight recipes per repo.

Watch-flag edits, pure node creation (nothing builds into a new node yet), and
`reload-trust` (trust material, not routing) change no resolution and are never
gated. Every mutating route accepts `?override=true` to force the change through
anyway -- the bring-up escape hatch. See `topology-store.md`, "Converge gate".

## Request/response shapes

`GET /api/v1/layout` response (and the body every mutation echoes back):

```json
{
  "revision": 47,
  "registries": [
    { "name": "common", "git_url": "file:///data/recipes/common",
      "local_path": "/data/recipes/common", "default_mode": "release",
      "buildroot_repo": "Buildroot-1.5", "consumes": ["base"] }
  ],
  "repos": [
    { "name": "Buildroot-2.2", "root": "/data/repo/Buildroot-2.2",
      "kind": "native", "realizes": "buildroot", "primary": true,
      "buildroot_repo": "Buildroot-2.1",
      "watch": { "upstream": false, "cve": false, "bump": false },
      "trust": { "trust_root_path": "/data/catalog/trust/Buildroot-2.2.root.json",
                 "has_signing_key": true,
                 "signing_key_path": "/data/catalog/keys/Buildroot-2.2.seed" } }
  ]
}
```

The repo object exposes trust fields as read-only metadata (`has_signing_key` is
a boolean, never the seed) -- the API refuses to accept trust material on the
mutation path at all. `signing_key_path` appears when the deployment sets
`trust_key_dir`: it is where the operator must install the seed for that repo to
publish. Naming the path is the only affordance the editor offers for a step it
deliberately cannot perform.

`POST /api/v1/layout/reload-trust` takes no body. It re-reads `trust_key_dir`,
applies the result to the live topology, and regenerates the worker-facing
config file -- the deliberate reload that makes installing (file drop) or
revoking (`rm`) a key take effect without a restart. `409` when no
`trust_key_dir` is configured. See `topology-store.md`, "Phase 5a".

`PATCH /api/v1/layout/repos/{name}` request -- sparse, only present fields
change:

```json
{ "primary": true, "buildroot_repo": "Buildroot-2.1",
  "watch": { "bump": true } }
```

`POST /api/v1/layout/registries` request:

```json
{ "name": "extras", "git_url": "file:///data/recipes/extras",
  "local_path": "/data/recipes/extras", "default_mode": "release",
  "buildroot_repo": "Buildroot-1.5", "consumes": ["base", "common"] }
```

Errors use the existing `ApiErr` envelope (`api.rs:154`): `{ status, code,
message, details }`. A validation failure is `409` with `code =
"layout_invalid"` and the `Config::validate()` message in `details`.

## Write-time validation

The mutation handler builds a candidate `Config` (current topology + the delta),
runs the existing invariants, and swaps only on success. Reused as-is from
`Config::validate()` (`config.rs:445`): exactly-one-primary-per-registry,
`realizes` resolves to a known registry, and the remote-mirror-must-not-carry-a-
signing-key rule.

Two additions, both required because validation moves from trusted-startup to
attacker-reachable-mutation:

1. **Acyclic consumes must be enforced, not swallowed.** `consume_graph()`
   currently ends in `.unwrap_or_default()` (`config.rs:510-515`), so a cycle
   today silently yields an *empty* graph instead of an error. A mutation that
   introduces a cycle must be rejected with the real
   `registry_graph::GraphError` (`Cycle`, `SelfConsume`, `DanglingConsume`,
   `DuplicateRegistry`). Change `validate()` to call `ConsumeGraph::build` and
   propagate the error rather than defaulting.
2. **Referential integrity on delete.** Removing a registry that still has a
   realizer, or a repo that is a live floor (`buildroot_repo` of another repo or
   a registry) or the sole primary of a registry, is a `409`. These are new
   checks -- startup never had to reason about deletion.

## Applying live: the hot-swap

The load-bearing engineering. Today `AppState.registries` / `stage_repos` are
plain immutable `Arc<Vec<...>>` (`api.rs:63-67`), the `Daemon` owns `config` by
value (`daemon.rs:39`), background loops hold frozen `self.config.clone()`
snapshots (`daemon.rs:238,251,258`), and workers re-read the config file
(`worker_pipeline.rs:94`). Coherent hot-swap:

1. **Make the in-memory topology swappable.** Change the two `AppState` fields
   from `Arc<Vec<...>>` to `Arc<RwLock<Vec<...>>>`. Not `arc-swap` -- it is not a
   workspace dependency, and at a dozen nodes read contention is irrelevant, so a
   std `RwLock` adds capability with zero new signature surface. Read sites take
   a `.read()` snapshot (the free functions already take `&[...]` slices, so
   callers pass the guard's slice unchanged).
2. **Persist to the worker-facing file atomically.** Regenerate the on-disk
   config file and `fs::rename` a tmp file onto it -- the exact atomic-publish
   pattern already in `floor_cache.rs:145-148`, and the STATUS.toml atomic-rename
   discipline. A freshly-spawned worker `load_config`s the new file; an in-flight
   worker keeps the snapshot it already read. The next spawned worker is the safe
   swap boundary -- no worker kill, matching the doc's goal.
3. **Refresh the background loops.** `pins_reconcile_loop` and
   `federation_poll_loop` currently freeze `self.config.clone()` at spawn. Give
   them the shared `RwLock` handle and have each iteration `.read()` a fresh
   snapshot at the top, so a layout change is picked up on the loop's next tick
   instead of never.
4. **Order:** validate candidate -> write file (tmp+rename) -> swap the
   `RwLock` contents -> `audit_action` -> return the new snapshot. If the file
   write fails, do not swap; the mutation fails cleanly with the old state intact.

### The worker-facing file becomes daemon-generated

A consequence worth stating plainly: once the daemon writes the config file on
every mutation, that file is **machine-generated**, not hand-edited. dispatch.toml's
curated comments (the registry/repo topology narrative) do not survive
re-serialization -- so they move into this doc and `topology-store.md`, which is
where design narrative belongs anyway. This also disposes of the "GUI -> TOML
round-trip is lossy" worry from `topology-store.md`: there are no hand comments
to lose because the file is no longer hand-authored. The generated file doubles
as the `dispatch layout export` snapshot.

(When phase 3 lands the sqlite store, the DB becomes truth and the daemon still
regenerates this file for workers to read -- or workers switch to a topology
endpoint. Either way the phase-2 mechanism is unchanged; only the source of the
snapshot moves from file to DB.)

## Auth reachability from dispatch-web (flag, decide in phase 4)

The dispatch-web proxy injects only a **Viewer** token and never anything higher
(`proxy.rs:44-58`), so an `Admin`-gated layout mutation reached through
dispatch-web is forbidden unless the browser supplies its own `Authorization`
header. Phase 2's driver is `dispatch-cli` with an explicit Admin token, so this
is not a phase-2 blocker. But the phase-4 node editor needs a real answer:
deliver a short-lived Admin/Curator token to an authenticated dispatch-web
session via the RBAC-web-approvals path (Curator/PASETO/decision-core over UDS)
rather than widening the anonymous proxy. Decide it when the editor lands; note
it now so phase 2's Admin gate is not mistaken for an oversight.

## CLI

Add a `layout` arm to `dispatch-cli`'s `match cmd` (`dispatch-cli/src/main.rs:66`),
reusing the existing `call` / `call_timeout` helpers (socket + bearer wiring
already done):

```
dispatch layout show                       # GET /api/v1/layout, pretty
dispatch layout export > topology.toml     # snapshot to a file
dispatch layout add-registry  NAME [--consumes a,b] [--mode release] ...
dispatch layout set-registry  NAME [--consumes ...] [--floor REPO] ...
dispatch layout add-repo      NAME --root PATH --realizes REG [--primary] [--floor REPO]
dispatch layout set-repo      NAME [--primary] [--floor REPO] [--watch-bump on] ...
dispatch layout rm-repo       NAME
```

This is phase 2's acceptance surface: the gen-3 provision/repoint steps that were
hand-edits + restarts become `dispatch layout` calls with no restart. It is also
what proves the API before the node editor exists.

## Not in phase 2

- **The sqlite topology store** -- phase 3. Phase 2's storage is the daemon-
  generated config file; the DB slots in behind the same API later.
- **The node editor** -- phase 4. Phase 2 ships the API + CLI.
- **The routing/trust split and the draft/blessed lifecycle** -- phase 5. Phase 2
  still stores trust inline, but already refuses trust material on the mutation
  path, so nothing about phase 2 has to be unwound to land the split.
- **Watch-flag enforcement in the watchers** -- phase 1 exposes the flags as node
  properties; wiring cve/bump/upstream-watcher to *honor* them is that phase's
  job. Phase 2 carries the flags through the API and file so they are ready.

## Acceptance

Phase 2 is done when a gen-N wave round can be provisioned, floored, repointed,
and demoted entirely through `dispatch layout` calls against a running
dispatcher, with in-flight builds unaffected and no restart -- the manual
`provision-buildroot-round.sh` + restart step from
[`buildroot-rollover.md`](buildroot-rollover.md) reduced to API calls.
