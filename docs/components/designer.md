# designer

> **Crate name:** `designer`. **Binaries:** `designer` (CLI and the
> `designer run` loop), `designer-api` (RBAC-gated HTTP over a Unix
> socket) and `designer-mcp` (read-mostly MCP server, a client of
> designer-api). All operator-facing references use `designer`; crate-name
> references use `designer`. The companion binaries are always named
> `designer-api` and `designer-mcp`.

**Layer:** Recipe-authoring infrastructure
**Sizing:** XL (~12-16 weeks across multiple slices; first usable slice ~4 weeks)
**Status:** Implementing (see [`designer/STATUS.toml`](../../designer/STATUS.toml)).
This document is the spec; the code is in [`designer/`](../../designer/).

**Paths.** `<data-dir>` below is designer's state directory,
`/var/lib/dispatcher/designer` on a deployed host (`deploy_env::Layout::component("designer")`,
fixed by [`deployment-layout.md`](../design/deployment-layout.md); the
binaries take no data-root argument). A registry's canonical recipe
tree is `<registry-root>/rolling/<name>/`, where the registry root comes
from the dispatcher topology (the node's own `dev` registry is
`/var/lib/dispatcher/recipes/dev/`).

## Purpose

An autonomous recipe-crafting agent. Given a **closure** -- a goal
like "build everything required for the gnome desktop, from a stage1
sysroot" -- designer plans the dependency graph, generates a candidate
recipe per target, dispatches scratch builds via the existing
[`dispatcher`](dispatcher.md) HTTP+SSE API, classifies outcomes, and
escalates to a human (or a recipe agent) when a build fails. It is
**the** scalable answer to the otherwise unbounded "write a recipe for
each of the thousands of packages we need" problem.

Designer is **not** a maintainer. It iterates freely inside a
designer-only working area; landing a recipe in the canonical
recipe tree always requires human review (see [Autonomy tiers]
(#autonomy-tiers)). It also records *everything* it tries -- not
just the winners -- so the negative space is mineable when tuning
the autonomy slider later.

The integration story has four pieces:

- **`designer`** -- the CLI, and `designer run`, the long-lived
  agent loop. Owns the design loop and the candidate working tree,
  and writes the SQLite journal (`<data-dir>/journal.sqlite`).
- **`designer-api`** -- a separate service that opens the same
  journal and serves the RBAC-gated `/designer/v1/*` HTTP API on
  `/run/designer-api/designer-api.sock` (see
  [`design/rbac.md`](../design/rbac.md)). Every read and decision,
  from the web UI or from MCP, goes through it; the actor on every
  decision is the verified token `sub`. It wakes `designer run`
  after a decide-class write (see
  [designer-mcp <-> designer interaction](#designer-mcp---designer-interaction)).
- **`designer-mcp`** -- a lightweight MCP server and an HTTP
  client of designer-api, built on the shared `mcp-api-client`
  crate. It holds a socket and a bearer token
  (`~/.config/dispatch/designer-token`), never the journal, and
  exposes the inspection + decision surface defined in
  [MCP tool surface](#mcp-tool-surface). It does not need
  `designer run` to be up; it does need designer-api.
- **Dispatch UI proposal review** -- the human-side workflow,
  living in dispatch-web (which proxies `/designer/v1/*` to
  designer-api), where a curator reviews proposals and
  promotes a winning candidate from `<data-dir>/candidates/`
  into `<registry-root>/rolling/<name>/`. The copy and, for a
  committing registry, the commit authored by the approver are
  mechanical (see [Promotion commits](#promotion-commits)).

The interactive "tap into an agent when stuck" pattern works like
this: when designer creates a `blocks` row, a human starts an
agent session in whatever harness they run, attaches to `designer-mcp` over MCP, browses
the block detail (full attempt ladder + log excerpts + what was
tried), then either resolves the block with an instruction
(`block_resolve(id, instruction)`) or edits Rust code in the
workspace and resolves with `Retry`. Designer doesn't need to
know whether code changed -- it just re-enters the loop with
whatever is on disk now.

## Position in architecture

Tier 5 (above dispatcher, autobuilder-core, autobuilder-deps;
consumer of every Tier 1-4 piece).

```
human <-> agent session <-MCP/stdio-> designer-mcp
                                          |  HTTP/UDS + bearer token
browser <-> dispatch-web --/designer/v1/*-+
                                          v
                                    designer-api ----------------------> <data-dir>/journal.sqlite
                                    (RBAC; actor = token sub)                   ^
                                          |                                     |
                                          | SIGUSR1 via <data-dir>/designer.pid |
                                          v                                     |
                                    designer run -------------------------------+
                                          |  \
                                          |   \----HTTP/UDS---> dispatcher
                                          v
                                    <data-dir>/candidates/
                                    <data-dir>/closures/
```

Reads upstream sources, writes only inside `<data-dir>/`, except
that promotion writes the canonical tree (`<registry-root>/recipes/...`).
Cannot touch the canonical tree otherwise, nor `target/`,
nor Rust source. Cannot start or stop the dispatcher; cannot
publish to stage repos; cannot delete journal rows. The only
ambient capability designer has on the wider system is calling
the dispatcher HTTP+SSE API and reading event streams back.

## Authoritative references

- Dispatcher orchestration: [`design/autobuilder-pipeline.md`](../design/autobuilder-pipeline.md).
- Recipe shape: [`design/recipes.md`](../design/recipes.md).
- Catalog model: [`design/catalog.md`](../design/catalog.md).
- Component status protocol: [`design/status.md`](../design/status.md).
- Workspace conventions: [`../CLAUDE.md`](../../CLAUDE.md).

The autonomy and human-gate rules below are policy decisions, not
deductions from existing design docs; they originate here and
this section is their canonical statement.

## Autonomy tiers

Designer's actions split into three tiers by blast radius. Each
tier has a different gate:

| Tier | Scope                                          | Gate                         |
|------|------------------------------------------------|------------------------------|
| 1    | Recipe-only edits in `<data-dir>/candidates/` | Autonomous within attempt budget |
| 2    | Promotion: candidate -> canonical recipe tree   | Human review in dispatch UI; the approval is the commit |
| 3    | Rust changes (probes, autobuilder-core, pkg-sandbox, ...) | Block-and-wait; human + agent session resolves |

**Tier 1 (autonomous)** covers the iteration inner loop: write
`recipe.toml` plus optional `patches/` blobs to a candidate
directory, dispatch a scratch build, observe the verdict. Designer
does not rewrite a failing recipe itself; a failure opens a block,
and the fix arrives as a resubmitted candidate or a `TryMutation`
resolution. Cap is the per-target attempt budget
([Attempt budget](#attempt-budget)). Tier 1 writes never touch
files outside `<data-dir>/`.

**Tier 2 (human-gated promotion)** turns a winning Tier-1
candidate into a row in the canonical recipe tree. Designer
writes a `proposals` row pointing at the winning attempt; a human
reviews via the dispatch UI's proposal surface; on approve, the
candidate directory is copied to
`<registry-root>/rolling/<name>/` and, when that registry
commits (see [Promotion commits](#promotion-commits)), the paths
that write touched become one commit authored by the approver.
The gate is unchanged and still human: designer never decides to
promote, it only records the decision somewhere durable.

**Tier 3 (block-and-wait)** is for everything that requires
mutating non-recipe code: a probe needs a new build-system
detector, autobuilder-core needs a new phase, pkg-sandbox needs a
new mount, etc. Designer writes a `blocks` row with full context,
sets the target state to `blocked`, and waits. A human (often with
an agent session over `designer-mcp`) reviews, edits Rust,
commits, and calls `block_resolve(id, Retry)`. Designer re-enters
the loop and uses whatever's on disk now.

The cleanest invariant: **designer never writes a Rust file**,
**designer never writes inside `<registry-root>/recipes/`
except through the promote path**, and **designer performs no git
operation except through `registry-git`** -- which commits only
inside a configured registry root, stages only the paths that
promotion wrote, and never pushes, fetches, rebases, checks out,
or moves any ref but the checked-out branch's. Three mechanical
bans, three distinct human gates.

**Only a direct human interaction may set a target to `promoted`.**
No automated path -- not the startup registry reconcile, the
converger, a watcher handoff, nor the runner loop -- may promote a
target. The single promote code path is `promote::promote_proposal`,
reached only from a human `proposal_decide` approve. In particular the
startup reconcile (`reconcile::advance_proposed_against_registry`)
**never promotes**: when a proposed target's candidate N-V-R already
equals canonical's, that is *not* proof the operator accepted this
candidate (it can be a coincidental match, or a seed aliasing the
canonical recipe), so the target is auto-abandoned as
obsolete/superseded -- a terminal state that does not read as
acceptance -- never promoted. The reconcile's only automated actions
are abandon-obsolete (a reaped candidate, or an N-V-R already in
canonical) and leave-proposed (a genuine redo awaiting human review).

## Closures as the planning unit

A **closure** is a long-lived goal: a named set of packages
designer is committed to building, plus the topological order in
which to attempt them. A closure spec lives at
`<data-dir>/closures/<name>/closure.toml` (`designer load-closure`
takes the path; `designer import-registry` writes a synthesized one
there).

```toml
# <data-dir>/closures/gnome/closure.toml
[closure]
name        = "gnome"
description = "Full GNOME desktop atop stage1"
base_stage  = "stage1"

[[seeds]]
name     = "gnome-shell"
upstream = "https://download.gnome.org/sources/gnome-shell/47/gnome-shell-47.0.tar.xz"

[[seeds]]
name     = "mutter"
upstream = "..."

# Optional pin -- if absent, designer takes upstream latest matching
# the version policy in the catalog.
```

A seed may carry an optional `recipe_path` (an operator-provided
starting recipe dir), and `candidate_submit` takes one too. **That
path must resolve OUTSIDE the designer's data dir
(`/var/lib/dispatcher/designer`); a path inside it is a hard error**
(`reject_recipe_path_in_data_root`). A seed's `recipe_path`
is used verbatim as the target's recipe path -- it is not copied -- so a
path inside the data root would make the "candidate" *be*, or alias, a
recipe in the canonical tree (`<registry-root>/rolling/<name>`).
Designer would then dispatch and reconcile the canonical recipe in
place instead of an isolated copy: an unreviewed in-tree edit would be
picked up as a build target. Seeds come from outside the data tree
(a git checkout, an export dir); `redo` is the separate path that
re-files an *existing* canonical recipe, and it clones into a fresh
candidate under `<data-dir>/candidates/` rather than pointing at the
canonical tree. There is no exemption for a "test" or "verify" closure
-- every closure is real.

Every `recipe_path` is dereferenced by **designer-api**, not by the
caller: the path is read in the service's own mount namespace. That
service runs `ProtectHome=yes`, `PrivateTmp=yes` and
`ProtectSystem=strict` with `ReadWritePaths=/var/lib/dispatcher`, so
`/home` and `/tmp` do not exist for it -- a path there fails as "not
found" however plainly the caller can read it. Combined with the
outside-the-data-root rule above, the only satisfiable `recipe_path`
values are world-readable system directories. `recipe_path` is
therefore usable only by a producer already running as `dispatch`
(the upstream-watcher, the CLI on the server); it is not an
agent-facing door, and the "a git checkout, an export dir" cases named
above are precisely the ones the sandbox hides.

So `candidate_submit` also accepts the recipe as **content**:
`files: [{name, text}]`, or `{name, b64}` for a sidecar that is not
UTF-8 -- the same shape the editor's candidate-save endpoint takes.
Exactly one of `files` or `recipe_path` may be given. Content is
materialized into a fresh `<data-dir>/candidates/<name>/<ulid>/`,
designer's own staging area and the one location the data-root rule
exempts (a directory designer just wrote is by construction an
isolated copy, not an alias of anything canonical), and the submit
proceeds from there unchanged -- same N-V-R+content dedup, same name check, same
reopen. designer-mcp fills `files` in
automatically when a caller passes `recipe_path`, reading the
directory on the *caller's* side, so the agent-facing spelling stays
`candidate_submit(closure, name, recipe_path)` and works from a home
directory.

`rust_plan` never runs cargo and never unpacks a tree on the server.
cargo honours `.cargo/config.toml` from the tree and every ancestor, and
that config can name programs cargo runs, so resolving an untrusted tree
is executing it. designer-api takes the resolved graph as data instead:
`metadata`, the JSON `cargo metadata --format-version 1 --filter-platform
<triple> --locked` prints for the member being planned, and `lock`, the
workspace's `Cargo.lock` text, which supplies the crate checksums.
`app_url` + `app_sha256` name the release tarball the root and workspace
member recipes source; designer-api records them and does not fetch
them, since the build verifies the hash when it fetches. The metadata is
validated before planning: crate and target names are cargo identifiers,
versions are semver-shaped, checksums are 64 hex digits, and a member's
manifest path stays inside `workspace_root`. designer-api refuses
`app_dir`, `app_lock` and `app_subdir`. A caller can still lie in the
metadata and gains nothing it lacks already: `candidate_submit` files
arbitrary recipes under the same Submitter role, and both paths file
through the same submit, build in the same sandbox and promote only
through a human.

designer-mcp produces `metadata` and `lock` on the caller's side, so the
tool's arguments are unchanged. `app_dir` names a tree on the caller's
disk. With `app_url` + `app_sha256` and no `app_dir`, designer-mcp
fetches the tarball, refuses it unless the bytes hash to `app_sha256`,
and unpacks it into a scratch directory under the caller's cache
directory (`$XDG_CACHE_HOME/designer-mcp/`, else `~/.cache/designer-mcp/`),
removed on every path out. `app_subdir` names the workspace member to
plan, relative to the single top-level directory the tarball unpacks to;
`app_lock` replaces that workspace's `Cargo.lock` first, so pinning a
lock that drifted ahead of the registry is a request argument on the
record rather than an edit to a tree. Either way designer-mcp runs
`cargo metadata` under pkg-sandbox: the tree readable but not
executable, a fresh empty `CARGO_HOME` as the only writable path, the
toolchain, the TLS roots and DNS config wherever they resolve, and host
network, since cargo downloads each dependency's manifest.
upstream-watcher hands its unpacked release over as `app_dir` through
designer-mcp, so a watched upstream's tarball gets the same containment.

`rust_plan` reads the registry's `recipes/` to learn each crate's
canonical N-V-R. A recipe it cannot use there -- an unreadable
`recipes/`, a `recipe.toml` that cannot be read or parsed, or one with
no `[recipe].version` string -- fails the plan, naming each path and
reason, rather than re-planning that crate at release 1 over what
canonical already ships. A directory with no `recipe.toml` is not a
recipe and is skipped; a registry with no `recipes/` is an empty index.

Each member lands as one `targets` row, with `topo_rank` computed
from the `build_deps.needed` edges between members (see
[Closure membership](#closure-membership)).

Designer works leaves first, keeps independent subtrees moving in
parallel up to dispatcher's worker capacity, and pauses any
subtree rooted at a `blocked` target (downstream of a block, the
subtree waits; sideways of a block, work continues).

Across closures, a free slot goes to the active closure whose
longest-waiting `pending` target has waited longest, measured from the
target's last state change; ties break by closure name. A newly filed
or resumed closure therefore cannot starve one already queued. A
target that goes `blocked` and returns to `pending` rejoins at the back.

A closure ends in one of:

- **completed** -- every target promoted into the canonical tree.
- **abandoned** -- explicitly given up on (you don't ship gnome
  after all). Designer doesn't decide this; only a human does
  via `closure_abandon(name)`.
- **paused** -- temporary halt (you're working elsewhere). Resume
  with `closure_resume(name)`.

## Closure membership

Designer never grows a closure on its own. The members are exactly
what the operator or an agent filed: closure seeds, `add-seed`,
`candidate_submit`, `rust_plan`, and the watcher and converger
producers. A member's `build_deps.needed` that names another member
orders the two by `topo_rank`; any other name resolves against the
published repos when the worker assembles the buildroot. A dependency
missing from both fails the attempt, and the failure surfaces as a
block like any other. The fix is to file the missing package, not to
have designer guess at it.

## rust_plan

`rust_plan` turns a Rust app's resolved cargo graph into ordered
`rust-<crate>` recipes plus the app's own binary recipe
([`src/rust_lock.rs`](../../designer/src/rust_lock.rs); packaging model
in `docs/design/rust-packaging.md`).

- **Resolver.** `cargo metadata --filter-platform <triple>` runs at plan
  time on the caller's side under pkg-sandbox (see above), outside the
  hermetic build, so each crate gets cargo's feature
  set unified across consumers with deps already cfg-filtered;
  checksums come from `Cargo.lock`. cargo folds dev-dependency feature
  requests in without attribution, so the graph is derived with and
  without dev edges and the difference subtracted -- a dev-only feature
  once moved a crate's ABI token and re-filed 8 packages.
- **Line naming.** Semver-incompatible lines of one crate (getrandom
  0.2 / 0.3) are distinct packages. The line the registry already names
  keeps its name; any other takes `rust-<crate>-<maj>_<min>`. Workspace
  members never get a suffix: they version in lockstep with the app.
- **Carried from canonical.** `[rust] features` are unioned only within
  the same version, so a re-cut never narrows a shared rlib.
  Hand-authored sections (`[classify]`, `[deps]`, `[package]`, `[env]`,
  `[probe_args]`), the description and `[build]` carry across version
  bumps; `[build_deps] needed` is always unioned, `host_only` only for a
  feature-up.
- **Rehash waves.** A rebuilt crate changes its rustlib hash and
  consumers require the exact hash, so every consumer joins the same
  plan, version-ups included. A newer-version candidate already in the
  closure is kept verbatim, so multi-root waves do not drag each other
  back a release.
- **`rebuild_all`** is the rustc-epoch lever: a toolchain bump leaves
  every N-V-R equal, so it stays an operator decision.
- **Probes.** `[probes] preferred = "rustcrate"` is always emitted, so
  an in-tree build system (meson) cannot outrank it and a regenerated
  recipe stays byte-comparable with the canonical ones.

## Network access and proxies

Designer reaches the network in two places, and they treat proxies
differently. A host behind a proxy needs to know which is which.

- **`rust_plan` resolves on the caller's side.** `cargo metadata` runs
  under pkg-sandbox in the caller's process
  ([`src/rust_plan_client.rs`](../../designer/src/rust_plan_client.rs)),
  which hands it the caller's `https_proxy`, `http_proxy` and `no_proxy`
  (either case) and no other proxy variable: an `all_proxy`-only
  caller resolves without one.
- **The services fetch upstream sources through `pkg-fetch`.**
  `designer-run` and `designer-api` fetch tarballs, sidecar checksums and
  signatures (`src/recipe_gen.rs`, `src/source_scan.rs`), and `pkg-fetch`
  honours the proxy variables through [`net-proxy`](net-proxy.md). They
  read their own unit's environment, so a proxy goes in a drop-in on
  `designer-run.service` and `designer-api.service`, not only on
  `dispatcher.service`.

Repository traffic (base and federated sync, the build floor, `pkg
compose`) and the build pipeline's source download belong to the
dispatcher: see dispatch.toml(5), ENVIRONMENT.

## Attempt budget

Designer's per-target attempt budget is a config knob, not a
hardcoded constant. Lives in `<data-dir>/config.toml`:

```toml
[explore_budget]
default = 20
```

Every attempt is recorded with `budget_class = "default"`. The
column stays so historical rows written under the retired
per-rule classes remain readable. A config that still carries
`known_pattern`, `known_pattern_2x`, `expensive_build` or a
`[rule_lifecycle]` table parses; those keys are ignored.

When the budget is exhausted without resolution, designer creates
a `blocks` row with `kind = "budget_exhausted"` and the full
ladder. The connected agent session sees every attempt tried
plus its log excerpt in one MCP call.

## Registry routing

Each closure promotes and lands into exactly one canonical
registry, recorded on its `registry` column (set at
`closure_create`; `NULL` means the instance default). Targets
inherit their closure's registry -- there is no per-target or
per-seed registry, so `add-seed` takes no registry argument; the
routing key is the closure.

A registry is a name plus an on-disk root (a directory holding
`registry.toml` + a `recipes/` subtree). Designer does not configure
registries or stage repos: the dispatcher topology
(`GET /api/v1/layout`) is the only authority, and designer asks it
while it runs. A registry or repo added, moved or deleted through the
topology editor in dispatch-web is followed without touching
designer's config or restarting it.

`Config::registry_set_with(topology)` builds the live `RegistrySet`:
its entries are exactly the topology's registries, each rooted at its
`local_path`, and each publishes into its primary realizing repo
(`realizes` + `primary`) at that repo's `root`. A closure whose registry
has no primary repo, or names a registry the topology no longer lists,
is refused at dispatch rather than published somewhere else. Without a
reachable dispatcher the set is empty.

The default registry -- what a closure with no `registry` uses -- is
the optional `default_registry` in `<data-dir>/config.toml` while
the topology still lists it; failing that, the only registry when there
is exactly one; otherwise there is no default, and a closure with no
`registry` is refused rather than routed to a registry that no longer
exists. Per-registry commit modes are `[git.registries]`, by name.

The keys that once defined registries in designer's config --
`[[registries]]`, `canonical_recipes_root`, `canonical_registry_name`,
`scratch_stage_repo`, `scratch_stage_repo_root` -- are retired. They
still parse, so an old config keeps starting, but designer reports and
ignores them.

A closure's `build_deps` resolve against the floor chain of the
repo it publishes to: the closure store, this registry's own repo,
then the deeper repos reached by transitive `buildroot_repo` edges,
nearest-first (see [`../design/buildroot.md`](../design/buildroot.md)).
So a dep provided by any repo the target repo floors on is not
seeded as an unbuildable target.

`designer run` keeps the last topology snapshot it fetched and answers
it while the dispatcher is unreachable, and re-runs the reconcile sweep
whenever the registry list changes. designer-api rebuilds its registry
view on a 5 s cache. Promotion, the post-promotion landing
dispatch, and the reconcile sweep all resolve a closure's
registry through the live set; the reconcile sweep walks each
registry's `registry.toml` against only the proposed targets whose
closure resolves to it, so a same-named recipe proposed in two
registries is reconciled against the right one (the reconcile never
promotes -- see [Autonomy tiers](#autonomy-tiers); it only
auto-abandons an obsolete target or leaves it proposed). A closure naming a registry
the live set does not list is refused at approve time, and
`closure_create`'s optional `registry` is validated against the
set on the way in.

Two surfaces still key on the instance's **default** registry
rather than the per-closure one, pending follow-up: the RBAC token
scope check (see [rbac.md](../design/rbac.md#scope-semantics)) and
the read-only review-diff / `source_diff` / `redo` canonical
baselines. Both are correct for single-registry instances and
default-registry closures; per-closure refinement is additive.

## Data directory layout

`<data-dir>` is `/var/lib/dispatcher/designer` on a deployed host, a
state directory, not a git checkout. `designer init` creates the
subdirectories, the journal and `config.toml`; designer-api also
creates the journal on start if it is missing. `src/layout.rs` (`DataDirs`) is the
authoritative list.

```
<data-dir>/
    config.toml                # attempt budgets, dispatcher endpoint,
                               # closure parallelism limit (no
                               # registries: those are the topology's)
    designer.pid               # written by `designer run`; designer-api
                               # signals it to wake the loop
    journal.sqlite             # the design journal (WAL mode)
    journal.sqlite-wal
    journal.sqlite-shm
    closures/<name>/
        closure.toml           # goal spec
    closures/<name>/store/     # the closure's builds (closure-resolution.md)
    closures/<name>/images/    # closure images, an image store
                               # (design/image-store.md); reaped with
                               # the closure
    proposals/                 # created by init; proposals themselves
                               # are journal rows
    candidates/<name>/<attempt-id>/
        recipe.toml
        patches/                # patch blobs referenced by [[patch]]
        upstream-key.asc        # optional
    work/                      # transient; ULID-named scratch
    logs/                      # full build logs (the journal stores
                               # only excerpts; pointers to files here)
```

The split mirrors the recipe model: closures are intent, everything
else is iteration (attempts, candidates, logs). Neither is committed
anywhere; what reaches git is a promoted recipe, through
[Promotion commits](#promotion-commits).

`designer license-export` / `license-import` move settled license-scan
verdicts between hosts through `knowledge/license-scans.toml` (on a
deployed host `/var/lib/dispatcher/knowledge/license-scans.toml`), an
exchange folder beside `<data-dir>/` rather than inside it:
per-machine journal state does not transfer, but a verdict keyed by
source sha-set does. A carried-in verdict with no local row is inserted
with its provenance. Nothing authenticates a bundle, so a settled
(`auto`/`resolved`) remote verdict replaces a local `needs_review` row
only under `license-import --trust`; without it the row is skipped and
counted as untrusted. A local settled row is never overwritten.

## Design journal schema

`SCHEMA_VERSION` is 28 (migrations `0001`..`0028` in
`designer/migrations/`). SQLite, WAL mode, FK on. ULIDs everywhere so rows sort
chronologically without join gymnastics. A journal migrated past the
binary's `SCHEMA_VERSION` is refused at open (`SchemaTooNew`), so a
rolled-back designer, designer-api or designer-mcp stops instead of
writing against tables it does not know.

Columns and tables added by later migrations carry an inline `(NNNN)`
tag naming the migration that introduced them; everything untagged is
original to `0001`. The migrations are the source of truth; this block
tracks them. One table is not reproduced below: `0015` added
`build_metrics` (per-N-V-R `make check` / `cargo test` results, keyed
by `(closure_id, recipe_name, version, release, arch)`) -- see the
migration and `build_metrics_for_closure` in `journal.rs`.

Migrations since `0016`, in order:

- `0017` `test_verdicts`: a curator's Waived/Rejected disposition of a
  package-test regression, append-only, scoped to the candidate's
  version and release. Advisory; it never gates promotion.
- `0018` `attempts.recipe_digest`: the content digest of the candidate
  dir the Pass was earned on (see "Content drift" under the promotion
  ceremony).
- `0019` `source_attestations`: upstream signature provenance keyed
  by `(sha256, source_name)` -- the key fingerprint, signature time
  and check time. Local advisory data; the build never re-checks it.
- `0020` `closures.stage_mode`: accept stages into `accepted` and the
  operator flushes the batch (see `docs/design/staged-promotion.md`).
- `0021` `targets.cause`: why a target was filed, set with `origin`.
- `0022` `targets.plan_id`: the `rust_plan` set a target belongs to
  (`rustplan:<digest>`); a planned set flushes all or none.
- `0023`: one-time backfill withdrawing pending proposals stranded by a
  terminal closure or an abandoned target.
- `0024` `promotions`: the intent row behind every canonical commit
  (see [Promotion commits](#promotion-commits)).
- `0025` `license_scans.license_hint`.
- `0026` `closures.created_by`: the token sub that created the closure;
  a Submitter may write only into its own (see `docs/design/rbac.md`).
- `0027`: drops the rule and suggestion machinery (below).
- `0028`: one-time backfill abandoning targets a withdrawn proposal left
  in `proposed`, in active and paused closures; a withdrawal now
  abandons its target itself.

`0027` dropped the rule and suggestion machinery: the
`knowledge_rules`, `rule_applications`, `seed_suggestions` and
`curation_rules` tables, and the `attempts.rule_id` column that
pointed into it.

```sql
CREATE TABLE closures (
    id          TEXT PRIMARY KEY,           -- ULID
    name        TEXT NOT NULL UNIQUE,
    spec_path   TEXT NOT NULL,              -- <data-dir>/closures/<name>/closure.toml
    state       TEXT NOT NULL,              -- active | paused | completed | abandoned
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    note        TEXT,                       -- (0004) free-form audit text (abandon reason, etc.)
    reaped_at   TEXT,                       -- (0011) set once the closure's work dirs are reaped
    registry    TEXT,                       -- (0016) canonical registry this closure's targets
                                            -- promote + land into; NULL = the instance default
    stage_mode  INTEGER NOT NULL DEFAULT 0, -- (0020) 1 = accept stages, the operator flushes
    created_by  TEXT                        -- (0026) creating token sub; NULL = no owner
);

CREATE TABLE targets (
    id            TEXT PRIMARY KEY,
    closure_id    TEXT NOT NULL REFERENCES closures(id),
    name          TEXT NOT NULL,
    upstream      TEXT NOT NULL,
    topo_rank     INTEGER NOT NULL,         -- 0 = leaf
    state         TEXT NOT NULL,            -- pending | building | proposed | accepted
                                            -- | promoted | blocked | abandoned
    attempts_used INTEGER NOT NULL DEFAULT 0,
    blocked_on    TEXT REFERENCES blocks(id),
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    recipe_path   TEXT,                     -- (0002) per-target recipe dir for ad-hoc seeds
    origin        TEXT NOT NULL DEFAULT 'operator',  -- (0014) who/what created the target:
                                            -- operator | upstream-watcher | cve-watcher
                                            -- | abi | converger
    cause         TEXT,                     -- (0021) why: the origin-specific fact --
                                            -- CVE ids, the ABI capability vector, the
                                            -- consumer a dep was expanded for. NULL where
                                            -- the origin needs no qualifier.
                                            -- origin + cause are one fact: both are
                                            -- refreshed together on a re-open, and the
                                            -- proposal rationale leads with them
    plan_id       TEXT,                     -- (0022) rust_plan set id; NULL = not planned
    UNIQUE(closure_id, name)
);

CREATE TABLE attempts (
    id            TEXT PRIMARY KEY,
    target_id     TEXT NOT NULL REFERENCES targets(id),
    parent_id     TEXT REFERENCES attempts(id),       -- retry ladder
    recipe_path   TEXT NOT NULL,            -- <data-dir>/candidates/<name>/<id>/
    mutation      TEXT NOT NULL,            -- JSON: diff vs parent
    run_id        TEXT,                     -- dispatcher run id (NULL pre-dispatch)
    started_at    TEXT,
    finished_at   TEXT,
    verdict       TEXT,                     -- pass | fail_configure | fail_compile
                                            -- | fail_link | fail_test | fail_repro
                                            -- | fail_classify | fail_dep_missing
                                            -- | timeout | error
    error_excerpt TEXT,                     -- <=4KB
    log_path      TEXT,                     -- <data-dir>/logs/<id>.log
    budget_class  TEXT,                     -- "default" (older rows may carry a
                                            -- retired per-rule class)
    created_at    TEXT NOT NULL,
    job_id        TEXT,                     -- (0010) worker job id; keys scratch-repo artifacts
    recipe_digest TEXT                      -- (0018) candidate content digest: snapshot at
                                            -- dispatch, final at a Pass, or the sentinel
                                            -- 'drifted' / 'unavailable'
);

CREATE TABLE proposals (
    id                  TEXT PRIMARY KEY,
    target_id           TEXT NOT NULL REFERENCES targets(id),
    winning_attempt_id  TEXT NOT NULL REFERENCES attempts(id),
    rationale           TEXT NOT NULL,      -- one line, facts first (it renders
                                            -- ellipsized in a review table cell):
                                            --   Origin: <ORIGIN>[ <cause>]; <name> <from>
                                            --   -> <to>; <closure>
                                            -- Origin + cause come from the target row;
                                            -- the version vector is derived at proposal
                                            -- time from what the canonical registry ships
                                            -- vs what the attempt built, never from a
                                            -- producer's claim
    state               TEXT NOT NULL,      -- pending | approved | rejected | withdrawn
    created_at          TEXT NOT NULL,
    decided_at          TEXT,
    decided_by          TEXT,               -- the deciding token's sub
    decision_note       TEXT
);

CREATE TABLE blocks (
    id              TEXT PRIMARY KEY,
    target_id       TEXT REFERENCES targets(id),       -- NULL for closure-level
    closure_id      TEXT REFERENCES closures(id),      -- NULL for target-level
    kind            TEXT NOT NULL,          -- novel_failure | rust_change_needed
                                            -- | conflicting_options | license_unclear
                                            -- | upstream_choice | budget_exhausted
                                            -- | dep_inference_uncertain
                                            -- | waiting_on_target (0002; pairs with
                                            --   waiting_for_target_id below)
                                            -- | dep_cycle | upstream_url_missing
                                            -- (mutation_no_progress and patch_hint
                                            --  were retired in 0027)
    summary         TEXT NOT NULL,          -- one-liner
    detail          TEXT NOT NULL,          -- full prose context
    attempts_ladder TEXT NOT NULL,          -- JSON [attempt_id, ...]
    state           TEXT NOT NULL,          -- open | resolved | withdrawn
                                            --   withdrawn: the target moved past it
                                            --   (see design/block-resolution.md
                                            --   "Queue hygiene")
    created_at      TEXT NOT NULL,
    resolved_at     TEXT,
    resolved_by     TEXT,
    resolution      TEXT,                   -- free-form instruction
    waiting_for_target_id TEXT REFERENCES targets(id)  -- (0002) set when kind=waiting_on_target;
                                            -- auto-resolves when that target reaches proposed
);

CREATE TABLE license_scans (               -- (0012) completed license-mcp scans, keyed by
    id                 TEXT PRIMARY KEY,    -- ULID; recipe name + source sha-set so a record
    recipe_name        TEXT NOT NULL,       -- survives re-proposals across closures and only
    source_sha256s     TEXT NOT NULL,       -- goes stale when the sources actually change.
                                            -- Sorted, comma-joined sha256 of every [[source]];
                                            -- "" for recipes with no fetched sources.
    scan_id            TEXT NOT NULL,       -- license-mcp journal scan ULID (audit pointer)
    aggregate          TEXT NOT NULL,       -- SPDX expression the scan settled on
    unknown_unresolved INTEGER NOT NULL,    -- unknowns left open when attached (advisory)
    attached_by        TEXT NOT NULL,       -- 'designer-run' / 'license-gaps' (daemon paths)
    attached_at        TEXT NOT NULL,
    note               TEXT,
    status             TEXT NOT NULL,       -- (0013) 'attached' (legacy agent rows, grand-
                                            -- fathered) | 'auto' (daemon scan, unambiguous)
                                            -- | 'needs_review' (daemon scan, ambiguous --
                                            -- builds proceed, promotion refuses) |
                                            -- 'resolved' (curator decided the aggregate)
    review_reason      TEXT,                -- (0013) why needs_review: 'noassertion' |
                                            -- 'low_confidence' | 'recipe_policy'
    resolved_by        TEXT,                -- (0013) verified token sub of the curator
    resolved_at        TEXT,                -- (0013)
    license_hint       TEXT,                -- (0025) the scanned recipe's own
                                            -- license_hint, offered to the reviewer;
                                            -- advisory, no gate reads it
    UNIQUE(recipe_name, source_sha256s)
);

-- Indexes (hot paths only)
CREATE INDEX idx_targets_blocked       ON targets(state)         WHERE state='blocked';
CREATE INDEX idx_targets_building      ON targets(state)         WHERE state='building';
CREATE INDEX idx_attempts_target_time  ON attempts(target_id, created_at);
CREATE INDEX idx_proposals_pending     ON proposals(state)       WHERE state='pending';
CREATE INDEX idx_blocks_open           ON blocks(state)          WHERE state='open';
CREATE INDEX idx_license_scans_recipe  ON license_scans(recipe_name);                          -- (0012)
```

Two intentional design choices:

- **Negative attempts are never deleted.** Diagnosing a failed target
  needs the whole ladder, not just the last attempt. The journal is
  append-mostly; state transitions are updates, but rows are not
  removed.
- **Decisions are first-class rows with attribution.** `proposals.
  decided_by` and `blocks.resolved_by` capture who clicked
  through, distinguishing autonomous agent decisions from
  BDFL-decisions when the autonomy slider is tuned later.

## MCP tool surface

`designer-mcp` is a separate binary, started independently from
`designer`, by the agent harness (`designer-mcp serve`, MCP over
stdio). It is a client of designer-api and never opens the journal:
the shared `mcp-api-client` crate holds the Unix socket
(`/run/designer-api/designer-api.sock`, `--socket` to override), the
bearer token (`~/.config/dispatch/designer-token`, `--token-file` to
override) and the JSON-RPC glue, and `designer::mcp_client` supplies
the tool -> endpoint routes from the one tool table in
`src/mcp/tools.rs` (schemas in `src/mcp/schema.rs`). Startup is
fail-closed: an unreachable socket or a token designer-api rejects
(probed with `GET /designer/v1/closures`) ends the process. The
calling account needs only the `designer-client` group for the
socket, not access to `/var/lib/dispatcher`.

What a session may do is what its token's role allows, enforced by
designer-api (see [`design/rbac.md`](../design/rbac.md)), and every
write is attributed to the token's `sub`. Some tool schemas still
carry an actor argument (`decided_by`, `resolved_by`, `reverted_by`);
designer-api ignores it and stamps the verified `sub`. Waking
`designer run` after a decide-class write is designer-api's job (see
[designer-mcp <-> designer interaction](#designer-mcp---designer-interaction)).

`designer-mcp call TOOL key=string key:=json ...` makes one tool call from a
shell over the same route table and prints the JSON result. It runs as the
person invoking it, so a path argument (`candidate_submit` `recipe_path`,
`recipe_lint` `path`) is read with their permissions and sent as content: a
recipe in a 0700 home files without being copied anywhere the dispatch user
can read. The `call` front end lives in `mcp-api-client`, shared by every
`*-mcp` binary.

Tool categories. `attempt_replay` needs a dispatcher handle designer-api
does not hold, so designer-mcp hides it from `tools/list`; every other
tool below has a designer-api route.

```rust
// ---- read (Viewer; available whenever designer-api is up) ----
closure_list(state, name, created_by, limit) -> Vec<ClosureSummary> // per-state counts, registry, note
closure_status(name: &str)                  -> ClosureStatus       // counts, plans, open blocks, and
                                                                   // in_flight: each dispatched, unfinished
                                                                   // attempt with its job state and, while the
                                                                   // job waits on a repo sync/fetch, `activity`
target_inspect(id: &TargetId)               -> TargetDetail        // attempt ladder + state
attempt_inspect(id: &AttemptId)             -> AttemptDetail       // recipe diff + verdict + excerpt
attempt_payload(id: &AttemptId, subpkg: Option<&str>, path: Option<&Regex>) -> Payload // what the build installs, vs canonical
attempt_repro(id: &AttemptId, path: Option<&str>) -> ReproFiles    // a fail_repro's diverging files, both builds;
                                                                   // with path, a text diff or offset, hex and
                                                                   // strings only one side has
attempt_log_tail(id: &AttemptId, bytes: u32) -> String             // full-log tail
proposal_list(state: ProposalState)         -> Vec<ProposalSummary>
proposal_inspect(id: &ProposalId)           -> ProposalDetail      // diff + rationale + alternatives
proposal_gates(closure: Option<&str>)       -> GatePreview         // which pending proposals approve would refuse
source_diff(proposal_id | target_id, path: Option<&str>) -> SourceDiff // upstream tarball diff vs canonical
rustlib_drift(name: &str)                   -> RustlibDrift        // rustlib: requires that no longer resolve
closure_test_diff(baseline: &str, current: &str) -> TestDiff       // per-package check delta between two closures
block_list(state: BlockState)               -> Vec<BlockSummary>
block_inspect(id: &BlockId)                 -> BlockDetail         // ladder + log + tried
build_floor(repo: Option<&str>)             -> BuildFloor          // what every build already stages; per floor
                                                                   // package, what naming it in [build_deps] adds
recipe_lint(text | path)                    -> Diagnostics         // canonical-format check; a path is read
                                                                   // by designer-mcp and sent as content

// ---- decide (designer-api writes the journal and signals designer) ----
proposal_decide(id: &ProposalId, decision: Decision, note: Option<String>) -> ()
//   designer-api's decide body also takes `abi_override` (approve only,
//   non-empty reason): it bypasses the abi-cascade, rustlib-abi and
//   soname-drop gates and is recorded on the decision note.
//   Over MCP, `decision` is Reject or Withdraw only. Reject moves
//   the target back to building so designer tries again;
//   Withdraw retires the proposal without a rebuild and abandons its
//   target (re-filing reopens it). Neither writes
//   outside `<data-dir>/`. Withdraw is open to a Submitter on its own
//   closure; reject needs a Curator.
//   Decision::Approve (promotion into the canonical recipe tree) is
//   a HUMAN-ONLY action and is not in the MCP tool schema. It is
//   Curator-gated on designer-api (actor stamped from the verified
//   token sub), reached from the dispatch-web approval view, and runs
//   the mechanical copy + registry append and, for a committing
//   registry, the commit authored by the approver. An agent's
//   Submitter token cannot approve.

block_resolve(id: &BlockId, instruction: BlockInstruction) -> ()
//   BlockInstruction variants:
//     Retry                  -- "I edited code; just retry"
//     TryMutation(toml)      -- "apply this specific mutation, then retry"
//     Abandon(reason)        -- "this target is hopeless" (Curator)
//   Retry and TryMutation are open to a Submitter on its own closure.

// license_attach -- RETIRED. The agent-callable attach path let the
//   submitting agent fabricate an aggregate (or attach one
//   tarball's scan to another) without anything verifying the
//   bytes. license_scans rows are daemon-written only: the
//   runner's pre-build gate (see "License scan gate") and the
//   `designer license-gaps --scan` backfill sweep. Agents query
//   status via journal_query / the dispatch-web License view.

// ---- author (Submitter, inside closures its sub created) ----
closure_create(name: &str, registry: Option<&str>, paused: bool, note: Option<String>) -> ()
candidate_submit(closure: &str, name: &str, files | recipe_path, ...) -> TargetId // file a recipe as a target;
                                                                   // designer-mcp reads recipe_path and sends files
redo(closure: &str, registry: &str, name | names, ...) -> TargetId  // re-file a canonical recipe as a candidate
rust_plan(closure: &str, registry: &str, app_dir | app_url + app_sha256, ...) -> Plan
                                                                   // cargo metadata runs in designer-mcp,
                                                                   // designer-api only plans from it
seed_attach_upstream(target_id, upstream_url, license_hint, ...) -> () // resolve an UpstreamUrlMissing block

// ---- control (Submitter on its own closure unless noted) ----
closure_pause(name: &str)                   -> ()
closure_resume(name: &str)                  -> ()
closure_abandon(name: &str, reason: String, force: bool) -> ()     // force: Curator
closure_reap(name: &str)                    -> ()                   // reclaim a terminal closure's disk
target_abandon(id | ids, reason: String)    -> ()                   // Curator
target_retry(id | ids)                      -> ()                   // re-enter loop
target_revert_accept(id: &TargetId, note: Option<String>) -> ()     // Curator; staged accept -> proposed
attempt_replay(id: &AttemptId)              -> RunId                // re-dispatch same recipe; in-process
                                                                   // only, not served by designer-mcp

// ---- closure images (design/image-store.md "Closure images") ----
composition_list()                          -> Vec<CompositionSummary> // every composition the dispatcher holds
composition_inspect(name: &str)             -> CompositionDetail    // the list row + composition_toml verbatim
closure_compose(name: &str, composition: &str, patch: Option<&str>) -> RunId // compose it over the closure's store
compose_log_tail(run_id: &RunId, bytes: u32) -> ComposeLog          // pkg's error line + the job log's tail
closure_images(name: &str)                  -> ClosureImages        // per composition, newest first
closure_image_inspect(name: &str, composition: &str, build_id: &str) -> ImageDetail // manifest + artifact path
closure_images_gc(name: &str, composition: Option<&str>, build_id: Option<&str>, keep: Option<u32>)
                                            -> Vec<RemovedImage>    // the dispatcher removes; see below

// ---- audit ----
journal_query(sql: &str, limit: Option<u32>) -> QueryResult         // read-only escape hatch (Viewer)
```

`journal_query` runs on its own read-only, `query_only` connection to the
journal file, under an authorizer that admits only reads and
schema-introspection PRAGMAs and a 2 s budget. It holds neither the writer
connection nor the journal lock while it runs, so a Viewer's slow query
does not stall writes.

`seed_attach_upstream` reached through designer-api (and so through
designer-mcp, which routes every tool to it) accepts only `http://` and
`https://` for `upstream_url` and `sig_url`: a `file://` URL would let a
Submitter make the server read its own disk and learn a sha256 and size.
There is no host allowlist and no private-range filter -- internal
mirrors must stay reachable. The in-process tool keeps `file://` for
local use and tests.

The closure-image tools share their rules with the designer-api routes
(`GET /designer/v1/compositions`, `POST .../closures/{name}/compose`,
`GET .../closures/{name}/images[/{composition}/{build}]`, `POST
.../closures/{name}/images/gc`). Designer decides what may be asked -- an
unknown or reaped closure, one with no store or no stage repo is refused
before the dispatcher hears of it -- and the dispatcher, which wrote the
image store, does every removal, so `latest` and `index.json` never need a
second writer. A compose's `patch` (design/image-store.md, "A package
patch") is passed through as text: the dispatcher parses and checks it,
and its refusal comes back as the tool's error. Compose and GC are closure writes (a Submitter on its own
closure, a Curator on any); the reads are Viewer.

The MCP surface intentionally does **not** include tools that edit
a recipe or code in place. A recipe is written in the agent's own
files and filed as content with `candidate_submit`; code edits happen
through the human's regular agent session against the workspace files:
`block_inspect` reads the situation, you switch to editing `autobuilder-probe-autotools/src/lib.rs` (or whatever),
commit through normal git, then `block_resolve(id, Retry)`. The
journal records *that* a Rust-change-needed block was resolved
with Retry, but not *what* was changed -- the git log already
captures that.

## Promotion ceremony

Approving a proposal (`POST /designer/v1/proposals/{id}/decide`
with `verb = "approve"`, Curator-gated, reached from dispatch-web;
designer-mcp refuses an approve before it reaches designer-api,
whatever token it holds) drives the full promotion ceremony when a
canonical registry is configured (see [Registry
routing](#registry-routing)).
Three gates run first, each refusing the promotion outright:
the required-closure guard (a recipe with empty
`[build_deps].needed` never lands), the lint gate (any
error-severity `recipe_lint` diagnostic on the candidate), and
the **license scan gate**: the journal must hold a
`license_scans` row whose `(recipe_name, source sha-set)` matches
the candidate's `[[source]]` entries, with a status other than
`needs_review`. A missing row means the recipe's sources were
never scanned through license-mcp (or were scanned at a different
version -- a version bump goes stale automatically); the runner's
pre-build gate normally guarantees a row exists long before a
proposal does, and `designer license-gaps --scan` backfills
already-built recipes. A `needs_review` row means the daemon's
scan was ambiguous; a curator must resolve the final aggregate in
the dispatch-web License view (or POST
`/designer/v1/license-scans/{id}/resolve`) first. The **CVE
gate** applies only when the candidate changes the package's
version (or the package is new): its `(name, version)` group in
the CVE journal must be `Clean`, `AcceptedRisk` or `Waived`
(`FixedOnBranch` also passes until the vulnerability-data redesign
retires it); `NeedsReview`, `Rejected` and a missing scan refuse.
designer decides nothing itself: it calls `promotion_gate`.
A same-version rebuild is not gated. The journal belongs to
cve-watcher and is opened read-only; the gate is inert until it
exists and off for a registry whose primary repo has
`watch_cve = false`. See
[`src/cve_gate.rs`](../../designer/src/cve_gate.rs) and
[autobuilder-cve](autobuilder-cve.md). Then the
ceremony proper:
the target's closure is resolved to its canonical registry root
(its `registry` column, or the instance default -- see [Registry
routing](#registry-routing)); the winning candidate directory is
copied to `<root>/rolling/<target.name>/` (replacing any existing
directory wholesale), a `[[recipe]] path = "recipes/<name>"`
entry is appended to `<root>/registry.toml` if not already
listed, the proposal is marked `approved`, and the target
advances to `promoted` in the same flow. The post-promotion
landing dispatch then submits a registry build to that same
registry. When the registry commits, the commit is made before the
journal advance and the landing dispatch -- see
[Promotion commits](#promotion-commits). With no registry configured (and for a closure naming a
registry that has no config entry) approve **refuses** -- it does
not fall back to a bare `decide_proposal(Approved)` write, which
would desync the journal from the canonical tree.
See [`src/promote.rs`](../../designer/src/promote.rs).

The canonical write -- a lone accept, an ABI cascade set or a staged
flush -- is one all-or-nothing path: it snapshots `registry.toml` and
moves existing destination dirs aside before writing, restores the tree
on any failure, and leaves its rollback dir in place for hand recovery
when a restore cannot finish.

A gate refusal is a typed `Error::Refused { gate, reason }`. The
decide route answers it 400 and any other promote failure 500 (an
unknown proposal stays 404); a closure flush answers a refusal 409 and
a fault 500, and the proposal-gates preview labels a fault `error`
rather than a refusal. A gate that cannot read what it checks refuses:
when the closure store holds pkg-meta for the recipe but none of it
parses, the unreadable-manifests gate refuses before the builder,
soname, requires, rustlib and soname-drop gates run, so "unreadable"
is never read as "no build". The proposal contents diff likewise names
the subpackages whose pkg-meta was too large to parse on either side
(`not_compared`) instead of reporting them unchanged.

### Content drift

The candidate dir is mutable after its build, so promotion binds the
proposal to the bytes that earned it. `attempts.recipe_digest` is
snapshotted when the attempt is dispatched and compared with a fresh
walk when it finishes: a changed candidate records `drifted`, a walk
that fails records `unavailable` (and is logged), otherwise the digest
stands. At accept the gate recomputes the digest over the current
candidate and refuses on a mismatch, on either sentinel, and on a NULL
digest -- NULL is accepted only for an attempt created before
migration `0018` was applied. The digest is versioned: `v2:<hex>`
covers each file's path and bytes with u64 length framing plus its
exec bit, so a `chmod +x` after the build is drift; an unprefixed
stored digest is still checked with the legacy algorithm.

The sha-set the gate matches is computed from the **candidate's**
sources, not the canonical tree. For a `url =` source it is the
recorded `sha256`; for a `path =` source it is
`path:<sha256>` over the payload tree (sorted relative path +
bytes). This has a consequence for path-source recipes (the
in-tree `filesystem`, `os-release`, `sysusers` family): editing
the payload in the candidate -- adding an
`SPDX-License-Identifier:` header or a `COPYING`, the recommended
durable fix for otherwise-`NOASSERTION` content -- rotates the
digest exactly like a version bump, so the prior scan goes stale
and the candidate needs a fresh one before it can promote.
`designer license-gaps --scan` covers this: it runs two passes,
first over every recipe registered in the canonical tree, then
over the sources of every **pending-proposal candidate** (whose
sha-set the canonical pass never sees). A path-source license fix
landed in a candidate awaiting approval is picked up by the
second pass; the cleanly-licensed payload then scans `auto` and
the gate passes with no curator step. The two passes live in
[`license_scan::backfill_canonical_gaps`](../../designer/src/license_scan.rs)
and `backfill_pending_candidates`.

## Promotion commits

A canonical recipe registry is normally a git working tree. Where it
is, the promotion is what writes the history: accepting a proposal
copies the candidate in and then commits exactly the paths that copy
touched, authored by the approver.

Whether it does is `[git] mode` in designer's config, overridable per
registry under `[git.registries]`: `off` (write the tree and stop -- the default, and the
behaviour before commits existed), `auto` (commit where the registry
root is inside a repository), `required` (refuse the promotion where it
is not). The live layout needs the distinction: `base` and `common` are
repositories, `buildroot` is not.

One accept is one commit. A staged flush is one commit for the whole
batch, and so is an ABI-cascade set -- the same rule that makes those
sets land all-or-none in the journal makes them one commit in the
repository.

### What the commit says

Subject is `<recipe>: <version>-<release>` for a single promotion, and
names the batch for a flush. The body carries the trailers, all of them
already in the journal at the moment of the accept:

```
zlib: 1.3.1-2

Routine upstream bump, 1.3.0 -> 1.3.1. Promoted from designer
closure 'gnome-49'.

Recipe: zlib
Version: 1.3.1-2
Closure: gnome-49
Origin: upstream-watcher
Cause: 1.3.0 -> 1.3.1
Proposal: 01JBQ...
Target: 01JBP...
Attempt: 01JBQ...
Build-Run: run-2026-0902-0031
Build-Job: 4711
Recipe-Digest: sha256:9f3a...
Source-Shas: sha256:1c2d...
License: Zlib
License-Scan: 01JB9...
Approved-By: Auke Kok <sofar@foo-projects.org>
Approver-Sub: auke
```

`Origin` and `Cause` are the target's attribution (see
[Attribution](#attribution)): an upstream-watcher scan, a CVE with its
ids, an ABI bump with its capability vector. A batch repeats one
`Member:` trailer per recipe instead of the per-recipe fields.

`Approved-By` comes from the `name` and `email` claims on the verified
token, not from configuration. A token without them cannot approve into
a committing registry: an unattributable commit cannot be fixed after
the fact, and `sub` names an account rather than a person.

### Ordering, and what it costs

1. **Preflight.** The registry must be on a branch, with no merge or
   rebase in progress, and with no uncommitted change at the paths this
   promotion will write -- `registry.toml` included. A promotion stages
   those paths wholesale and cannot tell the operator's edit from its
   own. The one exception is a baseline recipe built in place, where
   the dirty destination *is* the candidate.
2. **Intent.** A `promotions` row per member, carrying the head the
   repository was at (migration 0024).
3. **Write.** The copy, the canonicalize, the `registry.toml` entry --
   unchanged, and still covered by the rollback ledger.
4. **Commit**, guarded by the head from step 1, then verified by
   reading the committed blobs back out and comparing them to the bytes
   on disk.
5. **Advance**, in one journal transaction that also stamps the sha.
6. **Landing dispatch and rebuild requests**, after the commit exists.

The refusal in step 1 is the cost. A registry whose working tree is
dirty at those paths cannot take a promotion until the operator commits
or reverts; on a tree that has accumulated hand edits, that is a
one-time cleanup before adoption.

A failure after step 4 moves the ref back (guarded, so an operator
commit landing in between is reported rather than clobbered) and rolls
the worktree back from the ledger. Git cannot restore untracked content
the write overwrote, which is why the ledger stays: history undo and
file undo are different problems.

### After a crash

A crash between step 4 and step 5 leaves a commit whose targets are
still `accepted`. On restart, each `committing` row is resolved by
reading the commits between its `head_before` and HEAD and looking for
one whose `Proposal:` trailer names it: found, the advance finishes;
not found, the row is `aborted` and the target stays `accepted` and
retryable.

The intent row is what makes that safe. A commit message is text anyone
with write access can produce, so a trailer alone would make writing
one a way to promote. Only the accept path writes intent rows, so a
commit with a forged trailer and no row does nothing -- and "only a
direct human interaction may set a target to `promoted`" still holds.

## designer-mcp <-> designer interaction

```
agent session --MCP/stdio--> designer-mcp --HTTP/UDS + token--> designer-api
                                                                   |
                                         +--write decision row-----+--> journal.sqlite
                                         |                                    ^
                                         +--SIGUSR1 (designer.pid)--+         |
                                                                    v         |
                                                          designer run (woke up)
                                                          1. Picks up new decisions
                                                          2. Resumes paused target(s)
                                                          3. Continues design loop
```

designer-mcp holds no journal handle and no pidfile: it forwards each
tool call to designer-api, which checks the token's role and closure
ownership, writes the decision with the token `sub` as its actor, and
does the wake. When `designer run` is down, `decide` calls still
succeed: the row is durably queued in the journal and designer picks
it up on next start. Read calls need designer-api, not `designer run`.
When designer-api is down, designer-mcp refuses to start, and a
running session's calls fail.

The wake is an optimization only; the loop polls the journal anyway,
and every wake failure is silent. `designer run` ignores SIGUSR1 (or,
under `--watch`, installs flag-setting SIGUSR1/SIGTERM/SIGINT
handlers) before writing `<data-dir>/designer.pid`, and holds an
exclusive flock on that file for its lifetime; a second `designer run`
refuses rather than taking it over. A decide-class handler signals the
pid only while that lock is held, so a pidfile left by a killed
designer never signals a recycled pid.

## Design loop

One target's lifecycle:

```
created -> pending
pending -> building (designer dispatches first attempt)
building -> building (retry within budget)
building -> proposed (attempt verdict = pass + repro gate green)
building -> blocked (budget exhausted, novel failure, rust change needed, ...)
blocked -> building (block resolved with Retry / TryMutation)
blocked -> abandoned (block resolved with Abandon)
proposed -> accepted (human approves; the approve + advance commit in one
            transaction so an ABI cascade set can promote together)
accepted -> promoted (cascade set complete; flush copies each member into
            canonical + appends registry.toml. A target with no ABI
            dependents flushes immediately, so accept reaches promoted in
            the same operator action)
proposed -> building (human rejects proposal; designer tries again)
```

State transitions are recorded as updates on the `targets` row
plus an append to the relevant satellite table (`attempts`,
`proposals`, `blocks`). Designer holds no in-process state the
journal lacks; a restart re-reads the journal and resumes.

That invariant has teeth for an in-flight build. When designer
dispatches an attempt it must persist the dispatcher `run_id` onto
the `attempts` row *before* it begins waiting -- not just hold it in
the in-memory wait handle. Otherwise a designer restart mid-build
strands the attempt: the target sits in `building`, the attempt has a
null `run_id`, and there is no way to reconnect it to the dispatcher
job it launched.

On startup designer reconciles every `building` target's open attempt
into a seed that the scheduler picks up -- reconcile does **not** wait
on the recovered builds itself. Waiting at reconcile time would
serialize the whole closure behind a single long build (gcc): the
parallel scheduler does not start until reconcile returns, so a restart
mid-gcc-build would pin designer to that one build for its full
duration with every other slot idle. Instead:

- **`run_id` present:** re-list the dispatcher's jobs for that run and
  hand the live build back as an occupied scheduler slot, on the SAME
  attempt (no new attempt, no extra budget). The scheduler polls it to
  terminal alongside fresh `pending` targets and finalizes the verdict
  there -- whether the job already finished while designer was down, is
  still running, or was interrupted and re-dispatched by the dispatcher
  (see dispatcher.md "Job lifecycle and restart recovery"). The
  remaining `max_parallel_targets` slots fill normally, so recovery
  never blocks fresh work. (The single-step `--once` path, which has no
  long-lived scheduler, drains the recovered builds synchronously.)
- **`run_id` null (legacy orphan), or the dispatcher no longer knows
  the run:** the attempt can never be reconnected. Surface it --
  abandon the dangling attempt and return the target to `pending` so
  the next loop re-dispatches cleanly -- rather than leaving the target
  wedged in `building`.

Paused closures' `building` targets are reattached at startup too, so
their open attempts finish into a proposal or a block, but the fill
only claims new work from active closures.

While a build is in flight, a transient poll failure -- a transport
error or a dispatcher 5xx, as during a dispatcher restart -- keeps the
slot and retries on the next tick; only 60 s of consecutive failures
for that job (`DispatcherClient::transient_grace`) becomes one dispatch
error. A 404 means the dispatcher no longer knows the job: the attempt
is reset as an orphan and the target returns to `pending`, with no
NovelFailure block.

A dispatcher job that comes back `Interrupted` is not a build failure:
designer does not score it against the attempt budget. It keeps
following the job (the dispatcher resumes it) and only records a
verdict once the job reaches a genuine terminal state. The cap on
dispatcher-side restarts (after which the job becomes
`Failed`/`Interrupted`) is what bounds this; designer treats that
terminal `Failed` like any other.

## License scan gate

Package licenses must be KNOWN before the Ur Project compiles a single
line of a package's source. The gate enforcing that has a precise
trust boundary: **the agent or person who submits a recipe hands
off an upstream URL and can only query status afterwards** -- it
must have no way to influence or fabricate the scan verdict a
reviewer later relies on.

Mechanics, in dispatch order:

1. **Hand-off.** An agent crafts a recipe (`seed_attach_upstream`,
   `redo`, a closure seed). It supplies a URL and an expected
   sha256; nothing it writes can create or modify a
   `license_scans` row (the old agent-callable `license_attach`
   tool is retired for exactly this reason).
2. **Daemon scan, pre-build.** When the runner picks the target up
   and the journal has no `license_scans` row for
   `(recipe_name, source sha-set)`, the runner -- before creating
   the attempt row, before any dispatch -- obtains the sources
   itself (a copy the dispatcher already holds in its source cache or
   a stage repo's `sources/` store, else a pkg-fetch download; the
   recipe sha256 is verified either way), enumerates
   the archive entries **in memory** (`source_scan`; nothing the
   archive says ever touches the filesystem), and streams the
   bytes to license-mcp's chunked scan-session API over the
   `license_api_socket` UDS, authenticating with
   `dispatcher_token`. The verdict is recorded keyed by the
   sha-set the daemon computed from the bytes it scanned: the
   chain of custody never includes the submitting agent.
3. **Mechanical verdict.** A clean scan records as `auto`.
   Ambiguity -- a `NOASSERTION` aggregate, low-confidence matches
   in files the aggregation policy *keeps*
   (`aggregate.low_confidence_included`, not the raw stat, so
   fuzzy matches in skipped autotools/libtool boilerplate are not
   a trigger), or a `[license_scan]` policy block in the recipe
   (those knobs are agent-writable, so the daemon scans with the
   DEFAULT policy and routes the final call to a human instead of
   honoring them) -- records as `needs_review` with a
   `review_reason`. Residue
   unknowns stay advisory: completion is the gate, not zero
   unknowns. Scan-infrastructure failures (license-api down,
   unreachable upstream, unreadable archive) open a
   `license_unclear` block and the target goes `blocked` without
   dispatch -- fail closed.
4. **Build proceeds either way** (`auto` or `needs_review`):
   ambiguity must not waste build cycles waiting on a curator.
5. **Review and resolve.** `needs_review` rows surface in the
   dispatch-web License view (GET `/designer/v1/license-scans`,
   viewer). A curator decides the final aggregate via POST
   `/designer/v1/license-scans/{id}/resolve` (curator role; actor
   stamped from the verified token sub). Promotion refuses a
   `needs_review` candidate until then -- see the promotion
   ceremony's license scan gate.
6. **Backfill.** Recipes that predate the gate (or were built with
   `license_api_socket` unset) are swept by
   `designer license-gaps --scan`: same fetch-scan-record path,
   `attached_by = "license-gaps"`.

Future work hangs off the same record: a BDFL license policy
(deny specific licenses, require OSI-approved, require FSF
free/libre) becomes a check over `license_scans.aggregate` at the
same promotion gate -- the scan data is already trustworthy by
construction.

### Source enumeration

Both the license and the malware scan read sources through
[`src/source_scan.rs`](../../designer/src/source_scan.rs), which never
extracts anything: tar entries are read in memory, so nothing the
archive says touches the filesystem (no path traversal, hardlink
rebase or permission bits). xz is the one exception -- its decoder is
whole-stream, so it decompresses to a private temp file under the work
dir, read as a plain tar and then deleted. A `.gem` (a plain tar that
[`gem-format`](gem-format.md) calls a gem's member set, the same rule
autobuilder-core unpacks by) is walked into: its `data.tar.gz` is
streamed through gzip and its entries reported under their own paths in
that member's place, the tree the build unpacks; the other members are
reported as they are, and both levels count against one entry ceiling. Zip has its own walk (the
directory sits at the end of the file) but hands the sinks the same
`(label, meta, bytes)` shape, with `autobuilder_malware::EntryMeta` as
the header vocabulary rather than a local copy.

- **Two views.** The license scan takes regular files only. The malware
  scan takes every entry with the header the archive carried -- a
  setuid bit, an escaping symlink, a device node and an unparseable
  tar mode are choices someone made, and `archive.anomaly` reports
  them. Pax and GNU long-name records describe the next entry and are
  not reported.
- **Read caps.** A file contributes at most 1 MiB to the license scan
  (license-mcp's per-file limit; license text sits at the head). The
  malware walk reads build files up to 64 MiB, since a generated
  `configure` keeps the interesting part at its end.
- **Ceilings.** A fetch is capped by `source_fetch_max_bytes` in
  `config.toml` (default 4 GiB; no host allowlist, internal hosts stay
  reachable). An xz stream past 32 GiB decompressed, or a tar or zip
  walk past 2,000,000 entries, fails closed.
- **`path =` sources** stay inside the recipe dir: an absolute path or
  a `..` component is refused, and the path is resolved to its real
  location, so a symlink inside the recipe that points outside it is
  refused too. Inside the dir, symlinks are reported, never followed.

## Recipe lint

`designer lint` (and `fmt`), the promote lint gate and designer-mcp's
`recipe_lint` run [`src/recipe_lint.rs`](../../designer/src/recipe_lint.rs):
checks that span the recipe and its sidecar blobs, or that the
`autobuilder-core` loader treats as free-form. The loader's own hard
rejections are not repeated, except L16. Errors fail `designer lint` (exit 1) and
refuse promotion; warnings advise.

| Code | Name | Severity | Fires when |
|---|---|---|---|
| L1 | patch-missing | error | a `[[patch]]` file has no blob in `patches/` (or is absolute / has `..`) |
| L2 | patch-orphan | warn | a `patches/*.patch` blob no `[[patch]]` names |
| L3, L4 | -- | -- | retired with the `[stage]` table |
| L5 | version-drift | warn | no remote source url contains `[recipe].version` |
| L6 | placeholder | warn | a source still carries a `TODO` url or sha256 |
| L7 | key-armor | warn | `upstream-key.asc` is not a PGP public-key block |
| L8 | key-orphan | warn | `upstream-key.asc` but no remote source to verify |
| L9 | homepage-missing | warn | no `[recipe].homepage`; silent when every source is in-tree |
| L10 | description-missing | warn | no `[recipe].description` |
| L11 | description-provenance | warn | the description reads like provenance or build notes |
| L12 | license-invalid-spdx | error | a non-empty `license_hint` is not a valid SPDX expression |
| L13 | deps-bare-package | error | an `extra_requires` / `extra_conflicts` token is a bare name, not `name/subpkg` |
| L14 | rust-name | warn | a crates.io-sourced recipe not named `rust-*` |
| L15 | deps-restates-floor | warn | a `[build_deps]` entry stages nothing the build floor does not |
| L16 | source-name-duplicate | error | two `[[source]]` share a name (an unnamed source is `main`) |

- **L10/L11** enforce the content contract in `docs/design/recipes.md`:
  one line of end-user text saying what the package does. L11's markers
  are the misfile shapes the 2026-06 tree audit found in ~58 of 99
  descriptions (GPG fingerprints, sha mentions, dep rationale, "the
  canonical X release of Y"); heuristic, hence a warning.
- **L12** is the authoring-time half of "validate in publisher tooling,
  check at consumer": the build cross-checks the same field and the
  `pkg-format` parser is the lenient consumer. It catches a typo
  (`mit`), a deprecated id (`GPL-3.0`, `LGPL-2.1+`) or a non-SPDX
  string; `LicenseRef-<id>` is the way to name a custom license. It is
  an error: a hint the parser cannot read blocks lint and promote.
- **L13**: a bare token lowers to a `package:` capability nothing
  provides, so the edge is silently unsatisfiable at resolve time.
- **L14** is advisory because a crates.io crate may be an exempt binary
  tool; the build enforces the exact `rust-*` rule.
- **L15** needs the live build floor, so it runs from `check_floor`
  (the dispatcher, else designer-api), not from `lint_recipe_dir`. A bare
  name is redundant only when the floor stages every build-relevant
  subpackage of it.
- **L16** repeats a loader rejection on purpose: the loader only runs
  inside a build, so without it the duplicate surfaces as a failed
  attempt instead of at lint or promote.

## Key invariants

- **Designer never writes outside `<data-dir>/`** except through
  promotion. Any path in a canonical recipe tree (outside promotion),
  `target/`, or any Rust source
  tree is off limits at the syscall level (enforced via Linux
  landlock when run under a sandbox, and asserted in every
  file-writing helper).
- **Designer performs no git operation except through
  `registry-git`.** That crate commits only inside a configured
  registry root, stages only the paths a promotion wrote, guards
  every ref move with an old value, and has no worktree-restoring
  operation at all -- no checkout, no reset, no restore. Designer
  itself makes no other `Command::new("git")` call, and remains
  outside the human git workflow: it does not push, and it does not
  decide what to promote.
- **Decisions are durable in the journal.** Designer's wakeup
  channel (signal/UDS) is an optimization for low-latency
  pickup; a missed signal is harmless because the loop polls.
- **The journal is append-mostly.** Negative attempts are never
  deleted. State transitions are field updates, not row deletes.
- **Reproducibility extends through designer.** A given
  attempt's recipe + the dispatcher's repro-gate verdict
  together fully describe the build; replaying an attempt
  later (via `attempt_replay`) must produce byte-identical
  output.

## Test requirements

Designer is a complex stateful component; per
[`design/testing.md`](../design/testing.md) the class is
"orchestration" and the coverage gate is >=90% effective:

- **Unit tests** -- every state-machine transition, every journal
  query, every MCP tool response shape.
- **Integration tests** -- end-to-end "submit a closure with
  three synthetic recipes, watch them flow through pending ->
  building -> proposed -> promoted" against a real dispatcher
  + a stub stage repo.
- **Replay determinism** -- a journal snapshot replays into the
  same state regardless of timing.
- **MCP contract tests** -- the documented tool surface is
  exercised by an in-process MCP client; every tool name,
  argument shape, and return shape is asserted.
- **Crash tolerance** -- killing designer mid-attempt does not
  corrupt the journal; restart resumes cleanly.
- **Block-and-resolve flow** -- a synthetic novel failure
  creates a block, an MCP `block_resolve(Retry)` (through
  designer-api) wakes designer, the target progresses.

## Acceptance criteria for MVP

A first MVP slice that proves the architecture without trying
to be production:

- [x] `designer` crate + `designer-api` and `designer-mcp` binaries
      compile and ship a basic CLI: `designer init`, `designer run`,
      `designer-api serve`, `designer-mcp serve`.
- [ ] One closure (`stage1-core`, a curated 20-package set) can be
      submitted and worked through to completion (every target
      ends in `proposed` or `blocked`, no panics, no journal
      corruption).
- [ ] MCP tool surface implemented for `read` + `decide` (control
      + audit can come later).
- [ ] Designer hits the autonomy invariants: no writes outside
      `<data-dir>/` except promotion, no git calls outside
      `registry-git`.
- [ ] Tier 2 promotion: approve is a human-only action reachable
      solely through the RBAC-gated dispatch-web -> designer-api
      surface (Role::Curator); it is not in the MCP tool schema. The
      promote ceremony produces the mechanical copy + registry
      append and, for a committing registry, one commit through
      `registry-git` authored by the approver.
- [ ] Coverage >=90%.

Post-MVP slices:

- Parallel closure execution (multiple closures in flight).
- Multi-target parallelism within one closure (bounded by
  dispatcher worker pool).
- Rust-change-needed assists: when designer detects that a
  block's resolution would benefit from a specific probe
  extension, it writes a draft probe-extension proposal as
  prose context in the block's `detail` (not as code).

## Out of scope (v0)

- **Designer writing Rust code.** Probe / autobuilder / sandbox
  extensions are always human-authored. Designer surfaces
  prose context in a block; the human (with or without an
  agent session) does the actual edit + commit.
- **Designer pushing.** A promotion commit lands on the
  checked-out branch of a local registry and stops there.
  Publishing it is the maintainer's, and needs a human who can
  answer for the whole branch rather than for one recipe.
- **Designer signing a commit.** The approver is the author and
  the journal holds the evidence; a signing key in a long-running
  service is a different trust decision, made elsewhere.
- **Un-promoting.** There is no verb that takes a canonical write
  back. Reverting a commit is a commit, and it needs the same
  human gate the promotion had.
- **Designer making security-relevant decisions.** Trust roots,
  signing key access, TUF metadata authoring -- not designer's
  concern. The candidates designer produces feed through the
  same signing + verification pipeline as human-authored
  recipes.
- **Cross-machine parallelism.** A single designer process on a
  single host is fine for v0. Sharding across machines is a
  post-MVP question if scale demands it.
- **A web UI of designer's own.** dispatch-web is the web UI: it
  proxies `/designer/v1/*` to designer-api, the same API designer-mcp
  calls.

## Phase exits (mirror STATUS.toml)

- **design -> scaffolded** (~1 week): crate skeleton + `STATUS.toml`
  + this doc + journal schema migrations land; `designer init`
  creates `<data-dir>/` layout; `cargo build` green.
- **scaffolded -> implementing** (~4 weeks): the autonomous design
  loop runs end-to-end against synthetic recipes; one real
  closure can submit; MCP `read`-class tools work.
- **implementing -> mvp** (~8-10 weeks): the acceptance criteria
  above are met; coverage gate green; first real closure
  (`stage1-core`) drives a stage1 build out via designer-
  proposed recipes that a human promotes.
- **mvp -> stable**: open-ended; depends on the autonomy
  slider's empirical behavior across many closures.
