# Topology store -- live registry/repo graph, gated trust

The registry/repo topology (which registries exist, which repos realize them,
what floors on what) is today a hand-edited graph wearing a
config-file costume. `dispatch.toml`'s `[[registries]]` and `[[stage_repos]]`
are nodes; `realizes`, `primary`, and `buildroot_repo` are edges
encoded as string fields. Three separate daemons re-declare a subset of it
(dispatcher via `dispatch.toml`, designer via its own `config.toml
[[registries]]`, bump-watcher by re-parsing `dispatch.toml`), and the dispatcher
reads its copy **only at startup** -- so every provision / repoint / bless /
retire needs a hand-edit plus a restart. That last point is the root blocker
already named in [`buildroot-wave-automation.md`](buildroot-wave-automation.md).

This doc defines the destination: the topology becomes a **live, validated,
GUI-editable store**, edited through one API (rendered as a node/arrow editor in
dispatch-web), with a single source of truth that the dispatcher, designer, and
watchers all query instead of each parsing TOML.

The one thing that makes this safe rather than reckless is a split.

## The split: routing vs trust

Two kinds of fact live in `dispatch.toml` today, mixed together:

- **Routing** -- which repos feed which build, which realizer is primary, what
  floors on what, which registries consume which, and whether the watchers
  should monitor a node. This changes constantly during a wave and benefits
  from live mutation.
- **Trust** -- signing keys and the external trust anchors (`trust_root_path`)
  that authenticate a repo's outputs. This is the security spine. Changing it
  changes what a verifier will accept as genuine.

The classification rule, stated once:

> A field lives in the **live topology store** (mutable, GUI-authored, no
> restart) if and only if changing it is reversible and does not retroactively
> change the meaning of an already-issued signature. A field lives in
> **gated trust material** (git-tracked, PR-reviewed, offline-signed, applied
> only on a deliberate reload) if and only if it is key or trust-anchor
> material -- something whose change alters what a verifier authenticates.

Applied to every field in `dispatch.toml` today:

| Field | Store | Why |
| --- | --- | --- |
| `consumes` (registry -> registry) | topology | REMOVED 2026-07-23 -- superseded by the floor chain (see "Drop the registry consume graph") |
| `realizes` (repo -> registry) | topology | routing edge |
| `buildroot_repo` (repo -> repo) | topology | the floor chain -- the overlay/dependency substrate |
| `primary` | topology | routing choice; carries the exactly-one invariant (validated on write) |
| `buildroot_repo` / floor | topology | routing edge (node -> floor node) |
| `default_mode` (release/bootstrap) | topology | operational; drives watch discovery + build mode |
| `kind` (seed/native) | topology | floor semantics, not trust |
| `root` / `git_url` / `local_path` | topology | placement; already declared per-host, not in the signed catalog (see catalog.md) |
| watch flags (new; see below) | topology | operational monitoring policy |
| `signing_key_seed_hex` | trust | key material |
| `trust_root_path` / TUF root | trust | verification anchor |

Note the split is by *mutation cadence and blast radius*, not by "graph vs
not-graph." The floor edge is graph-shaped but lives in the topology store
because redrawing it is safe (see next section); the trust anchor is a scalar
but stays gated because rotating it changes what the world will accept.

## Why moving edges out of the signed declaration is safe

This is the load-bearing argument, and the split collapses without it.

`catalog.md` today puts `consumes` inside the offline-signed `catalog.toml`.
The intuition is "the graph is security-relevant, so it must be signed." But
look at what each signature actually vouches for:

- A **trust anchor** answers "is this artifact from who it claims?" -- static,
  offline-signed, must not be casually mutable. Stays gated.
- A **routing edge** answers "which artifacts did this build read?" -- and that
  question is *already answered per-build, after the fact, by the signed build
  manifest*. `catalog.md` itself records every shadow/overlay hit into the build
  manifest ("Every shadow hit is recorded in the build manifest --
  `stage-gnome:foo@1.2 shadowed stage-baseos:foo@2.0`"). The integrity of "what
  this artifact consumed" is protected by the *artifact's own* signature, not by
  signing the topology ahead of time.

So moving edges into a mutable store does not weaken artifact integrity: you can
still ask any built artifact "what did you consume?" and get a signed answer.
What you give up is the ability to *sign the intent* ("the graph shall be X")
before the build -- and that intent is operational policy, better served by an
audited mutable store than by an offline signing ceremony per arrow-drawn.

**The hard requirement this depends on:** every build must snapshot the
topology it resolved against into its signed manifest -- the resolved overlay
stack, the floor, the realizer set, by name and content hash. Redrawing a floor
edge live is safe *only because* every build re-attests against the topology
snapshot it actually used, so after the fact you can always tell which floor an
artifact was built on. Without that snapshot, a live-mutable graph makes builds
unauditable. This requirement lands *with* the store, not after it. The shadow-
hit recording already specified in `catalog.md` is the seed of this mechanism;
it must be widened from "shadow hits" to "full resolved topology revision +
hash."

**Reproducible intent survives via pinnable edges.** `catalog.md`'s snapshot-pin
form (`stage-baseos@2026-05-23`) does not disappear: a pin is just an edge
attribute in the store (`follow-live` vs `pinned-at <snapshot>`). Live
mutability and reproducibility coexist -- you draw the arrow live, and you pin
it when you want it frozen.

## One API, two stores -- not two APIs

The split is a *storage* split, not an *interface* split. There is exactly one
write path: the dispatcher's **layout API** (UDS, operator-token gated). It
owns the topology store (a DB it opens like its existing `orchestrator.db`) and
reads the gated trust material, and it validates every mutation against the
*joined* whole before committing. The dispatch-web node editor and any CLI both
POST to this one API; nothing writes the DB directly and nothing hand-edits a
live TOML.

The single exception is trust material itself. The layout API cannot write
signing keys or trust anchors -- if it could, they would not be gated. Trust
changes land the way `catalog.md` already specifies: a human commits them to the
trust repo, they are reviewed, offline-signed, and applied on a deliberate
reload (or restart). This is rare (provisioning or blessing a repo) and *should*
be the one heavy, auditable step.

That asymmetry is the whole thesis in one line: **mutation mechanism follows
trust weight.** Routing edges mutate live through an API; trust material mutates
through a reviewed git commit and a deliberate reload.

## The topology store

A sqlite database owned by the dispatcher (rationale for sqlite over pgsql at
the end). Tables, roughly:

```
registries(name PK, default_mode, ...)
repos(name PK, root, kind, realizes -> registries.name, primary BOOL,
      floor -> repos.name, watch_upstream BOOL, watch_cve BOOL,
      watch_bump BOOL, state)              -- state: draft | blessed | retired
edge_pins(edge, mode, snapshot)            -- follow-live | pinned-at
layout_audit(rev PK, at, actor, op, before_json, after_json)
```

The store backs the repo-to-repo floor chain directly: the `repos.floor`
column (`buildroot_repo`) is the edge, and the dispatcher walks it transitively,
nearest-first, to assemble a build's overlay chain. A DB-backed loader builds
the repo graph (nodes plus `realizes`/`primary`/floor edges) from rows exactly
as the TOML loader builds it from parsed config, so the graph logic does not
change. The former `registry-graph` consume-graph substrate (`ConsumeGraph` /
`resolve_stack`) has since been retired in favor of the floor chain (see "Drop
the registry consume graph" below), so there is no consume graph to rebuild
here -- only the first-class repo nodes and their floor edges.

`layout_audit` is not optional bookkeeping: it is what replaces `git log
dispatch.toml`. Every mutation records actor, timestamp, op, and before/after.
Combined with the per-build topology snapshot above, this is *strictly better*
than the git-tracked file for the "what did the graph look like when X was
built?" question, because it is queryable per-build instead of per-commit.

## Trust material -- gated, git-tracked

What stays out of the store and inside a reviewed, signed declaration
(converging on `catalog.md`'s `catalog.toml` + `catalog.toml.sig` + `trust/`
model): signing key references, signing-endpoint URL, external trust anchors
(`trust_root_path` / TUF roots), and the *registration of a node's identity*
(that a repo named `Base` is a legitimate, trusted publisher). The store may
reference a node by name before its trust identity exists; it may not fabricate
trust.

Applied cadence: the topology store hot-applies via the API with no restart;
trust material applies on a deliberate reload after a reviewed commit. A repo
can build and converge with a dev/placeholder key while in `draft`; promoting it
to a `blessed` publisher is the gated step that installs the real key + anchor.

## Node lifecycle: draft -> blessed

This is where "instantiate a new repo from the GUI" (the felt goal) meets the
gated trust boundary, and they reconcile cleanly because the lifecycle already
exists in practice. `Buildroot-2.1` and `Buildroot-2.2` were provisioned with
placeholder trust anchors "until this round is blessed" -- shape first, trust
later is already the real workflow.

- **Create a registry** -- pure routing, no keys. Fully GUI, live, no gate.
- **Create a stage repo** -- the GUI creates the shape live (node + edges +
  placement + watch flags) in `draft` state. It provisions the repo dir and
  empty `pkgs/`, and can start building/converging immediately with a dev key,
  exactly as the placeholder rounds do today.
- **Bless a repo** -- promote `draft -> blessed`. This is the one gated step: a
  reviewed commit installs the real signing key + external trust anchor, applied
  on reload. The node editor renders `draft` vs `blessed` distinctly (the same
  way dispatch-web already golds proposed-but-unpromoted state).

So the GUI gets you ~90% (draw the shape, provision storage, converge) with the
gate sitting exactly on the security-critical 10% -- and that gate is a step you
want to be heavy.

**Eager root provisioning (2026-07-21).** "Provisions the repo dir" is load-
bearing, not cosmetic. A native stage repo's on-disk root used to appear only
when its first package published (`ensure_root_dir` fired lazily on first
write). That opened a bootstrap race: convergence fires the whole zero-dep
frontier in parallel, and `pkg_sysroot`'s assembly reads the target repo with a
strict `repo.is_dir()` check, so every build that reached assembly before the
first publish created the root failed `NotADirectory`. It bit provisioning
`Buildroot-3.2`: the first `attr`/`autoconf`/`automake` wave failed until
`filesystem` (zero deps) published and created the dir, after which retries
passed. Fixed by provisioning every native root eagerly -- at daemon startup
and on every layout mutation (`publisher_fs::provision_stage_roots`, idempotent
and best-effort so an unwritable/not-yet-mounted root warns rather than bricking
startup). A stage repo declared in the topology exists on disk from the moment
it is declared; assembly stays strict.

## Watch flags as node properties

Today "should the watchers monitor this node?" is implicit and inconsistent:
bump-watcher infers it from `default_mode == "release"` plus having a primary
realizer; cve-watcher takes one hardcoded `stage_repo_root`; upstream-watcher
works per-recipe off `registry.toml` membership. Make it three explicit boolean
properties on each node: `watch_upstream`, `watch_cve`, `watch_bump`. This is
the cleanest possible GUI affordance (a node with three checkboxes), it removes
the fragile inference (see the bump-watcher `discover_layers` migration-lag bug
in `buildroot-wave-automation.md`), and it is independently shippable ahead of
the rest of this design. It is the recommended first concrete step.

A fourth flag, `watch_malware`, joined them (schema v17) for the malware
criterion -- see [`malware.md`](malware.md). It rides the same node checkbox and
the same `PATCH /api/v1/layout/repos/{name}` field, but it differs from its three
siblings in what it switches: they gate *watchers*, which only ever propose work,
whereas this one gates a *criterion* that can refuse a promotion. So it is
resolved differently at both ends. Unchecking it opts the repo's recipes out of
designer's pre-build scan and out of the promotion gate, keyed on the registry
whose **primary realizer** the repo is -- the same resolution `watch_upstream`
uses, since both act per-recipe rather than per-repo.

Every ambiguity resolves toward the criterion being ON: an unknown registry, a
registry with no primary realizer, a missing layout snapshot, and a dispatcher
too old to report the field all leave scanning enabled, and the v17 migration
defaults existing rows to 1. A security gate that switches itself off because a
lookup came up empty is worse than one that occasionally scans something it need
not have.

## Tensions and how they resolve (the pressure test)

The split was stress-tested against the real workflows before committing to it.
The tensions and their resolutions:

- **Two-store consistency under partial failure.** If a shape write commits but
  the paired trust reload fails (or vice versa), is there a dangerous skewed
  state? No -- the split is *failure-safe by construction*. Trust-without-shape
  is inert (a key nobody routes to). Shape-without-trust is unpublishable but
  buildable (a `draft` node). Neither half is dangerous alone, so the stores can
  fail independently without a destructive intermediate. This is a property of
  the classification, not luck.

- **Cross-store invariants** (e.g. "a remote mirror must not carry an inline
  signing key"). The invariant spans both stores, but the dispatcher is the sole
  joiner and holds both, so it validates the joined model on every mutation. The
  GUI never sees a half-model because it never writes the store directly -- it
  goes through the one API.

- **Cold start / bootstrap.** The dispatcher needs topology to start; a fresh
  deploy has an empty DB. TOML does not fully die -- it becomes the import/seed
  and export interchange format. `dispatch layout import dispatch.toml` seeds the
  store on first run; `dispatch layout export` emits a TOML snapshot for backup,
  review, or diff. You never lose the "one file to look at" affordance; it is a
  projection, not the source.

- **Designer/bump-watcher gaining a runtime dependency on the dispatcher.**
  Both already depend on the dispatcher at runtime (designer runs builds through
  it; bump-watcher POSTs jobs to it), so having them *read* topology from the
  layout API instead of parsing TOML is not a new dependency direction. Each can
  keep its TOML parser as a fallback until the API is proven, then drop it. This
  is what kills the three-declarer drift.

- **Multi-machine (pc-dad + laptop).** A DB-per-dispatcher is per-host, exactly
  as `dispatch.toml` is deployed per-host today. The existing cross-node
  import/export tarball flow is unchanged; the TOML export snapshot is the
  interchange. No regression, and no need for a shared live DB.

The one thing the pressure test did *not* let the split off the hook on is the
per-build topology snapshot requirement in "Why moving edges out ... is safe."
That is a hard prerequisite, not a nicety: live topology mutation is auditable
only because every build records the topology revision it resolved against.

## Validation rules (load-time becomes write-time)

`Config::validate()` today runs once at startup. In a live-mutable store the
same invariants become *write-time* checks on the layout API -- every mutation
is validated against the resulting whole-graph and rejected atomically if it
would violate one:

- Exactly one `primary` realizer per registry.
- Every `realizes` resolves to a declared registry.
- The floor chain is acyclic, and every `buildroot_repo` names a repo that
  exists: a dangling floor would silently truncate the chain convergence
  computes against.
- Repo and registry names match `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` and are
  unique; a repo name becomes a key-file name (`<keys>/<repo>.seed`), so
  `images`, the image-signing key's name, is reserved. A repo's `root` and
  `trust_root_path` are absolute.
- No remote-mirror-with-inline-signing-key contradiction (joined check).
- A `blessed` publisher has real trust material; a `draft` node may not be a
  `primary` publisher to a release-mode registry.

The floor-chain cycle check plus a direct duplicate-registry check replace the
retired `registry-graph` `GraphError` set; the repo/realizes/primary invariants
are added alongside them.

## Relationship to the existing docs

- [`catalog.md`](catalog.md) describes the aspirational single-source-of-truth
  and the trust model this design keeps. Its `catalog.toml` splits into two: the
  **trust half** (roots, signing endpoint, node identity registration) stays a
  signed, PR-reviewed, static declaration exactly as specified; the **routing
  half** (`consumes`, `publishes_to`/`realizes`, `primary`, snapshot pins) moves
  into the live topology store. `catalog.md`'s "no dynamic resolution in the
  catalog" anti-pattern is *preserved*, not violated -- the catalog stays static
  because the dynamic part was carved out of it.
- [`buildroot-wave-automation.md`](buildroot-wave-automation.md) names the
  startup-only blocker and sketches the runtime layout API + dispatch-web layout
  editor. This doc is the storage-and-trust model underneath that API: the wave
  object's `add_round` / `promote` / `retire` verbs are mutations on this store,
  and its "mint key via a key service (no seed-in-TOML)" is the gated trust step.

## Rollout

Each step is independently valuable; the order minimizes drift risk.

1. **Watch flags as explicit node properties.** Smallest, independently useful,
   removes the fragile watcher inference. Ships against today's TOML first if
   needed.
2. **Layout API on the dispatcher + write-time validation**, applied live.
   Storage starts as a daemon-generated config file (workers unchanged) before
   the DB commits. This alone kills the restart pain. Concrete scope --
   routes, shapes, hot-swap, auth -- in
   [`topology-layout-api.md`](topology-layout-api.md).
3. **Back it with the sqlite topology store; the store's repo nodes and
   `buildroot_repo` floor edges are the graph substrate directly (the retired
   `registry-graph` consume graph is not involved).** Add `layout_audit` and the
   per-build topology snapshot.
   Point designer and bump-watcher at the API (fallback parser retained until
   proven). One source of truth from here on.
4. **dispatch-web node editor.** Renders the DAG (data already available from
   `/local/repos` + `/local/catalog`), edits POST to the layout API. Hosted in
   the existing `dispatch-web/editor/` sub-project.
5. **Trust convergence.** Move signing/anchors onto `catalog.md`'s signed model
   and the draft/blessed lifecycle; retire inline `signing_key_seed_hex`.
   Also collapses the inherited floor -- see below.

### Phase 5a: the gated key directory -- DONE 2026-07-21

The routing/trust split above says trust material lands "through a reviewed
commit and a deliberate reload". That path was dead in practice, and provisioning
`Buildroot-3.1` is what exposed it: once the topology store became authoritative,
`Daemon::from_config` overwrote `config.stage_repos` wholesale from the DB, so a
signing key hand-edited into `dispatch.toml` was discarded on the next start --
and `dispatch.toml` is itself machine-generated now, so the edit would not have
survived the next `apply_topology` either. The only way to key a new repo was a
direct sqlite write plus a no-op PATCH to force the worker file to regenerate.
Hand-editing a generated file was never a gate; it was a gap.

The fix keeps the asymmetry and drops the file-edit ceremony. `Config` gains an
optional `trust_key_dir`. When set, it is **authoritative** for every native
repo: `<trust_key_dir>/<repo>.seed` holds a 64-hex Ed25519 seed, and whatever
the store or the config file carried is discarded.

- **Install** a key: `install -m 600` the seed file, then
  `POST /api/v1/layout/reload-trust` (Admin). No restart.
- **Revoke** a key: `rm` the file and reload. Nothing resurrects it, because
  nothing else keeps a copy.

That last property is the reason the directory is authoritative rather than an
overlay with precedence. Every mutation strips seeds back out before writing
the store *and* the worker-facing file, so the seed exists in exactly two
places: the gated directory, and the daemon's memory (the publisher needs it to
roll TUF). A worker re-reading the regenerated `dispatch.toml` resolves the key
from the directory itself -- `load_config` overlays, so daemon and worker agree
by construction rather than by keeping the file in sync.

Refused loudly rather than silently: a seed that is not 64 hex characters, and
one whose file is group- or world-accessible. Signing with a leaked key while
reporting success is worse than not starting.

`trust_key_dir` unset preserves the old inline behaviour, so tests and dev
deployments are unaffected.

What this is *not*: the phase-5 endpoint. It does not implement the
draft/blessed lifecycle, it does not sign the catalog, and the seed is still a
hot key on disk rather than an HSM or a remote signer. It makes the gated step
reachable, which is what unblocks provisioning a new buildroot leg. The
`SigningService` swap and the catalog-signed model remain the destination.

### Phase 5d: the converge gate -- DONE 2026-07-21

The topology store's whole selling point is live, GUI-editable routing. That
freedom has one sharp edge: repointing a `primary`, a floor, or a consume edge
*while a repo is converging* means in-flight builds resolved against the old
graph and fresh ones against the new, so one repo ends up holding mixed-lineage
output. The per-build topology snapshot makes that auditable after the fact, but
auditable-mixed is still wrong -- and it is exactly the kind of edit an operator
reaches for mid-wave, when it is most likely to bite.

So a resolution-affecting mutation is refused (`409`) while a repo in its blast
radius has a `Running` or `Pending` job. The gate lives in `apply_topology`, the
shared tail every mutation already funnels through, so it is one check applied
uniformly -- and it keys on a `before -> after` topology diff rather than on the
op shape, so it covers single patches, batches, creates, and deletes without
per-handler logic.

**Blast radius** of a change (`converge_gate::affected_repos`):

- Repos whose own `realizes` / `primary` / `buildroot_repo` / `kind` changed, or
  that were removed. (Watch flags are excluded -- they steer watchers, not what a
  build resolves against. A *newly added* repo is excluded -- nothing builds into
  it yet.)
- Repos that floor on any of those -- their sysroot assembly reads it. One hop:
  a floor is a built artifact, so it does not compound like the consume graph.
- For a changed `consumes` / `default_mode` or a repointed primary: the affected
  registry's realizers, plus the realizers of every registry that transitively
  consumes it (a consumer resolves the registry's primary as an overlay, so a
  primary flip reaches the whole consuming subtree).

Empty blast radius (watch-only edits, pure creates, `reload-trust`) is never
gated. Every mutating route takes `?override=true` to force through anyway --
bring-up needs the escape hatch, and the operator who types it owns the mixed
lineage. The `409` names the in-flight recipes per repo so the caller knows what
to wait for; the node editor can surface "N builds in flight" on Apply instead
of failing after the click.

Scope not taken: the gate keys on *any* in-flight job in the radius, not on a
finer "would this specific job actually resolve differently" test. That is the
conservative direction -- it can over-refuse during a busy wave, which the
override covers, rather than under-refuse and admit mixed lineage.

### Phase 5 also: collapse the inherited floor -- DONE 2026-07-21

`buildroot_repo` currently resolves through three levels -- the target stage
repo, then its realized registry, then the global `scratch_buildroot_repo`.
There is one consumer, `resolve_buildroot()`, called from one place, and
nothing ever floors *on* a registry: a build always resolves against the
target repo. So the registry-level value is not an independent concept, only
a default for that registry's realizers.

It does not earn that. Inheritance pays off for "many realizers sharing one
floor", which this topology never produces:

- `buildroot` has five realizers (Buildroot-2.1 .. 2.5) and every one
  overrides the registry value, because flooring each leg on the previous one
  *is* the bootstrap chain. Its registry-level floor is dead.
- `base` and `common` do use theirs -- but each has exactly one realizer, so
  it is indistinguishable from setting the floor on the repo.

Collapse to repo-only: drop the field from `RegistryConfig`, the
`topology_registries` column, and `RegistryPatch`, and delete the middle
branch of `resolve_buildroot`.

**Done 2026-07-21.** The data moved first (revs 39-41 of the layout audit):
every registry floor cleared, every realizing repo naming its own. Then a
validation rule made inheritance unreachable rather than merely unused -- *a
repo may be floorless only if it realizes no registry* -- so floorlessness
now means "foundation" instead of "falls through to the global default".
With that in place the code removal could not change any resolved floor.

Removed: `RegistryConfig::buildroot_repo`, the `topology_registries` column
(migration v13), `RegistryPatch`/`RegistryCreate`'s floor, the
`LayoutRegistry` snapshot field, `dispatch-cli`'s `--floor` on
add-registry/set-registry, the middle branch of `resolve_buildroot`, and the
node graph's inherited-floor re-derivation.

The payoff is that a floor becomes readable where it is written. The
three-level fallback has already produced one real bug: the node graph drew
no floor edges for Base/Common until it re-derived the inherited value, and
anything else that displays or reasons about a floor needs that same
re-derivation.

The cost, stated plainly: moving the release layer to a new buildroot becomes
one edit per realizer instead of one per registry. At current cardinality that
is 2 versus 2.

Once repos carry their own floor, this field's only live use is the
scratch/designer floor (registry builds short-circuit past it), so it was
renamed `scratch_buildroot_repo -> scratch_buildroot_repo` (2026-07-22) to say
so rather than reading like a surviving third fallback tier. A serde alias
keeps the legacy key parsing, and a regenerated config emits the new one, so no
config file needs a hand-edit.

### Scratch floor as a repo flag -- DONE 2026-07-23

The rename left one asymmetry: `scratch_buildroot_repo` was still a top-level
`Config` scalar, read only at startup, while every other floor was a live,
graph-editable topology property. So a buildroot generation rollover repointed
base/common floors live in the editor but *also* needed a `dispatch.toml` edit
plus a dispatcher restart for this one value -- and it is genuinely independent,
not derivable: scratch/designer builds floor on the stable published tip
(`Buildroot-2.5`) while `Base` is rebuilt on the in-progress next generation
(`Buildroot-3.4`).

Collapse it into the topology as a repo flag: `StageRepoConfig.scratch_floor`
(bool), at most one repo across the topology carrying it (validated), stored in
`topology_repos.scratch_floor` (migration v16). `resolve_buildroot`'s scratch
branch reads the flagged repo, falling back to the scalar only when nothing
carries the flag. `normalize_scratch_floor` seeds the flag from the legacy
scalar at load and, once, when the daemon loads a pre-flag store (persisted so
the badge shows the current floor) -- so no config needs a hand-edit and the
scalar becomes a vestigial seed. The move is a single atomic op,
`POST /api/v1/layout/scratch-floor {repo}` (mirroring set-primary: it clears the
flag on every other repo), surfaced in the graph editor as a `scratch` badge
beside `primary` and a "make scratch floor" button. A rollover is now one
graph-editor click, live, with no restart.

### Drop the registry consume graph -- DONE 2026-07-23

The `consumes` edge (registry -> registry) was the original overlay substrate:
a build resolved its dependency layers by walking the registry consume graph.
The floors-only work made the **repo floor chain** (`buildroot_repo` edges,
walked transitively) authoritative for that same job -- first as an
empty-graph fallback, then everywhere. With the floor chain resolving the
overlay, the floor pass, the converge gate's blast radius, the pinsets, and
the runtime-requires pin map, the registry `consumes` graph had no remaining
reader, so it was removed.

The two are equal where the consume graph reached and the floor chain is a
strict superset where it stopped short -- registry-level `common -> base`
alone versus repo-level `common -> base -> Buildroot-N`. Because the overlay
is precedence-ordered nearest-first, the added deeper layers sit at lowest
precedence: every dependency that resolved before resolves identically, and
the chain only broadens availability of packages living solely in a deeper
floor layer. So the removal preserved every existing resolution.

Removed: `RegistryConfig::consumes`, the `topology_registries.consumes` column
(migration v15), the layout API's `consumes` on create/patch/snapshot, the
node editor's consume edges/ports/checkboxes, `consume_graph` /
`consumed_repo_roots` / `consumed_repo_names`, and the dispatcher's dependency
on the `registry-graph` crate. The consume-graph validation (acyclic / no
self-consume / no dangling / no duplicate) became a floor-chain **cycle** check
(a dangling floor tolerates to a truncated chain) plus a direct
duplicate-registry check. The **designer** has since retired its own config's
consume graph as well, so `registry-graph` is now orphaned and being removed;
pointing the designer at the layout API is a separate migration (the
"three-declarer drift" this design names). The catalog's recipe-registry federation `consumes` is a different
concept and is untouched.

## sqlite, not pgsql (deferred, with a trigger)

The topology is a dozen nodes and a few dozen edges: a mutability-and-ownership
problem, not a scale problem. sqlite (bundled `rusqlite`) is single-writer,
embedded, hermetic, and already the shape of the dispatcher's other DBs -- it
fits the zero-dependency reproducible-build ethos. pgsql adds a network daemon
to run, secure, and back up, plus a non-hermetic dependency, in exchange for
concurrency this data does not need.

The trigger for revisiting pgsql is **concurrent multi-writer across machines**
-- most likely the stashed remote-workers-writing-shared-state work. Until that
is real, the multi-machine story stays import/export snapshots. Do not couple
the topology-store project to a DB-engine migration; that coupling is the most
likely way to sink it.

## Anti-patterns

- **Signing an arrow.** Do not route trust integrity through the topology store
  by signing the graph shape ahead of a build. Artifact integrity comes from the
  per-build manifest, which snapshots the resolved topology. Sign artifacts, not
  intent.
- **Editing the store directly.** The dispatcher's layout API is the only
  writer. A GUI or CLI that writes DB rows bypassing validation reintroduces the
  half-model class of bug the single-joiner design exists to prevent.
- **A `draft` node publishing to a release-mode primary.** Draft nodes build
  with placeholder trust; letting one become the primary publisher of a release
  registry defeats the gate. Blessing is the promotion, and it is gated.
- **Re-parsing TOML in a fourth daemon.** The whole point is one source of
  truth. New consumers query the layout API; they do not add a fifth parser.
- **Dropping the per-build topology snapshot.** Without it, live mutation makes
  builds unauditable. It is a prerequisite of the store, not a later nicety.

## What's deliberately not here

- **The generation-wave object.** The `Wave { rounds, primary_round, state }`
  abstraction and its `add_round`/`bless`/`retire` verbs are in
  [`buildroot-wave-automation.md`](buildroot-wave-automation.md). Those verbs are
  *clients* of this store's mutations; the store does not model the wave.
- **The key/signing service.** How keys are minted, held, and delegated is the
  `signing-farm-controller` domain, referenced by endpoint only (per
  `catalog.md`). This store references a node's key material; it does not manage
  it.
- **Composition-side registries.** Image registries and release repos follow the
  same routing-vs-trust split, but their rollout waits until the recipe-side
  topology store is proven.
