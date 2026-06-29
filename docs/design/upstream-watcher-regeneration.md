# Upstream-watcher candidate regeneration

**Status:** Proposed (draft for review). No code yet.

This doc specifies two related capabilities for the upstream-watcher /
cve-watcher producer side:

1. **Manual regeneration** -- a curator action on the `/upstreams` view
   that re-emits a fresh bump candidate for one upstream.
2. **Automatic staleness detection** -- the watcher notices when an
   in-flight candidate was forked from a canonical recipe that has since
   moved on, and regenerates it without a human noticing.

Both share one underlying `regenerate` operation. They are specified
together so the manual button and the auto-heal cannot drift apart.

## Motivating incident

A gnupg `2.5.20` version-bump candidate was generated from the canonical
gnupg recipe while that recipe still lacked an explicit `libffi`
build-dep. Canonical then gained `libffi` (a later release bump), but the
in-flight `2.5.20` candidate -- a frozen fork -- never picked it up. The
proposal sat in review missing a dependency, correct only by accident
(libffi arrives transitively via p11-kit). A human had to spot it.

The producer regenerates a candidate purely by rewriting
`version`/`url`/`sha256`/`release` over the *current* canonical recipe
(`bump::apply`); everything else (`build_deps`, `[[patch]]`,
`probe_args`, `[build]`, `classify`) is carried forward verbatim. So any
edit to canonical *after* a bump candidate is filed strands that
candidate. This is a structural staleness, not a one-off.

## Background: the seam this builds on

- `/upstreams` is backed by the watcher's SQLite registry,
  `<data-dir>/state/upstream-watcher/upstreams.db` (one row per registry
  recipe, watch-by-default).
- dispatch-web already **writes** to that DB directly: `disable`
  (`state='disabled'`) and `assign` (sets backend/track,
  `state='watched'`). These are WAL-coexistent writes the watcher reads
  on its next poll. The watcher has **no** inbound signal/socket; the DB
  *is* the control channel.
- The watcher re-reads the canonical recipe on **every poll** to compute
  a bump, so the current canonical body is always in hand.
- designer's `candidate_submit` dedups on `(name, version, release)`
  against the target's current `recipe_path`: same N-V-R -> `deduped`
  no-op regardless of target state; a different (newer) N-V-R ->
  `reopen_target`, which returns the target to `pending` and **withdraws
  any pending proposal** in the same transaction. So a re-submission with
  a bumped release supersedes a stale proposal for free.

Net consequence: the producer needs no designer->watcher back-channel.
The watcher writes/reads its own DB; designer's existing dedup/reopen
does the rest.

## The `regenerate` operation (shared core)

Given one upstream with a live in-flight candidate for version V:

1. Re-read the **current** canonical recipe for that package.
2. Re-apply the V bump (`version`/`url`/`sha256`) over it via the normal
   bump path, stamping `release = (in-flight candidate release) + 1`.
   The release bump is what forces designer past N-V-R dedup. The
   in-flight release is read **live** from the designer target
   (`target_inspect` -> `recipe_path` -> `[recipe].release`), falling
   back to the recorded `base_release`; deriving it live keeps a
   regenerate correct for candidates filed before staleness tracking
   (no recorded `base_release`) and immune to out-of-band release bumps.
3. Re-submit via `candidate_submit`. `reopen_target` supersedes the stale
   pending proposal; the target rebuilds and re-proposes from the fresh
   body.
4. Update the recorded fork point (see below).

Because step 2 re-forks from *current* canonical, the regenerated
candidate carries whatever canonical now has (e.g. the libffi dep).

## Manual trigger

`POST /local/upstreams/{name}/regenerate` (mirrors the existing
`disable` / `assign` endpoints; RBAC: curator). Writes a request flag
into the upstream's row -- a new `regenerate_requested` column (or a
reason carried in the existing `detail`). The watcher honors the flag on
its next poll of that row, runs the `regenerate` operation, and clears
the flag.

## Automatic staleness detection

The only new state required is a record of **what canonical body the
in-flight candidate was forked from**. Today `upstreams.db` records
`last_seen`, `available`, `behind_since`, `target` -- nothing about the
fork point.

1. **Record at submit.** When the watcher files a candidate, stamp a
   hash of the canonical recipe **body** into a new `base_recipe_hash`
   column.
2. **Compare on poll.** The watcher already has current canonical; hash
   its body. `current_body_hash != base_recipe_hash` => the in-flight
   candidate is stale.
3. **Regenerate** via the shared operation; `base_recipe_hash` updates to
   the new value, so the check is idempotent until canonical changes
   again (no per-poll thrash).

### Body hash definition

The hash covers the recipe content that is *carried forward* by a bump,
i.e. everything **except** the fields a bump rewrites:

- Excluded (rewritten by the bump): `[recipe].version`, `[recipe].release`,
  `[[source]].url`, `[[source]].sha256`.
- Included (carried, can go stale): `build_deps`, `[[patch]]` (and the
  patch blobs), `probe_args`, `[build]`, `classify`, and any other
  non-version recipe body.

Body-hash is preferred over comparing canonical release numbers: the
candidate's version differs from canonical's, so releases are not
directly comparable across versions; and the hash pins the actual
content that goes stale while ignoring release churn that does not change
the body. (A recorded `base_release` is an acceptable coarser v1.)

### Gating on designer target state

Regenerate reads the designer target's state + in-flight release (via
designer-mcp `target_inspect`, over the MCP channel the watcher already
uses for handoff) and fires **only** when the target is `proposed` or
`blocked`. A manual request is honored whenever a target is in flight,
even without a recorded fork point; auto staleness additionally requires
the recorded `base_recipe_hash` to compare against.
It must never:

- reopen a `promoted` / terminal target (would resurrect a landed
  package), or
- yank a `building` target (would discard an in-flight build).

## Policy: always regenerate (designer-mutated candidates)

A candidate may have accumulated designer's **own** mutations during its
build attempts -- a rule-added `build_dep`, `probe_args`, a `[build]`
knob -- that exist in neither canonical nor the watcher's bump. A re-fork
(current canonical + version delta) **discards** those, and designer
re-derives them from scratch on the rebuild.

**Decision: always regenerate.** Staleness regenerates unconditionally;
the watcher does not inspect the in-flight candidate for designer
mutations. This is deliberate, not a simplification of convenience:

- Designer's mutations are meant to be **reproducible from its rules**,
  not precious frozen state on one candidate. Re-deriving them on every
  regenerate continuously re-validates that the rules still reconstruct
  what the build needs.
- A regenerate that loses a mutation designer **cannot** re-derive is a
  weak or stale rule revealing itself. We want that surfaced (the rebuild
  fails or churns visibly), not masked behind a candidate frozen at a
  lucky past state.
- The resulting designer churn is wanted, and it is bounded: the trigger
  is a canonical body change, and `base_recipe_hash` updates after each
  regenerate, so a single canonical edit drives exactly one regenerate
  (designer's own re-mutation does not touch the canonical body, so it
  does not re-trigger).

Consequence: the automatic path needs only the designer **target state**
(below), never the in-flight candidate's content.

## Visibility

Even when it auto-heals, regeneration must be **loud**: surface
"regenerated: base recipe changed (e.g. release 3 -> 4), re-applied" in
the `/upstreams` row detail and in the new proposal's rationale. The
failure mode it replaces -- silently approving a stale recipe -- is the
worse one, so the heal should never be invisible.

## Schema changes (`upstreams.db`)

New migration adding to `upstreams`:

- `base_recipe_hash TEXT` -- canonical body hash at the last successful
  candidate generation; null when no candidate is in flight.
- `regenerate_requested INTEGER NOT NULL DEFAULT 0` -- manual-trigger
  flag set by dispatch-web, cleared by the watcher after honoring.

## Non-goals

- No designer->watcher back-channel. The watcher remains the producer;
  designer remains read-only of the watcher.
- No change to designer's promotion gate. Regenerated candidates are
  still human-gated proposals.
- No per-CVE granularity. `/upstreams` is keyed per-upstream; a
  CVE-specific "dismiss this exact version" stays a designer-proposal
  disposition (`proposal_decide withdraw`), out of scope here.

## Test plan

- Unit: body-hash excludes version/url/sha/release, includes deps/
  patches/probe_args/build/classify; stable across formatting-only diffs
  iff the recipe linter normalizes them.
- Unit: stale detection fires iff `base_recipe_hash` differs; idempotent
  after regenerate.
- Integration (stub designer): manual flag -> regenerate -> reopen
  supersedes prior proposal; auto path gated correctly on
  proposed/blocked vs promoted/building.
- Regression fixture: the gnupg/libffi shape -- fork from a body without
  libffi, advance canonical to add it, assert auto-regenerate produces a
  candidate carrying libffi.
- Always-regenerate: a candidate carrying a designer mutation is still
  regenerated when canonical changes (the mutation is dropped, to be
  re-derived by designer on rebuild); one canonical edit yields exactly
  one regenerate (no re-trigger from designer's own re-mutation).

## References

- [`../components/upstream-watcher.md`](../components/upstream-watcher.md)
- [`../components/designer.md`](../components/designer.md)
- [`recipes.md`](recipes.md) -- recipe.toml body fields
- [`rebuilds.md`](rebuilds.md), [`abi-rebuild.md`](abi-rebuild.md) --
  adjacent auto-reopen machinery
