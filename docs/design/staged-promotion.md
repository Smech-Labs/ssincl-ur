# Staged promotion

Operator-driven batching of recipe promotions. A closure can be put
into **stage mode**, in which accepting a proposal reviews it, runs
every promotion gate, and records the decision in the journal, but
writes nothing to the canonical recipe tree. The accumulated set is
then flushed to canonical in one operation.

This document specifies the policy. The implementing component is
[`designer`](../components/designer.md); the operator surface is
`dispatch-web`.

## Problem

Promotion is per-proposal. Accepting N recipes means N round trips
through the review UI, and each one immediately mutates the canonical
tree: a recipe subtree copy, a `registry.toml` append, a target
advanced to `Promoted`, and a landing dispatch.

For a closure that has converged -- tens of recipes all sitting at
`proposed`, all reviewed together, all destined for the same registry
-- that is the wrong granularity. The operator wants to review each
proposal individually but land the whole batch as one unit, so that
either the closure's work is canonical or none of it is.

Doing this as a client-side loop over the existing per-proposal accept
is not equivalent. Each iteration writes to canonical independently,
so a failure partway leaves the tree half-updated with no record of
intent, and the ABI-cascade ordering constraint (see
[abi-rebuild.md](abi-rebuild.md)) can refuse an iteration purely
because of the order the loop happened to pick.

## Model

Promotion is already two-phase. Acceptance approves the proposal and
advances the target to `Accepted`; a separate *flush* copies the
candidate into canonical and advances the target to `Promoted`. Today
the gap between the two is reachable only through the ABI cascade: a
consumer of a soname-bumping dependency is held at `Accepted` until
the dependency is accepted, at which point the whole set flushes.

Stage mode generalises that hold from "the cascade decides" to "the
operator decides". It introduces no new target state and no new
proposal state. A staged target is `Accepted`, exactly as a
cascade-held one is.

There are now three holders, all of them landing on the same
`Accepted`-but-unwritten state:

| holder | set | who releases it |
| --- | --- | --- |
| ABI cascade | a soname-bumping dependency and its in-closure dependents | accepting the dependency last |
| plan (`targets.plan_id`) | every member a planner filed together | accepting every member, then flushing |
| stage mode | every accepted target in the closure | the operator flushing |

`PromoteOutcome.staged_reason` says which one is holding, because only
the last is waiting on the operator alone.

Whichever holder applies, a staged member leaves `Accepted` in exactly
two ways: a flush writes it to canonical, or it is abandoned as a
target. Abandoning the closure around it is not a third way -- see
[Abandoning a closure](#abandoning-a-closure).

### Planned sets

A planner that files a whole dependency set stamps each target with a
`plan_id` (migration 0022). The one producer today is `rust_plan`,
whose id is `rustplan:<classified-diff digest>` -- see
[rust-packaging.md](rust-packaging.md).

A plan is a lock closure: every crate in it is compiled against the
exact metadata hashes of the others, so landing a subset publishes a
set whose own `rustlib:` requires nothing satisfies. Members therefore
land all-or-none:

- A plan member **never** flushes on accept, in either mode. It always
  waits for the explicit flush, which is the path that has the
  rollback ledger -- writing 44 members one at a time with no rollback
  is precisely the half-landed state the set exists to prevent.
- A flush **holds the entire plan** unless every member is decided:
  `Accepted` in this batch, or already `Promoted`.
- An `Abandoned` member does not hold its plan. Withdrawing a crate is
  a decision, not an omission; without this a plan with one dropped
  member could never land.
- Plans do not hold each other, and neither holds an unplanned target.
  A closure may carry several plans plus ordinary targets.

Because a planned closure is created with stage mode already on, the
usual flow needs no toggle: review each member, accept each member,
flush once.

### The flag

Stage mode is a property of the closure, recorded as
`closures.stage_mode` (migration 0020). It defaults to off, so every
pre-existing closure keeps its current behaviour with no backfill.

Because the flag lives on the closure row and is consulted inside the
acceptance path, it applies uniformly to every route that accepts a
proposal: the HTTP API, the review TUI, and any future caller. There
is no "staged accept" verb distinct from accept. The operator toggles
the mode; the accept button means the same thing it always did.

### What staging does

Accepting a proposal in a stage-mode closure:

- runs every promotion gate, unchanged and in the same order
  (content drift, required-closure guard, recipe lint, license scan,
  soname-abi floor, ABI cascade),
- approves the proposal,
- advances the target to `Accepted`,
- writes nothing to the canonical tree,
- fires no landing dispatch and gathers no rebuild requests.

The gates are the substantive point. They run *before* the journal is
touched, so in stage mode they are pre-stage checks rather than
pre-accept checks with no change to their code or their ordering. A
recipe that cannot pass its gates cannot be staged, which is what
makes the later flush safe to perform without re-checking.

Rejection and withdrawal are unaffected. Neither writes to canonical
in either mode.

### What flushing does

Flushing a closure takes every `Accepted` target in it and, for each,
copies the candidate recipe subtree into `<registry>/recipes/<name>`,
canonicalises it in place, ensures a `registry.toml` entry, and
advances the target to `Promoted`.

Flush performs no gate re-checks. The gates ran at stage time against
the same candidate bytes, and the content-drift gate pins those bytes
to the digest captured at build time, so a staged target cannot have
drifted underneath the operator without the drift gate having already
refused the stage.

## Flush ordering

Members are flushed in this order:

1. ABI-cascade dependencies before their consumers. A soname-bumping
   dependency and the consumers seeded against it form a set; the
   dependency must reach canonical first so that convergence rebuilds
   the set in dependency order.
2. Otherwise by target name, so that flush logs are deterministic and
   two runs over the same set are comparable.

A staged consumer whose cascade dependency is in the same closure but
is *not* in the flush set (still `pending`, `building`, or `proposed`)
is **held**, not flushed. This preserves the existing per-proposal
behaviour, where such a consumer stays staged until its dependency's
acceptance drives the atomic flush. The flush reports held members
separately from flushed ones so the operator can see that the batch
was not complete and why.

## Atomicity

A flush spans the filesystem (recipe subtrees, `registry.toml`) and
SQLite (target states). No single transaction covers both, so the
operation is made atomic by construction plus rollback:

1. **Snapshot.** Read `registry.toml` into memory. For each
   destination directory that already exists, move it aside into a
   rollback staging directory under the registry root.
2. **Write.** Copy every member's candidate subtree, canonicalise it,
   and append its `registry.toml` entry. The journal is not touched.
3. **Commit.** In a single journal transaction, advance every flushed
   member to `Promoted`.
4. **Rollback**, on any failure in step 2 or step 3: remove the
   destination directories this flush created, restore the ones it
   moved aside, and restore `registry.toml` from the snapshot. The
   journal is either untouched (failure in step 2) or rolled back by
   SQLite (failure in step 3).

The observable result is all-or-nothing: either every member is in
canonical and `Promoted`, or the tree and the journal are as they were
before the flush. The rollback staging directory is removed on
success and left in place on a rollback that itself fails, so a
double failure is recoverable by hand rather than silently lossy.

Rollback cannot be perfectly atomic either -- a crash between two
restore steps leaves work for a human. It is bounded, though: the
staging directory holds the previous contents of every directory
touched, and `registry.toml` is a single small file. Recovery is
mechanical.

## Convergence and landing

A per-proposal promotion fires a landing dispatch for the promoted
recipe so its signed binary reaches the stage repo, plus a scratch
rebuild for every accepted suggestion naming it.

A flush does not fire N landing dispatches. It follows the precedent
already set by the cascade's `also_flushed` set: convergence rebuilds
the batch in build-dep order, which is both correct and cheaper than
N independent landing builds racing each other. Rebuild requests
across the whole batch are gathered and de-duplicated, and are
dispatched once after the flush commits.

## Toggling

Turning stage mode **on** affects future accepts only. Targets already
`Promoted` are not recalled.

Turning stage mode **off** does not implicitly flush. Targets already
staged stay `Accepted`; the operator flushes them explicitly, or they
flush as part of a cascade set when their dependency is accepted.
Making the toggle flush would turn a mode change into a canonical-tree
write, which is exactly the surprise the mode exists to prevent.

## Abandoning a closure

A staged target is the one state that carries reviewed, built work with
nothing in the canonical tree to show a decision was ever made. Driving
its closure terminal therefore has to be a deliberate act, not a
side effect of housekeeping.

`abandon_closure` **refuses while the closure holds any `Accepted`
member**, naming them and pointing at the two clean exits: flush the
closure to land them, or withdraw them individually first, since an
abandoned member does not hold its plan. The refusal is the same on
every route -- the HTTP API, the MCP tool, and the CLI all go through
the one journal verb, so no surface can drop a staged set by taking a
different path to the same state write.

The check shares a transaction with the state write. Checking first and
writing after would leave a window in which a concurrent accept stages
a member behind the guard -- and an accept racing an operator's
housekeeping is exactly the condition this protects.

A `force` escape exists because withdrawing a large planned set is a
real workflow and must stay one call rather than one call per member.
It abandons the closure only: member rows keep their `Accepted` state,
so the journal still records what was discarded rather than erasing the
evidence that it existed.

Only `Accepted` holds an abandon. A `Promoted` member is already in
canonical and has nothing to lose; every other state has produced no
landable artifact yet.

## Operator surface

The closure view carries a stage-mode toggle and, while the mode is
on, a persistent indicator that the closure is staging rather than
promoting. The per-proposal accept and reject controls are unchanged
in appearance and in meaning; the mode indicator is what tells the
operator where an accept will land.

The flush control names the number of staged members and, on
activation, presents the full list for confirmation before anything is
written. A flush is a canonical-tree write and is gated on the
`Curator` role, the same as an individual accept.

## Out of scope

- **Cross-closure flush.** A flush is scoped to one closure and
  therefore to one registry. Batching across registries would need a
  per-registry transaction boundary and is not motivated yet.
- **Auto-flush on closure completion.** Deliberately absent. The
  point of the mode is that the canonical write is an explicit
  operator act.
- **Un-staging.** There is no verb that moves a target from
  `Accepted` back to `proposed`. The journal is append-mostly and a
  reviewed-and-approved decision is durable; a staged target the
  operator no longer wants is handled by abandoning the target -- and
  it must be abandoned as a target, because abandoning the closure
  around it is refused while it is still staged.
