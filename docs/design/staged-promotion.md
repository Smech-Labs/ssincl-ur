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
three ways: a flush writes it to canonical, its acceptance is reverted
(see [Reverting an acceptance](#reverting-an-acceptance)), or it is
abandoned as a target. Abandoning the closure around it is not a fourth
way -- see [Abandoning a closure](#abandoning-a-closure).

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
proposal: the HTTP API and any future caller. There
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
SQLite (target states), and for a git-backed registry the repository as
well. No single transaction covers them, so the operation is made
atomic by construction plus rollback:

0. **Preflight**, where the registry commits. The repository must be on
   a branch with no merge or rebase in progress, and no uncommitted
   change may sit at the paths this flush will write, `registry.toml`
   included -- the commit stages those paths wholesale and cannot tell
   an operator's edit from the flush's own. The head is recorded, and a
   `promotions` intent row is written per member naming it.
1. **Snapshot.** Read `registry.toml` into memory. For each
   destination directory that already exists, move it aside into a
   rollback staging directory under the registry root. A baseline
   recipe built in place is skipped here: its destination *is* its
   candidate, so moving it aside would move the source.
2. **Write.** Copy every member's candidate subtree, canonicalise it,
   and append its `registry.toml` entry. The journal is not touched.
3. **Commit**, where the registry commits: one commit for the whole
   batch, staged through a private index so nothing outside these
   paths is swept in, guarded by the head from step 0, and verified by
   reading its blobs back out against the bytes on disk.
4. **Advance.** In a single journal transaction, advance every flushed
   member to `Promoted` and stamp the commit sha on its intent row.
5. **Rollback**, on any failure in steps 2 to 4: move the branch back
   (guarded, so an operator commit that landed meanwhile is reported
   rather than clobbered), remove the destination directories this
   flush created, restore the ones it moved aside, and restore
   `registry.toml` from the snapshot. The journal is either untouched
   or rolled back by SQLite.

The ledger is not made redundant by the repository. HEAD is a snapshot
of tracked, committed state only: it cannot restore untracked content
the write deleted, nor the prior dirty state of a file it overwrote,
and the git operations that could restore a working tree are exactly
the ones this must never run. History undo is the ref; file undo is the
ledger.

A crash between steps 3 and 4 is the one window the rollback cannot
close, because the commit exists and the journal does not know. Startup
resolves it from the intent row: the commits between `head_before` and
HEAD are read, and a `Proposal:` trailer naming the row finishes the
advance while its absence aborts the row and leaves the member
`Accepted`. The row is what makes this safe to automate -- a commit
message is text anyone with write access can produce, so a trailer
alone would make writing one a way to promote.

The observable result is all-or-nothing: either every member is in
canonical and `Promoted`, or the tree and the journal are as they were
before the flush. Outside stage mode an approve drives this write itself,
and the same holds for the approve: when the write fails before a commit
exists, the approval is taken back in one transaction -- the proposal is
`pending` again with no decision recorded, the target `Proposed` -- and
the curator approves again once the cause is fixed. Only a promotion row
still `committing` keeps the approval, because a commit may exist and the
startup recovery above owns that case. The rollback staging directory is removed on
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

Neither direction of the toggle undoes an acceptance. The flag governs
where future accepts land and nothing else. An operator who staged
something they no longer want reverts that target's acceptance, or
[backs out the whole staged set](#backing-out-a-staged-set) -- turning
the mode off is neither, and must not read as one.

## Reverting an acceptance

A staged acceptance is provisional by construction. Nothing has been
written to the canonical tree, which is the entire point of the mode,
so the operator must be able to take the decision back.

The motivating failure is not operator indecision. A closure's pins can
name an artifact whose proposal was later withdrawn: withdrawal retracts
the proposal row, but the overlay pin is computed from the target's
attempt ladder, so until the withdraw path also drops the option (see
[closure-resolution.md](closure-resolution.md#withdrawal-drops-the-option)),
a target can be built, gated, and staged against a provider that no
longer has a valid source. The soname-abi floor catches this only when
the provider's interface version moved; when the interface is unchanged
the dependency graph cannot see the gap at all, and the contaminated
member would flush to canonical on the next batch. An accept can
therefore be sound at the moment it is made and wrong afterwards, which
means the way back cannot be terminal.

`revert_acceptance` moves a target from `Accepted` to `Proposed` and
returns its proposal to `pending`. It writes nothing to the canonical
tree, because a staged accept never wrote anything there.

The transition targets `Proposed` rather than `Abandoned` so that it
composes with the verbs that already exist. `retry_target` refuses
terminal states, so abandoning a staged target to un-stage it strands
it: rebuilding then means re-seeding a fresh target, losing the attempt
ladder and the closure membership. A reverted target is non-terminal, so
the ordinary rebuild and re-propose path applies unchanged. The two
verbs answer different questions -- abandon means this target should not
exist, revert means this decision was premature.

The refiled proposal is what makes revert-then-retry safe to advertise,
and it is also the thing that could make it unsafe. A rebuilding target
must never carry a live proposal -- approving one re-stages the very
build being rebuilt -- so `retry_target` withdraws it on the way to
`Pending`, the same invariant `reopen_target` already keeps. Revert puts
the member back in review; retry says the answer is a rebuild rather
than a re-decision, and takes the review offer back with it.

Only `Accepted` can be reverted. `Promoted` is refused: undoing a
canonical write is a rollback, a different operation with different
atomicity requirements, and is out of scope here. Every other state has
no acceptance to take back.

The target-state write and the proposal-state write share one
transaction, for the same reason `abandon_closure`'s guard does: a
concurrent flush must not observe a half-reverted member.

The flush guards the other direction itself. It reads its member list,
writes the canonical tree, and only then commits the state advance, so a
revert can land in that window from another process; the commit
therefore re-asserts `accepted` on every member and fails the whole
flush if one has left. Losing the race rolls the batch back, which is
the all-or-none contract; overwriting the revert would promote a target
while it carried the pending proposal the revert had just filed.

Reverting one member of a plan drops that plan below "every member
decided", so a subsequent flush holds the whole plan again. That falls
out of the existing rule and is deliberately not special-cased -- a plan
lands all-or-none, and a member whose acceptance was taken back is
undecided.

### Backing out a staged set

`revert_staged_acceptances` reverts every `Accepted` member of one
closure at once. Each member gets exactly what a single revert does --
`Proposed`, its approved proposal withdrawn, a fresh pending one filed --
and nothing is written to the canonical tree.

The motivating case is a planned set found unlandable only after most
of it was reviewed: the rustlib-abi gate refuses the last few members
because the plan never covered every consumer of the crates it rehashes,
and the members already accepted are staged behind a flush that can never
complete. One revert per member makes getting out cost as much as getting
in, and a forced abandon is not the same exit -- it discards the
decisions while leaving the rows `Accepted`, where a back-out returns
them to review.

All members revert in one transaction, so the operation is all-or-none.
A member mid-promotion refuses the whole set with the same reason a
single revert gives; reverting the rest would leave the operator
guessing which part of the set is still staged. A closure with nothing
staged is not an error -- the answer is an empty list, so a double
submit is harmless.

## Abandoning a closure

A staged target is the one state that carries reviewed, built work with
nothing in the canonical tree to show a decision was ever made. Driving
its closure terminal therefore has to be a deliberate act, not a
side effect of housekeeping.

`abandon_closure` **refuses while the closure holds any `Accepted`
member**, naming them and pointing at the three clean exits: flush the
closure to land them, revert their acceptances (one at a time, or
[all at once](#backing-out-a-staged-set)), or withdraw them
individually first, since an abandoned member does not hold its plan.
The refusal is the same on every route -- the HTTP API, the MCP tool,
and the CLI all go through the one journal verb, so no surface can drop
a staged set by taking a different path to the same state write.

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

A staged member carries a revert control, which is where an operator who
staged something in error is expected to land. The stage-mode toggle is
not that control and must not be presented as one: turning the mode off
leaves staged members exactly as they were. Revert is gated on
`Curator`, the same as the accept it takes back, and names the target it
will return to `Proposed`.

Beside the flush control, a back-out control names the same count and
presents the same member list for confirmation, then
[backs out the whole staged set](#backing-out-a-staged-set). It is the
exit for a set that will not land, and is gated on `Curator` like the
flush beside it.

## Out of scope

- **Cross-closure flush.** A flush is scoped to one closure and
  therefore to one registry. Batching across registries would need a
  per-registry transaction boundary and is not motivated yet.
- **Auto-flush on closure completion.** Deliberately absent. The
  point of the mode is that the canonical write is an explicit
  operator act.
- **Un-promoting.** There is no verb that moves a target from
  `Promoted` back to `Accepted`. Undoing a canonical write is a
  rollback with its own atomicity requirements, distinct from
  [reverting an acceptance](#reverting-an-acceptance), which is cheap
  precisely because nothing was written.

An earlier revision of this document listed **un-staging** here, on the
grounds that a reviewed-and-approved decision is durable and the journal
is append-mostly. That reasoning conflated two different writes.
Durability is a property of the canonical tree, and a staged accept has
not reached it; the mode exists to keep exactly that gap open. The
argument was also empirically wrong: an accept can be sound when made
and wrong afterwards, because the closure overlay can serve an artifact
whose proposal is later withdrawn. See
[Reverting an acceptance](#reverting-an-acceptance).
