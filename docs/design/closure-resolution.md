# Closure build-dep resolution: named pointer, not max-over-store

## Status

Design note. Records a correctness defect in how a closure member selects the
version of a build-dependency, and the fix. Companion to
[`downgrades.md`](downgrades.md) (which states the invariant this code violates)
and [`stage-repo.md`](stage-repo.md) (the additive-publish store this rides on).

## The defect

When a closure member X build-depends on `FOO`, the version of `FOO` placed in
X's buildroot is chosen by `max_by(vercmp)` over the N-V-R directories physically
present in the overlay chain `[closure_store, stage-dev, stage0]`:

- `pkg-sysroot/src/assemble.rs` `find_manifest`/`manifest_cmp`
- mirrored in `dispatcher/src/worker_pipeline.rs` `subpackages_of`/`build_cmp`
- both delegate to `pkg-resolve` `cmp_nvr`/`vercmp`

The `registry.toml` `version =` pin is *not* consulted here; it is only a
load-time consistency assertion against the recipe's own `recipe.toml`
(`autobuilder-deps/src/registry.rs`).

This is the one thing [`downgrades.md`](downgrades.md) says the Ur Project never does:

> Current `foo` is a *named pointer*, not a computed maximum ... Clients read the
> registry pointer, never the bare content store. Coexisting `foo-2.0.0-1` and
> `foo-1.2.1-1` under `pkgs/` are not two candidates to choose between; one is
> named current, the other is unreferenced history awaiting GC.

Because selection is `max`, any leftover higher N-V-R silently wins and no pin
can override it. Observed: a promoted upstream-bump `openssl 4.0.1` outranked the
intended `openssl 3.5.6` for every consumer in the `upstream-bumps` closure
(libffi, gettext, glibc, lua, rust, python, pip -- all FailCompile), for days,
with no way for the base registry pointer to take effect.

## The model

Resolution is a two-layer **named-pointer overlay**. The content store is backing
bytes only; it is never consulted for *selection*.

```
resolve(FOO, [base, closure]):
    if closure owns an IN-FLIGHT target for FOO
       whose LATEST TERMINAL attempt PASSED:
        -> that attempt's N-V-R            # served from closure_store
    elif closure owns an IN-FLIGHT target for FOO
         with no passing terminal attempt:
        -> BLOCKER                         # dependents block; nothing to serve
    else:                                  # promoted, abandoned, or not present
        -> base registry pointer for FOO   # exact N-V-R, even if Base repo
                                           # physically holds a higher one
```

### In-flight eligibility is an attempt-ladder property

A target contributes an option iff it is in-flight *and* its latest **terminal**
attempt passed. Precisely, per target:

- latest terminal attempt **passed** -> its N-V-R is the option; a newer pass
  supersedes an older pass ("latest good build wins");
- latest terminal attempt **failed** -> **no option**; the target re-blocks its
  dependents, *even if an earlier attempt had passed*. A failed supersede drops
  the prior good build rather than silently falling back to it -- the failure is
  loud, not masked;
- **in-progress** attempts are transparent: no verdict yet, nothing to judge, so
  they neither supersede the prior pass nor revive a dropped one. The option is
  whatever the latest *terminal* attempt says.
- no terminal attempt yet -> no option; blocks dependents (cannot build against
  something that never built).

### Promotion releases the target from the closure

**Promoted (and abandoned) targets leave the overlay unconditionally.** They are
not "the latest passing option"; they are *gone*. The closure defers to base for
that package from that moment.

This is not optional hygiene. The overlay is transient scaffolding for in-flight
work. If finished targets stayed in it, every version ever promoted would accrete
and the closure would drift toward mis-resolution and unbuildability -- the 4.0.1
bug, generalized. A closure stays coherent precisely because it forgets what it
has finished and re-defers to canonical truth.

Consequence for the incident: `upstream-bumps` openssl is `promoted`, therefore
absent from the overlay, therefore resolved from base. Base names `3.5.6` (the
maintainer's downgrade), so consumers get `3.5.6`. **No manual retract is
required for correctness.** The `4.0.1` bytes lingering in `closure_store` /
`stage-dev` / Base are unreferenced history that GC reclaims; they stop being a
selection input the instant the resolver reads pointers instead of `max`.

### Deference is gated on canonical catching up (`>=`, not exact)

"Leaves the overlay on promotion" has one safety qualifier: the member stops
overriding *once canonical can actually serve the package it defers to*. A target
is marked `Promoted` in the journal before its bytes are guaranteed present in the
canonical stage repo; deferring to a base pointer that nothing backs would
hard-pin siblings at an unbacked N-V-R (`PackageNotFound`). So the pin-drop
(`write_closure_pins`), the store-eviction (`reconcile_store`), and the peer gate
(`hold_on_unbacked_peer`) share one predicate: **does canonical hold this package
at the promoted N-V-R or newer** (`reap::repo_has_ge`, canonical rpmvercmp)?

- canonical `>=` the promoted N-V-R -> promotion has landed (possibly advanced
  further); drop the pin, evict the store copy, defer to base.
- canonical `<` it, or absent -> promotion not yet reflected; keep the pin and the
  store copy so in-flight siblings still build (the transient-safety window).

The `>=` (not exact `==`) is load-bearing. An ABI re-cascade bumps a promoted
package's release under the closure's feet -- base rebuilds `rust-sha2 0.10.9-4`
into `0.10.9-7` to track a new `cfg_if` ABI. With an exact-match gate the promoted
`-4` leaves canonical, the gate reads "not landed," and the closure re-pins and
re-keeps its frozen `-4` forever -- shadowing an ahead-of-it base with a stale ABI
and wedging every later consumer (observed: `ca-trust` could not close its
buildroot runtime-requires because the closure served `sha2` requiring the old
`cfg_if` hash). `>=` dissolves the promoted member the instant base reaches or
passes it, which is the whole point of "the overlay is transient scaffolding."

### Deletion is hygiene, not correctness

Reap-on-promote (`retract_package_nvra`, `repo-server/src/lib.rs`, today reachable
only via the manual `dispatch stage-repo retract` CLI) remains useful as
defense-in-depth GC. It is explicitly **not** the correctness mechanism.
[`downgrades.md`](downgrades.md) warns that making "never delete anything" a
correctness requirement is the footgun; named-pointer selection keeps deletion a
retention policy.

## Change plan

Three seams:

1. **Pin-map source -- `designer/src/reap.rs` `reconcile_store` desired-set.**
   Today it prunes `closure_store` to "each member's current candidate N-V-R."
   It becomes the overlay computation: for each in-flight target, its
   latest-terminal-pass N-V-R, or empty (with dependent blocks reopened) when the
   latest terminal attempt failed. Promoted/abandoned targets contribute nothing.
   Union with base `registry.toml` pointers for every other name produces the
   authoritative `name -> N-V-R` pin map handed to the worker at dispatch.

2. **Selector -- `pkg-sysroot/src/assemble.rs` `find_manifest`.** Take an exact
   N-V-R pin per dep name instead of `max_by(manifest_cmp)`. Absent pin for a
   required dep is an error (blocker), not a silent max.

3. **Mirror -- `dispatcher/src/worker_pipeline.rs` `subpackages_of` /
   `build_cmp`.** Same: consume the pin map; stop deriving version by
   `max`-over-dirs.

Canonical (non-closure) registry builds resolve deps by the registry's own
`name -> N-V-R` pointer -- promoting the pin from a load-time check to the actual
selection input.

### Hard vs soft pins

A pin has two miss behaviours, chosen per build:

- **Hard** (closure/scratch builds): a pinned N-V-R matched by no repo in the
  chain is a `PackageNotFound`. The named in-flight build is required; its
  absence must not silently resolve elsewhere. Designer pre-blocks such
  dependents (see below), so this is a backstop.
- **Soft** (canonical registry builds): a pinned N-V-R absent from the *whole*
  chain falls back to max-over-available. This preserves the bootstrap
  prior-stage fallback -- a registry dep not yet built at its pinned N-V-R
  resolves from the prior stage at that stage's own N-V-R -- while a named build
  that *is* present is still selected over any higher one. The fallback is
  chain-level (only when no repo has the named build), never per-repo, so it can
  never let a higher build shadow a present named one.

### Failed-supersede cascade (eager reblock)

When a failed supersede drops an in-flight target's option, dependents already
built in this closure now reference a vanished pointer. Designer eagerly holds
each `Proposed` dependent on a `WaitingOnTarget` block pointing at the failed
target (`runner::reblock_dependents_on_dropped_option`, gated on the target
having a prior passing attempt). When the target next passes and advances to
`Proposed`, `auto_resolve_waiters_for` reopens the waiters to rebuild. An
`Accepted` dependent has its acceptance reverted before it is held: a flush does
not consult blocks, so holding a staged member would still let it land a build
made against the dropped option. `Promoted` dependents are human-gated --
surfaced, not touched.

### Withdrawal drops the option

Withdrawal is recorded on the **proposal**. The overlay pin is computed from the
**target's attempt ladder** (`reconcile_store`'s desired set: each in-flight
target's latest-terminal-pass N-V-R). Nothing connects the two. Withdrawing a
proposal therefore leaves a `proposed` target holding a passing attempt, and that
attempt keeps contributing its N-V-R to the pin map indefinitely.

Two withdrawal kinds reach this code, and only one is benign:

- **Supersede** (`decided_by = "system:reopen"`, "superseded by recipe
  re-iteration"). The target re-iterates and its next pass overwrites the pin.
  Self-healing, which is why the defect stayed hidden.
- **Operator withdrawal** with no successor. The pin stays at the withdrawn
  N-V-R for the life of the closure.

Observed in `dev-bumps`: `gcr 4.3.91-1` was withdrawn by the operator, the pin was
never retracted, and `gnome-shell 48.8-1` was subsequently built, gated, and
staged against it. It was caught at accept time only because the soname-abi floor
saw the provider's interface version move (`libgcr-4.so.4` 3.91 vs 3.1). The
soname major was unchanged, so the dependency graph could not see the gap on its
own; had the interface version also been unchanged, the contaminated member would
have flushed to canonical.

The rule: **an operator withdrawal drops the option.** The withdrawn attempt stops
contributing to the desired set, exactly as an abandoned target contributes
nothing. Everything else follows from seams that already exist -- the store copy
is evicted by the ordinary desired-set diff in `reconcile_store`, and dependents
are handled by the eager-reblock cascade above. This is one new trigger, not a new
mechanism.

"Stops contributing" is read off the target's **latest** proposal, not its
history. A promotion leaves its proposal `approved` for good and a reopen
withdraws only `pending` rows, so an already-promoted member that is later
reopened for a bump carries a stale `approved` row for the rest of its life.
Asking whether the target ever had a standing proposal would answer yes for every
such member -- and those are precisely the members that get bumped -- silently
restoring the defect. The question is what the last word on this build was.

The desired set has exactly one definition (`reap::overlay_contribution`), and
every consumer reads it: `reconcile_store` for which builds stay in the closure
store, `write_closure_pins` for which N-V-Rs the buildroot resolves, and
`hold_on_unbacked_peer` for which peers are worth waiting on. A consumer that
computes its own is worse than the rule it forks from. The peer gate is the
sharpest case: a peer contributing no pin resolves from base and has no store
copy, so waiting on one waits forever -- its block only clears when the peer
reaches `Proposed`, and a parked one is already there.

Contamination is transitive, so the cascade is. A member that consumed a member
we just invalidated consumed bytes that are about to change -- and it cannot see
that by looking at what it names, because the rebuild usually lands on the *same*
N-V-R. Both drop paths therefore walk the closure's reverse build-dep graph
breadth-first from the dropped member, not just its immediate consumers. The walk
continues through every member whose build we actually broke and stops at every
member we left standing: we invalidated nothing there, so nothing downstream of
it was invalidated by us either. It is cycle-safe -- bootstrap graphs have cycles
-- and visits each member at most once.

Edges are `[build_deps].needed` only. Widening to `host_only` would fan out to
most of the closure on every drop, since nearly everything build-deps the
toolchain; that is a separate decision, not a free extension of this one.

The walk costs one recipe read per closure member -- the same I/O the
direct-only pass did, because the graph is built once up front and the traversal
is in memory. Depth is free. What is not free is the consequence: dropping the
option on a foundational member requeues everything downstream of it. That is
the correct blast radius rather than an incidental one, and it is why every
surface now reports the full list rather than a bare success.

Dependents are dispositioned by state. Both drop paths make the same three-way
split -- `cascade_abandoned_dependents` for a withdrawal, and the eager reblock
above for a failed supersede:

- `Proposed` -- the dependent was built against the dropped option and has to
  build again. A withdrawal is permanent, so the dependent is reopened to rebuild
  now, against the base pointer the pin has fallen back to. A failed supersede is
  transient -- the provider is expected to pass again -- so there the dependent
  is instead held on a `WaitingOnTarget` block, and `auto_resolve_waiters_for`
  reopens it when the provider next reaches `Proposed`. Same disposition, timed
  to whether a successor is coming. Every waiter in a chain points at the root of
  the drop rather than at its own build-dep: the whole chain is stuck until that
  one passes, and a single auto-resolve then reopens all of them. A member that
  outruns its own provider afterwards is caught by the peer gate at dispatch.
  On the withdrawal side the requeued set rebuilds in `topo_rank` order, so a
  consumer reopened alongside its provider still builds after it.
- `Accepted` -- the acceptance is reverted (see
  [staged-promotion.md](staged-promotion.md#reverting-an-acceptance)), then the
  member is requeued or held exactly as a `Proposed` one. A staged member is one
  flush away from canonical and a flush does not consult blocks, so un-staging is
  the part that cannot be deferred; and unlike abandoning it, reverting keeps it
  rebuildable.
- `Promoted` -- human-gated, surfaced and not touched, as today.

Taking back an acceptance undoes another human's decision, so no surface may
report the withdrawal alone: the HTTP and MCP decide responses and the TUI's
flash line all name the dependents that were reopened, reverted, or left
possibly-stale.

The cascade is best-effort and never fails the withdrawal. By the time it runs
the decision has committed, and a withdrawal cannot be re-driven -- a second
attempt refuses with "already decided" -- so raising a mid-cascade error would
strand a half-applied drop with no way to finish it. Both halves are
level-triggered instead: the desired set is recomputed from journal state on
every write.

Note what this does *not* rest on. Reclaiming the withdrawn bytes would not have
prevented this: the artifact was reachable because it was **named**, not because
it was present. Retracting the pointer is the correctness fix, and eviction
remains the hygiene that follows it -- consistent with
[Deletion is hygiene, not correctness](#deletion-is-hygiene-not-correctness)
above. Evicting the copy while leaving the pin would in fact be worse than the
status quo, converting a silently-wrong build into a `PackageNotFound` under a
hard pin.

## What does not change

- N-V-R, `pkg-meta`, the on-disk `pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>` shape.
- `stage-repo.md`'s additive publish + age/count GC. This note adds a *selection*
  discipline above the store; it does not require the store to retract on write.
- [`downgrades.md`](downgrades.md)'s named-pointer invariant -- this brings code
  into line with it. The *new* authoritative semantics are the closure overlay's
  attempt-outcome eligibility and promoted-eviction, recorded here.
