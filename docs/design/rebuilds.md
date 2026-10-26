# Rebuild and redesign workflows

Two operator workflows for re-running already-handled packages:

1. **Redesign a recipe** -- re-run designer over an existing recipe to
   pick up newer rules. Output is a fresh candidate for human review;
   landing in the canonical tree is gated as for any designer run.
2. **Rebuild a package** -- push an existing recipe back through the
   autobuilder to pick up newer probes (lib/lib64 fixes, filesystem
   autodep, dep extraction). Recipe content is unchanged.

There is no whole-registry rebuild verb. Rebuilding a registry is a
`release` bump across its recipes, which [convergence](#convergence-registry---stage-repo)
then builds in dependency order (see the floor-change paragraph under
[the built-state check](#the-primitive-built-state-check)).

These are operator-driven. There is no recipe rule-version stamping;
the operator decides when a redesign or rebuild is worth doing. The
expectation is that redesign frequency tails off as the designer
ruleset stabilises.

## CLI surface

### `designer redo <pkg>`

Re-runs designer against an existing recipe under
`data/recipes/<registry>/recipes/<pkg>/`. Writes a fresh candidate
directory under `data/designer/candidates/<pkg>/` exactly like a
from-scratch designer run; the only difference is that the existing
recipe + its operator overrides are loaded as input rather than a bare
seed.

The new candidate is **not** automatically promoted into the canonical
tree. The operator reviews the diff between the existing recipe and
the new candidate, then either accepts (manual replacement) or
discards (delete the candidate). This matches the human-gated
promotion model used for first-time designer runs.

### `dispatch-cli rebuild --registry REG --recipe PKG`

Submits `PKG` to the dispatcher build queue, bypassing the
"already built at current N-V-R" cache check. The recipe is not
modified; the rebuild picks up whatever the autobuilder's current
probes and policies produce.

Reverse-dependency rebuilds happen **automatically** as a property of
the existing pipeline: when `<pkg>`'s rebuild produces a new artifact,
`autobuilder-rebuild` inspects the ABI delta and emits cascade
rebuild jobs for affected consumers (see
[`components/autobuilder-rebuild.md`](../components/autobuilder-rebuild.md)
and [`design/abi-rebuild.md`](abi-rebuild.md)). No `--deps` flag is
needed or wanted -- the operator who has to remember to ask is the
operator who forgets.

## Binary layout

- `designer redo` is a subcommand on the existing `designer` binary.
- `dispatch-cli rebuild` is a subcommand on the existing `dispatch-cli`
  binary (the thin HTTP client over the dispatcher's UDS API; do
  **not** add CLI subcommands to the `dispatch` daemon binary). Wire
  shape and server-side handling are identical to `dispatch-cli submit
  --registry NAME --recipe NAME`; the distinct verb exists so the
  operator-visible grammar matches the workflow. A registry dispatch
  always names one recipe: the API refuses one without `recipe` with
  400.
- `dispatch-cli converge --registry NAME` is likewise a `dispatch-cli`
  subcommand (one planner pass on demand). The autonomous driver is a
  background task inside the `dispatch` daemon, enabled by default and
  configured (interval, concurrency cap, on/off) in the daemon config
  -- not a CLI flag.

## Convergence (registry -> stage repo)

`rebuild` and `designer redo` are operator verbs: a human asks for a
build. Convergence is the autonomous counterpart. The dispatcher
continuously drives a stage repo toward its registry: every recipe the
registry names should have a build at its current N-V-R present in the
stage repo, and convergence fills whatever is missing.

Convergence builds only what is missing and buildable, idempotently,
on a timer -- so a freshly promoted recipe (e.g. a designer proposal
the operator just approved) gets built without anyone issuing a
`rebuild`, and a registry that gained several recipes out of
dependency order fills in over successive passes as each dependency
lands.

### The primitive: built-state check

"Recipe R is built" means the stage repo already holds a build at R's
*current* N-V-R: at least one of R's subpackages exists at
`pkgs/<R>/<subpkg>/<version>/<release>/<arch>/pkg-meta`
(see [`repo-layout`](../components/repo-layout.md)). Version + release
come from R's `recipe.toml`; arch is the target arch. This is exactly
the "already built at current N-V-R cache check" that `rebuild`
bypasses -- convergence is its first real consumer.

N-V-R presence -- not input-hash equality -- is the whole signal. A
recipe edit at a stable N-V-R stays inert; the only trigger to rebuild is
a `release` bump. Content/input-hash rebuild (skip on byte-identical
inputs + rules) is deliberately out of scope, not a deferred refinement:
`release` is the human-meaningful rebuild knob, and keeping it that way is
what makes a recipe the source of truth for its built N-V-R.

A floor change -- re-blessing a new buildroot that the whole registry
rebuilds against -- is handled the same way: a deliberate full `release`
bump across the affected recipes (one patch), after which convergence
sees fresh N-V-Rs, rebuilds them against the current floor, and publishes
cleanly. There is no autonomous "this was built against an older floor"
detection: the release bump is the operator's explicit signal, and it
keeps the recipe tree and the repo in lock-step -- every built artifact
is declared by a recipe at exactly that release.

### The planner

A pass over registry REG:

1. Load the registry (`autobuilder-deps::load`) and read each recipe's
   declared build-deps.
2. Partition recipes by the built-state check into built / not-built.
3. A not-built recipe is *buildable now* when every one of its
   build-deps (needed + host-only) is built. Dispatch the buildable
   set; leave the rest for a later pass.

The planner is pure: registry + stage-repo state in, a set of recipes
to dispatch out. It never promotes (the human gate on what enters the
registry is untouched) and never deletes.

#### What a floor copy does and does not satisfy

A registry that floors on another (a buildroot round on its
predecessor, `base`/`common` on the blessed `N.5`) can see a copy of a
dep in the floor chain. That copy satisfies a build-dep only when the
dep is **not itself a recipe of the registry being converged**:

- **Link (`needed`) dep that is a registry-mate** -- the floor copy does
  *not* satisfy it. The dep is linked into the artifact and this round
  is about to rebuild it, so accepting the floor copy produces an
  artifact that must be rebuilt again once the real one lands.
- **Link dep from a *consumed* registry** (`clang` -> `llvm`) -- the
  floor copy satisfies it. It is never built here, so waiting is a
  deadlock, not an ordering.
- **Host-only (tool) dep that is a registry-mate** -- the floor copy
  does *not* satisfy it either, except to break a cycle: when the tool
  itself build-depends, through the not-yet-built graph, on the recipe
  waiting for it, no order builds the tool first, and the floor or
  stage0 seed copy stands in (`libxcrypt` host-needs `perl`, `perl`
  links `libxcrypt`). A tool is not linked into the artifact, but a
  stale one can still be unusable: a floor python module installs
  under the previous `python3.X/site-packages`, which a round that
  bumped python cannot import (Buildroot-7.1: `meson`, `pyelftools`,
  `jinja2` from the 6.4 floor under python 3.15).
- **Host-only dep from a *consumed* registry** -- the floor copy
  satisfies it, as for a link dep.
- **Probe tool** -- the build-system packages `buildroot.toml`
  `[probe_tools]` injects for a recipe's winning probe (`pep517` -> pip,
  setuptools; `meson` -> meson, ninja), never declared. The probe is the
  one the recipe's newest build recorded in its provenance, this round's
  repo first, then the floor chain. A registry-mate tool's floor copy
  serves until one of the tool's own registry-mate deps is rebuilt this
  round: until then the floor tool runs against the floor it was built
  for (bzip2 takes the floor meson before python is rebuilt); after,
  the consumer waits for this round's tool (markupsafe for pip once
  python 3.15 lands). The edge is weak: it never closes a cycle, so it
  cannot relax a declared edge, and it never makes a recipe rescuable,
  since the floor tool is exactly what would fail. Applying it to
  `autotools` as hard as a declared tool edge would hold 58 of the 94
  buildroot recipes behind autoconf and automake.

The distinction is load-bearing for a buildroot round, where the floor
holds a copy of *every* recipe. Consulting it for registry-mates marks
the whole set buildable in pass one, which erases the build order: over
the 92-recipe buildroot registry that left 73 of 137 link edges (53%)
built against a stale floor copy, each one costing a further round to
wash out. Honouring the rule gives a 7-wave order with no stale link
edge at all.

#### Dispatch order

The buildable set is ordered by **how much work waits behind each
recipe** -- the longest chain of link-dep dependents -- highest first,
with name breaking ties so a pass stays deterministic. The long pole
starts early instead of whenever its letter comes up. Ordering by name
alone is what the tie-break is for, not a scheduling policy.

Weighting that height by measured build duration (so a two-hour root
outranks an equally-deep but cheap one) is a later refinement; the
structural height needs no build history and is available on the first
pass over a registry.

#### When the round is wedged

Honouring the link rule means a round can stall with nothing buildable:
a `needed`-dep cycle, or a low recipe whose failures are exhausted with
its whole subtree behind it. Only then does the planner fall back to
the recipes it can rescue by letting them take floor copies of the
registry-mates they wait on -- link and tool deps alike -- ranked by
how many deps each must borrow,
and dispatch **one** -- the cheapest. One, because a rescue buys
liveness at the price of a rebuild: take the smallest and re-plan
rather than lying wholesale. The fallback is held while any build is in
flight or any recipe is merely awaiting a timed retry, since both mean
waiting still makes progress, and waiting is always cheaper than a
stale build. A dep with no floor copy at all is not rescuable at any
price.

### The driver

Two callers share that planner:

- A daemon background task, **enabled by default** (config to
  disable, like the GC sweep), runs a pass on an interval and after
  each build completes. Building one recipe makes its consumers
  buildable; the next pass picks them up, so the cascade is an
  emergent property of re-evaluating, not a bespoke walk. Periodic
  re-evaluation is also what makes out-of-order dependency arrival
  self-heal: every pass recomputes from current registry + stage
  state, so a late-arriving dependency simply unblocks its consumers
  on the following tick.
- `dispatch-cli converge --registry REG` runs a single pass on
  demand, for operators and tests. Same planner, no timer.

Bounds the loop must respect:

- **Idempotency.** A recipe already built at current N-V-R is never
  re-dispatched. A pass with nothing to do is a no-op.
- **Concurrency cap.** A pass dispatches at most a bounded number of
  recipes; it does not fire the whole buildable frontier at once.
- **Failure does not spin.** A recipe whose build failed at its
  current inputs is not retried every tick -- see [Failure
  backoff](#failure-backoff). It stays failed (blocking its consumers,
  not its siblings) until its inputs change, a bounded timed retry
  fires, or an operator forces a `rebuild`. Convergence fills gaps; it
  does not paper over a broken recipe.

### Failure backoff

A failed build must not hot-loop, but "stays failed until its inputs
change" is only correct if "inputs" means what the build actually
consumed -- the recipe *and* the artifacts of its dependency closure.
The backoff keys on both:

1. **N-V-R.** The recorded failed job carries the (version, release)
   it built. A registry release bump no longer matches, so the backoff
   lifts -- the operator/designer fixed and re-promoted the recipe.
2. **Dependency-closure fingerprint.** The failed job also records a
   hash over the `pkg-meta` of every package in its transitive
   build-dep closure (walked through `build_deps` needed + host-only).
   When a dependency is rebuilt with different content -- including a
   metadata-only change like a manifest-format fix, which a payload
   hash alone would miss -- the fingerprint no longer matches and the
   backoff lifts. A dependency rebuilt to a byte-identical artifact
   (the reproducibility guarantee) does not change the fingerprint, so
   it does not by itself trigger a retry; that residual case is the
   timed retry below. This is what makes a clean rebuild self-heal:
   wiping `pkgs/` re-runs every dependency, so every fingerprint a
   stuck consumer recorded is superseded and its backoff lifts on the
   next pass -- no operator `rebuild` needed.

When neither key changed -- the same recipe failed on the same
dependency artifacts -- the failure is either a genuine recipe bug or
transient infrastructure (disk-full, OOM, a flaky race). The backoff
gives it a bounded, widening **timed retry**: the n-th consecutive
same-input failure is retried after `retry_base_secs * 2^(n-1)`, up to
`max_auto_retries`, after which the recipe is suppressed permanently
and waits for an operator `rebuild` or a fix. Wide intervals and a low
cap keep a broken bootstrap from burning the box; the cap is what
keeps "self-healing" from decaying into "silently retrying forever."

A successful build at the current N-V-R clears the backoff outright;
an operator `rebuild` bypasses it (see the CLI surface above).

**Visibility.** A backoff-suppressed recipe is neither built nor
blocked-on-a-dep, so without a dedicated surface it is invisible --
the convergence loop just goes quiet. `convergence_status` reports a
`suppressed` set alongside built / buildable / blocked, each entry
carrying why it is held (deps unchanged, awaiting a timed retry, or
gave-up after the retry cap). This is the data the `dispatch-web`
health badge and per-recipe rebuild action render.

### Relationship to the ABI cascade

Convergence fills *missing* N-V-R builds. ABI-delta rebuilds of
*existing* consumers when a dependency's ABI shifts remain
`autobuilder-rebuild`'s job (see [`abi-rebuild.md`](abi-rebuild.md)).
The two are orthogonal: one builds what was never built, the other
rebuilds what an ABI break invalidated. Neither should re-implement
the other's trigger.

## Anti-patterns

- **Stamping recipes with ruleset versions.** Tempting as an
  invalidation signal, but adds churn: every rule edit must bump a
  version, and an unbumped edit silently fails to propagate. The
  operator-driven model has the opposite failure mode (forgotten
  redo) which is more visible and easier to remediate.
- **A `--deps` flag on rebuild.** The cascade is already automatic;
  surfacing it as a flag invites the bug where someone forgets to set
  it and gets a half-rebuilt graph.
- **Auto-promoting `designer redo` output.** The whole point of redo
  is that the new ruleset may have shifted; the diff against the
  existing curated recipe is exactly the thing the operator needs to
  see. Skipping the review removes the only safety on a ruleset
  change.

## Open items

- UI surface in `dispatch-web` -- a convergence health badge + the
  `suppressed` set rendered with a per-recipe "Rebuild" action (and
  "Redesign"). The data surface
  (`convergence_status.suppressed`, see [Failure
  backoff](#failure-backoff)) lands first; the buttons are wired on
  top of it.
- Input-hash staleness for the *built-state check* -- rebuild on
  changed inputs/rules, not just absent N-V-R. Distinct from the
  backoff's dependency-closure fingerprint (which gates *retry of a
  failure*, not *re-build of a success*); the two could share the
  hashing primitive later.
