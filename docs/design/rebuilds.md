# Rebuild and redesign workflows

Three operator workflows for re-running already-handled packages:

1. **Redesign a recipe** -- re-run designer over an existing recipe to
   pick up newer rules. Output is a fresh candidate for human review;
   landing in the canonical tree is gated as for any designer run.
2. **Rebuild a package** -- push an existing recipe back through the
   autobuilder to pick up newer probes (lib/lib64 fixes, filesystem
   autodep, dep extraction). Recipe content is unchanged.
3. **World rebuild** -- rebuild every recipe in the registry,
   topologically ordered, failure-contained.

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

### `dispatch-cli rebuild-world --registry REG`

Rebuild every recipe in the registry. Topologically ordered along the
existing dependency graph; failure of a single recipe blocks its
consumers but not unrelated subgraphs.

The "smart" variant -- skipping recipes whose inputs and rules
haven't changed, resuming from a previous partial run, prioritising
shallow subgraphs first -- is deferred. The first slice is the dumb
form: walk the full graph in topo order, run every recipe, surface
failures. Smarter scheduling is a later iteration on top of that.

## Binary layout

- `designer redo` is a subcommand on the existing `designer` binary.
- `dispatch-cli rebuild` and `dispatch-cli rebuild-world` are
  subcommands on the existing `dispatch-cli` binary (the thin HTTP
  client over the dispatcher's UDS API; do **not** add CLI
  subcommands to the `dispatch` daemon binary). Wire shape and
  server-side handling are identical to the matching `dispatch-cli
  submit --registry NAME [--recipe NAME]` invocations; the distinct
  verbs exist so the operator-visible grammar matches the workflow.
- `dispatch-cli converge --registry NAME` is likewise a `dispatch-cli`
  subcommand (one planner pass on demand). The autonomous driver is a
  background task inside the `dispatch` daemon, enabled by default and
  configured (interval, concurrency cap, on/off) in the daemon config
  -- not a CLI flag.

## Convergence (registry -> stage repo)

`rebuild`, `rebuild-world`, and `designer redo` are all operator
verbs: a human asks for a build. Convergence is the autonomous
counterpart. The dispatcher continuously drives a stage repo toward
its registry: every recipe the registry names should have a build at
its current N-V-R present in the stage repo, and convergence fills
whatever is missing.

This is the "smart `rebuild-world`" deferred above, made autonomous.
Where `rebuild-world` force-builds every recipe in topo order,
convergence builds only what is missing and buildable, idempotently,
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

N-V-R presence, not input-hash equality, is the first slice. Skipping
on byte-identical inputs + rules (rebuild-on-change) is the same
deferred refinement noted for `rebuild-world`; it layers on later
without changing the loop's shape.

### The planner

A pass over registry REG:

1. Load the registry and compute the dependency DAG
   (`autobuilder-deps::load` + `order`), same as `rebuild-world`.
2. Partition recipes by the built-state check into built / not-built.
3. A not-built recipe is *buildable now* when every one of its
   build-deps (needed + host-only) is built. Dispatch the buildable
   set; leave the rest for a later pass.

The planner is pure: registry + stage-repo state in, a set of recipes
to dispatch out. It never promotes (the human gate on what enters the
registry is untouched) and never deletes.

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
  current N-V-R is not retried every tick. It stays failed (blocking
  its consumers, not its siblings) until its inputs change or an
  operator forces a `rebuild`. Convergence fills gaps; it does not
  paper over a broken recipe.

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
- **Treating `rebuild-world` as a special pipeline.** It's
  `dispatch rebuild` in a loop over the topological order. Sharing
  the per-package path means a fix to one fixes the other.
- **Auto-promoting `designer redo` output.** The whole point of redo
  is that the new ruleset may have shifted; the diff against the
  existing curated recipe is exactly the thing the operator needs to
  see. Skipping the review removes the only safety on a ruleset
  change.

## Open items

- Resumability of `rebuild-world` -- crash mid-run today restarts
  from the top. Acceptable for the first slice; revisit when world
  rebuilds become long enough to matter.
- UI surface in `dispatch-web` -- per-recipe "Redesign" and "Rebuild"
  buttons + a "Rebuild world" action. Wired after the CLI lands.
- Convergence failure backoff -- the first slice keeps a failed
  recipe out of the dispatch set by N-V-R (its failed build is
  recorded; it is not re-attempted until inputs change). A richer
  backoff/visibility surface (why is recipe X not converging?) is a
  later iteration.
- Input-hash staleness for the built-state check, shared with the
  `rebuild-world` "smart variant" -- rebuild on changed inputs/rules,
  not just absent N-V-R.
