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
*current* N-V-R that was floored on the registry's *current* buildroot.
Concretely: at least one of R's subpackages exists at
`pkgs/<R>/<subpkg>/<version>/<release>/<arch>/pkg-meta`
(see [`repo-layout`](../components/repo-layout.md)), the highest such
release is at least R's authored release, and that build's
buildroot-attestation record cites the buildroot the registry floors on
now. Version + release come from R's `recipe.toml`; arch is the target
arch; the floor is the registry's `buildroot_repo` (or the dispatcher's
`default_buildroot_repo` when the registry sets none).

Two axes, both derived from on-disk state and neither an input-hash:

- **N-V-R presence.** A missing build, or a build only at a lower
  release, is not built -- the ordinary "fill the gap" case, and exactly
  the "already built at current N-V-R cache check" that `rebuild`
  bypasses. Convergence is its first real consumer.
- **Floor identity.** A build present at the right N-V-R but floored on
  an *older* buildroot -- or carrying no attestation record at all (a
  pre-attestation artifact) -- is *stale*, not built. This is what lets a
  floor change re-floor a whole registry: when a registry repoints its
  `buildroot_repo` at a newly blessed `Buildroot-N.M`, every package not
  yet built against that floor reads as not-built and rebuilds. The floor
  is read from the signed provenance record's `buildroot_repo`
  (see [`buildroot-attestation.md`](buildroot-attestation.md)), so
  staleness is a function of the build's *recorded inputs*, not a manual
  epoch or a config flag.

Content/input-hash equality is deliberately *not* a third axis. A recipe
edit at a stable N-V-R stays inert; a rebuild is signalled only by a
release bump (manual) or a floor change (the re-floor above).
Rebuild-on-changed-content is out of scope, not a deferred refinement.

### Re-flooring and the effective release

A stale build must rebuild, but republishing at the same N-V-R would
collide with path-immutability -- the repo refuses a byte-different write
at an existing `pkgs/.../pkg-meta`. So a re-floor lands at the
**effective release**: `max(authored_release, highest_present_release +
1)`. The rebuilt artifact lands flat at a fresh release, the prior one
stays addressable, and the built-state check -- which reads the *highest*
release -- then sees R as built against the current floor and stops
re-dispatching. The bump is taken even when the rebuilt bytes are
identical: the old release's record still cites the old floor, so only a
new release lets the check observe convergence. The effective release is
carried on the dispatch and applied before the build runs, so the
manifest, its signature, the provenance record, and `SOURCE_DATE_EPOCH`
all agree on it.

Because staleness is targeted (only packages off the current floor
rebuild) and the pass is concurrency-capped, re-flooring an entire
registry is just convergence left to run -- no bespoke `rebuild-world`
sweep, no registry-wide version knob.

### The planner

A pass over registry REG:

1. Load the registry and compute the dependency DAG
   (`autobuilder-deps::load` + `order`), same as `rebuild-world`.
2. Partition recipes by the built-state check into built / not-built.
   A stale build (present but off the current floor) partitions as
   not-built and re-dispatches at its effective release.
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

- **Idempotency.** A recipe already built at its current N-V-R against
  the current floor is never re-dispatched. A pass with nothing to do is
  a no-op.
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
- UI surface in `dispatch-web` -- a convergence health badge + the
  `suppressed` set rendered with a per-recipe "Rebuild" action (and
  "Redesign" / "Rebuild world"). The data surface
  (`convergence_status.suppressed`, see [Failure
  backoff](#failure-backoff)) lands first; the buttons are wired on
  top of it.
- Input-hash staleness for the *built-state check*, shared with the
  `rebuild-world` "smart variant" -- rebuild on changed inputs/rules,
  not just absent N-V-R. Distinct from the backoff's dependency-closure
  fingerprint (which gates *retry of a failure*, not *re-build of a
  success*); the two could share the hashing primitive later.
