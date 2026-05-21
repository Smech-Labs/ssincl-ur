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
