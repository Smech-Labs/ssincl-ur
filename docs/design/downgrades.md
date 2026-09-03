# Version downgrades without epoch

We ship no epoch (see [`naming.md`](naming.md) and the
[`version-no-epoch-no-dash`](distribution-principles.md#version-no-epoch-no-dash)
principle). This note records how a version that sorts *lower* than what we
already shipped is handled, and why the missing epoch field is not a gap.

## What epoch is for, and whether we have the problem

Epoch does exactly one job: it overrides a package manager's *automatic
newer/older decision* when the raw version string sorts the wrong way. The
textbook triggers are a scheme change (CalVer `20231231` -> SemVer `1.0`, where
`rpmvercmp` says `20231231 > 1.0`) and snapshot-then-release (`1.0~git2023` ->
real `1.0`).

Epoch only matters if something **picks the newest version out of a pile by
arithmetic**. That is the dnf/apt model: a repo holds many versions of `foo`,
and the client runs `rpmvercmp` to choose. The Ur Project never does this. "Current
`foo`" is a *named pointer*, not a computed maximum:

- The repo is two things: a **content store**
  (`pkgs/<name>/<subpkg>/<version>/<release>/<arch>/`, every artifact that ever
  built, kept by content) and a **registry** (the curated pointer that names,
  per package, exactly one current v-r -- a `registry.toml` listing recipe
  paths, each recipe head pinning one `version`/`release`).
- Clients read the registry pointer, never the bare content store. Coexisting
  `foo-2.0.0-1` and `foo-1.2.1-1` under `pkgs/` are not two candidates to choose
  between; one is named current, the other is unreferenced history awaiting GC.

The named-pointer discipline applies at *build* time too: a closure member
selecting a build-dependency reads a named pointer, never a max over the store.
How that pointer is formed for an in-flight closure (attempt-outcome overlay,
promoted-eviction, fall-through to base) is specified in
[`closure-resolution.md`](closure-resolution.md).

Because "current" is named, not maximized, the comparison epoch exists to
override is never performed. The rest follows:

- **Convergence is equality, not ordering.** `recipe_built_at_nvr` checks pure
  path presence. Moving `foo` from `2.0.0` to `1.2.1` is a recipe edit producing
  a new N-V-R that builds and gets named; the build farm enforces no global
  version-monotonicity invariant.

- **Detection already exists.** The upstream-watcher branch-anomaly detector
  flags `Anomaly::Downgrade` the moment an observed upstream version sits in a
  lower series, even with no corroborating history. A genuine
  upstream-went-backwards routes to a human, not into silent breakage.

## The one residual ordering site

Exactly one site consults ordering rather than equality: `pkg-resolve`'s
`rpmvercmp`-equivalent comparator, satisfying `Requires: foo >= X` *within a
single resolved closure*. If `foo` legitimately downgrades `2.0.0` -> `1.2.1`
while some consumer still pins `>= 2.0.0`, that constraint becomes unsatisfiable
and resolution fails.

That is correct behavior, not something to suppress. A stale `>= 2.0.0` after a
deliberate branch move is a real inconsistency; failing loud and making the
curator update the consumer recipe is the same human-gated loop we run
everywhere else. Epoch's function here would be to *hide* that signal -- the
opposite of what we want. Note this is constraint satisfaction, not
time-ordering: it asks "does the closure contain a `foo` that satisfies the
range," never "which `foo` is more recent."

`release` cannot stand in for epoch either. It is monotonic but resets to `1` on
any version change and sits *below* version in precedence, so it categorically
cannot rescue a version that sorts lower. It is not an epoch substitute.

## Time-order is a property of the composition, not the package

The one thing a downgrade still needs is a notion of *which deployment came
later in time*, so a system can tell a forward move from a rollback when the
version number went down. That notion does **not** belong on the package.

A composition (FHS install, slice, OCI image, disk image; see
[`composition.md`](composition.md)) resolves the registry to a target set --
`selected_packages -> closure` -- and that target set carries a single monotonic
**sequence**: one integer per *composition*, not per package. A 200-package
slice has one `seq`, not 200. Successive compositions form the timeline.

- **N-V-R is unchanged.** No fourth component; the path stays
  `pkgs/<name>/<subpkg>/<version>/<release>/<arch>`.
- **pkg-meta carries no ordering field.** Each artifact is self-describing for
  *what it is* and silent about *when it came*.
- A deployed system compares **sequence to sequence** (`48 > 47`) to decide
  forward-or-back. It never compares `1.2.1` to `2.0.0`. The vercmp result that
  epoch exists to override is structurally absent from the decision.

This is GC-friendly by construction. The ordering rides on the compositions,
which are retained to rollback depth and pruned; it does not ride on the
artifacts. Drop `foo-2.0.0-1` whenever no retained composition names it -- the
sequence 47/48/49 is untouched, because it never depended on that artifact
surviving.

### Why not a per-package back-pointer chain

A tempting alternative is a `supersedes = "<prior-nvr>"` edge in each
`pkg-meta`, forming a chain newest -> oldest. **Rejected.** A chain smears the
ordering across every artifact that ever existed: the order is reconstructable
only while *all* of them survive, so pruning any link dangles its successor's
edge. That makes "never delete anything" a correctness requirement rather than a
retention policy -- the exact opposite of the GC property we want. The sequence
lives one level up, on the composition, precisely so artifacts stay free to be
pruned.

### How each target carries the sequence

| Target | Carrier of the sequence |
|---|---|
| Slice / OCI / disk image | The signed image/slice manifest's `seq` (the manifest already exists and is `Ed25519`-signed over the whole set). |
| FHS install (live `/`) | No baked image. The resolved target set is reconciled onto `/`; the sequence is the **registry generation** the target was resolved from, stamped into the machine's local transaction ledger (bounded, prunable, like an `rpm`/`dnf history`). |

For FHS specifically: the client reads the registry pointer, resolves a target
set, and reconciles `installed != target -> make it match`. A downgrade is then
a non-event:

```
installed (txn 47):  foo 2.0.0-1
registry now names:  foo 1.2.1-1
reconcile:           installed 2.0.0-1 != target 1.2.1-1  -> replace
ledger:              txn 48 { from: 2.0.0-1, to: 1.2.1-1, registry-gen: <id> }
```

The decision is `installed != target`, never `is 1.2.1 newer than 2.0.0`. dnf
would refuse this (looks like a downgrade, needs epoch or an explicit
`downgrade`); reconcile-to-named-target just does it. Rollback re-applies the
prior txn's set.

## Decision

- **Current is a named registry pointer, never a max over the content store.**
  This is what removes the comparison epoch exists to override, across all four
  compose targets.
- **Time-order is a per-composition sequence**, one integer above the package
  layer: a `seq` on the signed manifest for immutable targets, the registry
  generation (in the local transaction ledger) for FHS. N-V-R and pkg-meta are
  untouched; the property is GC-friendly because compositions, not artifacts,
  carry it.
- **Recommended for compose-fhs: publish a signed registry index** mapping
  `name -> current-NVR` plus a monotonic `registry-generation`, signed when the
  registry advances. Then FHS, slice, OCI, and disk all consume the same shape
  -- a named set plus a sequence -- and "current" is a single signed pointer
  rather than a per-client re-derivation.
- **Rejected: a per-package `supersedes` chain** -- it forbids pruning (see
  above).
- **Rejected: reintroducing epoch** (a highest-precedence per-artifact integer).
  It contradicts an authoritative principle and re-imports epoch's real footgun:
  an invisible high-order key that silently flips comparisons. In the
  compose-sequence model the timeline is one auditable counter on the
  composition, nothing is invisible, and no comparator call site changes.

The only scenario that could force a self-contained per-artifact ordering scalar
is reconciling **two loose, context-free artifacts** (e.g. two offline
`.pkgtar` bundles handed over with no composition in sight, where you must still
say which is newer). If that requirement ever becomes concrete, the answer is a
monotonic `generation` integer in `pkg-meta` -- epoch's mechanism, but GC-safe
because each artifact self-describes, and explicitly not a chain. Until that
scenario is named, we do not carry it.

The crisp statement: epoch is a knob for picking the newest of many versions by
arithmetic, and an override for when that arithmetic is wrong. The Ur Project never
picks by arithmetic -- current is named -- so there is nothing to override. The
only genuine need, "which deployment is later," is a per-composition sequence,
one level up from packages, where retention is already bounded.
