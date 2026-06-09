# Version downgrades without epoch

We ship no epoch (see [`naming.md`](naming.md) and the
[`version-no-epoch-no-dash`](distribution-principles.md#version-no-epoch-no-dash)
principle). This note records how a version that sorts *lower* than what we
already shipped is handled, and why the missing epoch field is not a gap.

## What epoch is for, and whether we have the problem

Epoch does exactly one job: it overrides a package manager's *automatic
newer/older decision at install time* when the raw version string sorts the
wrong way. The textbook triggers are a scheme change (CalVer `20231231` ->
SemVer `1.0`, where `rpmvercmp` says `20231231 > 1.0`) and snapshot-then-release
(`1.0~git2023` -> real `1.0`).

Epoch only matters if something compares two versions by arithmetic to decide
upgrade direction. urlinux mostly does not:

- **Convergence is equality, not ordering.** `recipe_built_at_nvr` checks pure
  path presence (`pkgs/<name>/<subpkg>/<version>/<release>/<arch>/pkg-meta`).
  To move foo from `2.0` to `1.0`, write a recipe at version `1.0`: that is a
  different N-V-R, it builds, the registry references it. The build farm
  enforces no global version-monotonicity invariant, so there is nothing here
  for epoch to override.

- **The upgrade unit is a composition, not an in-place transaction.** We compose
  slices / images / OCI / registries (see [`composition.md`](composition.md)).
  "Which is newer" is decided at curation time by a human-reviewed registry, not
  at install time by version math on the target. The implicit install-time
  ordering whose bugs epoch papers over does not exist in our model. That is
  precisely why the principle rejects epoch: "almost always used incorrectly...
  a frequent source of bugs."

- **Detection already exists.** The upstream-watcher branch-anomaly detector
  flags `Anomaly::Downgrade` the moment an observed upstream version sits in a
  lower series, even with no corroborating history. A genuine
  upstream-went-backwards routes to a human, not into silent breakage.

## The one residual ordering site

Exactly one site consults ordering rather than equality: `pkg-resolve`'s
`rpmvercmp`-equivalent comparator, satisfying `Requires: foo >= X`. If foo
legitimately downgrades `2.0` -> `1.0` while some consumer still pins `>= 2.0`,
that constraint becomes unsatisfiable and resolution fails.

That is correct behavior, not something to suppress. A stale `>= 2.0` after a
deliberate branch move is a real inconsistency; failing loud and making the
curator update the consumer recipe is the same human-gated loop we run
everywhere else. Epoch's function here would be to *hide* that signal -- the
opposite of what we want.

`release` cannot stand in for epoch. It is monotonic but resets to `1` on any
version change and sits *below* version in precedence, so it categorically
cannot rescue a version that sorts lower. It is not an epoch substitute.

## Decision

- **Now:** the registry is authoritative; there is no global version
  monotonicity. A downgrade is: write the recipe at the lower version, let it
  build as a new N-V-R, point the registry at it. The anomaly detector flags the
  surprising case for review; stale consumer constraints fail loud and are
  hand-fixed.

- **Later (when [`composition.md`](composition.md) grows a real forward/rollback
  story):** make "what supersedes what" explicit data -- a curator-authored
  `supersedes = "<prior-nvr>"` edge that the composer follows instead of
  `rpmvercmp`. The downgrade becomes a recorded, auditable fact
  (`foo-1.0 supersedes foo-2.0`). This is the urlinux-native shape: humans write
  the nudge, the machine records the fact.

- **Rejected: reintroducing epoch** (a highest-precedence integer above
  version). It contradicts an authoritative principle, ripples through the
  N-V-R path schema, convergence, and repo-server immutability, and teaches
  every comparator call site a new component -- all to import a field the design
  already diagnosed as bug-prone, in exchange for a case the `supersedes` edge
  handles more honestly.

The crisp statement: epoch is a knob for *implicit* install-time ordering, and
urlinux deliberately makes upgrade direction *explicit and curated*. We do not
need a better implicit override; we need, eventually, an explicit successor
edge. Until composition consumes it, the registry-authoritative rule above
covers every case we can actually hit.
