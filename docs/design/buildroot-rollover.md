# Buildroot generation rollover -- operator runbook

The mechanical procedure for forging a new generation of the self-hosting
native base and swapping the distro onto it: retire the blessed old
generation, update the `buildroot` registry, fill the new wave, prove the
triple-double fixed point, and repoint `base`/`common`.

This is the operator view of [`bootstrap-rebuild.md`](bootstrap-rebuild.md),
which is authoritative for the *model* (generations, waves, the triple-double).
Here we turn that model into a checklist. Where a step is not yet a single
command, the [Mechanization gaps](#mechanization-gaps) section names the gap
(`G1`..`G5`) and the checklist marks the step **[gated on Gn]**.

Throughout: registries are lowercase (`buildroot`, `base`, `common`), repos are
capitalized (`Buildroot-N.M`, `Base`, `Common`).

**The blessed round is the converged tip, not `.5`.** A wave runs rounds until
the triple-double holds and blesses the round it holds at -- `Buildroot-N.R`,
where `R >= 3` is an outcome of how far the change perturbed the toolchain, not
a number to fill up to ([`bootstrap-rebuild.md`](bootstrap-rebuild.md), "Where
the wave stops"). Generations 1 and 2 converged at `.5`; generation 3 converged
at `.4`. Because `R` varies, which repo is a generation's blessed tip is not
derivable from its name: bless records it in `<config>/blessed-bases.list`, and
GC treats every name in that file as undeletable.

## The hazard this procedure exists to avoid

Convergence is **existence-only**: a recipe is "built" iff its current N-V-R
already exists in the target stage repo
(`dispatcher/src/convergence.rs::recipe_built_at_nvr`;
[`rebuilds.md`](rebuilds.md) "N-V-R presence is the whole signal"). "Updating
buildroot" means bumping `release` across `buildroot` recipes. The moment those
releases bump, every stage repo still wired to the `buildroot` registry sees
missing N-V-Rs and the converge loop dispatches them -- **including the
already-blessed old-generation rounds**, which must not rebuild.

So the ordering is load-bearing: **decouple the blessed generation first, then
update the registry.** The rest of the runbook is downstream of that one rule.

## Where the tooling actually is today

Be honest about the gap between the model and the live code, because it decides
which phases are pushbutton now and which are manual:

- The design models a **wave of `R` rounds** `Buildroot-N.1..N.R` ending at the
  triple-double `N.(R-2) == N.(R-1) == N.R`; five rounds is what a scheduled
  wave provisions, not what the proof requires.
- The live round driver (`dispatcher/src/round.rs`, `dispatch-cli round`) models
  a **single two-leg bootstrap round**: `stage1` (floored on the seed) vs
  `stage2` (floored on `stage1`), fixed-point `stage1 == stage2`, over the
  hardcoded names `bootstrap` / `bootstrap-stage1` / `bootstrap-stage2`.
  The stage1 buildroot pointer used to live on `RegistryConfig.buildroot_repo`;
  since the floor collapsed to the repo (2026-07-21, see
  [`topology-store.md`](topology-store.md)) it is the realizing repo's own
  `buildroot_repo`. `RoundOutcome` has exactly the two-leg variants.
- `dispatcher/src/fixed_point.rs::compare` already does the right *content*
  comparison (payload SHA-256 + per-file map, ignoring signature/provenance) for
  one pair of rounds. The triple-double is just two `compare` calls over the
  last two boundaries (`R-2 vs R-1`, `R-1 vs R`) -- small once the wave has >2
  rounds to compare, and two `dispatch-cli round` invocations in the meantime.

Net: the wave/triple-double is design-doc-only in code. `G1`/`G2` carry the
implementation. Until they land, a rollover is driven with per-round config and
manual content diffs, which this runbook also spells out.

## Preconditions (Phase 0)

- [ ] The current generation's wave is converged and blessed; `Base`'s
      `buildroot_repo` is that generation's blessed tip (`Buildroot-1.5` for
      gen 1), and the tip is listed in `<config>/blessed-bases.list`.
- [ ] No `buildroot`/`base`/`common` builds are in flight. A dispatcher restart
      mid-build kills the worker; never restart during a live toolchain build.
- [ ] Read-only snapshot of the world taken:

```
dispatch-cli registries        # GET /api/v1/registries: legs + convergence status
dispatch-cli closed-check --registry buildroot   # self-hosting sanity, read-only
```

Note: `dispatch-cli converge` reports `built/buildable/blocked` counts but it
also **dispatches** the buildable set -- it is an action, not a dry read. For a
pure status read use `registries`.

## Phase 1 -- Decouple the blessed generation (retire legs)

Goal: make a `buildroot` registry update inert for the old generation.

- [ ] Snapshot the buildroot recipe set as it stands at bless time -- the
      "buildroot-1-pin". `make export` captures the curated recipe/registry
      knowledge into a dated tarball; tag or archive it as
      `buildroot-gen1`. Recipes under `data/` are untracked, so this snapshot is
      the recoverable record of gen-1's inputs.
- [ ] Remove the old-generation convergence legs from the dispatcher config:
      the `[[registries]]` entry (or entries) whose `default_stage_repo` is a
      gen-1 round, and any `[[stage_repos]]` that only served gen-1 rounds.
      **[gated on G3]** -- today this is a hand-edit of the runner TOML; `G3`
      makes it one guarded command.
- [ ] Keep the blessed `Buildroot-1.5` `[[stage_repos]]` entry. `base`/`common`
      still floor on it; it stays on disk, frozen and immutable. Do **not**
      delete it and do **not** leave a convergence leg pointed at it.
- [ ] Restart the dispatcher (preconditions say no builds in flight).

Success signal:

```
dispatch-cli registries    # no gen-1 leg present; Buildroot-1.5 still a stage repo
dispatch-cli converge --registry buildroot   # dispatches nothing for gen-1
```

## Phase 2 -- Update the buildroot registry

Goal: land the new recipes/versions that define generation 2.

- [ ] Route every buildroot recipe change through designer: candidate ->
      human review -> promote (`designer/src/promote.rs`). Never edit
      `data/recipes/buildroot/recipes/` or its `registry.toml` directly;
      promotion into the canonical tree is human-gated.
- [ ] Bump `release` on each recipe whose built content changes -- `release` is
      the only rebuild trigger convergence honors.
- [ ] With gen-1 legs retired (Phase 1), these promotions rebuild **nothing**
      yet: no gen-2 legs exist to converge against.

## Phase 3 -- Provision the generation-2 wave

Goal: create the round legs, wired into the floor chain. Provision three to
start (the minimum a triple-double can hold at) and add rounds one at a time
from Phase 4; there is no point pre-provisioning up to `.5` when `.3` may
already converge, and no ceiling if it does not.

- [ ] Add the wave's stage repos to the dispatcher topology **[gated on G2]**:
  - `Buildroot-2.1` floors on the prior generation's blessed tip
    (`Buildroot-1.5`), `kind = native`, curated `[floor].base`.
  - each `Buildroot-2.M` floors on `Buildroot-2.(M-1)` via its `buildroot_repo`.
  - the newest round is the `buildroot` registry's `primary` realizer.
  - All legs read the same `buildroot` registry at the same git sha; only the
    floor differs round to round.

Until `G2`, this is N repo entries, one per round -- now a live layout call per
round (`dispatch-cli layout add-repo` + `layout set-primary`, no restart)
rather than a hand-edited TOML. The live two-leg `round` surface still only
compares one pair at a time.

## Phase 4 -- Fill the wave (may iterate)

Goal: converge each round in order.

- [ ] Converge each round bottom-up; the event-driven `converge_loop` cascades
      as each layer finishes, or drive it explicitly:

```
dispatch-cli converge --registry <the buildroot leg for Buildroot-2.M>
```

- [ ] Check the triple-double after every round from `.3` on (Phase 5). Stop at
      the first round where it holds; provision another round and keep going
      where it does not. This is the "few cycles" a rollover is expected to
      take; each cycle is identical, which is the point.

## Phase 5 -- Triple-double, then bless

Goal: prove the output no longer depends on which buildroot produced it, and
emit the signed attestation into the converged tip.

- [ ] Run the round driver to gate (stage completeness + closed-set), verify the
      fixed point, and attest **[gated on G1]**:

```
dispatch-cli round --registry buildroot ...   # G1: wave-aware, finds the tip
```

- [ ] **Fallback until G1** -- two invocations of the two-leg verb, one per
      boundary. Each gates its stage1 on completeness + closed-set, compares
      content, and attests on a pass:

```
dispatch-cli round --registry buildroot --stage1 Buildroot-2.3 --stage2 Buildroot-2.4
dispatch-cli round --registry buildroot --stage1 Buildroot-2.4 --stage2 Buildroot-2.5
```

      Both must report `fixed-point PASSED` over the same target count. Any
      divergence means run another round; there is no soft-fail threshold.
      `round` mints a fresh `round_id` per call, so re-running adds an
      attestation file rather than replacing one.
- [ ] On a pass, that round is the blessed native base -- kept under its own
      name, no rename, no promotion. Append it to
      `<config>/blessed-bases.list`.
- [ ] `<config>/bless-swap-retire.py <generation>` does Phases 5-7 in one
      guarded pass (dry-run by default): it discovers the wave's rounds, finds
      the converged tip itself, re-verifies the triple-double, attests each
      boundary that has no passing attestation yet, then swaps and retires.

## Phase 6 -- Swap Base and Common onto the new floor

Goal: point the distro at the new blessed tip and rebuild it against the new
floor.

- [ ] Repoint the floor pointers **[gated on G4]**. A floor lives on the repo,
  so this is one edit per realizing repo, not per registry -- and it is now a
  GUI action: stage the changes in dispatch-web's topology editor and Apply
  them as one atomic batch (`POST /api/v1/layout/batch`), no config edit and
  no restart.
  - every repo outside the new wave whose `buildroot_repo` still names the
    *previous* blessed tip -> the new one. Find them, don't assume the set: a
    repo floored on another repo (`Common` on `Base`) inherits the swap and
    must not be repointed, and the wave's own rounds floor on each other and
    must never be touched.
  - top-level `Config.scratch_buildroot_repo` -> the new tip. This one is not
    topology, so it is still a config-file edit + restart, and it must come
    **after** the layout calls: the daemon regenerates the config file from its
    startup non-topology fields on every layout mutation, so a file edit made
    first is silently overwritten by the next one.
  - add any new `[floor].base` names in `<config>/buildroot.toml` now that the
    packages providing them exist in the new generation (a `[floor].base` name
    does nothing until it exists in the buildroot repo).
- [ ] Per-package release bump across `base`/`common` -- one deliberate patch
      (the [`reconcile-releases.patch`](../../reconcile-releases.patch) shape) so
      existence-only convergence sees fresh N-V-Rs and rebuilds the distro
      against the new tip (the same bulk release-bump shape as a
      `reconcile-releases.patch`). Route the recipe edits through designer;
      generate the patch by diffing, never by hand-counting hunks. **[gated on
      G4]** for the mechanical "repoint + emit bump patch" helper.
- [ ] Restart the dispatcher; convergence rebuilds `base`/`common`.

## Phase 7 -- Retire generation 1 and GC

- [ ] Once no live `Base`/`Common` provenance references them, GC generation
      1's *non-blessed* rounds (`dispatcher/src/gc.rs`). Never the blessed tip
      and never anything in `<config>/blessed-bases.list`: every generation's
      tip is a permanent floor, since it is what the next generation's round 1
      floored on and what live provenance roots in. The `buildroot-gen1` export
      from Phase 1 remains the recoverable record.
- [ ] Update `<data-root>/config/bump-watcher.toml` `floor` to the new blessed
      tip so the ABI-drift reconciler measures soname drift against it.

## Pushbutton summary

Read top to bottom. Prechecks are read-only; every other line is an action.

```
# 0. precheck
dispatch-cli registries
dispatch-cli closed-check --registry buildroot

# 1. decouple gen-1 (blessed)
make export                                  # snapshot -> buildroot-gen1  [G3 makes 1 cmd]
<retire gen-1 legs from dispatcher config>   # keep Buildroot-1.5 stage repo
<restart dispatcher>
dispatch-cli registries                      # verify: no gen-1 leg

# 2. update buildroot registry (designer, human-gated; bump release)
# 3. provision gen-2 wave legs (2.1 floors on Buildroot-1.5; 2.M on 2.(M-1))  [G2]
dispatch-cli layout add-repo ... ; dispatch-cli layout set-primary buildroot Buildroot-2.M

# 4. fill the wave
dispatch-cli converge --registry buildroot         # repeat per round; add rounds until step 5 holds

# 5. triple-double + bless (R = the round it converges at, >= 3)
dispatch-cli round --registry buildroot --stage1 Buildroot-2.<R-2> --stage2 Buildroot-2.<R-1>
dispatch-cli round --registry buildroot --stage1 Buildroot-2.<R-1> --stage2 Buildroot-2.<R>
<append Buildroot-2.<R> to blessed-bases.list>

# 6. swap (layout calls first, then the file edit, then restart)
dispatch-cli layout set-repo Base --floor Buildroot-2.<R>                                [G4]
<scratch_buildroot_repo -> Buildroot-2.<R> in the config file>                           [G4]
<per-package release bump across base/common; one patch>                                 [G4]
<restart dispatcher>

# 7. retire gen-1
<gc Buildroot-1.* once unreferenced>
<bump-watcher.toml floor = "Buildroot-2.<R>">
```

## Mechanization gaps

These are what stand between the checklist above and true pushbutton. Tracked
in `dispatcher/STATUS.toml`. For the forward-looking design -- making the whole
wave lifecycle a dispatcher-native, dispatch-web-driven capability with no
scripts / restarts / hand-edited TOML -- see
[`buildroot-wave-automation.md`](buildroot-wave-automation.md), the friction
inventory captured after running the gen-2 wave.

- **G1 -- wave-aware round driver + triple-double.** `dispatcher/src/round.rs`
  and `dispatch-cli round` model a single two-leg round
  (`bootstrap-stage1`/`bootstrap-stage2`, `RoundOutcome` two-leg). Bring them to
  the `Buildroot-N.M` wave: discover the wave's rounds, evaluate the
  triple-double at the tip via two `fixed_point.rs::compare` calls, attest into
  the converged tip. The comparator is already content-correct; the work is the
  round-count model in the `RoundEnv` seam (which must derive `R` rather than
  assume it), the config that names a wave, and the CLI surface. Blocks Phase
  5's pushbutton form.

- **G2 -- wave-scaffold command.** Provision a generation's rounds (stage repos
  with the floor chain wired: `N.1` on the prior blessed tip, each `N.M` on
  `N.(M-1)`, newest primary) from one parameter, and add one more round on
  demand when the triple-double has not yet held. Anchors Phase 3.

- **G3 -- decouple/retire-legs command.** Make Phase 1's config surgery one
  guarded command: retire generation-(N) legs, assert the blessed tip survives
  and stays a floor for `base`/`common`, refuse if any gen-N build is in
  flight.

- **G4 -- rebless/swap helper.** Perform Phase 6 mechanically: repoint the
  repos floored on the outgoing tip, and `scratch_buildroot_repo`, to the new
  blessed tip, and emit the per-package `release`-bump patch across
  `base`/`common` (generated by diffing, `reconcile-releases.patch` precedent),
  ready for human review + designer promotion.

- **G5 -- attestation key custody across generations (open).** Each generation
  has its own weekly-rotated hot signing key; where the key lives and how it
  rotates between generations is unspecified
  ([`bootstrap-rebuild.md`](bootstrap-rebuild.md) open questions). Flagged, not
  solved here.
