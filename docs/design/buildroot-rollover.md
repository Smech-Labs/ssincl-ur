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

- The design models a **five-round wave** `Buildroot-N.1..N.5` with the
  triple-double `.3 == .4 == .5`.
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
  one pair of rounds. The triple-double is just two `compare` calls
  (`.3 vs .4`, `.4 vs .5`) -- small once the wave has >2 rounds to compare.

Net: the wave/triple-double is design-doc-only in code. `G1`/`G2` carry the
implementation. Until they land, a rollover is driven with per-round config and
manual content diffs, which this runbook also spells out.

## Preconditions (Phase 0)

- [ ] The current generation's wave is converged and blessed;
      `base`/`common` `buildroot_repo = "Buildroot-1.5"` (the blessed repo).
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

Goal: create the round legs `Buildroot-2.1..2.5`, wired into the floor chain.

- [ ] Add the wave's stage repos and convergence legs to the dispatcher config
      **[gated on G2]**:
  - `Buildroot-2.1` floors on `Buildroot-1.5` (the prior generation's blessed
    `.5`), `kind = native`, curated `[floor].base`.
  - each `Buildroot-2.M` floors on `Buildroot-2.(M-1)` via its `buildroot_repo`.
  - All legs read the same `buildroot` registry at the same git sha; only the
    floor differs round to round.
- [ ] Restart the dispatcher.

Until `G2`, this is N hand-authored `[[registries]]`/`[[stage_repos]]` pairs.
The live two-leg surface (`bootstrap-stage1`/`bootstrap-stage2`) covers only the
first two rounds; a full five-round wave needs `G1`/`G2`.

## Phase 4 -- Fill the wave (may iterate)

Goal: converge each round in order.

- [ ] Converge each round bottom-up; the event-driven `converge_loop` cascades
      as each layer finishes, or drive it explicitly:

```
dispatch-cli converge --registry <the buildroot leg for Buildroot-2.M>
```

- [ ] A toolchain-heavy generation may not converge by `.5`; run `.6`/`.7`
      (extra legs) until the triple-double holds. This is the "few cycles" a
      rollover is expected to take; each cycle is identical, which is the point.

## Phase 5 -- Triple-double 3 == 4 == 5, then bless

Goal: prove the output no longer depends on which buildroot produced it, and
emit the signed attestation into `Buildroot-2.5`.

- [ ] Run the round driver to gate (stage completeness + closed-set), verify the
      fixed point, and attest **[gated on G1]**:

```
dispatch-cli round --registry buildroot ...   # G1: wave-aware, checks .3==.4==.5
```

- [ ] **Fallback until G1** -- prove it by hand. The two-leg `round` verb checks
      one pair; the triple-double is two pairs. Read the `.3`, `.4`, `.5` stage
      repos and confirm, per `(name, subpkg, version, release, arch)`, that
      `payload.sha256` and the per-file map match across `.3 vs .4` and
      `.4 vs .5` -- exactly what `fixed_point.rs::compare` computes. Any
      divergence at `.5` means run another round; there is no soft-fail
      threshold.
- [ ] On a pass, `Buildroot-2.5` is the blessed native base -- kept under its
      own name, no rename, no promotion.

## Phase 6 -- Swap Base and Common onto the new floor

Goal: point the distro at `Buildroot-2.5` and rebuild it against the new floor.

- [ ] Repoint the floor pointers **[gated on G4]**. A floor lives on the repo,
  so this is one edit per realizing repo, not per registry -- and it is now a
  GUI action: stage the changes in dispatch-web's topology editor and Apply
  them as one atomic batch (`POST /api/v1/layout/batch`), no config edit and
  no restart.
  - `Base` and `Common` `buildroot_repo = "Buildroot-2.5"`.
  - top-level `Config.default_buildroot_repo = "Buildroot-2.5"` (still a config
    edit; it is the scratch/designer floor).
  - add any new `[floor].base` names in `<config>/buildroot.toml` now that the
    packages providing them exist in the new generation (a `[floor].base` name
    does nothing until it exists in the buildroot repo).
- [ ] Per-package release bump across `base`/`common` -- one deliberate patch
      (the [`reconcile-releases.patch`](../../reconcile-releases.patch) shape) so
      existence-only convergence sees fresh N-V-Rs and rebuilds the distro
      against `Buildroot-2.5` (the same bulk release-bump shape as a
      `reconcile-releases.patch`). Route the recipe edits through designer;
      generate the patch by diffing, never by hand-counting hunks. **[gated on
      G4]** for the mechanical "repoint + emit bump patch" helper.
- [ ] Restart the dispatcher; convergence rebuilds `base`/`common`.

## Phase 7 -- Retire generation 1 and GC

- [ ] Once no live `Base`/`Common` provenance references `Buildroot-1.5`, GC the
      gen-1 stage repos (`dispatcher/src/gc.rs`). The `buildroot-gen1` export
      from Phase 1 remains the recoverable record.
- [ ] Update `<data-root>/config/bump-watcher.toml` `floor = "Buildroot-2.5"`
      so the ABI-drift reconciler measures soname drift against the new floor.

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
<restart dispatcher>

# 4. fill the wave
dispatch-cli converge --registry <buildroot leg>   # repeat per round; .6/.7 if needed

# 5. triple-double + bless
dispatch-cli round --registry buildroot ...        # [G1] wave-aware; else manual .3/.4/.5 diff

# 6. swap
<base/common buildroot_repo -> Buildroot-2.5; default_buildroot_repo -> Buildroot-2.5>  [G4]
<per-package release bump across base/common; one patch>                                [G4]
<restart dispatcher>

# 7. retire gen-1
<gc Buildroot-1.* once unreferenced>
<bump-watcher.toml floor = "Buildroot-2.5">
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
  the `Buildroot-N.M` wave: N rounds, the triple-double `.3 == .4 == .5` via two
  `fixed_point.rs::compare` calls, attestation into `.5`. The comparator is
  already content-correct; the work is the round-count model in the `RoundEnv`
  seam, the config that names a wave, and the CLI surface. Blocks Phase 5's
  pushbutton form.

- **G2 -- wave-scaffold command.** Provision a generation's `N.1..N.5` legs (N
  stage repos + convergence legs with the floor chain wired: `N.1` on
  `Buildroot-(N-1).5`, each `N.M` on `N.(M-1)`) from one parameter, instead of
  N hand-edited `[[registries]]`/`[[stage_repos]]` pairs. Anchors Phase 3.

- **G3 -- decouple/retire-legs command.** Make Phase 1's config surgery one
  guarded command: retire generation-(N) legs, assert the blessed
  `Buildroot-N.5` stage repo survives and stays a floor for `base`/`common`,
  refuse if any gen-N build is in flight.

- **G4 -- rebless/swap helper.** Perform Phase 6 mechanically: repoint
  `base`/`common` `buildroot_repo` and `default_buildroot_repo` to
  `Buildroot-(N+1).5`, and emit the per-package `release`-bump patch across
  `base`/`common` (generated by diffing, `reconcile-releases.patch` precedent),
  ready for human review + designer promotion.

- **G5 -- attestation key custody across generations (open).** Each generation
  has its own weekly-rotated hot signing key; where the key lives and how it
  rotates between generations is unspecified
  ([`bootstrap-rebuild.md`](bootstrap-rebuild.md) open questions). Flagged, not
  solved here.
