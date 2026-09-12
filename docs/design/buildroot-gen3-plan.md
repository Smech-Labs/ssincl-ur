# Buildroot gen-3 rollout + wave-lifecycle fluidization plan

The plan for forging generation 3 of the native base, and for turning the
manual wave lifecycle we ran twice by hand into a dispatcher-native,
dispatch-web-driven capability. gen-3 is the forcing function: the goal is to
forge `Buildroot-3.5` with **no hand-edited TOML, no dispatcher restarts, no
external scripts** -- driven from dispatch-web.

Builds on the friction inventory in
[`buildroot-wave-automation.md`](buildroot-wave-automation.md) and the manual
runbook in [`buildroot-rollover.md`](buildroot-rollover.md). Grounded entirely
in what the gen-2 wave actually required.

## Target end-state: the fluid gen-3 sequence

What the operator does, once the workstreams below land:

1. (recipes) check out `bootstrap-3` branch in `data/recipes/buildroot` -- human,
   unchanged. This is the only step that stays outside the dispatcher.
2. dispatch-web: **Start wave gen-3** -- floors round 1 on `Buildroot-2.5`. No
   restart.
3. **Add round** (or auto-advance) -- each provisions repo + signing key + empty
   `pkgs/`, floors on its predecessor, and converges. Live per-round status:
   convergence %, boundary divergence vs the previous round.
4. The dispatcher **auto-detects the triple-double** `3.3 == 3.4 == 3.5` and
   surfaces "ready to bless."
5. **Bless gen-3** -- auto-attest + promote (repoint base/common +
   `scratch_buildroot_repo` to `Buildroot-3.5`), applied live.
6. **Retire gen-2 intermediates** (`2.1-2.4`) -- guarded, live. `X.5` never GC'd.
7. bump-watcher floor **auto-follows** `Buildroot-3.5`.

Every one of those is a script or a manual TOML edit + restart today.

## Workstreams (dependency-ordered)

| WS | Scope | Kills manual step | Depends on | Lives in |
| --- | --- | --- | --- | --- |
| **WS0** | Migration-lag bug trio (below) | correctness landmines | -- | pkg-sysroot, bump-watcher, dispatch-web |
| **WS1** | Hot layout reload + runtime layout API | all ~7 restarts + hand-edited TOML | WS0 | dispatcher |
| **WS2** | First-class generation-wave object | provision-round script; realizes/primary bookkeeping | WS1 | dispatcher |
| **WS3** | Wave-aware fixed-point + auto-attestation (G1) | external Python compares; `round` two-leg attest | WS2 | dispatcher |
| **WS4** | Promote / retire verbs + signing-key service | bless-swap-retire script; seed-in-TOML | WS1, WS2 | dispatcher |
| **WS5** | dispatch-web wave/topology UX | dispatch-cli + all scripts | WS1-WS4 | dispatch-web |
| **WS6** | backoff-clear + spike-as-first-class | manual waits; token juggling | WS1 | dispatcher, dispatch-web |

### WS0 -- prerequisites (do first; small, unblock correctness)

The realizes/primary migration updated the dispatcher but left sibling readers
behind. All three surfaced during gen-2:

- **pkg-sysroot `assemble.rs:132`** -- treat an absent `pkgs/` as empty (today it
  errors, deadlocking a fresh round against a warm floor).
- **bump-watcher `config.rs` `discover_layers`** -- resolve each release-mode
  registry's watched repo as its **primary realizer** (mirror the dispatcher's
  `primary_repo_for`), not the removed `default_stage_repo`.
- **dispatch-web `stages.rs:274`** -- round-1 floor label must be
  `Buildroot-(N-1).5` for generation N>1, not hardcoded Seed.

### WS1 -- hot layout reload + runtime layout API (the unblocker)

The dispatcher reads `[[registries]]`/`[[stage_repos]]`/`scratch_buildroot_repo`
only at startup; every layout change needs a restart. Add a runtime API to
mutate the layout live, validated (reuse `Config::validate` --
exactly-one-primary, realizes-known, floor-resolves) and atomic:

```
POST   /api/v1/layout/stage-repo        add/update a stage repo (realizes, primary, floor)
DELETE /api/v1/layout/stage-repo/<name>
POST   /api/v1/layout/registry          add/update/remove a registry
PATCH  /api/v1/layout/repos/{name}      repoint a floor (the repo's own buildroot_repo)
```

**Source-of-truth decision (lock this first):** the API must both (a) apply to
the live in-memory layout and (b) persist to `dispatch.toml` atomically, so the
config stays the inspectable, restart-survivable truth. Reject the alternative
(dispatcher-owned DB state with `dispatch.toml` as mere seed) -- it splits truth
and breaks `check-config`-style review. Convergence already re-reads repo state
each pass, so a live layout swap needs only: no build in flight for an affected
repo, then hot-swap the resolved layout.

### WS2 -- generation-wave object

Make the wave explicit instead of an implicit pattern over flat realizers:

```
Wave { registry, generation N, floor_base = Buildroot-(N-1).5,
       rounds: [Round { repo, floor = predecessor, key, convergence, fixed_point }],
       primary_round, state: forging | converged | promoted | retired }
```

Verbs (each lowers onto WS1 layout ops + auto-provisioning):

- `wave.start(N)` -- create the wave; round 1 floors on `Buildroot-(N-1).5`
  (or Seed for gen 1).
- `wave.add_round()` -- provision repo dir + empty `pkgs/` + signing key (via
  WS4 key service) + `realizes`/`primary`/floor-on-predecessor; the dispatcher
  owns the exactly-one-primary invariant.
- `wave.status()` -- per-round convergence %, closed-set, boundary divergence,
  triple-double verdict.

The flat `realizes`/`primary`/`buildroot_repo` fields stay as the on-disk
lowering (WS1 persists them); the operator manipulates the wave.

### WS3 -- wave-aware fixed-point + auto-attestation

`fixed_point.rs::compare` already computes the exact content-hash comparison
(payload sha + per-file map) we ran in Python; `round.rs` wraps it but only for
a two-leg pair. Extend to the wave: compute every boundary, detect the
triple-double `N.3 == N.4 == N.5` (two consecutive equalities), surface
per-boundary divergence + the convergence trend as queryable state, and on
convergence **auto-emit** the signed attestation into `N.5`. This is gap G1
finally closed against the real model.

### WS4 -- promote / retire verbs + signing-key service

- `wave.bless()` -- allowed once the triple-double holds: auto-attest (WS3) +
  promote (repoint base/common + `scratch_buildroot_repo` to `N.5` via WS1),
  atomic + live. Repoint-only vs full-rebuild is a flag (default repoint-only,
  per the gen-2 decision -- never GC `X.5`, let natural bumps rebuild the distro).
- `wave.retire(M)` -- reap generation M's intermediates `M.1..M.4` (config + repo
  dirs), guarded so a live floor is never removed; `X.5` is always kept. Rolling
  rule:
  blessing N retires (N-1)'s intermediates.
- **Key service** -- provision each round's stage signing key without embedding a
  seed in `dispatch.toml` (the classifier rightly blocked operator key minting).
  Custody is gap G5; at minimum, a dispatcher-internal keystore keyed by stage
  repo, seeds off the config file.

### WS5 -- dispatch-web wave/topology UX

A layout/topology editor over the WS1-WS4 API: render the wave (rounds, floors,
convergence %, boundary divergence, fixed-point status) and expose the verbs as
buttons -- Start wave, Add round, Spike recipe, Compare rounds, Bless, Retire.
This is where the scripts disappear into the UI.

### WS6 -- sharp-edge niceties

- **backoff-clear / retry-now** -- when a failure was environmental (the `pkgs/`
  deadlock), let the operator clear the failure backoff instead of waiting out
  the timer.
- **spike-as-first-class** -- `wave.spike(recipe, round)` with live log, replacing
  `dispatch-cli rebuild` + token juggling.

## Decisions to lock before building

1. **Layout source of truth** -- API persists to `dispatch.toml` atomically
   (recommended) vs dispatcher-owned state. Blocks WS1.
2. **API-first vs UX-first** -- build WS1-WS4 (API/CLI-drivable) first, WS5 (web
   UX) after (recommended), so gen-3 can be forged headless even if the UI lags.
3. **Key custody** -- interim dispatcher keystore vs full offline signer (G5).
   WS4 needs at least the interim.
4. **Repoint-only as default** -- confirmed for gen-2; encode it as the
   `wave.bless()` default, full-rebuild opt-in.

## gen-3 execution plan (phased against workstream landing)

- **Phase 0 (must-have before gen-3):** WS0 (bug trio) + WS1 (hot layout API).
  After this, even the existing scripts run restart-free -- the single biggest
  quality-of-life win.
- **Phase 1 (the fluid core):** WS2 + WS3 + WS4. The wave becomes an object with
  native convergence detection, attestation, promote, and retire.
- **Phase 2 (forge gen-3, headless):** drive `wave.start(3)` -> `add_round` x5 ->
  auto-triple-double -> `bless()` -> `retire(2)` via API/CLI. This run validates
  WS1-WS4 end to end.
- **Phase 3 (drive from web):** WS5 lands the UX; re-drive the same verbs from
  dispatch-web. WS6 polish alongside.

## Fallback

If the capabilities slip, gen-3 is still forgeable today with the existing
`/data/config/*.sh` + `bless-swap-retire.py` (generalized by generation:
`provision-buildroot-round.sh 3 <round>`, `bless-swap-retire.py 3`) plus
restarts. The scripts are the executable spec for WS2-WS4 -- each script step is
one API verb.

## Risks

- **Hot layout swap vs in-flight builds** -- an affected repo must be quiesced
  before its layout entry changes; the API must refuse or drain, not race.
- **Wave object vs flat config drift** -- WS1 persistence must keep the on-disk
  lowering exactly reconstructable from the wave, or `check-config` and the wave
  view diverge.
- **Attestation key custody** (G5) remains the least-specified piece; WS4 should
  not hard-block on the final signer design, but must not regress to
  seed-in-TOML for a production generation.
