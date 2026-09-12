# Buildroot wave automation -- from scripts to dispatcher-native

Design notes captured after driving the gen-1 -> gen-2 buildroot rollover twice
by hand (see [`buildroot-rollover.md`](buildroot-rollover.md) for the manual
runbook). The manual process works but leans entirely on external shell/Python
scripts, live-config TOML edits, and a dispatcher restart per step. This doc
inventories that friction and maps each piece to a native dispatcher capability
plus a dispatch-web UX, so gen-3 can be driven from the web UI with no scripts,
no restarts, and no hand-edited TOML.

Source of truth is the friction we actually hit; nothing here is speculative.

## What we did by hand (the artifacts)

- `provision-buildroot-round.sh <gen> <round>` -- add a realizer stage_repo
  (mint signing seed, write trust root, pre-create `pkgs/`, set
  `realizes`/`primary`/`buildroot_repo`), demote the previous primary. Then an
  operator **restart**.
- Fixed-point comparison -- external Python over `pkg-meta` (payload sha + file
  map) for each round boundary and the triple-double `N.3==N.4==N.5`.
- `dispatch-cli rebuild` -- spike a single recipe into a leg.
- `bless-swap-retire.py <gen>` -- attest (`round N.4 vs N.5`), repoint
  base/common + `scratch_buildroot_repo` floor, update `bump-watcher.toml`,
  GC the previous gen's intermediates. Then a **restart**.

Every state change above required editing `/data/config/dispatch.toml` and
restarting `dispatcher.service`.

## The one root blocker: config is startup-only

The dispatcher reads its layout (`[[registries]]`, `[[stage_repos]]`,
`scratch_buildroot_repo`) only at startup. Every provision / repoint / bless /
retire therefore needs a full restart -- ~7 restarts across the gen-2 wave, each
gated on "no build in flight." **A hot-reloadable / API-mutable layout is the
single change that unblocks everything else here.** Until it exists, no amount
of scripting removes the restart.

## Friction -> native capability

| Manual step (today) | Pain | Native dispatcher capability | dispatch-web UX |
| --- | --- | --- | --- |
| Edit `[[stage_repos]]`/`[[registries]]`, restart | restart per change; hand-edited TOML; external `check-config` | **Runtime layout API**: add/remove/modify stage repos, registries, floors; validated + applied live (no restart, no worker kill) | layout editor; changes apply live |
| Provision a round (seed + trust root + `pkgs/` + `realizes`/`primary`/floor) | 5 coupled manual edits; classifier-blocked key mint; `pkgs/` deadlock | **"add round" op**: auto-provisions repo dir + empty `pkgs/`, mints/registers signing key via a key service (no seed-in-TOML), auto-floors on predecessor, manages the realizer set + `primary` invariant | "Add round" button on the wave |
| Demote previous primary by hand | exactly-one-primary is an operator-maintained flat invariant | Dispatcher owns the invariant as part of a **generation-wave object** | implicit |
| Python fixed-point diff over `pkg-meta` | comparison lives outside the system; no history/trend surfaced | **Wave-aware fixed-point** (content-hash, the exact 2043-coord compare): per-boundary divergence + triple-double `N.3==N.4==N.5` as queryable state | convergence % + divergence trend per round; "compare rounds" |
| `dispatch-cli round` (two-leg) for attestation | two-leg model, pairwise only (gap G1); not wave-aware | **Auto-attestation**: on triple-double, emit the signed fixed-point attestation automatically into `N.5` | "Bless" shows/creates the attestation |
| `bless-swap-retire.py` swap | manual floor repoint of base/common + default; restart | **"Promote generation" action**: atomically repoint base/common + `scratch_buildroot_repo` to `N.5`, live; repoint-only vs full-rebuild as a flag | "Promote gen N" button |
| GC previous-gen intermediates + config removal | manual `rm` + block deletion; guard by hand | **"Retire generation M"**: reap `M.1..M.4` repos + layout state, honoring never-GC-`X.5`, guarded so a live floor is never removed | "Retire gen M" with a safety preview |
| `bump-watcher.toml` floor edit | separate file, separate restart | Floor is derived from the promoted generation -- **bump-watcher follows the blessed `N.5` automatically** | none (automatic) |
| `dispatch-cli rebuild` spike + token juggling | CLI + token; log-tail to watch | Spike/canary as a first-class job with live status | "Spike recipe" into a round; live log |

## The architectural shift: a first-class generation wave

Today a wave is an *implicit* pattern encoded in a flat set of `[[stage_repos]]`
realizers plus one registry, hand-maintained. Make it an explicit object the
dispatcher owns:

```
Wave { registry, generation N, floor_base = Buildroot-(N-1).5,
       rounds: [Round { repo, floor = predecessor, key, convergence, fixed_point }],
       primary_round, state: forging | converged | promoted | retired }
```

Operations become verbs on the object, each applied live:

- `wave.start(N)` -- floor round 1 on `Buildroot-(N-1).5` (or Seed for gen 1).
- `wave.add_round()` -- provision + floor-on-predecessor + converge; auto `pkgs/`,
  auto key.
- `wave.status()` -- per-round convergence %, closed-set, boundary divergence,
  triple-double verdict.
- `wave.bless()` -- allowed once `N.3==N.4==N.5`; auto-attest, promote floor.
- `wave.retire(M)` -- GC gen M's intermediates (never `M.5`).

The flat `realizes`/`primary`/`buildroot_repo` fields stay as the on-disk
lowering, but the operator manipulates the wave, not the TOML.

## Bugs / small fixes surfaced by the wave (other lanes)

- **pkg-sysroot `assemble.rs:132`**: a fresh target repo with no `pkgs/` errors
  ("stage repo X has no pkgs/ subdirectory") instead of treating absent as
  empty. With a warm floor this deadlocks the whole first wave of a round. Fix:
  absent `pkgs/` == empty. (We worked around it by pre-creating `pkgs/`.)
- **dispatch-web `stages.rs:274`**: the topology floor label hardcodes "round 1
  floors on Seed" regardless of generation, so `Buildroot-2.1` mislabels its
  floor as Seed (should be `Buildroot-1.5`). Cosmetic; a fix is drafted.
- **Failure backoff**: after the `pkgs/` deadlock was fixed, the failed recipes
  stayed on backoff (keyed on N-V-R + dep fingerprint, both unchanged) with no
  way to say "environment fixed, retry now." A "clear backoff / retry now"
  action would have saved the wait.
- **bump-watcher `config.rs` (`discover_layers`, ~lines 82/133)**: its own
  `dispatch.toml` parser still requires the removed `default_stage_repo` on
  `[[registries]]`, so auto-discovery of watched layers crashes on the new
  realizes/primary format. Fix: resolve each release-mode registry's watched
  repo as its **primary realizer** (mirror the dispatcher's `primary_repo_for`).
  Workaround in use: an explicit `[[layer]]` list in `bump-watcher.toml` skips
  the `dispatch.toml` path entirely. Same migration-lag class as the two above.

## Suggested ordering for the N==3 push

1. **Hot layout reload + runtime layout API** (unblocks every restart).
2. **pkg-sysroot `pkgs/` fix** + **backoff-clear** (small, remove sharp edges).
3. **Generation-wave object** + wave-aware fixed-point + auto-attestation (G1).
4. **Promote / retire actions** (bless + swap + GC as live verbs; key service).
5. **dispatch-web wave/topology UX** (layout editor + the action buttons).

With 1-4, the scripts in `/data/config/` become thin API calls; with 5, they
disappear into the UI.

The sequenced execution plan for this -- workstreams, API sketches, decisions to
lock, and how the gen-3 rollout validates each -- is in
[`buildroot-gen3-plan.md`](buildroot-gen3-plan.md).
