# Bootstrap rebuild

The bootstrap rebuild is the load-bearing proof that the Ur Project is
self-hosting: the same recipes, built twice in a row against the
distro's own outputs, produce byte-identical artifacts.

This document specifies the stages, the fixed-point check that
distinguishes "self-hosting" from "uses a seed", what divergence means
and how to diagnose it, how the autobuilder pipeline orchestrates a
rebuild round, and what artefact a successful round produces.

Adjacent documents:

- [`buildroot.md`](buildroot.md) -- where `bootstrap-assets` (`Seed`)
  comes from and why it exists.
- [`autobuilder-pipeline.md`](autobuilder-pipeline.md) -- the
  orchestrator that drives each round's rebuild.
- [`stage-repo.md`](stage-repo.md) -- the artifact store each round
  publishes to.
- [`testing.md`](testing.md) -- N-times-byte-identical reproducibility
  gate (within a single round).
- [`buildroot-attestation.md`](buildroot-attestation.md) -- the
  per-build analogue: provenance of one build's inputs (by content
  hash), letting a third party reproduce a single package offline. This
  doc proves the whole distro self-hosts; that one lets anyone re-derive
  one artifact.

## What the bootstrap rebuild proves

A successful rebuild round proves two things at once:

1. **Reproducibility.** Each recipe builds byte-identically across
   runs. Already required at the per-recipe level by the
   [reproducibility gate](autobuilder-pipeline.md#reproducibility-gate)
   inside the pipeline; the bootstrap rebuild lifts this to the whole
   distro at once.
2. **Self-hosting (no seed leakage).** Whatever residues of `Seed` (the
   Fedora-derived cold-start) might have leaked into the wave's early
   rounds are gone by the time it converges (the triple-double). The
   distro is producing itself from itself.

Reproducibility is necessary but not sufficient for self-hosting. A
build can be perfectly reproducible and still seed-dependent: every
rebuild against the same buildroot produces the same bytes, but that
buildroot includes seeded paths that subtly shape the output. The
fixed-point check catches that.

What the bootstrap rebuild **does not** prove:

- Correctness of any individual package's behaviour (the per-recipe
  `check` phase covers that).
- Security of the toolchain (Thompson-style trusting-trust attacks live
  outside this check; mitigation lives in diverse double-compilation,
  external rebuilders, or DDC -- deferred).
- Cross-architecture parity (x86_64-only in v0; aarch64 deferred per
  project memory).

## Stages: the buildroot generations

The chain forges a *native base* -- the self-hosting buildroot everything
compiles against -- and proves it reaches a byte-identical fixed point.
Names follow the project convention: registries lowercase, repos
capitalized; an imported-not-built repo has no registry.

| Repo            | Built by                            | Buildroot (floor)                  | kind   | Role                                                   |
| --------------- | ----------------------------------- | ---------------------------------- | ------ | ------------------------------------------------------ |
| `Seed`          | `bootstrap-assets` (no compile)     | --                                 | seed   | cold-start: converted Fedora RPMs; one external trust root; never published live |
| `Buildroot-N.M` | `buildroot` registry (`pkg-build`)  | prior round (or `Seed` for `1.1`)  | native | round M of generation N of the self-hosting buildroot  |
| `Buildroot-N.R` | (the converged tip of the wave)     | --                                 | native | the blessed native base; what `base` builds against    |
| `Base`          | `base` registry (`pkg-build`)       | `Buildroot-N.R`                    | native | the whole distro (the base OS); routine builds         |

**Generations and rounds.** A *generation* `N` of the native base is
forged by a *wave* of rounds `Buildroot-N.1 .. Buildroot-N.R`: round `M`
floors on round `M-1` (round `1` floors on the prior generation's blessed
tip, or on `Seed` for the very first generation). The wave runs until the
*triple-double* fixed point `Buildroot-N.(R-2) == Buildroot-N.(R-1) ==
Buildroot-N.R` (byte-identical). `R` is whatever round first satisfies
that -- `3` at the earliest, `5` in the budgeted case, `6`/`7` when a
heavy toolchain change has not settled by then. **The round number is an
outcome, not a target: nothing is blessed because it is `.5`, only
because it is the converged tip.** That tip is the blessed native base --
kept under its own name, no rename, no promotion -- and `base` points its
`buildroot_repo` at it.

**`kind`: seed vs native.** A repo's `kind` is its floor discipline as a
buildroot. `Seed` is `kind = seed`: floored *wholesale* (the whole repo is
the build floor), because its Fedora package names (`ncurses-libs`, not
our `ncurses`) don't resolve against our `[floor].base`. Every
`Buildroot-N.M` and `Base` is `kind = native`: floored on the curated
`[floor].base`. Only the very first wave (`Buildroot-1.1`) floors on
`Seed`; every re-bless wave is native-on-native and never touches the
seed.

Mechanics:

- **`Seed`** is pure transformation: `rpm2cpio` + tar repack + manifest
  synthesis, no compilation. Produced by `bootstrap-assets` per
  [`buildroot.md`](buildroot.md); a directory of Ur Project-format packages
  signed by a per-host seed key. Sufficient to build a Rust toolchain +
  glibc + binutils + autotools/cmake/meson + the buildroot subset.

- **`buildroot`** is the recipe registry of the self-hosting subset (~120
  recipes): the closure that must rebuild itself from its own outputs.
  Each round builds every recipe by `pkg-build` hermetically against the
  prior round; same registry git sha, same patches, same flags -- only
  the buildroot differs round to round.

- **`base`** is the full-distro registry built on the blessed
  `Buildroot-N.R`. It need not be closed; it carries packages with no
  business in the build floor. The `buildroot` subset is *hard-split*
  from `base` (see [Anti-patterns](#anti-patterns-to-avoid)).

Each repo has its own stage repo ([`stage-repo.md`](stage-repo.md)), its
own TUF root, and its own weekly-rotated hot signing key. A compromised
generation's key cannot sign another generation's or release artifacts.

## The fixed-point check

For each (name, subpkg, ver, rel, arch) tuple in the buildroot subset,
compare consecutive rounds of a generation's wave -- the *triple-double*
`Buildroot-N.(R-2) == Buildroot-N.(R-1) == Buildroot-N.R`:

```
rp = stage_repo("Buildroot-N.(R-1)").get(target)
rt = stage_repo("Buildroot-N.R").get(target)

# A pair is equal iff:
rp.payload.sha256 == rt.payload.sha256
&&
rp.files == rt.files
```

Two consecutive equalities (`R-2 == R-1` and `R-1 == R`) confirm
convergence: the round's output no longer depends on which buildroot
produced it. The check operates on *content hashes*, not raw manifest
bytes. The `[signature]` block, the `[provenance]` block, and any other
operational metadata differ between rounds by design (different signing
keys, different run-ids, different `buildroot_repo`); ignore them. What
must match is the package bytes the consumer would install -- payload
SHA-256 and the per-file SHA-256 map.

A wave **converges** when every target in the buildroot subset matches
across the triple-double. Until then the tip is not yet the tip: run
another round and re-check. There is no soft-fail threshold and no
allow-list of "acceptable drift". Either the round is a fixed point or it
is not.

## Why content hashes, not manifest bytes

Two rounds' manifests will differ byte-for-byte even at a fixed point
because:

- They were signed with different keys (`[signature].public_key`
  differs).
- They were produced by different orchestrator runs (different
  `run-id` in provenance).
- They were published to different stage repos.

Content-hash equivalence is the right level of "same". The reproducibility
gate inside a single round already uses the same approach -- it does not
re-sign and re-compare manifest bytes between the two runs of the gate,
it compares payload bytes and per-file hashes.

## Where the wave stops

The triple-double is the convergence proof: two consecutive equalities
mean the output no longer depends on which buildroot produced it, so by
induction every later round equals it too. The wave therefore stops at
the **first** round `R` whose triple-double holds, and that round is
blessed. Running another round past it is diagnostic noise, not a
stronger proof.

`R >= 3` always, because the proof needs three rounds to compare. Beyond
that the tip is whatever the toolchain change costs:

- **`R = 3`** -- a clean generation: the perturbation (a recipe bump with
  no toolchain reach) died in round 1 and rounds 2/3 already agree.
- **`R = 4`/`R = 5`** -- the budgeted case, and what a scheduled wave
  provisions ahead of time.
- **`R = 6`/`R = 7`** -- a heavy toolchain change (gcc, glibc, rustc)
  still shedding seed influence. Provision the extra rounds and re-check
  after each.

Converging early is a normal, good outcome and never a reason to run
filler rounds to reach some round number. Still diverging after several
extra rounds is the abnormal one: that indicates ongoing non-determinism
or persistent seed leakage, and blocks on the diagnostic flow below.

## The buildroot subset

The buildroot subset is the closure required to rebuild the Ur Project from
source on an Ur Project system. Roughly: `gcc`, `glibc`, `binutils`, `bash`,
`coreutils`, `util-linux`, `findutils`, `grep`, `sed`, `gawk`,
`tar`/`gzip`/`xz`/`zstd`, `make`, `m4`, `autoconf`, `automake`,
`libtool`, `pkgconf`, `cmake`, `meson`, `ninja`, the kernel, `systemd`,
the Rust toolchain (rustc + cargo), `git`, OpenSSL, and the Ur Project
toolchain itself (`pkg-*`, `compose-*`, `autobuilder-*`, etc.).

~120 packages (the subset closed at 119). The exact list lives in the
`buildroot` recipe registry; convergence builds it in dependency order
as each recipe's build-deps land. (`base`, the full distro built on top, is a
separate, non-closed registry.)

The buildroot subset is **closed**: the rebuild of every recipe in the
subset must be possible using only artifacts produced by recipes in the
subset (plus `Seed` for the first round of the first generation). A new
recipe wanting to enter the subset must have its full build-time closure
already in the subset. This is checked by `autobuilder-deps`; a recipe
whose closure escapes the registry is a registry error.

## Orchestration

The operator runbook for driving a full generation rollover -- decouple the
blessed generation, update the registry, fill the wave, prove the
triple-double, swap `base`/`common` -- is
[`buildroot-rollover.md`](buildroot-rollover.md).

At a glance, a wave forges one generation `N` of the native base by
re-building the subset round over round until convergence:

```
  +----------------------+
  | bootstrap-assets     |   rpm2cpio + repack, NO compile
  | (Fedora pin, frozen) |   reviewed >= yearly; bumped on EOL
  +----------+-----------+
             | publishes (cold-start only, never live)
             v
  +----------------------+
  | repo: Seed           |  kind=seed (wholesale floor)
  +----------+-----------+
             | floor for generation 1 round 1 ONLY; a re-bless wave
             v   floors round 1 on the prior blessed tip instead
  +----------------------+   registry=buildroot (pinned sha)
  | pkg-build -> N.1     |   mode=bootstrap, kind=native
  +----------+-----------+
             | each round's OUTPUTS are the next round's floor
             v   (same sha, same recipes, same flags)
   N.2  ->  N.3  ->  ...  ->  N.R
             |
             v
  +---------------------------------------------+
  | TRIPLE-DOUBLE CHECK (after every round >= 3) |
  | for each (name,subpkg,ver,rel,arch):         |
  |   N.(R-2) == N.(R-1) == N.R                  |
  |            (payload_sha + files)             |
  +----------+--------------------+--------------+
             | CONVERGED          | NOT YET
             v                    v
  +--------------------+   +--------------------------+
  | attestation        |   | divergence report;       |
  | (own key);         |   | keep rounds for          |
  | base repoints      |   | forensics; run round     |
  | buildroot_repo ->  |   | R+1; no bless            |
  | Buildroot-N.R      |   +--------------------------+
  +---------+----------+
            |
            | gates promotion -> release
            v
       (release allowed)
```

The same `buildroot` registry at the same git sha feeds every round; only
the floor differs round to round. Rounds/generations are orchestration,
never a recipe attribute (see [Anti-patterns](#anti-patterns-to-avoid)).

The autobuilder pipeline's "scheduled rebuild" trigger drives a full
wave, forging generation `N`:

```
1. Refresh the `buildroot` recipe registry to the current pinned git sha.

2. Seed (first generation only):
     [conditional] if bootstrap-assets output is missing or stale,
     re-run its conversion recipe(s) and publish to `Seed`.
     [usual case] reuse the existing `Seed` unchanged. A re-bless wave
     (N > 1) skips this -- round 1 floors on the prior blessed tip.

3. Run round 1:
     dispatch_run(
       registry  = buildroot,
       buildroot = Seed (gen 1) | Buildroot-(N-1).R' (re-bless),
       output    = Buildroot-N.1,
       mode      = "bootstrap",
     )

4. Run round M = 2, 3, ... (each floors on its predecessor):
     dispatch_run(
       registry  = buildroot,
       buildroot = Buildroot-N.(M-1),
       output    = Buildroot-N.M,
       mode      = "bootstrap",
     )

5. Triple-double check, after every round M >= 3:
     compare Buildroot-N.(M-2) == Buildroot-N.(M-1) == Buildroot-N.M
     over targets in the buildroot subset.

6. On convergence, R = M:
     emit the attestation (see below); `base` repoints its
     buildroot_repo at the blessed Buildroot-N.R. Stop -- no filler
     rounds to reach a particular round number.

7. Otherwise:
     run round M+1 (and check the new triple-double); leave the rounds
     intact for forensics; emit a divergence report; do not bless.
```

Every round builds the same `buildroot` registry at the same git sha;
what changes is the buildroot the worker materialises. The round /
generation distinction is *orchestration* (which repo is the buildroot,
which is the output), not recipe-side metadata. Recipes never declare "I
am for round 2".

Bootstrap mode (`mode = "bootstrap"`) means failures within a round do
not halt the layer (per
[`autobuilder-pipeline.md#failure-semantics`](autobuilder-pipeline.md#failure-semantics)).
The triple-double check itself is post-dispatch and binary: any
divergence across the last three rounds means the wave has not converged.

## Stage repos involved

`Seed` plus a generation's wave of `Buildroot-N.M` repos:

| Repo               | Source             | Retention                          | Purpose                              |
| ------------------ | ------------------ | ---------------------------------- | ------------------------------------ |
| `Seed`             | `bootstrap-assets` | indefinite (small)                 | cold-start buildroot (gen 1 round 1) |
| `Buildroot-N.M` (`M < R`) | `buildroot` rounds | until the next wave, then GC | wave rounds; divergence forensics    |
| `Buildroot-N.R`    | the converged tip  | long (a `Base` package's provenance roots here) | the blessed native base |

Each `Buildroot-N.M` is its own repo, not one overwritten round over
round, so the triple-double can compare them; the blessed `Buildroot-N.R`
is retained as long as any live `Base` package's provenance references
it. Which repo is the blessed tip is a per-generation fact, not derivable
from the round number -- record it (`<config>/blessed-bases.list`) so GC
can never take a blessed floor.

## Bootstrap attestation

On a converged wave, the orchestrator writes a signed attestation:

```toml
[attestation]
kind          = "bootstrap-fixed-point"
round_id      = "01J6XYZ..."             # ULID
finished_at   = "2026-05-15T14:23:11Z"
registry      = "buildroot"
registry_sha  = "..."
recipes_total = 120
recipes_pass  = 120
recipes_fail  = 0

[verifier]
witness_repo  = "Buildroot-1.5"          # the converged round
prior_repo    = "Buildroot-1.4"          # a proven-equal predecessor
witness_root  = "<TUF root.json hash>"
prior_root    = "<TUF root.json hash>"

[[targets]]
name          = "gcc"
subpkg        = "lib"
version       = "13.2.0"
release       = 1
arch          = "x86_64"
payload_sha   = "..."
files_root    = "<merkle of files map>"

# ... one entry per target in the buildroot subset
```

Signed by a dedicated attestation key (separate from any stage hot
key), with the signature covering the canonical-bytes form. Stored at
`Buildroot-N.R:attestations/<round-id>.toml`.

Attestations are queryable through the orchestrator API and listed in
the run record. They are the "this distro was self-hosting on date X
against registry-sha Y" historical record.

The `files_root` field (a merkle root over the sorted per-file SHA-256
map) lets attestations link to a stable digest of each target without
inlining hundreds of file hashes per attestation. The full per-file
map remains in each stage's pkg-meta.

## Divergence diagnostics

When the fixed-point check fails:

1. The orchestrator emits a **divergence report** for each diverging
   target: which file paths differ, what their two compared rounds' SHAs
   are, what the parent recipe is, which run-id produced each.

2. The orchestrator marks the wave unconverged but leaves the rounds
   intact. No automated cleanup; forensic state survives.

3. The operator runs (or the orchestrator schedules) an extra round
   (`.6`) against the last round's outputs. See
   [Rounds beyond .5](#rounds-beyond-5).

4. For each diverging target, the diagnostic protocol descends:
   - **All targets diverge.** Likely a global non-determinism source
     (clock, hostname, locale, `tmpdir` path, build user). Check the
     sandbox env diff first.
   - **A handful of targets diverge.** Likely either (a) a non-determinism
     in those packages' own build systems or (b) seed leakage via a
     specific tool (e.g., glibc's locale archive bakes the build host's
     iconv data; gcc's `__FILE__` macro can leak a tmpdir path).
   - **The same targets diverge round over round.** Persistent seed
     leakage. Inspect the manifest for the offending file via
     `diffoscope`-style structured diff; fix the recipe or the build
     wrapper.
   - **Different targets diverge each round.** Active non-determinism
     somewhere in the toolchain. Treat as the higher-priority class.

5. After fix, re-run a full wave (`Buildroot-N.1 .. .5`) against
   the updated registry.

The diagnostic flow does not require manual `diffoscope` invocation;
the orchestrator stores per-target divergence reports as artefacts in
the round record, with file paths and SHAs. Wiring up structured-diff
output (`diffoscope --json`) for the diverging payload pairs is a
follow-up; v0 stores the SHA-pair list and the operator runs diffoscope
themselves.

## Cadence and ownership

- **Weekly scheduled rebuild** is the default. Runs in the early hours,
  takes hours (8-24h walltime for the full subset). Owned by the
  orchestrator's scheduled-trigger machinery.
- **On-demand rebuild** when any recipe in the buildroot subset
  changes, when `Seed` changes, or when the
  Rust toolchain version is bumped.
- **Manual rebuild** via the orchestrator API for verification before
  a release, after a security-sensitive toolchain bump, or as part of
  a release-tag promotion.

The fixed-point check's pass/fail status is a first-class metric in
the orchestrator's API and a prominent banner in the web UI. A failing
fixed point is the highest-severity operational state the system has;
release-mode dispatches against the native base (`Buildroot-N.R`) should
be soft-gated on the last-known-good attestation being recent
(configurable; default = the last attestation must be no older than 2
weeks).

## Seed retirement (to cold-start only)

`bootstrap-assets` / `Seed` is not retired wholesale; it remains the
answer to the "fresh host has no Ur Project artifacts" cold-start problem.
What changes once the first generation (`Buildroot-1.5`) is blessed and
`base` builds against it:

- `Seed` is demoted to *genesis*: it is the floor for `Buildroot-1.1`
  only, never for steady-state builds. `base` and every re-bless wave
  (`Buildroot-2.x`, ...) floor on a native `Buildroot-N.R`, never on
  `Seed`. So a routine build's provenance DAG roots in signed native
  bytes; only the deepest genesis descends to `Seed`.
- `Seed` is a frozen artefact pinned to a specific Fedora release. It is
  rebuilt only when the maintainer deliberately bumps the Fedora pin
  (e.g. the release goes EOL).
- A pin bump is a discrete event: re-run `bootstrap-assets` against the
  new release, forge a fresh first generation (`Buildroot-1.x` wave) from
  the new `Seed`, and expect it to converge. If not, the new seed drifted
  in a way the recipes didn't anticipate; fix and re-run.
- Outside pin bumps, `Seed` is read-only.

`Seed` never goes away because cold-starting the Ur Project on a host that has
never seen the Ur Project requires *some* trusted byte-stream. Pinning it to a
small, audited, deterministic RPM-conversion is the minimum-trust answer.

## Distro rounds vs the recipe pin vs intra-package multi-stage

Three distinct concepts brush up against the word "stage". Do not confuse
them:

| Concept                | What it is                                           |
| ---------------------- | ---------------------------------------------------- |
| Distro rounds (here)   | Whole-distro buildroot rounds: `Seed`, `Buildroot-N.M`, `base` -- orchestration |
| Recipe `[stage]` pin   | A per-recipe `stage0`/`stage1`/`stage2`/`native` pin gating which step of the chain a toolchain-core recipe joins (`glossary.md`) -- unchanged by the rename |
| GCC's stage1/2/3       | Internal to one recipe -- gcc compiles itself three times during its own build (xgcc, gcc-against-newlibc, gcc-against-glibc) |
| Cargo's bootstrap      | Internal to the Rust recipe -- rustc rebuilds itself with each new compiler in a chain |

The autobuilder pipeline orchestrates distro rounds; intra-package
multi-stage is the recipe's own affair. `gcc`'s `pkg-build` invocation in
a round internally goes through GCC's xgcc bootstrap, lands a binary, and
produces that round's `gcc/bin` package as a single artefact from the
pipeline's POV -- the same in every round.

## Anti-patterns to avoid

- **Treating "reproducible" and "self-hosting" as the same property.**
  They are not. Reproducibility lives inside a round; self-hosting is
  proved between rounds (the triple-double).
- **Allow-listing "acceptable divergence".** Any divergence in the
  fixed-point check fails the round. Allow-lists at the bootstrap
  level rot into "no one knows why this drifts and now no one can
  remove the allow-list".
- **Promoting native artefacts before a fixed-point attestation
  exists.** Routine native builds against the prior buildroot are fine
  before the first attestation, but they must not be promoted to the
  release repo. The first valid release is gated on the first valid
  attestation.
- **Recipes declaring per-round variants.** Recipes are round-agnostic.
  Round selection is orchestration; the recipe sees a buildroot, not a
  round number. (The `[stage]` pin is a separate, coarser concept --
  which chain step a recipe joins, not which round produced it.)
- **Conflating distro rounds with intra-package multi-stage builds.**
  Whether GCC bootstraps itself three times during its own build is
  orthogonal to whether the distro is at a fixed point. The pipeline
  only counts distro rounds.
- **Running rounds past convergence routinely.** A round beyond the
  triple-double is a diagnostic; running it in the happy path wastes
  hours and proves nothing the triple-double doesn't already.
- **Letting `Seed` rot.** The Fedora pin must be reviewed at least
  yearly; an EOL upstream release is a trust-root liability. Pin bumps
  are routine, not exceptional.

## Open questions (deferred, tracked here)

- **Cross-architecture bootstrap.** When aarch64 lands, does each arch
  forge its own `Buildroot` wave, or does one arch's converged base
  cross-seed another arch's first round? The cross-seeding answer is
  faster but introduces a different seed-leakage axis. Deferred per
  [project_aarch64_deferred].
- **Diverse double-compilation (DDC).** Mitigates Thompson-style
  trusting-trust by rebuilding a round with an independent compiler
  toolchain and comparing. Hugely valuable but expensive to set up;
  deferred until the basic fixed-point check is stable for some months.
- **External rebuilders.** Letting third parties run their own waves
  and publish their own attestations. The
  attestation format above is already structured to accept multiple
  signatures (different verifiers); the open question is the social
  protocol around it.
- **Differential reproducibility tooling.** Wiring
  `diffoscope --json` output into the divergence report as a structured
  artefact (rather than just file-path + SHA-pair). v0 leaves this for
  the operator; later versions can bundle it.
- **Closed-set check enforcement.** "The buildroot subset must be
  closed under its own build-time closure" is the rule above;
  `autobuilder-deps` should refuse to load a `buildroot` registry that
  violates it. Implementation deferred to the implementing-phase of
  `autobuilder-deps`.
- **Attestation key custody.** The bootstrap attestation key is a
  third trust tier beyond stage-hot and release-target. Where it lives
  and how it rotates is not yet specified.
- **Partial subset failures.** Should a single non-critical recipe's
  divergence fail the whole round, or should the round pass with a
  documented exception for that recipe? Current spec says "any
  divergence fails"; revisit if this proves too brittle once real data
  is in.
