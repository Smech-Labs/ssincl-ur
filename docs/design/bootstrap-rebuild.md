# Bootstrap rebuild

The bootstrap rebuild is the load-bearing proof that urlinux is
self-hosting: the same recipes, built twice in a row against the
distro's own outputs, produce byte-identical artifacts.

This document specifies the stages, the fixed-point check that
distinguishes "self-hosting" from "uses a seed", what divergence means
and how to diagnose it, how the autobuilder pipeline orchestrates a
rebuild round, and what artefact a successful round produces.

Adjacent documents:

- [`buildroot.md`](buildroot.md) -- where `bootstrap-assets` (stage0)
  comes from and why it exists.
- [`autobuilder-pipeline.md`](autobuilder-pipeline.md) -- the
  orchestrator that drives each stage's rebuild.
- [`stage-repo.md`](stage-repo.md) -- the artifact store each stage
  publishes to.
- [`testing.md`](testing.md) -- N-times-byte-identical reproducibility
  gate (within a single stage).
- [`buildroot-attestation.md`](buildroot-attestation.md) -- the
  per-build analogue: provenance of one build's inputs (by content
  hash), letting a third party reproduce a single package offline. This
  doc proves the whole distro self-hosts; that one lets anyone re-derive
  one artifact.

> **Naming note.** The model + names are current in the glossary and in
> the [Stages](#stages-the-buildroot-generations),
> [fixed-point check](#the-fixed-point-check), and
> [Seed retirement](#seed-retirement-to-cold-start-only) sections:
> `Seed -> buildroot -> Buildroot-N.5 -> base`, `kind = seed | native`.
> Some lower mechanics sections (orchestration dispatch, stage-repos
> table, attestation example, diagnostics, cadence) still use the legacy
> `stage0`/`stageN`/`bootstrap-stageN` labels; read them as `stage0 =
> Seed`, the `stageN` rounds = a generation's `Buildroot-N.M` wave, and
> `stage2 == stage1` = the triple-double `Buildroot-N.3 == .4 == .5`. A
> full prose sweep of those sections is a pending follow-up.

## What the bootstrap rebuild proves

A successful rebuild round proves two things at once:

1. **Reproducibility.** Each recipe builds byte-identically across
   runs. Already required at the per-recipe level by the
   [reproducibility gate](autobuilder-pipeline.md#reproducibility-gate)
   inside the pipeline; the bootstrap rebuild lifts this to the whole
   distro at once.
2. **Self-hosting (no seed leakage).** Whatever residues of the
   `bootstrap-assets` seed (Fedora-derived stage0) might have leaked
   into the first native build are gone by the second native build. The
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
| `Buildroot-N.5` | (the converged round of the wave)   | --                                 | native | the blessed native base; what `base` builds against    |
| `Base`          | `base` registry (`pkg-build`)       | `Buildroot-N.5`                    | native | the whole distro (the base OS); routine builds         |

**Generations and rounds.** A *generation* `N` of the native base is
forged by a *wave* of rounds `Buildroot-N.1 .. Buildroot-N.5`: round `M`
floors on round `M-1` (round `1` floors on the prior generation's
`Buildroot-(N-1).5`, or on `Seed` for the very first generation). The wave
runs until the *triple-double* fixed point `Buildroot-N.3 == Buildroot-N.4
== Buildroot-N.5` (byte-identical), normally at round `.5`; a heavy
toolchain change not yet converged by `.5` runs `.6`/`.7` until `N-2 ==
N-1 == N`. The converged round is the blessed native base -- kept under
its own name, no rename, no promotion -- and `base` points its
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
  [`buildroot.md`](buildroot.md); a directory of urlinux-format packages
  signed by a per-host seed key. Sufficient to build a Rust toolchain +
  glibc + binutils + autotools/cmake/meson + the buildroot subset.

- **`buildroot`** is the recipe registry of the self-hosting subset (~120
  recipes): the closure that must rebuild itself from its own outputs.
  Each round builds every recipe by `pkg-build` hermetically against the
  prior round; same registry git sha, same patches, same flags -- only
  the buildroot differs round to round.

- **`base`** is the full-distro registry built on the blessed
  `Buildroot-N.5`. It need not be closed; it carries packages with no
  business in the build floor. The `buildroot` subset is *hard-split*
  from `base` (see [Anti-patterns](#anti-patterns-to-avoid)).

Each repo has its own stage repo ([`stage-repo.md`](stage-repo.md)), its
own TUF root, and its own weekly-rotated hot signing key. A compromised
generation's key cannot sign another generation's or release artifacts.

## The fixed-point check

For each (name, subpkg, ver, rel, arch) tuple in the buildroot subset,
compare consecutive rounds of a generation's wave -- the *triple-double*
`Buildroot-N.3 == Buildroot-N.4 == Buildroot-N.5`:

```
r4 = stage_repo("Buildroot-N.4").get(target)
r5 = stage_repo("Buildroot-N.5").get(target)

# A pair is equal iff:
r4.payload.sha256 == r5.payload.sha256
&&
r4.files == r5.files
```

Two consecutive equalities (`.3 == .4` and `.4 == .5`) confirm
convergence: the round's output no longer depends on which buildroot
produced it. The check operates on *content hashes*, not raw manifest
bytes. The `[signature]` block, the `[provenance]` block, and any other
operational metadata differ between rounds by design (different signing
keys, different run-ids, different `buildroot_repo`); ignore them. What
must match is the package bytes the consumer would install -- payload
SHA-256 and the per-file SHA-256 map.

A wave **converges** when every target in the buildroot subset matches
across the triple-double. It **fails** if any target still diverges at
`.5` (run `.6`/`.7`). There is no soft-fail threshold and no allow-list
of "acceptable drift". Either the round is a fixed point or it is not.

## Why content hashes, not manifest bytes

Stage1 and stage2 manifests will differ byte-for-byte even at a fixed
point because:

- They were signed with different keys (`[signature].public_key`
  differs).
- They were produced by different orchestrator runs (different
  `run-id` in provenance).
- They were published to different stage repos.

Content-hash equivalence is the right level of "same". The reproducibility
gate inside a single stage already uses the same approach -- it does not
re-sign and re-compare manifest bytes between the two runs of the gate,
it compares payload bytes and per-file hashes.

## Stage3 and beyond

If stage2 = stage1, then by induction every subsequent rebuild against
the prior stage's outputs will also be equal. Stage3 against stage2's
outputs would equal stage2. Running stage3 in the happy path is
diagnostic noise, not a stronger proof; the rebuild round stops at
stage2.

If stage2 != stage1, the divergence is either reproducibility or seed
leakage. Stage3 against stage2 is a useful diagnostic:

- **stage3 = stage2 (but stage2 != stage1)** indicates the seed
  influence died off after one rebuild. The system is converging; the
  fix is to declare stage2's outputs the new seed and run another round.
- **stage3 != stage2** indicates ongoing non-determinism or persistent
  seed influence. Block on the diagnostic flow below.

Stage3 is run only on failure. The pipeline's default scheduled cadence
walks stage0 -> stage1 -> stage2 and stops.

## The buildroot subset

The buildroot subset is the closure required to rebuild urlinux from
source on a urlinux system. Roughly: `gcc`, `glibc`, `binutils`, `bash`,
`coreutils`, `util-linux`, `findutils`, `grep`, `sed`, `gawk`,
`tar`/`gzip`/`xz`/`zstd`, `make`, `m4`, `autoconf`, `automake`,
`libtool`, `pkgconf`, `cmake`, `meson`, `ninja`, the kernel, `systemd`,
the Rust toolchain (rustc + cargo), `git`, OpenSSL, and the urlinux
toolchain itself (`pkg-*`, `compose-*`, `autobuilder-*`, etc.).

~120 packages (the subset closed at 119). The exact list lives in the
`buildroot` recipe registry -- `autobuilder-deps::order(buildroot, ...)`
yields the build order. (`base`, the full distro built on top, is a
separate, non-closed registry.)

The buildroot subset is **closed**: the rebuild of every recipe in the
subset must be possible using only artifacts produced by recipes in the
subset (plus `Seed` for the first round of the first generation). A new
recipe wanting to enter the subset must have its full build-time closure
already in the subset. This is checked by `autobuilder-deps`; a recipe
whose closure escapes the registry is a registry error.

## Orchestration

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
             | floor for generation 1 round 1 ONLY; a re-bless
             v   wave floors round 1 on Buildroot-(N-1).5 instead
  +----------------------+   registry=buildroot (pinned sha)
  | pkg-build -> N.1     |   mode=bootstrap, kind=native
  +----------+-----------+
             | each round's OUTPUTS are the next round's floor
             v   (same sha, same recipes, same flags)
   N.2  ->  N.3  ->  N.4  ->  N.5
             |
             v
  +-------------------------------------------+
  | TRIPLE-DOUBLE CHECK                        |
  | for each (name,subpkg,ver,rel,arch):       |
  |   N.3 == N.4 == N.5  (payload_sha + files) |
  | converged at .5 (else run .6/.7)           |
  +----------+--------------------+------------+
             | CONVERGED          | DIVERGED at .5
             v                    v
  +--------------------+   +--------------------------+
  | attestation        |   | divergence report;       |
  | (own key);         |   | keep rounds for          |
  | base repoints      |   | forensics; run .6/.7;    |
  | buildroot_repo ->  |   | no bless                 |
  | Buildroot-N.5      |   +--------------------------+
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
round:

```
1. Refresh the bootstrap recipe registry to the current pinned git sha.

2. Run stage0:
     [conditional] if bootstrap-assets output is missing or stale,
     re-run its conversion recipe(s) and publish to
     stage-repo("bootstrap-stage0").
     [usual case] reuse the existing stage0 stage repo unchanged.

3. Run stage1:
     dispatch_run(
       registry  = bootstrap,
       stage     = Native,
       buildroot = stage-repo("bootstrap-stage0"),
       output    = stage-repo("bootstrap-stage1"),
       mode      = "bootstrap",
     )

4. Run stage2:
     dispatch_run(
       registry  = bootstrap,
       stage     = Native,
       buildroot = stage-repo("bootstrap-stage1"),
       output    = stage-repo("bootstrap-stage2"),
       mode      = "bootstrap",
     )

5. Fixed-point check:
     compare(stage-repo("bootstrap-stage1"),
             stage-repo("bootstrap-stage2"),
             over targets in the bootstrap subset)

6. On pass:
     emit a bootstrap attestation (see below); update the
     "last-known-good" pointer.

7. On fail:
     leave both stage repos intact for forensics; emit a divergence
     report; alert the operator; do not promote anything.
```

`stage` is `Native` for both stage1 and stage2 builds because the
recipes are the same; what changes is the buildroot the worker
materialises. The bootstrap distinction is *orchestration*
(which-stage-repo-is-the-buildroot, which-stage-repo-is-the-output),
not recipe-side metadata. Recipes never declare "I am for stage1".

Bootstrap mode (`mode = "bootstrap"`) means failures within a stage do
not halt the layer (per
[`autobuilder-pipeline.md#failure-semantics`](autobuilder-pipeline.md#failure-semantics)).
The fixed-point check itself is post-dispatch and is binary: any
divergence fails the round.

## Stage repos involved

Three persistent stage repos plus one per-round transient namespace:

| Repo name             | Source            | Retention        | Purpose                          |
| --------------------- | ----------------- | ---------------- | -------------------------------- |
| `bootstrap-stage0`    | `bootstrap-assets` | indefinite (small) | seed buildroot                 |
| `bootstrap-stage1`    | stage1 builds     | last 4 rounds    | first native, witness candidate  |
| `bootstrap-stage2`    | stage2 builds     | last 4 rounds    | fixed-point witness              |
| `bootstrap-stage3-*`  | stage3 diagnostic | last 2 rounds (only on failure) | divergence forensics |

`bootstrap-stage1` and `bootstrap-stage2` are *not* the same repo
overwritten round over round; older rounds are retained per the stage
repo's retention policy so a future round can compare against a prior
fixed point.

## Bootstrap attestation

On a passing round, the orchestrator writes a signed attestation:

```toml
[attestation]
kind          = "bootstrap-fixed-point"
round_id      = "01J6XYZ..."             # ULID
finished_at   = "2026-05-15T14:23:11Z"
registry      = "bootstrap"
registry_sha  = "..."
recipes_total = 198
recipes_pass  = 198
recipes_fail  = 0

[verifier]
stage1_repo   = "bootstrap-stage1"
stage2_repo   = "bootstrap-stage2"
stage1_root   = "<TUF root.json hash>"
stage2_root   = "<TUF root.json hash>"

[[targets]]
name          = "gcc"
subpkg        = "lib"
version       = "13.2.0"
release       = 1
arch          = "x86_64"
payload_sha   = "..."
files_root    = "<merkle of files map>"

# ... one entry per target in the bootstrap subset
```

Signed by a dedicated attestation key (separate from any stage hot
key), with the signature covering the canonical-bytes form. Stored at
`stage-repo("bootstrap-stage2"):attestations/<round-id>.toml`.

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
   target: which file paths differ, what their stage1 and stage2 SHAs
   are, what the parent recipe is, which run-id produced each.

2. The orchestrator marks the round failed but leaves both stage repos
   intact. No automated cleanup; forensic state survives.

3. The operator runs (or the orchestrator schedules) a stage3
   diagnostic round against stage2's outputs. See
   [Stage3 and beyond](#stage3-and-beyond).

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

5. After fix, re-run a full round (stage0 -> stage1 -> stage2) against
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
- **On-demand rebuild** when any recipe in the bootstrap subset
  changes, when the seed (`bootstrap-assets`) changes, or when the
  Rust toolchain version is bumped.
- **Manual rebuild** via the orchestrator API for verification before
  a release, after a security-sensitive toolchain bump, or as part of
  a release-tag promotion.

The fixed-point check's pass/fail status is a first-class metric in
the orchestrator's API and a prominent banner in the web UI. A failing
fixed point is the highest-severity operational state the system has;
release-mode dispatches against `native` should be soft-gated on the
last-known-good attestation being recent (configurable; default = the
last attestation must be no older than 2 weeks).

## Seed retirement (to cold-start only)

`bootstrap-assets` / `Seed` is not retired wholesale; it remains the
answer to the "fresh host has no urlinux artifacts" cold-start problem.
What changes once the first generation (`Buildroot-1.5`) is blessed and
`base` builds against it:

- `Seed` is demoted to *genesis*: it is the floor for `Buildroot-1.1`
  only, never for steady-state builds. `base` and every re-bless wave
  (`Buildroot-2.x`, ...) floor on a native `Buildroot-N.5`, never on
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

`Seed` never goes away because cold-starting urlinux on a host that has
never seen urlinux requires *some* trusted byte-stream. Pinning it to a
small, audited, deterministic RPM-conversion is the minimum-trust answer.

## Distro stages vs intra-package multi-stage

Distinct concepts that share the word "stage". Do not confuse them:

| Concept                | What it is                                           |
| ---------------------- | ---------------------------------------------------- |
| Distro stages (here)   | Whole-distro bootstrap levels: stage0/1/2/native     |
| GCC's stage1/2/3       | Internal to one recipe -- gcc compiles itself three times during its own build (xgcc, gcc-against-newlibc, gcc-against-glibc) |
| Cargo's bootstrap      | Internal to the Rust recipe -- rustc rebuilds itself with each new compiler in a chain |

The autobuilder pipeline only knows about distro stages.
Intra-package multi-stage is the recipe's own affair: `gcc`'s
`pkg-build` invocation in stage1 internally goes through GCC's xgcc
bootstrap, lands a binary, and produces stage1's `gcc/bin` package as
a single artefact from the pipeline's POV. Same for stage2; same for
native.

## Anti-patterns to avoid

- **Treating "reproducible" and "self-hosting" as the same property.**
  They are not. Reproducibility lives inside a stage; self-hosting is
  proved between stages.
- **Allow-listing "acceptable divergence".** Any divergence in the
  fixed-point check fails the round. Allow-lists at the bootstrap
  level rot into "no one knows why this drifts and now no one can
  remove the allow-list".
- **Promoting native artefacts before a fixed-point attestation
  exists.** Routine native builds against the prior buildroot are fine
  before the first attestation, but they must not be promoted to the
  release repo. The first valid release is gated on the first valid
  attestation.
- **Recipes declaring per-stage variants.** Recipes are stage-agnostic.
  Stage selection is orchestration; the recipe sees a buildroot, not a
  stage number.
- **Conflating distro stages with intra-package multi-stage builds.**
  Whether GCC bootstraps itself three times during its own build is
  orthogonal to whether the distro is at a fixed point. The pipeline
  only counts distro stages.
- **Running stage3 routinely.** Stage3 is a diagnostic; running it in
  the happy path wastes hours and provides no information stage1 =
  stage2 doesn't already establish.
- **Letting stage0 rot.** The Fedora pin must be reviewed at least
  yearly; an EOL upstream release is a trust-root liability. Pin bumps
  are routine, not exceptional.

## Open questions (deferred, tracked here)

- **Cross-architecture bootstrap.** When aarch64 lands, does each arch
  have its own stage1/stage2 chain, or does one arch's stage2 cross-seed
  another arch's stage1? The cross-seeding answer is faster but
  introduces a different seed-leakage axis. Deferred per
  [project_aarch64_deferred].
- **Diverse double-compilation (DDC).** Mitigates Thompson-style
  trusting-trust by rebuilding stage1 with an independent compiler
  toolchain and comparing. Hugely valuable but expensive to set up;
  deferred until the basic fixed-point check is stable for some months.
- **External rebuilders.** Letting third parties run their own
  stage1->stage2 rounds and publish their own attestations. The
  attestation format above is already structured to accept multiple
  signatures (different verifiers); the open question is the social
  protocol around it.
- **Differential reproducibility tooling.** Wiring
  `diffoscope --json` output into the divergence report as a structured
  artefact (rather than just file-path + SHA-pair). v0 leaves this for
  the operator; later versions can bundle it.
- **Closed-set check enforcement.** "The bootstrap subset must be
  closed under its own build-time closure" is the rule above;
  `autobuilder-deps` should refuse to load a `bootstrap` registry that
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
