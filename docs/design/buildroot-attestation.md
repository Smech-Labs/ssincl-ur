# Buildroot attestation

A buildroot attestation is a signed, per-build record of *exactly which
bits went into the buildroot* of one `pkg-build` invocation: every input
artifact pinned by content hash, plus the assembly facts (probe, epoch,
canonical env, registry sha) needed to reproduce the build. It is the
missing link between "*our* rebuild is a fixed point" and "*anyone* can
rebuild this one package offline and check it byte-for-byte."

Today this record does not exist. The dispatcher assembles a sysroot
(`worker_pipeline.rs` floor + overlay + cross-recipe deps + probe tools),
`eprintln!`s a list of `name/N-V-R/arch/file-count` lines to the build
log, and discards everything else -- including the payload SHA-256 that
`pkg-sysroot` already verified during extraction. The log is unstructured
text, GC'd with the work dir, and not even hash-pinned, so it cannot
distinguish two builds of the same N-V-R with different content. This
document specifies the record that closes that gap, the content-hash DAG
it forms, where it is stored and signed, how the seed transition retires
the Fedora floor from steady-state builds, and how `pkg provenance
rebuild` consumes the record to verify an offline reproduction.

Adjacent documents:

- [`buildroot.md`](buildroot.md) -- what a buildroot is and how it is
  materialized; stage0 RPM conversion.
- [`bootstrap-rebuild.md`](bootstrap-rebuild.md) -- the whole-distro
  fixed-point proof. This document is the *per-build* analogue: that doc
  proves the distro reproduces itself; this one lets a third party
  reproduce a single package.
- [`stage-repo.md`](stage-repo.md) -- the artifact store; run records
  (provenance of a whole run) live there. A buildroot attestation is
  finer-grained: provenance of one build's *inputs*.
- [`repo.md`](repo.md) -- the published release repo and TUF trust.
- [`probe-config.md`](probe-config.md) -- the deferred `[provenance]`
  manifest section this record concretizes.

## Goal: verifiable offline reproduction

The end state is: a user runs `pkg provenance rebuild <package>` on their own machine,
offline except for fetching signed bytes from a published repo, and gets
a payload byte-identical to the one we published. For that to be
possible, four things must be obtainable and pinned:

1. **The recipe** -- already pinned by registry git sha + source tarball
   SHA-256 in `recipe.toml`.
2. **The canonical build environment** -- already pinned by `pkg-build`
   (`SOURCE_DATE_EPOCH`, `/build` pivot, `HOME=/build`, `RANLIB -D`, the
   reserved-key guard).
3. **The exact buildroot** -- the precise set of input artifacts that
   formed the sysroot, *by content hash*, and the assembly facts that
   shaped the build (winning probe, epoch, env fingerprint). **This is
   the gap.**
4. **The ability to fetch those inputs** -- every referenced artifact
   must be retained in, and served from, a signed published repo.

(3) is the buildroot attestation. (4) is a retention + publish-completeness
property the attestation enables, covered under
[Retention and publishing](#retention-and-publishing).

## The record

One record per *build* -- per `pkg-build` invocation, keyed by the recipe
N-V-R, not per output subpackage. A single build produces several
subpackages (`bin`/`lib`/`dev`/...) from one shared buildroot, so the
buildroot is described once and the outputs it produced are listed.

```toml
[buildroot]
kind          = "buildroot-attestation"
schema        = 1
build_id      = "01J6XYZ..."                 # the job id, one per pkg-build invocation
registry      = "bootstrap"
registry_sha  = "260bac0..."                 # recipe registry git sha
buildroot_repo = "bootstrap-stage4"          # the floor's stage repo
source_date_epoch = 1751212800               # canonical epoch for this N-V-R (reproducibility)
published         = 1752192000               # wall-clock publish time; source-retention clock
env_fingerprint   = "sha256:..."             # sha256 of pkg-build's canonical base env
winning_probe     = "make"                   # the probe that drove the build
builder           = "ur"                     # schema 6: producing tool tree
builder_version   = "v0.3.1-42-gda5cbbe3"    # schema 6: its version (audit, SBOM)
probe_policy_sha256 = "..."                  # schema 7: the probes.toml the build ran under

[recipe]
name          = "zstd"
version       = "1.5.7"
release       = 13
source_sha256 = "..."                        # upstream tarball, from recipe.toml

# Every artifact installed into the sysroot, pinned by content hash.
# payload_sha256 is the replay key; manifest_sha256 pins the source pkg-meta.
[[input]]
repo          = "bootstrap-stage4"           # the stage repo the bytes resolved from
name          = "xz"
subpkg        = "dev"
version       = "5.6.4"
release       = 7
arch          = "x86_64"
payload_sha256  = "..."
manifest_sha256 = "..."
file_count    = 12
origin        = "build_dep"                  # provisioning pass: floor | build_dep | host_only | probe_tool
# ... one entry per installed artifact, sorted canonically

# The outputs this build produced. Binds inputs -> outputs.
[[output]]
name          = "zstd"
subpkg        = "lib"
version       = "1.5.7"
release       = 13
arch          = "x86_64"
payload_sha256 = "..."

# The upstream source archives this build consumed (schema 3). Each is
# published content-addressed under sources/<sha>. sorted by (name, sha256).
[[source]]
name          = "main"
sha256        = "..."                        # = the recipe [[source]].sha256
spdx          = "GPL-3.0-or-later"           # package license; classifies source retention

[signature]
algorithm     = "ed25519"
public_key    = "..."                        # stage hot key
value         = "..."                        # over the canonical body (see below)
```

`origin` is the *provisioning pass* (`floor` / `build_dep` / `host_only` /
`probe_tool`), not the source repo -- `repo` already carries that, and the
two are independent: a cross-recipe dep the current stage has already
rebuilt is installed by the `build_dep` pass (`origin = "build_dep"`) but
resolves from the overlay (`repo = "bootstrap-stage5"`).

Canonical-bytes form: the `[signature]` block is excluded, `[[input]]`
rows are sorted by `(repo, name, subpkg, version, release, arch)`,
`[[output]]` rows by `(name, subpkg, version, release, arch)`, and
`[[source]]` rows by `(name, sha256)`, struct field order fixed. The same
scheme `pkg-sign` already uses.

`schema = 1` is the landed shape above. A few fields the design reserves
-- `finished_at`, `sandbox_profile`, and `floor_policy_sha` (a hash of the
resolved floor policy, audit-only) -- are deferred to a later schema bump,
added when a consumer needs them; none are load-bearing for replay, which
uses the pinned `[[input]]` set. `schema = 2` adds `[[license_ref]]` (see
"License references" below) -- the first consumer-driven bump, surfaced when
`pkg provenance rebuild` reproduction showed the license-reference corpus is an
unpinned input that perturbs output. `schema = 3` adds `[[source]]` (see
"Source archives" below) -- the upstream source archives the build consumed,
so a consumer can fetch the exact source it was built from. Older records
carry no `[[source]]` and parse back with an empty set, so schema 1/2 blobs
still round-trip. `schema = 4` adds the per-source signature attestation
fields (`verified_by`, `key_fpr`, `sig_created`; see
`upstream-signature-attestation.md`). `schema = 5` adds
`recipe_bundle_sha256` (see "Recipe bundle" below) -- a content address for
the recipe itself, so a rebuild no longer needs the recipe tree handed to it
out of band. `schema = 6` adds builder identity (see "Builder identity"
below) -- the name and version of the tooling that produced the record, so an
operator reading a divergence can tell tool skew from a genuine
reproducibility failure -- and `probe_policy_sha256`, the content address of
the `probes.toml` flag policy the build ran under, which replay restores
instead of falling back to the compiled-in default. Every bump is
additive-optional: the new field is
`skip_serializing_if`-empty and `serde(default)` on read, so a newer record
byte-preserves an older one's canonical bytes (the record is signed -- a
non-preserving change would break every prior signature) and an older record
parses forward with the field absent.

### Recipe bundle (schema 5)

The recipe is a build input like any other, and until schema 5 it was the one
input the record did not pin -- a rebuild had to be handed the recipe tree
separately (`pkg provenance rebuild --recipe <dir>`), and a client that only
consumes a repo has no recipe trees at all. That made "the record is the
reproduction spec" not quite true: the record pinned the *sources* but not the
*build*.

Schema 5 closes it by pinning the recipe the same way sources are pinned -- by
content address, not by inlining. The record carries a single field:

```toml
[recipe]
name           = "bash"
version        = "5.3"
release        = 13
source_sha256  = "..."
recipe_bundle_sha256 = "<sha>"     # schema 5
```

`recipe_bundle_sha256` addresses a **recipe bundle**: a deterministic tar of
the recipe tree -- `recipe.toml`, the `patches/` directory, `overrides.lua`,
and any in-tree source files -- stored content-addressed under a `recipes/`
sibling of `data/`, `sources/`, `provenance/`, and `license-refs/`, on the
same `<sha[:2]>/<sha[2:4]>/<sha>` shard. Like the source store it is
self-verifying (the sha is both address and integrity check) and is **not a
TUF target**; trust flows through the record's signature, which covers
`recipe_bundle_sha256`.

Nothing else in the recipe directory is bundled. `upstream-key.asc` is left
out on purpose: it is consulted only when the designer pins a source, and a
rebuild fetches by the pinned sha256, so `UpstreamTree::load` never reads it.

Why a bundle rather than inlining the `[build]`/`[rust]`/`[env]` sections into
the record: the recipe is already a coherent, parseable artifact, and patches
are files (bytes, not TOML). Content-addressing the whole tree reuses the
source-store pattern verbatim -- the writer already holds the parsed
`recipe.tree` at record-assembly time, and the consumer unpacks the bundle and
runs the existing `UpstreamTree::load` unchanged, rather than reconstructing a
recipe from record sections. The record stays lean and the recipe parser stays
the single source of truth for what a recipe means.

The determinism requirement is the same as everywhere else: the bundle tar is
sorted by path, fixed-mtime, numeric-owner, so the same recipe tree hashes to
the same `recipe_bundle_sha256`, and a reproduced build that re-bundles its own
recipe gets the same address.

Older records carry no `recipe_bundle_sha256`; they remain rebuildable only the
old way (an explicitly supplied `--recipe`), which stays as an override on the
consumer for exactly that reason.

### Builder identity (schema 6)

`env_fingerprint` hashes `pkg-build`'s canonical base env. It does not cover
`pkg-build` itself. So the one input that is present in every single build --
the builder's own code -- is the only one the record does not pin, and the
`[[license_ref]]` argument from schema 2 applies to it verbatim: change it,
and the output changes.

Schema 6 adds two fields to `[buildroot]`:

```toml
builder         = "ur"                       # producing tool tree, stable identifier
builder_version = "v0.3.1-42-gda5cbbe3"      # git describe of the workspace that built it
```

Both are `serde(default)` and `skip_serializing_if`-empty, so schema 1-5
blobs byte-preserve their canonical bytes and their signatures still verify.

`builder_version` is the human and regulatory field: what `sbom-core`
projects into the per-component "tool name and version" the 2026 CISA minimum
elements require (see [`sbom.md`](sbom.md)), and what an operator reads when a
rebuild diverges. It is deliberately **not a replay gate**, for a reason worth
stating precisely, because the obvious design is wrong. It *is* a promotion
gate, which is a different question asked at a different moment -- see
"Builder identity is a promotion gate" below.

### Why builder identity is not the replay gate

The tempting move is a `replay_epoch` integer that the replayer compares
against its own and refuses on mismatch. Working the real case through shows
it does not survive contact.

The rev that prompted this (`pkg-cli: rebuild reproduces the
debugsrc/debugedit toggle`) changed the *replayer*, not the record. The
original build ran with `UR_DEBUGSRC` on, which drives debugedit's
source-path rewrite; the replayer left it off, so `debug` kept the raw
`/build` paths and diverged while `debugsrc` came out missing. Nothing about
the record changed. Old replayer plus any record was simply wrong; new
replayer plus that same record is right.

So the incompatibility runs the opposite way from what an epoch gate assumes.
An epoch stamped in the record and compared for equality would have *refused*
to replay old records with the fixed tool -- refusing the combination that
works. And the version that actually predicts the outcome is the replayer's,
which the record cannot know at write time.

The case an epoch would genuinely catch -- a record carrying information the
replayer must honor and an old replayer silently ignoring it -- is already
what `schema` expresses. What is missing is not a second version counter but
an **upper-bound check on the one that exists**: the replayer feature-detects
downward (`Option::is_none`, empty vec) and never compares `schema` against
the maximum it understands, so a future record's new fields are silently
ignored rather than refused. That check is the gate; see "Replayer schema
bound" below.

Pinning the builder by content hash (the `[[license_ref]]` treatment) was
also considered and rejected: unlike a license text the builder is not
fetchable from the repo, so a verifier could confirm a mismatch but could not
obtain the right builder to resolve it.

Not a gate is not the same as silent. Before anything else, `pkg provenance
rebuild` prints the record's `builder_version` beside its own. A match is one
ordinary line. A mismatch, or a record with no version, is a framed
`WARNING`: a divergence from that replay may come from the replayer and not
the package, and whoever reads the verdict has to see that first.

### Builder identity is a promotion gate

The section above rejects comparing the record's `builder_version` against the
replayer's. That argument is about *replay*, and it does not carry over to
promotion, where the question is not "do these two versions match" but "does
this version identify anything at all".

A `-dirty` suffix means the builder's tree carried uncommitted changes. Nobody
can check that tree out, so the package cannot be reproduced by any third
party no matter what else the record pins -- and reproducing it is the point
of recording the version. The same holds for a record with no
`builder_version`, which is every pre-schema-6 build.

`designer`'s promotion chain therefore refuses a candidate whose winning build
names a dirty or absent builder (`promote::refuse_on_dirty_builder`). A
scratch build from a dirty tree is ordinary development; a *promoted* one is
the artifact somebody will later try to verify, which is why the gate sits at
promotion rather than at build time. It was not academic when it landed: 201
of the 386 packages published in the week to 2026-09-15 named a `-dirty`
builder.

Unlike the malware criterion this is not per-registry: a builder nobody can
check out is not a property of the registry the package lands in. The gate
reads the record from the closure store, so a store with no provenance stub is
a no-op -- the same degradation the other store-reading gates take, and a gap
that closes when every build path writes a record.

### Replayer schema bound

`pkg provenance rebuild` must refuse a record whose `schema` exceeds the
maximum it was built to understand, naming both numbers, rather than
proceeding on a partial reading and reporting the shortfall as divergence.
This is the same false-alarm failure as the debugsrc case, displaced into the
future, and it is load-bearing for every later schema bump: a client fleet
that cannot refuse an unknown record will report the *next* bump as a wave of
reproducibility failures. It therefore has to be deployed ahead of the bump
that needs it, not alongside.

### Probe policy is an unpinned input, and it is already diverged

`data/config/probes.toml` ([`probe-config.md`](probe-config.md)) is the
strongest case of all, and unlike the rest of this section it is not a future
hazard. It defines every flag, path, and environment variable the probes
emit: `--prefix`, the `-ffile-prefix-map` / `-frandom-seed` reproducibility
set, the hardening floor, `-g -O2`, and `-j`. Change any of them and every
package's bytes change. It is deliberately **not committed** -- a per-distro
artifact the operator owns and edits, gitignored, so `registry_sha` does not
cover it and neither does `env_fingerprint`, which hashes `pkg-build`'s
canonical base env only.

The build side loads it: `dispatcher` calls `activate_probe_policy` for both
the daemon and the worker, which reads `<config-dir>/probes.toml` and calls
`ProbePolicy::set_active`. The replay side does not. `pkg provenance rebuild`
never activates a policy, so `ProbePolicy::active()` falls through to
`builtin()` -- the `contrib/factory/probes.toml` compiled into `autobuilder-core`.
Replay therefore uses a *different flag policy than the build*, always, and
silently.

That is not hypothetical: the live `/data/config/probes.toml` and the
compiled-in default already differ (`[tuning] jobs`, 6 on the build host
versus 4 built in). Parallelism should not perturb output, which is why this
has not shown up as a wave of divergences -- but this tree has already hit
two `-j`-ordering races (a generated-`.c` include race and a stale generated
header), so "should not" is doing real work there. The next edit to that file
will not be as forgiving, and the operator is invited by design to make one.

The fix is the `[[license_ref]]` treatment, and here it fits exactly: pin the
policy by content hash and publish the bytes content-addressed, so replay
restores the policy the build ran under instead of falling back to a
compile-time default. Unlike the builder binary, this is a 13 KB text file
that the repo can serve, so the content hash is actionable rather than merely
diagnostic. The address is the sha256 of the file bytes (self-verifying, like
every other store), which is exactly what `ProbePolicy::fingerprint()` already
returns -- it hashes the policy's *source text*, not the parsed structure, so
the existing provenance stamp is the content address and no second hash is
needed. `ProbePolicy::source_text()` retains those bytes for the publisher.

**Landed (schema 6), tightened (schema 7).** The policy is published
content-addressed under `policies/<sha[:2]>/<sha[2:4]>/<sha>`
(`repo_layout::policies_path`, a sixth sibling of `data/`, `provenance/`,
`license-refs/`, `sources/` and `recipes/`) by
`FilesystemPublisher::publish_probe_policy`, and pinned by the record's
`probe_policy_sha256`. Three rules govern the field:

- **Every policy is pinned, including the builtin.** Schema 6 recorded
  nothing for a builtin-equal policy, reasoning that its text is already in
  version control at the recorded `builder_version`. That reasoning holds only
  while `builder_version` names a reconstructible tree, and in practice it does
  not: a `-dirty` builder names a tree nobody can rebuild, and a verifier that
  never compares `builder_version` to its own replays under whatever default it
  happens to have compiled in. Nor is the compiled-in default a fixed input --
  its flag *ordering* moved twice over 2026-08/09, and `DW_AT_producer` records
  the order verbatim, so a reorder alone is enough to break byte equality with
  no flag set change at all. Pinning always costs one blob per repo rather than
  one per record, because the store is content-addressed.
- **An empty `probe_policy_sha256` is legacy, not a claim.** On a schema-6
  record it means "built on the compiled-in default at the recorded
  `builder_version`" -- the schema-6 rule, still honoured on read, but not
  something replay can verify, so it warns. On a schema 1-5 record it means
  nothing was ever recorded. On a schema-7 record it cannot occur: a reader
  that sees one is looking at a malformed record.
- **A publish failure still records the sha.** Unlike the recipe bundle, this
  field does not degrade to empty on error -- an unresolvable sha is an
  incomplete store, an empty one is a false record.

**Replay restores it (landed).** `pkg provenance rebuild` reads
`policies/<sha>`, re-verifies the content address, parses and activates the
policy before any build plan is rendered -- `ProbePolicy::active()` is what
every probe renders through, so a late activation would leave earlier reads on
the default. The cases are deliberately distinct:

- A pinned sha equal to the verifier's *own* builtin fingerprint needs no blob
  at all: `active()` already returns that policy, byte for byte. This is what
  keeps ordinary replay offline-capable now that the builtin is pinned like
  everything else, and it fails safe -- a verifier whose builtin has drifted
  does not match the sha and falls through to the next case.
- A pinned sha that is not the verifier's builtin is read from
  `policies/<sha>`; a missing or corrupt blob is **fatal**, because compiling
  under a different contract than the record attests is the exact bug this
  closes.
- An empty pin warns, on every schema that can carry one, because replay cannot
  verify which default the build used.

Inlining the policy text into the record was considered and rejected for the
same reason the recipe is a bundle rather than inlined sections: it bloats
every record with 13 KB that is identical across nearly all of them, and
content-addressing dedups it to a single blob instead.

### Stop inferring build configuration from build output

The debugsrc case was settled by deleting the toggle, not by recording it.
The replayer used to recover `UR_DEBUGSRC` from whether the record attests a
`debugsrc` output, and that was wrong whenever debugedit rewrote the DWARF
paths but copied no source: ed, whose only DWARF is glibc's startup objects;
icu, whose `[build] subdir` made every source read come up absent; ffmpeg,
whose own paths are relative. debugsrc now runs whenever strip does, with
no switch, so the replay runs it too and infers nothing. A record built
while it could be switched off and was does not reproduce; rebuilding it
retires it.

Build-affecting environment toggles belong in the record, pinned like every
other input. `env_fingerprint` covers `pkg-build`'s canonical base env and
therefore misses exactly the per-build toggles that vary. Adding them makes
replay contract-driven and lets the inference be deleted rather than
extended. The toggle set needs triage first: of the current `UR_*`
variables, `UR_FETCH_MAX_BYTES`, `UR_FLOOR_CP`, `UR_FLOOR_RETENTION_S`
and `UR_SYSUSERS_BIN` are host or policy configuration that must be
confirmed inert before being left out. (`UR_DATA_ROOT` was on this
list until the paths became compiled-in constants; see
[`deployment-layout.md`](deployment-layout.md).)

### Replay uses the input list, not the policy

The load-bearing design choice: a verifier reproduces our **result**, not
our **policy**. `pkg provenance rebuild` installs exactly the artifacts in
`[[input]]` (fetched by `payload_sha`), it does **not** re-run our floor
resolution (`buildroot.toml` `[floor].base`, `[probe_tools]`, cross-recipe
`needed` enumeration). `floor_policy_sha`, `winning_probe`, and the
`origin` tags are recorded for audit and debugging, never for replay.

This decouples offline reproduction from the dispatcher's assembly
heuristics. Those heuristics are allowed to evolve -- a `buildroot.toml`
change, a `[probe_tools]` tweak, a fix like the zstd floor-ordering
patch -- without invalidating any prior attestation, because each
attestation is a frozen snapshot of what was actually installed. It also
means the consumer is far simpler than the producer: "fetch these hashes,
install them, run the canonical phases, diff the output."

The recipe is pinned the same frozen-snapshot way (schema 5): the record
addresses the exact recipe bundle the build ran, so the *build* -- not just
its inputs -- is reproduced from the record alone. The recipe tree passed as
`--recipe` becomes an optional override; with a schema-5 record the consumer
fetches the bundle by its pinned sha and needs no local recipe at all.

### License references (schema 2)

The `[[input]]` set pins every *package* the build installed, but a build
has one more content input that perturbs its output and was not captured:
the **license-reference corpus**. License discovery (`autobuilder-license`)
matches each license file in the source tree against a store of SPDX
reference texts to assign an id. That id lands in the emitted `[license]`
section, and -- because the pkg-licenses file injection is gated on a
successful identification -- so does the actual
`/usr/share/pkg-licenses/<pkg>/` license file on the anchor subpackage. So
a reference text that identifies one of this build's licenses is a build
input: change it, or withhold it, and the output changes.

Most ids are compiled into the `autobuilder-license` binary (the ~14
bundled templates) and are therefore already pinned by the toolchain
version behind `env_fingerprint`. The long tail comes from the operator
corpus (`make license-corpus`, ~800 `<id>.txt` files), which is mutable
and unpinned. A schema-1 record says nothing about it, so a rebuild can
diverge purely because the verifier's corpus differs from the builder's --
observed first on `curl`, whose `curl` license text lives only in the
operator corpus: without it, discovery drops the license id from every
subpackage's `[license]` and the COPYING file from the anchor. A configured
`license_reference_dir` that is unreadable or loads no text therefore fails
the build rather than silently falling back to the bundled templates.

Schema 2 adds one row per operator reference text the build **used**,
between `[[output]]` and `[signature]`:

```toml
[[license_ref]]
spdx   = "curl"          # SPDX id; the verifier writes it to <spdx>.txt
sha256 = "..."           # content hash of the reference text
```

**Pin the used subset, never the whole corpus.** Only the texts that
identified one of *this* build's licenses are pinned -- typically one or
zero. This is load-bearing, for the same reason replay uses the pinned
input list and not the policy: hashing the corpus wholesale (or pinning
every text present) would invalidate every prior attestation the moment an
unrelated license is added to the corpus, which is precisely the
policy-evolution trap this design avoids elsewhere. Texts bundled into the
binary are excluded -- already covered by `env_fingerprint` -- so the set
is exactly `(per-file SPDX ids discovered) minus (bundled ids)`.

**Storage and replay.** Each referenced text is stored content-addressed
in a `license-refs/<sha[:2]>/<sha[2:4]>/<sha>` shard (a sibling of `data/`
and `provenance/`, same `repo-layout` sharding), refcounted by records
like payloads and reaped on the same DAG-following retention. To rebuild,
the consumer fetches each `[[license_ref]]` by SHA, verifies it, writes it
to `<spdx>.txt` in a scratch corpus directory, and passes that directory
as the build's license-reference corpus. These texts are DAG *leaves* --
plain data, not the output of another build -- like the pinned seed bytes.
`[[license_ref]]` rows sort by `spdx` in the canonical (signed) body.
Since `spdx` becomes a file name, `parse_record` refuses a record whose
`spdx` is empty, starts with `.`, or contains `/`, `\`, or NUL.

**Back-compat.** Schema-1 records carry no `[[license_ref]]`. Their
payloads still reproduce from the pinned `[[input]]` set; only the
`[license]` metadata section (and any identification-gated license file)
needs a matching corpus supplied out-of-band. Schema-2 records are
self-contained. (An alternative that would shrink what needs pinning --
decoupling pkg-licenses *emission* from *identification* so a package's
own COPYING always ships -- is tracked under open questions.)

### Source archives (schema 3)

The `[[input]]` set pins every *package* the build installed, but not the
*upstream source archive* the recipe unpacked and compiled. `[[source]]`
(schema 3) records that source by content hash: one row per remote source
the recipe declared, each `sha256` equal to the recipe's `[[source]].sha256`
and the content address of a published blob.

**Storage.** Each source archive is stored content-addressed in a
`sources/<sha[:2]>/<sha[2:4]>/<sha>` shard -- a fourth sibling of `data/`,
`provenance/`, and `license-refs/`, same `repo-layout` sharding (see
[`repo.md`](repo.md) "Sources tree"). The dispatcher publishes it by reflink
from its fetch cache (whose layout matches), so a source that is unchanged
across rebuilds costs one blob. Only remote-fetched sources are stored;
in-tree recipe files (patches, local sources) live in the recipe tree.

**GC roots and retention.** The source store is GC-rooted on the records'
declared source shas -- each build's `[[source]]` plus the primary
`[recipe].source_sha256`. A `sources/<sha>` blob no record names is an
orphan. Retention is extremely lazy and license-differentiated, and it
rides the record rather than the blob: a stub-less (retracted) record is
held while it still roots a source inside that source's window -- **2 years
for copyleft**, **6 months otherwise** -- so the source it roots survives
that long past the package's retraction. Two record fields make this work:
each `[[source]]` carries the package `spdx` (the copyleft classifier), and
the `[buildroot]` header carries `published`, the wall-clock publish time
that anchors the clock. `published` is distinct from `source_date_epoch`,
which is the canonical/artificial reproducibility epoch and cannot time
retention. See [`repo.md`](repo.md) "Sources tree".

**Consumer.** `pkg provenance download-sources` anchors on the signed,
output-bound record, reads its source shas (schema-3 `[[source]]`, falling
back to the primary `[recipe].source_sha256` for schema 1/2), fetches each
blob from `sources/`, verifies bytes-hash-to-sha, and writes them out. This
serves offline reproduction and GPL corresponding-source. Integrity is the
content address inside the signed body; the store is not a TUF target (a
signed source index could layer on later, as `pins.json` did onto `data/`).

**Back-compat.** Schema 1/2 records carry no `[[source]]` and their builds
predate the store, so no source blob exists for them; they are not flagged
as missing. Their primary `[recipe].source_sha256` is still honored as a GC
root (harmless: it protects a blob only once one is backfilled). Backfilling
sources for already-published packages is future work; natural rebuild churn
fills the store in meanwhile.

## The content-hash DAG

Each `[[input]]` artifact is itself the output of another build, which has
its own buildroot attestation listing *its* inputs, recursively. The
chain bottoms out at the seed, whose "inputs" are the Fedora RPM SHA-256s
pinned in `bootstrap-assets/scripts/regen-closure.sh` against a named
Fedora release key fingerprint.

```
zstd build provenance
  -> input xz/dev  @payload_sha  --> xz build provenance
       -> input gcc/lib @payload_sha --> gcc build provenance
            -> ... -> seed glibc @payload_sha --> stage0 (Fedora RPM sha256, pinned)
  -> input gcc/bin @payload_sha  --> gcc build provenance
  -> ...
```

This is a content-addressed Merkle DAG rooted at pinned Fedora bytes. It
*is* verifiable offline reproduction. A verifier chooses a depth:

- **Shallow.** Trust the published input artifacts by hash + the repo's
  TUF signature; rebuild only the target. Cheap; trusts our published
  inputs.
- **Deep.** Recursively rebuild every input from its own attestation and
  compare. Expensive; trusts only the recipes and the pinned seed.
- **Genesis.** Additionally re-derive the seed via `bootstrap-assets`
  from the pinned Fedora RPMs. The deepest root of trust.

The fixed-point check ([`bootstrap-rebuild.md`](bootstrap-rebuild.md))
proves the recipes are seed-independent by stage3, so a Deep verification
that stops at any published native stage is sound -- it need not descend
to fc43 to trust the result.

### Attestations differ between stages by design

A stage4 build and a stage5 build of the same recipe carry *different*
buildroot attestations -- different `buildroot_repo`, different input
`repo` fields, different `build_id` -- even when every `payload_sha`
matches. This is the same reason the fixed-point check ignores the
`[provenance]` block (`bootstrap-rebuild.md` "Why content hashes"): the
attestation is operational metadata, not part of the content identity. It
is never compared in a fixed-point round.

## Storage and signing

The record is large (~150 inputs) and identical across a build's
subpackages, so it is **content-addressed**, not copied per target. A
record blob in a content store plus a tiny pointer next to each
`pkg-meta`.

**The record blob.** Written once per build into a content-addressed
shard, `provenance/<sha[:2]>/<sha[2:4]>/<sha>`, addressed by its own
SHA-256 -- a sibling of the `data/` payload store, reusing the same
`repo-layout` sharding + atomic-write helper. A separate namespace
(rather than reusing `data/`) keeps the payload store's "installable
bytes, refcounted against manifest file lists" semantics unmuddied; the
record refcounts against stubs instead. The blob carries its own
`[signature]` (stage hot key, via `pkg-sign`) over the canonical body, so
all of a build's subpackages reference the same deduplicated, signed
blob. One signature per build, not one per subpackage.

**License-reference blobs (schema 2).** Each operator reference text a
record cites in `[[license_ref]]` is stored content-addressed in a
`license-refs/<sha[:2]>/<sha[2:4]>/<sha>` shard -- a third sibling of
`data/` and `provenance/`, same sharding + atomic-write. Kept separate
from `data/` because these are not installable payloads and from
`provenance/` because they are shared inputs, not per-build records; many
records reference the same handful of texts, so content-addressing dedups
them across the whole repo. Refcounted by the citing records and reaped on
the same DAG-following retention that protects input payloads.

**The stub.** Next to each `pkg-meta`,
`pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/provenance.toml` is ~4 lines:

```toml
[provenance]
schema   = 1
build_id = "01KWB9B5GZ2AWAHTA951S4ESX4"
record   = "sha256:9c1a4e0b...d05c2"   # the record blob, in the content store
```

The stub is an **unsigned discovery hint, not a trust anchor.** Trust
flows through the record's signature and its signed `[[output]]` list,
not through the pointer. To verify a target's provenance:

1. Read the stub; fetch the record blob by `record` SHA.
2. Verify the record `[signature]` against the stage key -- the key that
   signed the target `pkg-meta` itself, since a stage signs its packages and
   its records with one key. For an installed package the `pkg-meta` must be
   byte-identical to the installed manifest; for one named by path its signer
   must be a key installed packages are signed with, or one the operator
   names. A record signed by any other key is refused.
3. Check that the package payload in hand (this target's `pkg-meta`
   `payload_sha`) appears in the record's signed `[[output]]`.

A tampered stub pointing at a valid-but-wrong record fails step 3 -- the
wrong record does not list this target's payload -- so the confusion
attack (binding package A's manifest to package B's provenance) is closed
*without* signing the stub. Like run records, neither stub nor record is a
TUF target in the interim; both are stage-key-signed operational
provenance verified through the stage key directly. This keeps the change
inside the dispatcher + `repo-server` lane with no `pkg-format`
wire-format change.

**Canonical (deferred, gated): a one-line pointer in `pkg-meta`.** The end
state drops the stub entirely and adds a single field to `pkg-meta`:

```toml
provenance = "sha256:9c1a4e0b...d05c2"
```

This roots the record in TUF for free (`targets.json` -> `pkg-meta` ->
record SHA), travels under `pkg-meta`'s existing `pkg-sign` signature, and
cannot desync from the package. Because the record is content-addressed,
the wire change is a *single field* -- not the fat `[provenance]` section
([`probe-config.md`](probe-config.md) "Manifest embed (deferred)"
reserves the name); the wire never carries the bulk. Shared `pkg-format`
+ shared-doc change, maintainer-gated, doc-first; it follows the stub once
the schema (`schema = 1`) has settled against real builds.

## Retention and publishing

"Publish the buildroot assets" becomes a retention + completeness
property rather than new bytes, because payloads are already content
-addressed and deduplicated in `data/`, and the native stages are already
TUF-signed:

- **Records and inputs are GC roots.** A record blob is retained while
  any stub points at it; an `[[input]]` payload is retained while a
  record that a live (non-evicted) manifest's stub points at references
  it (alongside the existing "referenced by a manifest file list" rule;
  see [`repo.md`](repo.md) "Retention: payload eviction"). The dispatcher's GC (`gc.rs`) reaps work
  dirs and logs today; repo retention ([`stage-repo.md`](stage-repo.md))
  must additionally walk stub -> record -> `[[input]]` and pin those
  payloads. A payload is removable only when no retained manifest *and*
  no retained record references it.
- **Publish completeness.** A published repo is *reproduction-complete*
  for a target when its stub, the referenced record blob, and the
  transitive closure of the record's `[[input]]` payloads are all present
  and signature-checks pass. `repo-server validate` gains a check: every
  stub's `record` resolves in `provenance/`, every record's `payload_sha`
  resolves in `data/`, and every `manifest_sha` resolves in `pkgs/`.
- **The seed is published too.** The chosen seed repo (see below) must be
  a published, signed repo -- not the current local-only, unsigned
  `stage0`. Its payloads are the DAG's floor.

## Seed transition: retire fc43 from steady state

Historically the full-distro registry floored on the unsigned,
never-published Fedora seed (`stage0`). For offline reproduction the floor
a build stands on must itself be published and signed. The bootstrap chain
already produced exactly such a floor: the attested, byte-identical native
base (`Buildroot-1.5`, the converged round of generation 1).

The transition (the `seed -> buildroot -> Buildroot-N.R -> base` rename;
see [`bootstrap-rebuild.md`](bootstrap-rebuild.md)):

1. **Name-agnostic floor (landed).** The wholesale-vs-curated floor keys
   on a stage repo's `kind` (`seed` | `native`), not the magic string
   `"stage0"`; the scratch/default buildroot is config-driven
   (`scratch_buildroot_repo`). So the live rename is just config + dirs.
2. **Bless `Buildroot-1.5` as the published native base.** Materialize its
   catalog trust root (its repo already carries a signed
   `metadata/1.root.json`; the catalog anchor is still a stub).
3. **Point `base` at it.** `base.buildroot_repo = "Buildroot-1.5"`, and
   `scratch_buildroot_repo = "Buildroot-1.5"` so scratch/designer builds
   floor there too. `resolve_buildroot` already honors any registry
   `buildroot_repo`; the bootstrap rounds prove the code path.
4. **`Seed` is not deleted -- demoted to cold-start.** It stays the
   genesis floor for `Buildroot-1.1` only (`bootstrap-rebuild.md` "Seed
   retirement"): pinned by RPM SHA-256, reviewed on the Fedora cadence. It
   leaves the day-to-day floor, not the trust story.

After the transition, every `Base` build's buildroot attestation roots in
the published, signed `Buildroot-N.R`, and the "we secretly depend on
Fedora for routine builds" property is gone.

## The consumer: `pkg provenance rebuild`

The verifying replay is `pkg provenance rebuild`. It is deliberately not
`pkg build` ([`pkg-cli.md`](../components/pkg-cli.md), "Local builds"):
`pkg build` builds a recipe against whatever the chain resolves today --
it runs our *policy* (the published `+build` floor, the recipe's
`[build_deps]`) and produces a new artifact. `rebuild` runs no policy. It
replays a pinned input set, which is what makes a *verifying* local
build tractable, and answers only whether a published artifact
reproduces:

```
pkg provenance rebuild <name | pkg-meta> [--recipe <dir>]
  1. Resolve the recipe N-V-R; read its provenance stub, fetch the record
     blob by SHA, verify its signature, confirm the target payload is in
     the record's [[output]].
  2. For each [[input]]: fetch data/<payload_sha> by hash, verify SHA,
     verify the source manifest against TUF. (No floor resolution.)
  2b. For each [[license_ref]] (schema 2): fetch license-refs/<sha> by
     hash, verify SHA, write it to <spdx>.txt in a scratch corpus dir.
     Pass that dir as the build's license-reference corpus so discovery
     identifies the same texts the builder did.
  3. Materialize the sysroot from exactly those payloads (compose-fhs /
     pkg-sysroot at a target_root) -- the same assembly the dispatcher
     used, driven by the pinned list rather than the policy.
  4. Run the canonical pkg-build phases at /build with the recorded
     source_date_epoch and env_fingerprint.
  5. Diff the produced payload_sha against the published [[output]].
     Match -> verified reproduction. Mismatch -> a divergence report.
```

This reuses the dispatcher's materialization primitives
(`pkg-sysroot`/`compose-fhs`), not a parallel implementation -- the
"almost the same" cross-crate anti-pattern is avoided by having both the
dispatcher and `pkg build` drive the *same* assembler, one from policy
and one from a pinned list.

## Workstream ordering

1. **Capture + sign the record (dispatcher lane). LANDED.** Surface the
   payload SHA-256 from `pkg-sysroot` extraction up to the worker, assemble
   the record, write it content-addressed into `provenance/` signed by the
   stage key, and drop a stub next to each `pkg-meta`. This turns "lost
   entirely" into "recorded and signed" and is the prerequisite for
   everything below. Done across `pkg-sysroot` (payload+manifest sha on
   `InstalledPackage`), `repo-layout` (`provenance_path`/`provenance_stub_path`),
   and the dispatcher (`provenance` module, `worker_pipeline` assembly +
   sign, `publisher_fs::write_provenance_record`).
2. **Retention + `repo-server validate` completeness.** Make the
   attestation a GC root; add the reproduction-completeness check.
3. **Seed transition.** Publish a native seed with a real trust root;
   point `dev` at it; document the demotion of fc43 to genesis.
4. **`pkg provenance rebuild` consumer.** Fetch-by-hash replay + verify.
   Depends on 1--3.
5. **License-reference pinning (schema 2).** Surface the operator
   reference texts a build used (`autobuilder-core`/`autobuilder-license`
   report them from the `LicenseReport`), emit them as `[[license_ref]]`,
   publish the text blobs into `license-refs/`, and have the consumer
   assemble the corpus from the record instead of a supplied
   `--license-corpus`. Makes the `[license]` section (and any
   identification-gated license file) reproduce offline. Follows 4.

## Anti-patterns to avoid

- **Replaying the policy instead of the pinned list.** If `pkg provenance
  rebuild` re-ran floor resolution, every `buildroot.toml`/`probe_tools` change
  would silently invalidate old attestations. Replay the recorded
  inputs; treat policy fields as audit-only.
- **Recording names without hashes.** The existing build-log lines are
  N-V-R only and cannot distinguish two builds of the same N-V-R. A
  record without `payload_sha` is not provenance.
- **Pinning the whole license corpus.** `[[license_ref]]` pins only the
  reference texts that identified *this* build's licenses, not the
  operator corpus wholesale and not a hash of it. Pinning the corpus as a
  unit would invalidate every attestation on any unrelated license
  addition -- the same policy-evolution trap as replaying floor
  resolution. Pin the used result, not the policy input.
- **Comparing attestations in a fixed-point round.** They differ by
  design (stage repo, build_id). Content identity is payload + file map,
  per [`bootstrap-rebuild.md`](bootstrap-rebuild.md).
- **A parallel buildroot assembler in `pkg-cli`.** Both producer and
  consumer drive `pkg-sysroot`/`compose-fhs`. Duplicating the
  materializer is the workspace "almost the same" anti-pattern.
- **GC'ing a referenced input.** An input payload reachable from a
  retained record is reproduction-load-bearing; reaping it breaks offline
  repro silently. Retention must follow the DAG.
- **Trusting the stub pointer.** The stub is an unsigned hint. A verifier
  must check the record's signature *and* that the target payload appears
  in its signed `[[output]]`; trusting the pointer alone admits a
  manifest -> wrong-provenance confusion attack.
- **Welding `schema = 1` into `pkg-format` prematurely.** The stub +
  content-addressed record exist so the schema can change cheaply before
  the one-line wire-format pointer lands.

## Open questions (deferred, tracked here)

- **Depth policy for `pkg provenance rebuild`.** Default to Shallow (trust
  published inputs) with `--deep` to recurse, or default Deep? Shallow is
  the usable default; Deep is the audit mode.
- **TUF rooting of the interim record.** Stub and record are stage-key
  signed, not TUF targets (mirroring run records); the canonical
  `pkg-meta` one-line pointer roots them in TUF. Whether the interim
  record should also be TUF-listed is open; leaning no, to match run
  records.
- **Floor-policy hash provenance.** `floor_policy_sha` pins the resolved
  policy for audit. Whether to also archive the policy *text* (so an
  auditor can read what produced an old build) or just the hash is open.
- **Floor-factoring (deferred optimization).** The floor (~150 entries)
  recurs across builds in a stage. A shared `floor-<sha>` record + a
  per-build `floor = "sha:..."` pointer plus a substitution delta would
  shrink each record to ~5-10 entries. Deferred: the overlay makes the
  floor vary build-to-build (late builds substitute many entries whose
  `repo` is the overlay), so it is a substitution-delta not a clean shared
  base, and delta-reconstruction complicates the verifier. Content
  -addressing already removes the per-subpackage duplication that
  actually hurts; revisit only if record volume becomes a problem.
- **Cross-stage record dedup.** Within a build, content-addressing dedups
  the record across subpackages automatically. Across stages the records
  differ (`buildroot_repo`/`build_id`/input repos) even when the
  referenced payloads match, so they do not dedup; revisit only if volume
  matters.
- **Catching replayer-side semantics drift.** The debugsrc case was found by
  a human running one rebuild by hand; nothing would have caught it
  otherwise, and `builder_version` only helps once someone is already
  reading a divergence report. A golden corpus of stored records that CI
  replays on every builder change would turn that class into a test failure.
  Whether that corpus is worth its maintenance cost, where it lives, and how
  it stays current as the floor moves, is open.
- **Decoupling license emission from identification.** Injecting a
  package's own COPYING into `/usr/share/pkg-licenses/<pkg>/` is a
  deterministic copy; only the SPDX *label* needs the corpus. If
  `autobuilder-license` stopped gating the file injection on a successful
  identification, the emitted payload would be corpus-independent, and
  `[[license_ref]]` would matter only for reproducing the `[license]`
  metadata section (i.e. only under a full-manifest verdict, not a
  payload-only one). Whether to decouple there or keep the gate and lean
  on `[[license_ref]]` for full fidelity is open; the two are
  complementary, not exclusive.
