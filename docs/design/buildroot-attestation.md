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
the Fedora floor from steady-state builds, and how `pkg build` consumes
the record to verify an offline reproduction.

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

The end state is: a user runs `pkg build <recipe>` on their own machine,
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
`pkg build` reproduction showed the license-reference corpus is an
unpinned input that perturbs output. `schema = 3` adds `[[source]]` (see
"Source archives" below) -- the upstream source archives the build consumed,
so a consumer can fetch the exact source it was built from. Older records
carry no `[[source]]` and parse back with an empty set, so schema 1/2 blobs
still round-trip. `schema = 4` adds the per-source signature attestation
fields (`verified_by`, `key_fpr`, `sig_created`; see
`upstream-signature-attestation.md`). `schema = 5` adds
`recipe_bundle_sha256` (see "Recipe bundle" below) -- a content address for
the recipe itself, so a rebuild no longer needs the recipe tree handed to it
out of band. Every bump is additive-optional: the new field is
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

### Replay uses the input list, not the policy

The load-bearing design choice: a verifier reproduces our **result**, not
our **policy**. To rebuild, `pkg build` installs exactly the artifacts in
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
subpackage's `[license]` and the COPYING file from the anchor.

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
2. Verify the record `[signature]` against the stage key.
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
  any stub points at it; an `[[input]]` payload is retained while any
  retained record references it (alongside the existing "referenced by a
  manifest file list" rule). The dispatcher's GC (`gc.rs`) reaps work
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

The transition (the `seed -> buildroot -> Buildroot-N.5 -> base` rename;
see [`bootstrap-rebuild.md`](bootstrap-rebuild.md)):

1. **Name-agnostic floor (landed).** The wholesale-vs-curated floor keys
   on a stage repo's `kind` (`seed` | `native`), not the magic string
   `"stage0"`; the scratch/default buildroot is config-driven
   (`default_buildroot_repo`). So the live rename is just config + dirs.
2. **Bless `Buildroot-1.5` as the published native base.** Materialize its
   catalog trust root (its repo already carries a signed
   `metadata/1.root.json`; the catalog anchor is still a stub).
3. **Point `base` at it.** `base.buildroot_repo = "Buildroot-1.5"`, and
   `default_buildroot_repo = "Buildroot-1.5"` so scratch/designer builds
   floor there too. `resolve_buildroot` already honors any registry
   `buildroot_repo`; the bootstrap rounds prove the code path.
4. **`Seed` is not deleted -- demoted to cold-start.** It stays the
   genesis floor for `Buildroot-1.1` only (`bootstrap-rebuild.md` "Seed
   retirement"): pinned by RPM SHA-256, reviewed on the Fedora cadence. It
   leaves the day-to-day floor, not the trust story.

After the transition, every `Base` build's buildroot attestation roots in
the published, signed `Buildroot-N.5`, and the "we secretly depend on
Fedora for routine builds" property is gone.

## The consumer: `pkg build`

`pkg-cli` today has no `build` subcommand and no `pkg-build` dependency;
the hermetic local-build path (`pkg-build::build_hermetic`) is specced in
[`buildroot.md`](buildroot.md) but unimplemented. The buildroot
attestation is what makes a *verifying* local build tractable, because
the consumer replays a pinned input set instead of re-deriving a floor:

```
pkg build <recipe> --repo-url <signed-repo> --tuf-root <root.json>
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
4. **`pkg build` consumer.** Fetch-by-hash replay + verify. Depends on
   1--3.
5. **License-reference pinning (schema 2).** Surface the operator
   reference texts a build used (`autobuilder-core`/`autobuilder-license`
   report them from the `LicenseReport`), emit them as `[[license_ref]]`,
   publish the text blobs into `license-refs/`, and have the consumer
   assemble the corpus from the record instead of a supplied
   `--license-corpus`. Makes the `[license]` section (and any
   identification-gated license file) reproduce offline. Follows 4.

## Anti-patterns to avoid

- **Replaying the policy instead of the pinned list.** If `pkg build`
  re-ran floor resolution, every `buildroot.toml`/`probe_tools` change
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

- **Depth policy for `pkg build --verify`.** Default to Shallow (trust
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
