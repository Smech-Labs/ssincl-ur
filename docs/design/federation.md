# Federation

A **derivative distribution** is a downstream project that ships its own
brand, its own trust root, and its own composition choices, while
reusing most of the upstream Ur Project's signed bytes verbatim. A "GNOME-
focused the Ur Project for laptops," "a hardened cloud variant," "a vendor
distro that swaps the kernel stream and the toolchain origin" are all
derivatives.

The architecture already permits derivatives. This document specifies
the v1 primitive that makes them *cheap*: cross-repo import via TUF
delegation, declared in the catalog. Without it, every derivative pays
the full cost of rebuilding and re-signing every package they ship --
which is intentional for the BDFL-phase upstream, but is the wrong
default for downstream consumers.

The shape of derivatives this document targets:

1. **Reuse most.** A derivative consumes upstream's signed package bytes
   without rebuilding, and clients verify those bytes against upstream's
   key.
2. **Override some.** A derivative forks N recipes, rebuilds them, signs
   with its own key, and serves them in place of upstream's.
3. **Add some.** A derivative ships its own additional recipes that
   upstream does not carry.
4. **Compose their own shapes.** A derivative ships its own image
   registry with its own brand.

The seam is the **release repo** (and its TUF metadata), not the
catalog. A derivative's catalog declares which upstream repos it
read-through; clients see a single unified release repo with mixed
provenance.

## What's already possible today

Even without the v1 primitive below, the design is decentralization-
friendly:

- **Trust is cryptographic, not procedural**
  ([`trust-cryptographic`](distribution-principles.md#trust-cryptographic)).
  A derivative's TUF root is just a different key. No central authority
  is implied anywhere in the pipeline.
- **GPL-3.0-or-later license + reproducibility-as-recovery**
  ([`governance.md`](governance.md),
  [`reproducibility-as-recovery`](distribution-principles.md#reproducibility-as-recovery)).
  Forks are an explicit continuity path; derivatives can independently
  rebuild upstream and byte-compare instead of taking upstream on faith.
- **Federated recipe and image registries**
  ([`recipes.md`](recipes.md), [`images.md`](images.md)). A derivative's
  registry can list `[[recipe]]` entries that each point at any git URL.
  Mixing a fork of `gcc` from one org with a verbatim pointer at
  upstream's `binutils` recipe is the registry's intended shape.
- **Kernel streams**
  ([`kernel-streams-not-singleton`](distribution-principles.md#kernel-streams-not-singleton)).
  A derivative adds `kernel-mydistro` the same way upstream adds
  `kernel-vm` -- a new recipe in a registry. The composition target picks
  one stream; no single canonical kernel is implied.
- **Recipes are self-describing** ([`recipes.md`](recipes.md)). A recipe
  directory builds without registry context. Cherry-picking one recipe
  does not drag the world with it.
- **Catalog architecture is the right seam** ([`catalog.md`](catalog.md)).
  The orchestrator's only input is a signed catalog. A derivative writes
  its own catalog and is done with operational config.

The gap is "consume upstream's signed bytes verbatim without rebuilding
them." That is what the rest of this document specifies.

## The v1 primitive: `[[upstream_repo]]`

The catalog gains a new entry kind alongside `[[stage_repo]]` and
`[[release_repo]]`:

```toml
[[upstream_repo]]
name              = "ur-main"
url               = "https://repo.ur.example/release"
tuf_root_path     = "trust/ur-main.root.json"
tuf_root_sha256   = "..."
delegate_into     = "release"                   # which local release_repo
delegate_prefixes = [ "pkgs/" ]                 # paths delegated upstream
priority          = 100                         # higher wins on overlap
```

Semantics:

- `name`, `url`, `tuf_root_path`, `tuf_root_sha256` mirror
  `[[release_repo]]`. The derivative's catalog declares the upstream
  repo's trust root by hash, validated on catalog load exactly like a
  local release repo's root.
- `delegate_into` resolves to a local `[[release_repo]].name`. The
  derivative's release repo *delegates* the listed prefixes to the
  upstream repo's targets key.
- `delegate_prefixes` is the path-set under which upstream's signatures
  are accepted. `["pkgs/"]` delegates the entire package tree. A
  derivative that only wants upstream's `pkgs/gcc/**` and
  `pkgs/binutils/**` lists just those prefixes; anything else upstream
  ships is invisible.
- `priority` resolves overlap: when both the derivative's release repo
  and the upstream repo claim the same target path, the higher
  `priority` wins. A derivative that overrides upstream's `glibc` gives
  its local entries a higher priority than the upstream delegation;
  consumers see the derivative's bytes.

Multiple `[[upstream_repo]]` entries are allowed and can delegate
disjoint or overlapping prefixes; priority breaks ties.

## TUF delegation shape

The mechanism that backs `[[upstream_repo]]` is standard TUF targets
delegation. The derivative's `targets.json` includes:

```json
{
  "delegations": {
    "keys": { "<upstream-targets-keyid>": { ... upstream's public key ... } },
    "roles": [
      {
        "name": "ur-main",
        "keyids": ["<upstream-targets-keyid>"],
        "threshold": 1,
        "paths": ["pkgs/*"],
        "terminating": false
      }
    ]
  },
  "targets": {
    "pkgs/glibc/lib/2.41/3/x86_64/pkg-meta": { ... derivative-signed ... }
  }
}
```

`terminating: false` means a client first checks the derivative's own
targets list (which holds the overridden `glibc`); only on miss does it
fall through to the delegated upstream role. Priority in the catalog
maps to delegation order: higher priority = earlier in `roles[]`.

The client's verification chain becomes:

```
client trusts derivative.root.json (pre-installed) ->
  fetches derivative.timestamp.json, verifies against derivative root ->
    derivative.snapshot.json verified against derivative root ->
      derivative.targets.json verified against derivative root ->
        for target X:
          check derivative's own targets[]
          if found  -> verify with derivative's targets key (overridden)
          if absent -> walk delegations in order
                       check delegated role's target list (a smaller targets.json
                       file fetched from the derivative repo's metadata/, but
                       signed by upstream's targets key)
                       verify the delegated targets file against upstream's
                       targets key (whose pubkey is embedded in the derivative's
                       targets.json delegations.keys)
                       on hit -> verified
          if miss   -> NOT FOUND (do not fall back to anything else)
```

Key point: the derivative's repo *hosts* a copy of upstream's
delegated `targets.json` file under its own `metadata/` tree, but does
not re-sign it. The file's signature is the upstream signing key's
signature, transcluded as-is. Clients verify it with the pubkey the
derivative's root pinned via the `[[upstream_repo]].tuf_root_sha256`
chain.

This is TUF as designed. It is the answer to "how do I attest a subset
of someone else's signed targets without re-signing them."

## Hosting upstream payload blobs

`targets.json` references `.pkg-meta` paths; `.pkg-meta` references
`.pkg-data` payloads by SHA-256 under `data/<shard>/<sha>`. A
derivative has two choices for serving the upstream payload bytes:

- **Mirror.** Copy upstream's `data/` shards for delegated targets into
  the derivative's own `data/` tree. Costs storage; gives the derivative
  full control over uptime and CDN configuration. Reproducibility-as-
  recovery still holds (anyone can rebuild and compare).
- **Redirect.** Serve a 302 (or write a CDN rewrite rule) for delegated
  `data/<sha>` lookups, pointing at upstream's URL. Costs no storage;
  inherits upstream's availability.

The choice is per-derivative operational policy, not a catalog field.
The TUF metadata is unaffected either way: the manifest's per-file
hashes verify the bytes regardless of which host served them.

A pragmatic default for v1: redirect. A derivative that wants
independence later can switch to mirror without touching the trust
model.

## Recipe-side: what does the derivative actually rebuild?

A derivative's recipe registry only needs to list the recipes it
*overrides or adds*. Recipes the derivative consumes from upstream
verbatim need no entry -- the derivative is consuming the *output bytes*
via the release repo delegation, not the recipe.

A derivative that wants to also keep upstream's recipes around (for
auditability, or to be able to rebuild them later if upstream
disappears) can list them in a federated registry pointing at upstream
recipe URLs. That registry is separate from the override registry; one
catalog can declare both.

```toml
# Derivative's catalog
[[recipe_registry]]
name         = "mydistro-overrides"
git_url      = "https://example.com/mydistro-recipes.git"
ref          = "refs/heads/main"
shape        = "federated"
publishes_to = "mydistro-stage1"

[[recipe_registry]]
name         = "ur-mirror"            # optional, audit-only
git_url      = "https://example.com/ur-recipes-mirror.git"
ref          = "refs/tags/v2026.05"
shape        = "federated"
publishes_to = "mydistro-audit-stage"      # separate stage, not promoted
```

The override registry's recipes can pull `[build_deps]` that *resolve
against the unified release repo view* -- which means a derivative that
forks `glibc` builds it against upstream's `gcc`, `binutils`, etc.,
without forking those recipes too. This is the property that makes
"small overlay" actually small.

## Image-side: a derivative's compose runs

Image registries don't need any new fields. The
[`images.md`](images.md) `repo_snapshot` field already names a release
repo; it just needs to name *the derivative's* release repo, whose
delegations transparently include upstream.

```toml
[registry]
name          = "mydistro-images"
repo_snapshot = "mydistro-release@2026-06-01"   # union view, not upstream
```

`pkg-resolve` (which compose-registry drives) reads the unified
`targets.json` and walks closures normally. It does not know or care
which entries came from delegation versus from the derivative's own
key.

## Worked example: "kernel from A, compilers from B, GNOME on top"

Goal: a derivative distro `mydistro` that

- consumes most of the upstream Ur Project verbatim,
- swaps the kernel stream for one maintained by `kernel-org-fork`,
- swaps the compiler toolchain (gcc + binutils + glibc) for builds by
  `toolchain-vendor`,
- adds a curated GNOME image set.

`mydistro-catalog`'s `catalog.toml`:

```toml
[catalog]
name     = "mydistro"
schema   = 1
revision = 1
arches   = ["x86_64"]

[catalog.signing]
owner_key_fingerprint = "ed25519:mydistro-key..."

[[release_repo]]
name            = "mydistro-release"
url             = "https://repo.mydistro.example/release"
tuf_root_path   = "trust/mydistro-release.root.json"
tuf_root_sha256 = "..."

# The upstream Ur Project: everything not overridden below.
[[upstream_repo]]
name              = "ur-main"
url               = "https://repo.ur.example/release"
tuf_root_path     = "trust/ur-main.root.json"
tuf_root_sha256   = "..."
delegate_into     = "mydistro-release"
delegate_prefixes = [ "pkgs/" ]
priority          = 10

# Kernel from kernel-org-fork: their signed kernel-lts and kernel-vm.
[[upstream_repo]]
name              = "kernel-org-fork"
url               = "https://repo.kernel-org-fork.example/release"
tuf_root_path     = "trust/kernel-org-fork.root.json"
tuf_root_sha256   = "..."
delegate_into     = "mydistro-release"
delegate_prefixes = [ "pkgs/kernel-lts/", "pkgs/kernel-vm/" ]
priority          = 50

# Toolchain from a vendor.
[[upstream_repo]]
name              = "toolchain-vendor"
url               = "https://repo.toolchain-vendor.example/release"
tuf_root_path     = "trust/toolchain-vendor.root.json"
tuf_root_sha256   = "..."
delegate_into     = "mydistro-release"
delegate_prefixes = [ "pkgs/gcc/", "pkgs/binutils/", "pkgs/glibc/" ]
priority          = 50

[[recipe_registry]]
name         = "mydistro-recipes"             # may be empty or small
git_url      = "https://example.com/mydistro-recipes.git"
ref          = "refs/heads/main"
shape        = "federated"
publishes_to = "mydistro-stage1"

[[image_registry]]
name      = "mydistro-gnome"
git_url   = "https://example.com/mydistro-image-gnome.git"
ref       = "refs/tags/v2026.06"
shape     = "federated"
consumes  = "mydistro-release@2026-06-01"

[[stage_repo]]
name              = "mydistro-stage1"
tuf_root_path     = "trust/mydistro-stage1.root.json"
tuf_root_sha256   = "..."
retention_runs    = 10
retention_days    = 30

[signing]
farm_url = "https://sign.mydistro.example"
```

Priority resolution:

- `pkgs/kernel-lts/*` is claimed by both `ur-main` (priority 10)
  and `kernel-org-fork` (priority 50). Higher wins; the kernel-org-fork
  delegation answers.
- `pkgs/gcc/*` is claimed by both `ur-main` and
  `toolchain-vendor`. Toolchain-vendor wins.
- `pkgs/firefox/*` is claimed only by `ur-main`. Upstream answers.
- A package the derivative builds itself (say `pkgs/mydistro-tool/*`)
  appears in the derivative's own `targets.json` directly; the
  terminating-false delegation check finds it before falling through.

The derivative runs build farm capacity proportional to what they
override -- if `mydistro-recipes` is empty, the farm needs to do
nothing; the orchestrator's job reduces to "fetch metadata, refresh
delegated targets, sign timestamp, publish."

## Catalog validation rules (additions)

[`catalog.md`](catalog.md)'s validation rules gain:

- Every `[[upstream_repo]]` has a `name` unique across `[[stage_repo]]`,
  `[[release_repo]]`, and `[[upstream_repo]]`.
- Every `delegate_into` resolves to a declared `[[release_repo]].name`.
- Every `delegate_prefixes` entry is a non-empty string ending in `/`.
- `tuf_root_path` exists under `trust/` and matches `tuf_root_sha256`.
- No two `[[upstream_repo]]` entries delegating into the same release
  repo share the same `priority` *and* an overlapping prefix (would be
  non-deterministic resolution; refuse rather than pick).
- `priority` is a non-negative integer.

The `catalog` crate gains an `UpstreamRepoEntry` type alongside the
existing entries and surfaces these as typed errors.

## Trust model details

Three keys are in play:

- The **derivative's release-targets key**: signs the derivative's own
  `targets.json` (including the delegations block).
- The **upstream's release-targets key**: signs the delegated
  `targets.json` files for the prefixes upstream owns.
- The **derivative's catalog-owner key**: signs `catalog.toml`,
  including the `[[upstream_repo]].tuf_root_sha256` declaration that
  authenticates the upstream's root.

A client installing from the derivative pins only the derivative's
release-root pubkey. Trust in upstream flows transitively through:

1. derivative-root signs derivative-targets;
2. derivative-targets's delegation block names upstream's targets pubkey
   by id and includes its key material;
3. derivative's catalog-owner key (offline) attested upstream's TUF
   root hash, which the derivative-targets-key holder validated before
   embedding upstream's pubkey.

Step 3 is the trust handoff: the derivative's *operational* judgment
that "yes, this upstream key really is upstream's" is made once, at
catalog edit time, by a human who fetches the upstream root through a
trusted channel and hashes it. After that, the chain is mechanical.

Rotation:

- **Upstream rotates targets key**: derivative observes upstream root
  rotation, updates `trust/ur-main.root.json` in their catalog,
  commits a catalog revision, re-signs. One catalog commit per rotation.
  No client-side action.
- **Derivative rotates targets key**: standard TUF rotation in the
  derivative's release repo. Upstream is unaffected.
- **Derivative drops an `[[upstream_repo]]`** (vendor breakup): clients
  fetching the next derivative `timestamp.json` lose access to the
  delegated targets cleanly; the derivative is now responsible for
  serving anything formerly delegated, or those packages cease to be
  installable from the derivative repo.

## Snapshot consistency

A delegated `targets.json` is a separate file with its own
`spec_version`, `version`, and (transitively) consistency requirements.
The derivative's `snapshot.json` includes hashes of all delegated
targets files, not just the derivative's top-level one. When upstream
publishes a new `targets.json` revision, the derivative must:

1. Re-fetch the upstream `targets.json`.
2. Validate against the pinned upstream root.
3. Republish it under the derivative's `metadata/` tree.
4. Bump the derivative's `snapshot.json` to reference the new hash.
5. Bump the derivative's `timestamp.json` to reference the new snapshot.

This is a small daemon job (call it `federation-sync`), runnable on a
cadence (every minute, every hour -- per derivative operational policy).
It needs only the upstream root pubkey hash from the catalog plus
network access; it does not need a signing key (it republishes
upstream's signed bytes verbatim and re-signs only the *enclosing*
snapshot + timestamp with the derivative's keys, which are already used
for routine signing).

The cadence is the rollback-attack window. v1 default: 1 hour. v0
operators of derivatives can tune per their threat model.

## Reproducibility implications

The derivative inherits upstream's reproducibility:

- A package delegated from upstream has its source in upstream's recipe
  tree. Anyone can fetch that recipe tree, rebuild, and compare against
  the upstream-published bytes the derivative is serving.
- A package the derivative overrides has its source in the derivative's
  recipe tree. Same property, different tree.

This means the recovery story
([`reproducibility-as-recovery`](distribution-principles.md#reproducibility-as-recovery))
extends to derivatives naturally. A user verifying a `mydistro` install
can verify each package against whichever recipe tree actually built
it; the derivative's catalog records, per upstream, which recipe
registry corresponds.

A useful convention (not required by schema, but documented here): each
`[[upstream_repo]]` SHOULD have a paired `[[recipe_registry]]` with the
same `name` and `shape = "federated"`, pointing at the upstream's
recipe-registry git URL, with `publishes_to = "<audit-stage>"`. That
gives the derivative a no-build reference checkout of upstream's
recipes for audit and rebuild-on-demand. Storage is cheap; the build
farm doesn't have to execute the audit registry unless a recovery run
is triggered.

## Multi-upstream coherence is the derivative's problem

The mechanics of N coexisting `[[upstream_repo]]` entries are clean:
TUF delegation resolves, path prefixes partition, priorities break
ties. What does **not** fall out of those mechanics is *coherence
across the upstream boundary* -- the assurance that bytes from one
upstream link, run, and behave correctly against bytes from another.

What still holds in a multi-upstream derivative:

- **Per-package signatures.** Each delegated `.pkg-meta` is verified
  against the upstream that signed it.
- **Per-file hashes.** Payload integrity is preserved end-to-end.
- **Per-package reproducibility.** A user can fetch the originating
  recipe from whichever upstream built each package and byte-compare.

What does **not** hold automatically:

- **ABI compatibility across the boundary.** Upstream A's `kernel-lts`
  was built against A's `glibc`. If the derivative delegates `kernel-
  lts` to A but `glibc` to B (or to the derivative itself), there is
  no compose-time check that A's kernel headers, syscalls, or build-
  time ABI assumptions match what B's `glibc` actually exposes.
  pkg-resolve walks `Requires` edges and confirms presence; it does
  not reason about symbol-level compatibility.
- **Coherent build snapshots across upstreams.** Each upstream pinned
  its own snapshot of *its* dependencies at build time. A derivative
  combining two upstreams gets one snapshot of A plus one snapshot of
  B -- those two snapshots were never tested together.
- **Trigger-set agreement.** Cache-regeneration triggers
  ([`triggers.md`](triggers.md)) assume a fixed system-level ruleset.
  If two upstreams disagree on what counts as a trigger-worthy path,
  the derivative inherits whichever ruleset compose-* picks; the other
  upstream's expectations may silently lapse.
- **Default-config agreement.** `/usr/share/factory/` entries from two
  upstreams can collide on the same `/etc/<file>` target. The
  classify rules are per-package; collisions surface at compose time,
  not at delegation time.

How a derivative manages this in practice:

1. **Social baselines.** Pick upstreams that publish against a shared
   ABI baseline by agreement -- for instance, an upstream toolchain
   vendor that explicitly tracks ur-main's glibc snapshots. The
   coherence guarantee then lives in the upstream's release notes, not
   in the catalog schema.
2. **Override the boundary packages.** If A's kernel needs B's glibc
   to be at exactly the version A built against, the derivative
   forks one of them into their own recipe registry and rebuilds.
   This is the override path the rest of the design already specifies;
   the only thing federation adds is making it explicit that *some*
   such overrides are mandatory when upstreams disagree.
3. **Audit registries.** The convention from
   [Reproducibility implications](#reproducibility-implications) of
   pairing each `[[upstream_repo]]` with a mirror `[[recipe_registry]]`
   pointing at the upstream's recipes -- when run on demand against
   the unified view, this surfaces ABI drift by producing a rebuild
   that *can* be byte-compared. Drift in the comparison is the
   warning signal.
4. **Image-level pinning as a soft check.** An image's
   `[packages].needed` list plus a pinned `repo_snapshot` resolves to
   a specific closure on a specific date. Composing that image
   against a different snapshot (e.g., after an upstream pushes a new
   glibc) is a deliberate operator decision; the derivative can hold
   the snapshot to delay exposure to upstream churn until they have
   tested the new closure.

This is not an Ur Project-specific weakness. RHEL + EPEL, Debian + third-
party repos, NixOS overlays, Arch + AUR -- every system that allows
mixed-provenance package consumption inherits the same problem. The
architecture's job is to make the mechanics safe and the provenance
visible; the coherence judgment is operational and lives with whoever
curates the catalog.

A future-work hook worth keeping in mind: the
[`autobuilder-abi-symbols`](../components/autobuilder-abi-symbols.md)
filter that prunes ABI rebuild blast radius is, structurally, the
same kind of analysis a federation-coherence check would need to run.
A v2 `federation-check` tool that takes a unified catalog, resolves
the cross-upstream closure, and reports symbol-level mismatches across
delegation boundaries is the natural next step -- spec'd separately
when there is a real multi-upstream derivative asking for it.

## Manifest schema across upstreams

Every repo in a client's chain is read by one `pkg`, so the manifest
schema a chain can carry is bounded by the `pkg` that reads it, wherever
that `pkg` comes from (see [manifest-schema.md](manifest-schema.md)).
Three rules follow:

- **An upstream publishes no higher than the `pkg` its consumers run.**
  A repo carrying a manifest above the chain's `pkg` stops every
  `upgrade` and `install` on that client until a newer `pkg` is
  installed or the repo is parked (`pkg repo disable`). A third-party
  repo layered on the Ur Project's therefore stays at or below the
  schema the Ur Project's published `pkg` reads, and raises it only
  after that `pkg` has shipped.
- **A derivative that ships its own `pkg` owns the floor.** When a
  catalog overrides `pkg`, its build is what `sudo pkg upgrade pkg`
  installs, so it must read every schema its upstreams publish before
  they publish it. A derivative that lags strands its own users, not the
  upstream's.
- **A federated build base stops rather than skips.** `dispatch
  base-sync` parses every mirrored manifest with the dispatcher's own
  `pkg-format`. One it cannot read fails that upstream's sync, and the
  base stays at the last version that synced and validated whole. The
  derivative's build stack is upgraded before its upstream raises the
  schema, exactly as an end-user `pkg` is.

Each repo retires its v1 resolve-index on its own schedule; until it
does, it cannot publish above schema 1, so no upstream can raise the
schema by accident.

## Brand and identity

A derivative is asked, not required, to choose its own name. What
separates it is cryptographic, not legal: the TUF root and catalog owner
key are different by construction. Beyond that, the derivative is free:

- Their own catalog is signed by their own key.
- Their own release repo is signed by their own key.
- Their own image registry can carry their own theming, defaults,
  branding.
- Clients install from `repo.mydistro.example` and the install UX shows
  "mydistro," not the upstream's name.

Per-package provenance remains visible (verifiable) -- a `pkg
provenance <name>` introspection would surface which delegation served
a given package's manifest. This is useful for "is this glibc from
upstream or from my vendor?" debugging and for compliance audits.

## Operational shape of a derivative

A derivative project, end-to-end:

1. Generate an offline catalog-owner key + an online release-targets
   key. Stand up a signing endpoint.
2. Fork or write a small recipe registry containing only override and
   additional recipes. May be empty initially.
3. Author an image registry containing the derivative's deployment
   shapes.
4. Author a catalog declaring: own release_repo, own stage_repo, own
   recipe registry, own image registry, and N `[[upstream_repo]]`
   entries for the upstreams to be consumed.
5. Build a custom orchestrator binary with the catalog-owner key
   fingerprint compiled in (per [`catalog.md`](catalog.md) trust
   bootstrap; this is unchanged).
6. Run the orchestrator. It walks the recipe registry (builds local
   overrides), runs `federation-sync` to refresh delegated targets,
   composes images, publishes.
7. Operate. Catalog edits roll forward like any other catalog change.

The smallest viable derivative -- one image, one upstream delegation, no
recipe overrides -- is a one-person project that runs no build farm.

## Anti-patterns

- **Re-signing upstream packages without delegation.** Strips the
  upstream signature, breaks reproducibility-as-recovery (clients can't
  cross-verify against upstream bytes anymore), and creates a forged-
  provenance hazard ("mydistro signed glibc" makes it look like
  mydistro built it, when they didn't). Delegation, not re-sign.
- **Overlapping prefixes at the same priority.** Non-deterministic
  resolution. Validation refuses it; pick distinct priorities.
- **Embedding upstream root pubkey bytes inline in the catalog instead
  of `trust/<name>.root.json` + hash.** Defeats the catalog-load
  validation flow and creates a mutation surface no one is watching.
- **`delegate_prefixes = ["**"]` or other wildcards beyond path
  prefixes.** Keep delegations to path-prefix matching; anything more
  general invites overlap bugs and obscures provenance.
- **A derivative whose own release repo is empty and whose only
  function is to staple together upstream repos.** Fine if intentional
  (rebrand-only fork), but suspicious -- the derivative is paying full
  ongoing maintenance cost for a static config that a documentation
  page would serve equally well. Surface the smell; do not refuse.
- **Skipping the `federation-sync` cadence.** A stale derivative
  timestamp lets upstream rollback attacks succeed against the
  derivative's clients. Operate `federation-sync` like a service, not
  a manual chore.
- **A derivative that consumes a different upstream's snapshot for
  recipes than for delegated targets.** "Build my override against
  upstream's gcc-13, then publish targeting upstream's gcc-14
  delegation" produces packages that link against a `glibc` they were
  not built against. Pin one snapshot of upstream per build cycle.
- **Treating multi-upstream delegation as automatically coherent.**
  TUF delegation makes the mechanics safe; it does not make the
  *bytes* compatible. A derivative that delegates `kernel-lts` to one
  upstream and `glibc` to another inherits whatever ABI agreement
  exists between those upstreams' release cycles. See
  [Multi-upstream coherence](#multi-upstream-coherence-is-the-derivatives-problem).
  Catalog authors must do this analysis themselves; the schema cannot.

## What's deliberately not here

- **Catalog federation (one orchestrator reading N catalogs).** Out of
  scope. A derivative writes their own catalog that *delegates* upstream
  trust; the orchestrator still consumes one catalog. The trust handoff
  is at repo level, not catalog level.
- **Promotion across catalogs.** A derivative cannot "promote upstream
  artifacts into my release repo" -- they delegate them. If a derivative
  needs *byte ownership* (their CDN serves the bytes, their key signs
  them), the right answer is mirror + rebuild + re-sign, which means
  becoming a fork rather than a derivative.
- **Per-package selective delegation.** Delegation is path-prefix only.
  "I want upstream's `firefox` v140 but not v141" is not expressible at
  the trust layer; if a derivative wants to pin upstream versions, they
  pin their `repo_snapshot` for the relevant images and accept that
  newer upstream versions become invisible until the snapshot pin
  rolls.
- **Multi-arch delegation.** v0 is x86_64 only. When aarch64 lands, an
  `[[upstream_repo]]` entry implicitly covers all arches the upstream
  publishes; a derivative that wants different upstreams per arch needs
  per-arch entries, which the schema will support via a small extension
  (`arches = ["x86_64"]` on the entry).
- **Image-level cross-registry slice stacking.** Still out of scope per
  [`images.md`](images.md). Federation at the repo layer does not
  unlock it; that is a compose-side question.
- **Re-signing as a delegation mode.** Some federations want the
  derivative to vouch for every upstream byte they ship. v1 does not
  offer that; v2 may, via a `re_sign = true` field on `[[upstream_repo]]`
  that has the derivative's targets key co-sign the delegated targets
  file in addition to (not replacing) upstream's signature. Deferred
  until a real consumer asks.
- **A formal principle slug.** "Derivatives are a first-class
  consumer" deserves a `derivatives-first-class` slug in
  [`distribution-principles.md`](distribution-principles.md) once this
  design is committed; the slug is intentionally not added here so
  this draft stays self-contained.

## Open questions

- **Upstream root rotation discovery.** The derivative's catalog
  attests an upstream root by hash. When upstream rotates, *how* does
  the derivative learn the new hash? Out-of-band today (read the
  upstream release notes; fetch the new root via HTTPS; commit). A
  small TOFU-with-cross-sign helper in `pkg-tuf` would let the
  derivative's `federation-sync` auto-detect rotations within an
  upstream-controlled trust window. Worth scoping but not blocking v1.
- **Conflict surfacing in `pkg` UX.** When two upstreams claim the
  same path at different priorities, the loser is silently shadowed.
  Should `pkg install` surface "this package is available from N
  upstreams; serving from <name>"? Probably yes, behind a `-v` flag;
  not a v1 blocker.
- **Reproducibility of delegated targets republication.** The
  derivative's `metadata/<role>.json` files are *copies* of upstream
  bytes. Byte-identical republication is trivial in the happy case;
  edge cases (compression normalization, JSON canonicalization
  differences across TUF implementations) need a small conformance
  test in `pkg-tuf`. Track as a `pkg-tuf` task once federation lands.
- **Cross-upstream ABI coherence checking.** A v2 `federation-check`
  tool that resolves the unified closure across delegation
  boundaries and reports symbol-level mismatches would make the
  multi-upstream coherence story tractable for derivatives that
  cannot rely on social baselines. Structurally similar to
  [`autobuilder-abi-symbols`](../components/autobuilder-abi-symbols.md);
  spec when a real multi-upstream consumer exists. Not a v1 blocker
  -- the v1 doc admits the gap and tells operators to manage it
  manually.
