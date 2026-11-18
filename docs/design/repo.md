# Repository layout

Static files only. No dynamic API. CDN-natural. Mirrors are `rsync`.

This document covers the **release** repository -- the long-retention, release-key-signed, CDN-fronted source that `pkg install` resolves against. The **staging** counterpart, where the autobuilder pipeline publishes in-flight artifacts before promotion to release, lives in [`stage-repo.md`](stage-repo.md). Both share this on-disk shape; they differ in trust root, retention, and exposure.

## Layout

```
repo.example.com/
  metadata/                                    # TUF + .json control files
    timestamp.json                             # the ONLY file ever rewritten in place; short TTL
    <N>.root.json                              # 1.root.json, 2.root.json if rotated, ...
    <V>.snapshot.json                          # named for the version timestamp.json pins
    <V>.targets.json                           # signed CURRENT set + archive pointer
    <sha256>.pins.json                         # name -> current N-V-R; release-key; TUF target
    <sha256>.provisional_pins.json             # same schema; dispatcher/stage-key; pre-curation
    <sha256>.archive.json                      # full N-V-R enumeration (history); TUF target; cold
    <sha256>.sets.json                         # set name -> member list; TUF target; ungated (see package-sets.md)
    <sha256>.resolve-index                     # advisory resolution index, v1 container; TUF target
    <sha256>.resolve-index.v2                  # the same entries, v2 container (per-entry schema); TUF target
  pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/
    pkg-meta                                   # immutable; long-cache
  data/<sha[:2]>/<sha[2:4]>/<sha>             # content-addressed; immutable
  sources/<sha[:2]>/<sha[2:4]>/<sha>          # upstream source archives; content-addressed; immutable
```

Every path except `metadata/timestamp.json` is write-once: its bytes never change after the first write, and it is removed only by GC. See "Consistent snapshots" below. The unprefixed legacy names (`snapshot.json`, `targets.json`, `archive.json`, ...) are still written during the transition described there.

## Path-safe encoding of `<subpkg>`

The `<subpkg>` segment is the *logical* name of the subpackage (e.g. `bin`, `lib`, `lang/en@boldquot`). The on-disk path component is the encoded form: each `/`-separated piece is rewritten so every byte outside `[A-Za-z0-9._-]` becomes `\xNN` (lowercase hex of the byte). `/` is preserved as the path separator so namespace nesting (`lang/<locale>`) shows up as nested directories.

Examples:
- `bin`                        -> `bin`                               (identity)
- `lang/en`                    -> `lang/en`                           (identity)
- `lang/en@boldquot`           -> `lang/en\x40boldquot`               (encodes `@`)
- `lang/en_US.UTF-8@boldquot`  -> `lang/en_US.UTF-8\x40boldquot`      (encodes `@`)
- `a\b`                        -> `a\x5cb`                            (encodes backslash)

Round-trip: `decode(encode(s)) == s` for every logical name; `encode(decode(s)) == s` for every well-formed encoded path. `.` and `..` are rejected as path components on decode; on the encode side `pkgs_path` / `pkgs_target_key` refuse an empty or `.`-leading subpkg segment, and a name, version or arch that is empty, contains `/` or `\`, or begins with `.`, before encoding.

The encoding is implemented in `repo-layout::{encode_subpkg_path, decode_subpkg_path}` and applied automatically by `repo_layout::pkgs_path` / `pkgs_target_key`. Writers MUST go through those helpers; readers that reconstruct a logical subpkg name by walking the directory tree (rather than reading it from a `pkg-meta` manifest) MUST `decode_subpkg_path` each path component before comparison or re-use.

This decouples the manifest's `subpkg` field (logical, POSIX-locale-friendly) from filesystem-path safety (traversal-free, no characters that confuse globs / shells / older `pkg-meta` validators). Validation of the manifest field policies only the logical shape: non-empty, no NUL / control bytes, no component that is empty or begins with `.` (so no `.`/`..`), max 256 bytes; any other character is accepted because the encoder makes it path-safe.

## Why split metadata from payload

- **`pkgs/`** is name-addressed (browseable: `ls pkgs/gcc/lib/` returns all versions of that subpkg).
- **`data/`** is content-addressed and referenced by hash from `pkg-meta`.
- A package whose payload bytes are unchanged across releases (recompose, rebuild without changes, repackage) shares one `data/` blob.
- Metadata fetches (search, dep resolution) never touch payload bytes.

## Why two-level shard prefix on `data/`

`data/<first-2-hex>/<next-2-hex>/<full-sha>` gives 65,536 directories at the leaf level. Prevents flat-dir blowup (filesystem and CDN perform poorly with millions of entries in one directory).

## Sources tree

`sources/<sha[:2]>/<sha[2:4]>/<sha>` is a fourth content-addressed store, holding the exact upstream source archives each package was built from. It exists to (1) aid offline reproduction builds, (2) back a `pkg provenance download-sources` consumer command, and (3) satisfy the GPL "provide the corresponding source" obligation without depending on upstream URLs staying live.

- **Content-addressed, self-verifying.** The blob's sha256 is both its address and its integrity check -- the same sha the recipe `[[source]]` pins and the signed provenance record carries. A consumer fetches `sources/<sha>` and trusts it once the bytes hash to the sha named in a signature-verified record.
- **Not a TUF target.** Like `provenance/` and `license-refs/`, the source store is stage-key-provenanced by content address, not enumerated in `targets.json`. A signed source index could layer on later (as `pins.json` layered onto `data/`); it is not required for integrity.
- **A separate namespace from `data/`, deliberately.** Sources are not installable payloads and are never referenced by a `pkg-meta`'s `payload.sha256`, so folding them into `data/` would break the "every `data/` blob is manifest-referenced" invariant that `data/` GC relies on. They keep their own GC roots and retention.
- **GC roots = the provenance records' declared source shas** (each build's schema-3 `[[source]]` plus the primary `[recipe].source_sha256`). A `sources/` blob no record pins is an orphan. Effect: a source is retained as long as any build that consumed it still has a provenance record -- which is as long as any package built from it is published.
- **Retention is extremely lazy and license-differentiated**, because the corresponding source of a distributed binary must outlive the binary. The long window rides the provenance *record*, not the blob: a stub-less (retracted / superseded) record is held past the short data-GC window while it still roots a source inside that source's license window -- **2 years for copyleft** (all copyleft families: GPL, LGPL, AGPL, GFDL, MPL, EPL, CDDL, ...) and **6 months for everything else** (permissive, or an unknown / unclassifiable SPDX). While the record is held its source is not an orphan and survives; once the window elapses the record reaps and the source follows on the next pass. Both windows are configurable (`repo_server::Repo::gc_with_source_retention`; defaults `DEFAULT_SOURCES_COPYLEFT` / `DEFAULT_SOURCES_OTHER`).
- **The retention clock is the build's `published` wall-clock time** (a field on the provenance record's `[buildroot]` header), NOT `source_date_epoch` -- the latter is a canonical/artificial epoch pinned for reproducibility and says nothing about when the build was published. The package's license (the `spdx` on each `[[source]]` entry) is what classifies copyleft vs other, captured on the record at publish so a source stays classifiable after every package built from it is gone.
- **Read before upstream.** Anything that needs a pinned archive the store already holds takes it from here rather than its upstream URL, so a moved, expired or vanished upstream never blocks work on bytes already published: the dispatcher seeds its fetch cache from every stage repo's `sources/` before a build and before a source diff, designer's pre-build malware and license gates read it before downloading, and `pkg provenance rebuild` replays from it offline. Every reader hashes the bytes against the pin; a copy that does not match is never used.
- **Published by reflink.** The dispatcher's fetch cache is already `<sha[:2]>/<sha[2:4]>/<sha>`-sharded, so publishing a source is a reflink-or-copy of an identical relative path (near-free on a CoW filesystem, a full copy otherwise). In-tree recipe sources (patches, local files) are not published here; they live in the recipe tree.

## Record-rooted auxiliary stores

`recipes/`, `license-refs/` and `policies/` share the same `<store>/<sha[:2]>/<sha[2:4]>/<sha>` shard, the same "sha is address and integrity check" trust model, and the same non-TUF-target status as `sources/`. What they share with each other and *not* with `sources/` is their liveness rule, which is why they are one mechanism (`repo_server::AuxStoreReport`) rather than three:

- **GC roots = whatever the provenance records on disk pin**, one extractor per store: `recipes/` from `[recipe].recipe_bundle_sha256` (schema 5), `license-refs/` from `[[license_ref]].sha256` (schema 2), `policies/` from `[buildroot].probe_policy_sha256` (schema 6; every policy including the builtin from schema 7). A blob no record on disk pins is an orphan.
- **No license dimension, so no long window.** These are build *inputs* -- a recipe bundle, a reference licence text, a flag contract -- not the corresponding source of a distributed binary. They reap on the short `min_age` window like `data/` orphans, and the 2-year/6-month retention that holds a copyleft tarball has nothing to say about them.
- **An empty pin is not a pin.** `probe_policy_sha256` is empty when the build ran on the compiled-in default policy, which is in version control. It must not become a GC root and is not a dangling reference; `validate()` treats the two cases separately.
- **Missing is reported, not just orphaned.** A record pinning a blob the store cannot produce is surfaced as `AuxStoreReport::missing`. That is the failure an offline `pkg provenance rebuild` hits, so it is worth seeing before someone tries.

As with `sources/`, roots come only from records that *parse*, and a record being reaped in the same pass still roots its blobs for that pass -- the blob orphans and reaps on a following one.

## Pins, the current set, and the archive split

`targets.json` originally enumerated *every* published `<name>/<subpkg>/<ver>/<rel>/<arch>` as a signed target. That set grows without bound: every rebuild bumps a release and appends a key (acl alone reached ~150). Because `targets.json` sits on the client's update hot path, unbounded growth there is a scaling defect. The layout therefore splits the signed target set into a small hot **current set** and a cold **archive**, and adds an explicit **pins** pointer.

### The pin is a named pointer

A **pin** is the single current `N-V-R` for a package name `N` within one repo. It is authoritative -- a named pointer set by the producer, *not* derived by max-over-repo. The current version *is* the pin; older versions still exist (in the archive) but are never "current". Consequences:

- **Downgrade and upgrade are one operation: "move to current".** A client follows the pin wherever it points, up or down. A pin that resolves below an installed version is a legitimate move, never refused.
- **One pin per (name, repo).** No "latest stable / latest dev" fan-out; a repo has exactly one current `N-V-R` per name. Parallel release lines -- a rolling stream and an LTS stream -- are separate *repos*, each with its own single pin, never two pins inside one.
- **Pins never cross repos.** A repo's pin *map* describes only its own contents; it never contains a lower repo's packages, and the repo floor chain is never resolved into it. Cross-repo layering (a stack where one repo overlays another) is resolved by the *consumer* reading each configured repo's pins, not baked into any single repo's pin map.
- **A repo does declare its own position, though.** The pins file carries a top-level `consumes` array naming the repos this one sits on top of, by repo name, highest-precedence consumed repo first. Declaring the edge is not resolving it: the map stays repo-local, and the consumer still does the layering. Without it a client cannot order its chain at all, and has to be told the layering out of band -- per machine, by hand, and silently wrong the moment the server's graph changes. The key is omitted entirely for a root repo, so its bytes (and TUF hash) are unchanged. See "Declaring the consume edge" below.
- **A pin can say which manifest schema it needs.** A pin whose current manifests derive above schema 1 carries `"schema": N`, the highest among the name's subpkgs, so a client that reads only pin files learns that it needs a newer pkg for the name without fetching the index. No other pin carries the key, so a schema-1 repo's pin file is byte-identical to before. See [`manifest-schema.md`](manifest-schema.md).
- **A pin file can name the oldest pkg that may plan from the repo.** The same roll derives the repo's floor from its current manifests against the client-rule table and writes it as a top-level `"min_pkg": "x.y.z"`, or leaves the key out when the content relies on no client-rule change. See [`manifest-schema-register.md`](manifest-schema-register.md), "Deriving the floor".
- **Convergence is identity, not comparison.** A client follows the pin by asking "is this the artifact the pin names?", never "is this newer than what I have?". Identity is the payload digest, because the N-V-R label is not unique: two repos in a stack publish genuinely different builds under one N-V-R (Base and Common both ship `expect 5.45.4-8`, differing in `bin`, `lib` and `debug`), and a rebuild often reproduces byte-identical payloads across a release bump. So moving between repos at an identical N-V-R is real work, and a downgrade needs no special case.
- **A release bump that reproduced identical bytes is metadata work, not zero work.** The digest decides whether *payload* work is needed, and there none is: no fetch, no extraction, no unlink. It does not decide whether the transaction is empty, because the consumer's installed manifest is also the record its *next* resolution reads, and a `package` require pinned with `=<version>` is matched against the label in that record, not against the digest. A consumer that follows the pin without rewriting the label ends up with one subpackage claiming a version its sibling requires by `=` and does not have -- a state no later transaction can repair, since convergence keeps seeing the digest it wants and an install holds what it is not converging. See [`../components/pkg-resolve.md`](../components/pkg-resolve.md) for how the resolver expresses this (an upgrade pair whose two sides share a digest) and [`../components/pkg-install.md`](../components/pkg-install.md) for how the consumer applies it.
- **The repo lags the registry, deliberately (built-ness gating).** The registry's pin is intent and moves when a recipe is committed; the pointer only ever names an N-V-R this repo has actually published, so it lags until the build lands. A registry pin to a version this repo has not built leaves the name's pointer where it was rather than withdrawing it: the pointer never names an unbuilt N-V-R (a consumer that follows it never `404`s), and never withdraws a name that has something to serve. The lag closes when the build lands. See "Producing the provisional set" below.

### `targets.json` (current) vs `archive.json` (history)

- **`targets.json` -- the signed current set.** Its target entries are exactly the pinned current `N-V-R` per `(name, subpkg, arch)`, with hashes. Bounded by the size of the current distribution surface; it does *not* grow with rebuild churn (a release bump replaces a package's current keys, it does not append).
- **`archive.json` -- the full enumeration.** Every `N-V-R` ever published, with hashes -- structurally the old unbounded target map, demoted to a single hash-pinned target entry inside `targets.json`. Clients fetch it only for history-spanning work (cross-version search, audit, provenance, rollback to a specific old release).

This makes the update path cheap and the search path expensive, by design:

```
update  (hot):  timestamp -> snapshot -> targets(current)           # bounded, cacheable
search  (cold): ... + fetch archive.json, verify vs its pinned hash # unbounded, on demand
```

Bounded is not the same as small, and the current set outgrew the hot path on its own; see "`current.json`" below.

`archive.json` needs no separate signature or TUF role: its hash sits in the re-signed `targets.json` on every roll, so it inherits integrity (hash) and freshness / rollback-resistance (targets version bump + timestamp/snapshot) from the small signed role. This works within the four-role TUF model (`root`/`targets`/`snapshot`/`timestamp`); no delegated-targets support is required in `pkg-tuf`.

### `current.json` -- the current set is one demotion short

Splitting history out of `targets.json` bounded it; it did not make it small. Measured against `Sandcastle/Common`, 2026-09-21:

| file | bytes | what the update path reads |
|---|---|---|
| `timestamp.json` | 477 | all of it |
| `snapshot.json` | 479 | all of it |
| `targets.json` | 4,254,156 | 4 entries of 20,143 |
| `provisional_pins.json` | 69,952 | all of it |

20,139 of those 20,143 entries are `pkgs/**/pkg-meta` hashes, and the update path never reads one: it resolves current from the pin file, and a client that goes on to install reads manifests through `metadata/resolve-index` (one 3.1 MiB target, all 20,139 manifests) rather than per key. So `pkg check-update` transfers 4.3 MB to read 70 KB.

It pays that on **every roll**, and only on a roll -- the client's metadata cache short-circuits on an unmoved snapshot hash. The cost therefore lands exactly when the answer is "yes, there are updates", which is the wrong way round for the one command a timer runs. Measured cold at 31s against the CDN and 321s on a slow link, against 2.4s warm.

The fix is the demotion this section already performed once. **The per-manifest hash map moves out of `targets.json` into `metadata/current.json`, a single hash-pinned target entry** -- structurally what `archive.json` did for history:

```
metadata/targets.json    ~2 KB    six entries: current.json, archive.json, pins.json,
                                  provisional_pins.json, sets.json, resolve-index
metadata/current.json    ~4.2 MB  every current N-V-R's pkg-meta hash
```

The hot path becomes bounded by the *number of metadata targets*, which is six, rather than by the size of the distribution:

```
update  (hot):   timestamp -> snapshot -> targets -> pins   # ~73 KB, was ~4.3 MB
                                                            # targets.json: ~843 B
install (warm):  ... + resolve-index                        # one target, every manifest
install (exact): ... + current.json                         # only to verify a pkg-meta by key
search  (cold):  ... + archive.json                         # unbounded, on demand
```

**`resolve-index` is versioned by target name.** Its container can carry entries in a manifest schema newer than the reader, as stubs the reader recognises and reports; each container version is published under its own key (`metadata/resolve-index`, `metadata/resolve-index.v2`) so a producer serves every version a live client reads. See [`manifest-schema.md`](manifest-schema.md#the-resolution-index).

**This stays inside the four-role TUF model.** `current.json` inherits integrity from its hash in the re-signed `targets.json`, and freshness plus rollback-resistance from the targets version bump and timestamp/snapshot -- the identical argument the archive split already makes. No delegated-targets support is required in `pkg-tuf`, and the hashed-bin escape hatch under "What's still open" stays unspent.

**It is not a trade against the install path.** A `Facet::Full` command needs the per-manifest hashes and fetches them either way: 4.25 MB inside `targets.json` today, 2 KB plus 4.2 MB of `current.json` after. Net neutral there, 60x on the path that reads four entries.

**`current.json` is the only statement of the current set.** `targets.json`
names no `pkg-meta` at all: whoever asks what is current asks `current.json`,
and a repo carrying both was a transition, not the shape. One consequence is
worth stating plainly, because it is what makes every reader's rule the same
rule: a reader that resolves a `pkg-meta` key against `targets.json` finds
nothing, and finding nothing is indistinguishable from a repo with no packages
in it. There is no arrangement of the two files in which that reader is
correct, which is why the fallback below is scoped to repos that genuinely
predate the split rather than offered as a general tier.

**The fallback, and what it is for.** A reader takes `current.json` when the
repo pins one, and the `pkgs/` entries in `targets.json` when it does not.
The second case is a repo whose producer predates the split and has not rolled
since -- nothing else. Both are hash-pinned by the same signed role, so the
fallback gives up the saving and never integrity. It is not a merge: once
`current.json` is there it is the whole answer, so a key only `targets.json`
carries is not current, and an empty `current.json` means the repo publishes
nothing rather than "look in the other file".

**Readers are strict about the map.** `current.json` and `archive.json` must
be exactly `{"schema": 1, "targets": {...}}`: an unknown field, any other
`schema`, a missing `schema` or a duplicate key anywhere in the map is refused
rather than read. A change to the format is a new `schema` number. And when
`targets.json` pins `current.json`, a reader that could not get it gets an
error, not the fallback, since that repo has no `pkgs/` entries left to fall
back to.

**Transition (completed).** The writer published to both files for one
release, so a client deployed before the split kept resolving keys in
`targets.json` while the new one propagated. That is over: the writer now
publishes only `current.json`, and a client older than the split reads such a
repo as empty. Recovery, if one is ever needed, is a roll that restores the
duplicates -- the repo is the lever, not each machine.

### `pins.json` and `provisional_pins.json`

The pin pointers are also materialized as a compact `name -> N-V-R` map so a client can answer "what is current?" without parsing the current set's per-target hashes:

- **`pins.json`** -- the curated pin set, standing behind the **release** key (its hash is a target in `targets.json`). Produced by the promotion / full-signer path.
- **`provisional_pins.json`** -- the same schema, produced by the **dispatcher** and standing behind the **stage hot key**. It exists so consumers have a working "current" answer before a release signer has curated `pins.json`.

All three (`pins.json`, `provisional_pins.json`, `archive.json`) live under `metadata/` alongside the TUF role files -- they are `.json` control files, so the repo root stays directories-only and they inherit the `metadata/` cache/freshness rule. Their TUF target keys are therefore `metadata/pins.json` etc.; on disk each is stored hash-named (`metadata/<sha256>.pins.json`, see "Consistent snapshots"). They remain *targets* (hash-pinned in `targets.json`), not roles; sharing the directory is a filing convenience, not a trust change.

Both are hash-pinned targets; a client trusts them only after verifying `targets.json` and hash-checking the blob. Client preference order (see "Read model"):

```
pins.json  ->  provisional_pins.json  ->  derive from targets.json / archive.json
```

### `sets.json`

`sets.json` publishes this repo's **package sets** -- named, unversioned member lists -- as a `set name -> members` map. It is a hash-pinned target under `metadata/` (target key `metadata/sets.json`), on the same footing as the pins pointers: hash in `targets.json`, `metadata/` cache/freshness rule, no delegated role. Full semantics live in [`package-sets.md`](package-sets.md); the repo-layout facts are:

- **A near-verbatim copy of the registry's set definitions, not a gated derivation.** Unlike `pins.json` -- which lags the registry to a *built* N-V-R so a follower never `404`s -- a set makes no claim about built artifacts, so there is no built-ness gate. `sets.json` states membership as the registry declared it, and resolving each member to an N-V-R is the client's job against the pins chain. A member with no pin anywhere is a name held-and-reported, not a dangling target.
- **Ungated means content-only, not trust-free.** It is still a hash-pinned target signed into `targets.json`, so it carries the repo's key exactly as the pins pointers do; "ungated" refers only to the absence of the *built-ness* filter, not to any relaxation of signing.
- **Cross-repo membership is a union the client computes, never resolved into any one repo's `sets.json`.** Mirroring the pins rule ("pins never cross repos"), a repo's `sets.json` describes only its own set contributions. A consumer stacking repos unions the same-named sets across the chain; the map stays repo-local. See [`package-sets.md`](package-sets.md), "Cross-registry resolution."

The final tier always works because the pin set is a subset of what `targets.json` + `archive.json` already prove; the pin files are an accelerator (and, for `pins.json`, a curation), never an authority exceeding the signed target set.

### Declaring the consume edge

A repo that sits on top of others names them in a top-level `consumes` array alongside its pin map:

```json
{"schema": 1, "pins": {"openssh": {"version": "10.4p1", "release": 4}}, "consumes": ["Base"]}
```

- **Repo names, not registry names.** The repo floor chain and the registry-to-repo mapping are server-private; a client only ever sees repos. The producer publishes the chain as repo names.
- **Ordered, highest-precedence consumed repo first.** The consumer's chain is this repo, then its `consumes` in order, transitively.
- **Carried in the pins file rather than a new one**, because that file is already a hash-pinned target inside `targets.json`, so the edge inherits the targets signature and the snapshot/timestamp freshness chain with no new target entry and no TUF schema change. Both existing readers ignore unknown top-level keys, so adding it is backward compatible with clients already deployed.
- **Omitted entirely when empty.** A root repo's bytes, and therefore its TUF hash, are identical to what they were before the edge existed.
- **Sticky across rolls.** A pins reconcile that does not restate the edge preserves it; a producer clears it by publishing an explicitly empty list. Otherwise a routine pin update would quietly drop a repo out of its own stack.

The consumer prefers a repo's attested edge over any locally configured layering: a repo that states its own position outranks whatever the client's configuration guesses. Local configuration (`/etc/pkg/repos.d`, `priority`) orders only the repos that declare no edge.

### Producing the provisional set (reconcile, not max)

`repo-server` is the write primitive: it records a *supplied* pin map into `provisional_pins.json` and the current `targets.json`, and hash-pins `archive.json`. It does **not** choose versions -- max-over-repo is wrong (a repo may hold `2.4.0-3` while the registry deliberately pins the name at `2.3.2`).

The **dispatcher** supplies the pins, because it holds the registry context. It merges each roll forward onto the pointer already on disk rather than recomputing the map, so the pointer never advertises an N-V-R that would `404` (**built-ness gating**) and never withdraws a name that still has something to serve. For a name `N` the registry still carries:

```
published[N]    if this roll published N                  # the only advance
registry[N]     else if registry[N] is in the archive      # explicit re-pin / revert
observed[N]     else if observed[N] is in the archive      # hold
omit N          else                                       # never built here
```

Publishing a build is the only thing that moves a name forward. A registry N-V-R is intent -- it moves at recipe-commit time, long before anything is built -- so it reaches the pointer only once that exact N-V-R is in the archive. Recomputing the map from intent instead is a correctness bug rather than a cosmetic lag: every roll is a full replace, and the current `targets.json` keys and the resolve index both derive from this map, so a name whose bump has not built yet loses its whole current set, and the next publish of **any** unrelated package is enough to do it. A constraint-based resolve (`soname:...`, a versioned require) draws candidates only from the current set and may not fall back to the archive, so the name goes unsatisfiable while its own build is still running.

`observed` is the pointer on disk and the archive is `archive.json` (`pkgs/` keys), which holds every N-V-R the repo still has, current or superseded -- `targets.json` carries only the current set, so it is not the authority for what is built. The merge is the producer's job, applied before the map reaches `repo-server`, which records the supplied map verbatim.

**Deletion** is the registry's call, and is the one thing that still withdraws a name: a name dropped from the registry, or one whose N-V-R was retracted out of the archive, stops appearing in the computed set, and the next roll (a full replace of `provisional_pins.json`) drops it. When the set becomes *empty* -- the last name gone -- the pointer is rewritten to an empty map rather than left stale, so it never advertises a deleted package. The reconciler distinguishes an authoritatively-empty set (a readable `archive.json` with no matching builds) from an unreadable one (which it leaves alone), so a transient read failure never clears a good pointer.

A roll with no publish is therefore re-emitted for three reasons only: an explicit re-pin to an N-V-R the archive already holds, a name the registry dropped, and an N-V-R retracted from under the pointer. This is a reconcile over `(registry membership AND archive)` -- the same shape as the bump-watcher ABI reconciler. It never advances a name.

One consequence worth stating: the pointer is now state rather than a derivation, so a lost or hand-edited `provisional_pins.json` cannot be rebuilt from the registry. Reconstructing it from the archive is max-over-repo, which is exactly the rule this section forbids, so it stays an explicit operator action rather than implicit repair.

## Consistent snapshots

A client's view of a repo is one `timestamp.json` and everything it transitively pins. If the files it pins are rewritten in place, that view can come apart in three ways, and each one is a hard chain-verification failure:

- **A reader straddles a roll.** A client that reads the old `timestamp.json` and the new `snapshot.json` fails on the hash. The window is not the few milliseconds of the write: a command fetches `archive.json`, the pins or the resolve index long after `targets.json`, so the window is the whole command.
- **A mirror push cannot swap a set of files atomically.** A transport copies one file at a time, so a live mirror passes through states that match no roll the origin ever published.
- **A CDN expires files independently.** A fresh `timestamp.json` next to a stale `snapshot.json` at one edge is the same mismatch, lasting a full TTL.

The fix is the TUF consistent-snapshot rule, which every root this project writes already declares (`consistent_snapshot: true`). **`metadata/timestamp.json` is the only file that is ever rewritten in place.** Every other file is write-once, so a reader holding any timestamp that is still inside the retention window finds every byte it pins.

**Naming.**

- `timestamp.json` -- fixed name, replaced by atomic rename. The single commit point, for the origin and for every mirror.
- `<N>.root.json` -- unchanged; roots were already versioned.
- `<V>.snapshot.json` -- `V` is the version `timestamp.json` records under its `snapshot.json` meta entry.
- `<V>.targets.json` -- `V` is the version `snapshot.json` records under its `targets.json` meta entry.
- **A target whose key can name different bytes over time** is stored at `<dir>/<sha256>.<basename>`, where `<sha256>` is the hash its `targets.json` entry carries. Today that is every `metadata/` target: `pins.json`, `provisional_pins.json`, `archive.json`, `current.json`, `sets.json`, `resolve-index`. The target **key** is unchanged (`metadata/archive.json`); only the path it is fetched from changes. Code that matches on target keys sees no difference.
- **A target that is already write-once is fetched at its key.** `pkgs/**/pkg-meta` is path-immutable, and `data/` is content-addressed, so neither needs a prefix or a second copy.

**Writing a roll.** Every new write-once file (payloads, manifests, hash-named targets, `<V>.targets.json`, `<V>.snapshot.json`, any new `<N>.root.json`) goes down via tmp + fsync + rename first; `timestamp.json` goes last. Writing a versioned or hash-named path that already exists with different bytes is an error, on the same terms as path immutability. Versions strictly increase per roll, so this can only fire on a bug.

**Retention.** Every roll ends by pruning: after the `timestamp.json` rename, it removes the write-once metadata files that the new chain does not pin and that are older than `METADATA_RETENTION` (one hour). A file's age runs from the last time a roll either wrote it or superseded the chain that pinned it. Each roll resets the mtime of the chain it just replaced, so a chain that stayed current for a day still outlives its replacement by the full window. The current chain is never pruned, and neither are roots or legacy names. Pruning runs in the roll rather than in `gc`, because rolls happen far more often than `gc` passes, and a busy repo writes megabytes of metadata per roll. The window has to cover the longest client command. A mirror push copies the whole frozen chain aside in its first step, so a push does not depend on the window (see "Mirroring").

**Reading.** A client fetches `timestamp.json`, then `<V>.snapshot.json`, `<V>.targets.json`, and `metadata/<sha256>.<basename>` for a `metadata/` target, taking `V` and `<sha256>` from the parent it has already verified. When a hash that a role pins does not match, the client restarts the refresh once from a fresh `timestamp.json` before failing. Against a consistent-snapshot repo that can only happen through the transition fallback below or a misbehaving cache. The retry never accepts bytes that fail verification; it only fetches them again.

**Transition.** Repos and clients deployed before this rule use the unprefixed names. Until the legacy names are retired:

- The writer writes both, in this order: the write-once names, then the legacy names, then `timestamp.json`. Old clients keep working, and keep today's race.
- A client that gets a 404 on a versioned or hash-named path falls back to the legacy name. The bytes are verified against the same pinned hash either way, so the fallback gives up the race protection and never integrity.

Retiring the legacy names is tracked under "What's still open".

## CDN configuration

- `metadata/timestamp.json` -- short TTL (30s-5min) + `must-revalidate` (ETag). The only file that needs it.
- `metadata/<N>.root.json`, `metadata/<V>.*`, `metadata/<sha256>.*` -- `Cache-Control: public, immutable, max-age=31536000`. Write-once.
- **Negative caching under `metadata/` stays short** (same TTL as `timestamp.json`). A client discovers a root rotation by fetching `<N+1>.root.json` and expecting a 404, so a long-cached 404 hides the rotation for as long as the edge keeps it.
- Legacy unprefixed metadata names, while the transition lasts -- same rule as `timestamp.json`.
- `pkgs/**/pkg-meta` -- `Cache-Control: public, immutable, max-age=31536000`. Once published, never changes.
- `data/**` -- same as `pkgs/`. Content-addressed -> cannot mutate.
- `sources/**` -- same as `data/`. Content-addressed -> immutable, long-cache.

CDN origin is any S3-compatible object store (Garage as the Rust-native open-source option, SeaweedFS, R2, Backblaze B2, plain S3, ...) OR any plain static-files HTTP server. The repo is just files; the deployment chooses the serving layer. The Ur Project does not depend on any specific implementation. HTTPS, no other protocol assumed.

## Mirroring

A mirror is a copy of the tree. The transport is not part of the contract; the ordering is. The same order applies to the origin pushing to the official repo server and to a mirror pulling from anywhere upstream:

1. **Content.** Everything outside `metadata/`, plus the write-once metadata (every `<N>.root.json` and every versioned file of the chain), **without deletes**. Every one of these files is write-once, so this never overwrites bytes a live reader depends on.
2. **Flip.** The mutable names in `metadata/`, then `timestamp.json` last and on its own. The timestamp swap is the mirror's commit point: until it lands, the destination serves its previous chain, whole.
3. **Delete.** Remove what the source no longer has, but only once a retention window has passed since a push first saw it missing, so a client that began reading the previous chain just before the flip gets the same window the source gives its own readers.

A push whose source keeps rolling freezes the metadata it flips before it reads the content that metadata names, so it never flips onto a chain newer than the content it sent. Several repos pushed together go in consume order, a floor before its consumers: a consumer's new pins could otherwise name builds the floor has not published yet.

The producer pushes with `repo-sync`, a general-purpose tool kept in its own repository rather than a dispatch component. Its stages (`--then`, or `[[stage]]` in a job file) run strictly in order and do not order files within a stage, so `timestamp.json` gets a stage of its own. `--snapshot` freezes a stage's sources at job start, newest stage first; `--delete-grace` is the retention window; `--chmod=D0755,F0644` sets modes for a web server running as another user. It splits large files into blocks across many parallel ssh connections, which removes the single-file floor a per-flow-shaped uplink puts on rsync. It runs from `repo-sync@<job>.timer` with `if_changed` on the repo's `metadata/timestamp.json`. repo-sync knows nothing of TUF: the job file carries the order above and the job order carries the consume order, so both are operator configuration.

For air-gapped sites: produce a `.pkgtar` containing the closure of interest, copy it physically. See [`format.md`](format.md).

## Future: `latest/` symlinks

Optional `pkgs/<name>/<subpkg>/latest/` symlink to the most recent version. The machine-readable "current" pointer is now `pins.json` (see "Pins, the current set, and the archive split"); a `latest/` symlink would remain only a human-browse convenience and MUST NOT be treated as the authoritative pin. Defer.

## Future: per-package version index

The motivation for a per-subpkg `versions.json` ("is there a newer version?" without walking directories) is largely subsumed: `pins.json` answers "what is current?" cheaply and `archive.json` answers "what versions exist?" over the whole repo. A per-subpkg index is only worth adding if history queries become common enough that scanning `archive.json` per package is too coarse. Defer.

## What's deliberately not in the layout

- No per-arch index pages or HTML. The repo is data; humans use the browse tools.
- No download stats endpoint. Stats live in CDN/origin logs.
- No channel selector inside a repo. Just versions, one current `N-V-R` per name. A stream is a whole parallel set of repos with its own trust roots, not a switch inside one repo; which stream a machine follows is its configured repo chain.

## Promotion from stage to release

The on-disk shape is identical between [`stage-repo.md`](stage-repo.md) and this document; promotion is therefore not a translation step. It is:

1. Pick a set of artifacts in a stage repo (operator-driven in v0; gated by an automated promoter once tests + reproducibility + license signals stabilise).
2. For each artifact:
   - Copy `data/<sha[:2]>/<sha[2:4]>/<sha>` byte-for-byte into the release repo's `data/` tree. Content-addressed -- already-present blobs are no-ops (idempotent).
   - Read the stage `pkg-meta`, **re-sign the contained signature block** with the release key (per [`trust.md`](trust.md)), and write to the release repo's `pkgs/<...>/pkg-meta` path. The path is identical; only the signature changes.
3. Roll release-side `targets.json` to carry the promoted names' current-set hashes, fold any superseded keys into `archive.json`, update `pins.json` (release-key) for the promoted names, then re-sign `snapshot.json` and `timestamp.json`. The `timestamp.json` rename is the visibility commit point.

Promotion does NOT carry forward TUF metadata from the stage. The release repo has its own offline-rooted TUF; the stage's hot-key signatures are out of band by the time bytes land here.

The repo-server `Repo::promote_from` API takes a stage-shaped source directory and a list of artifacts; it does all three steps under a single advisory lock.

## Refcount and garbage collection on `data/`

Removing a `pkg-meta` (retraction or supersedence by a newer release) keeps the `data/<sha>` blob in place if any other `pkg-meta` still references it. The release repo enforces:

- **No persistent refcount file.** Reference counts are derived by walking `pkgs/**/pkg-meta` on demand and aggregating `payload.sha256`. Drift is impossible because the source of truth is the manifest tree itself.
- **GC is a separate pass.** A `Repo::gc(min_age)` operation walks `data/` and removes blobs older than `min_age` that have no references in the current `pkgs/` walk (an evicted manifest is no reference; see "Retention: payload eviction"). Age is the blob's mtime, and a retraction restarts it on the payload it drops, the way a roll restarts a superseded chain's: the window protects a publish mid-write and a client still fetching from the chain a retraction superseded. `Repo::gc_plan(min_age)` reports per store what `gc` would delete, keep as too young, or hold for a source's license window, by the same rule.
- **GC never runs concurrently with publish.** It takes the same advisory lock as publish; an in-progress publish blocks GC and vice-versa.
- **GC is idempotent.** Running it twice in a row is a no-op on the second pass.

The stage repo has a different retention story (bounded by last-N runs / M weeks); see [`stage-repo.md`](stage-repo.md). The published repos' retention is eviction, below.

## Retention: payload eviction

A superseded build keeps its pkg-meta, so it roots its payload forever and gc never reclaims it. On 2026-10-28 `Sandcastle/Base` held 203 GB of unique payload against 8.3 GB current, and `Sandcastle/Common` 159 GB against 22 GB. Most of it is pre-public: built against `Buildroot-1.x` to `4.x`, often with no provenance record, and signed by the root-1 key, which every client anchored at root 3 refuses without `--trust-key`. **Eviction** is how that space comes back while the history stays readable.

- **An evicted build keeps its metadata and loses its payload.** Its `archive.json` entries gain `custom.evicted`, the RFC 3339 UTC time of the eviction (`repo_layout::TARGET_CUSTOM_EVICTED`). The pkg-meta, its `provenance.toml` stub and the record stay on disk. The archive is a hash-pinned target of the signed `targets.json`, so the mark is a signed statement that the payload is gone on purpose, not a mirror that lost it.
- **The unit is a whole build**: every subpackage of one `name`, `version` and `release`, on every arch, noarch included. A half-evicted build would leave a sibling claiming a `=<version>` require that nothing can serve (see "The pin is a named pointer").
- **Never the current set.** `Repo::evict` refuses a key in `current.json`, under the repo lock, so a pin that moved after the plan was made cannot be evicted out from under. Pin reconcile treats an evicted build as unbuilt, so a registry revert onto one leaves the pointer where it is, as it does for a build that never landed.
- **gc does the deleting.** An evicted manifest does not root its payload, and its record does not root its `[[input]]` payloads. A payload another live manifest still names is kept by the ordinary refcount. Eviction restarts the payload's mtime, so the reap waits `min_age` like a retraction's.
- **Only live builds root inputs.** A record's `[[input]]` payloads are GC roots while a non-evicted pkg-meta's stub points at the record. A record kept only for its source's license window, or only because its build was evicted, holds no binaries: it is kept for a source obligation or for history, not for reproduction.
- **Sources follow the metadata.** An evicted build's record still roots its `sources/`, `recipes/`, `license-refs/` and `policies/` blobs, because the record is still on disk. They are build inputs and corresponding source, far smaller than the binaries, and they reap on the existing license window once the record itself goes.
- **Clients cannot install it.** An evicted entry is not a candidate for `pkg rollback`, `pkg upgrade --to` or `pkg bundle`; the refusal names the eviction date. Search, `pkg provenance` and history views keep working. A client that predates the mark ignores `custom`, as it always has, and fails on the payload fetch.
- **Republishing clears it.** Publishing the same N-V-R again (byte-identical pkg-meta, as path immutability requires) rewrites its archive entry without the mark and puts the payload back.
- **`validate` and `verify` accept it.** A missing payload behind an evicted entry is not a finding.

### Choosing what to evict

The planner, `Repo::retention_plan`, picks whole superseded builds, oldest first. Selectors are ANDed; each is optional:

| selector | matches a build when |
|---|---|
| signed by | every subpackage's manifest is signed by one of the given ed25519 keys. `dispatch-tui retain --signed-before-root N` passes the targets keys only roots before `N` enroll, the same predicate `verify` and `anchor-advance` use |
| published before | the record's `published` (or, with no record, the newest pkg-meta mtime) is older than the cutoff |
| no provenance | no subpackage carries a `provenance.toml` stub: the build predates attestation |
| buildroot below | the record's `buildroot_repo` is `Buildroot-<G>.<R>` with `G` below the floor. A repo built on another stream repo (Common on Base) never matches |

Guards always hold, whatever the selectors say:

- the current build of every name, and the newest `K` superseded builds of each name by publish time (`--keep`, default 2). `K` is the revert guarantee;
- a build any subpackage of which is an `[[input]]` of a current build in another repo (the caller passes those shas; `dispatch-tui` collects them from every repo in the topology). Single-repo gc cannot see them;
- a repo listed in `blessed-bases.list` is never a target.

A **budget** (bytes reclaimed, or builds) caps one pass, so a repo is cut down a little at a time. The reclaim reported is what the next gc would free: payloads every one of whose manifests is evicted or planned, minus the guarded ones.

### One pass, or a standing policy

A pass planned with `dispatch-tui retain` or on its tab 9 is **one-shot**. Its age cutoff becomes a fixed date when it is planned, it evicts once, and nothing of it is kept. The reclaim waits for a gc.

A **standing policy** is the dispatcher's `[retention]` section (see [dispatcher.md](../components/dispatcher.md#repo-retention)). Each `[[retention.repo]]` entry names one repo and the same selectors, guards and budget. Its age is `older_than_days`, which is measured from the clock again on every pass. Once a day by default, the daemon makes one pass over each listed repo:

1. gc, reaping what the previous pass evicted, since its `min_age` has passed;
2. a plan under the guards above;
3. eviction of that plan, up to the budget, signed with the repo's gated seed.

The policy keeps applying for as long as it is configured. Builds age into it, are superseded into it, and each pass takes the oldest of them within the budget. Removing the entry stops it. Builds it has already evicted stay evicted until they are republished.

The timer is off unless `enabled = true`. With `dry_run = true` it plans and gc-plans each repo but writes nothing. Each pass is appended to `retention.json` in the dispatcher's state directory: when it ran, the policy it applied, what it evicted, what gc reaped, and any refusal. Tab 9 shows that history below its plan. A pass is due when the newest entry in that file is older than the interval, so restarting the daemon does not cause extra passes.

### Not yet decided

How long evicted metadata stays. For now it stays; the cost is roughly 2.2 GB of pkg-meta across both Sandcastle repos plus `archive.json` growth. A later horizon would batch-retract evicted entries, after which their records reap on the source windows above.

## Push model

The release repo is a static file tree. Reaching users is:

1. **Originating host:** repo-server writes the tree onto a local filesystem (or directly to an object store; see future work below).
2. **Mirror push:** `rsync -a` (or any `rsync`-compatible incremental transport) from the originating host to wherever clients will read from -- a plain static-files HTTP server, an S3-compatible object store (Garage / SeaweedFS / R2 / B2 / plain S3 / ...), a mirror tree on another host. The push is incremental; only new files cross the wire (the roll's versioned and hash-named metadata, the deltas under `pkgs/` and `data/`, and `timestamp.json` last), in the order given under "Mirroring". The Ur Project does not depend on any specific serving layer -- the canonical layout is the contract; everything else is a deployment choice.
3. **CDN serves the bucket.** HTTPS, cache rules per the "CDN configuration" section above. Clients fetch via [`pkg-fetch-blob`](../components/pkg-fetch-blob.md).

This deliberately avoids:

- **Object-store SDKs in repo-server.** The crate writes static files; vendor-specific upload mechanics belong in the surrounding ops scripting. Keeps repo-server's audit surface small and provider-agnostic.
- **A "push API" exposed by the originating host.** No daemon; no auth. The trust boundary stays at `timestamp.json` (TUF) + `pkg-meta` (pkg-sign). The transport is dumb file transfer.

Future: direct S3-Multipart-PutObject from repo-server, gated behind a feature flag, for sites that don't want a staging filesystem in the loop. Not in v0.

## Read model

Clients are dumb -- they fetch static files over HTTPS and verify locally. Two paths, hot and cold.

**Update / install (hot path):**

1. Fetch `metadata/timestamp.json`, verify against the local trust root; follow `<V>.snapshot.json` -> `<V>.targets.json` (see "Consistent snapshots").
2. Resolve "current" from the pin files, preferring `pins.json` (release-signed) over `provisional_pins.json` (stage-signed); if neither is present, derive current from `targets.json`. Each pin file is fetched at its hash-named path and hash-checked against its entry in the verified `targets.json` before use.
3. Following a pin is symmetric: move to the current `N-V-R` whether it is higher or lower than what is installed. A pin resolving below the installed version is a normal move, not refused.
4. Fetch the resolved `pkg-meta`; verify its hash from `current.json` (from `targets.json` only for a repo that predates the split) + the signature inside the manifest.
5. For each `payload.sha256` referenced, fetch `data/<sha[:2]>/<sha[2:4]>/<sha>` via `pkg-fetch-blob`; the streaming verifier ensures the body hashes to the URL's sha before pkg-payload extracts.

**History-spanning (cold path):** cross-version search, audit, provenance, or install/rollback to a specific *non-current* `N-V-R` additionally fetch `archive.json`, verify it against its pinned hash in `targets.json`, and resolve the wanted key there before step 4.

No "list packages" endpoint, no "search" endpoint on the server. Catalog metadata (search index, dependency closure precomputation) lives in a separate compose-time artifact, signed and distributed alongside; see [`catalog.md`](../components/catalog.md).

## What's still open

- **`archive.json` regeneration cost.** The current set stays bounded, but `archive.json` is rewritten as history grows (an O(all-history) producer-side write, off the client hot path). Mitigations, cheapest first: regenerate lazily / on a cadence rather than every publish; make it append-structured. If either `archive.json` regeneration or the current-`targets.json` re-sign becomes too costly, the scaling escape hatch is TUF **hashed-bin delegation** in `pkg-tuf` (shard history by name-hash so each publish touches one small bin). Gated on measurement; `pkg-tuf` has no delegation support today.
- **Provisional-to-final handoff.** When a release signer first publishes `pins.json` for a repo that already carries `provisional_pins.json`, both may coexist; clients prefer `pins.json`. Whether the provisional file is then retired or kept as a stage-tier record is a producer-policy decision; see [`stage-repo.md`](stage-repo.md).
- **Per-pkg `versions.json` index.** Largely subsumed by `pins.json` + `archive.json`; see the "Future" section above. Concrete acceptance criteria TBD only if reintroduced.
- **Retiring the legacy metadata names.** The writer stops writing unprefixed `snapshot.json` / `targets.json` / `metadata/` targets, and the client drops its 404 fallback, once every deployed client reads the consistent-snapshot names. The official repo server should never serve a client old enough to need them; the local repos are the only reason the transition exists.
- **Mirror selection by clients.** Today clients use one base URL; future may add `mirrors.json` listing pull-through-cache mirrors with priority. Defer until the mirror network is wider than one CDN.
- **Air-gap export shape.** `.pkgtar` exists (`format.md`); the release repo does not currently emit one. Likely a `Repo::export_bundle(closure)` API on repo-server.
- **Atomic multi-pkg promotion.** Today's `publish_layer` is per-call atomic; a promotion that wants "this entire snapshot or nothing" across many calls needs a higher-level transaction shape. Defer until the promoter is automated.
