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
    <sha256>.resolve-index                     # advisory resolution index; TUF target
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

- **GC roots = whatever the provenance records pin**, one extractor per store: `recipes/` from `[recipe].recipe_bundle_sha256` (schema 5), `license-refs/` from `[[license_ref]].sha256` (schema 2), `policies/` from `[buildroot].probe_policy_sha256` (schema 6; every policy including the builtin from schema 7). A blob no record on disk pins is an orphan.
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

Mirrors are `rsync` of the tree. Run nightly or on push-trigger. CDN can pull-through-cache from a mirror network.

rsync is the transport; the ordering is the contract. The same procedure applies to the origin pushing to the official repo server and to a mirror pulling from anywhere upstream. Everything runs on the source host: the destination needs `sshd` and `rsync` (3.2.3 or later, for `--mkpath`) and nothing else, and it never connects back.

1. **Freeze.** Read the source's `metadata/timestamp.json`, check the chain it pins against the source's root chain, and copy the chain's write-once files, every `<N>.root.json`, and legacy-name copies of the same bytes to a local staging directory. The timestamp is replaced by atomic rename, so the copy is always one whole roll, and no lock on the source is needed. Holding the chain's files (a few tens of MB at most) means source-side pruning during a long push cannot take them away.
2. **Content.** Copy the tree except `metadata/`, `.repo.lock` and in-flight tmp files, then the staged write-once metadata, **without deletes**. Every file is write-once, so this never overwrites bytes that a live reader depends on. The tree goes over several rsync streams at once (`streams`, default 4), after one directories-only pass creates the top level so the streams never race for it: over a link that caps each TCP flow, as the producer's Starlink uplink does, the streams add up where one cannot. One dry-run pass asks the destination what is missing first; those files, and only those, are packed by size into chunks of similar weight and handed out through a shared queue, so a stream that finishes takes the next chunk. Planning first is what makes the division even: on an incremental push almost everything is already there, so any share worked out from the source alone leaves whoever drew the missing part carrying it while the rest exit. The plan counts a file whose mode differs too, so a destination fixed up after the fact is not missed. The metadata, verify, flip and delete steps stay single-stream; they are small, and their order is the contract. Payloads of `debug` and `debugsrc` subpackages are held back from this step (see "Deferred debug payloads" below); their `pkg-meta` files are not.
3. **Verify.** Ask rsync, in dry-run mode, what it would still send: the staged metadata compared by checksum, and the chain's current `pkg-meta` files and `data/` payloads, less the deferred ones, by size and mtime (rsync already checksums every file it transfers, and those paths never change content). Any answer at all aborts before the flip, and the destination keeps serving its previous timestamp, whole. This reads the destination's real files, not a cache in front of it.
4. **Flip.** Push the staged legacy names, then the frozen `timestamp.json` on its own. rsync writes each to a temp file and renames it, so the timestamp swap is the mirror's commit point.
5. **Delete.** List the destination paths the source no longer has, never counting the frozen chain. A path is recorded in a ledger on the source host the first time a push sees it missing, and removed from the destination only once the retention window has passed since then. That gives a client that began reading the destination's previous chain just before the flip the same window the source gives its own readers, however long ago the source itself dropped those files. A path whose directory the source no longer has is removed through that directory, once nothing still pending lives in it; the same rule reaps the `.rsync-partial/` directories an interrupted push leaves behind, which is what lets a multi-GB payload resume rather than restart. The partial copy of a deferred payload still waiting to be sent is never counted as dropped, however old it is.
6. **Deferred payloads.** With every repo of the run flipped, the time left goes to the deferred payloads, over the same parallel streams. What a transfer has not finished when the run's budget ends stays in `.rsync-partial/` and resumes on the next run.

With rsync as the transport:

```
rsync -a --mkpath --partial-dir=.rsync-partial --exclude=/metadata/ SRC/ DST/  # 2
rsync -a --checksum --mkpath --partial-dir=.rsync-partial STAGE/write-once/ DST/metadata/  # 2
rsync -n -a --checksum --itemize-changes STAGE/write-once/ DST/metadata/        # 3: must print nothing
rsync -n -a --omit-dir-times --itemize-changes --files-from=CONTENT SRC/ DST/   # 3: must print nothing
rsync -a --checksum --exclude=/timestamp.json STAGE/flip/ DST/metadata/         # 4
rsync -a --checksum STAGE/flip/timestamp.json DST/metadata/timestamp.json       # 4
rsync -n -r --delete --existing --ignore-existing --itemize-changes SRC/ DST/   # 5: what the source dropped
rsync -r --force --delete-missing-args --files-from=DUE SRC/ DST/                # 5: remove what aged out
```

Every transfer and verify step also passes `--chmod=D0755,F0644`: the source tree is private to the dispatcher, while the destination is read by a web server running as another user, so modes are set rather than copied, and `-a` corrects any file already there with the wrong mode.

Each rsync is retried a few times when it fails on the link rather than on the files (ssh reset, socket error, timeout), and the streams stagger their first connection: a push spans hundreds of connections, and a remote `sshd` at its `MaxStartups` limit resets one during the handshake, which must not end a run that has been going for hours. A destination serving many streams wants `MaxStartups` raised accordingly.

**The single-file floor.** rsync sends one file over one connection, so the largest file in a push sets a lower bound no number of streams can lower. Measured on the producer's Starlink uplink, where each TCP flow caps at 2.5-5 Mbit/s: Common's first push moved 64 GiB over 1023 chunks in 6h05m with sixteen streams, and then spent as long again on one 21 GiB payload (`clang/debug`) alone. Both halves are expected; only the second is a design limit.

**Deferred debug payloads.** Every large payload seen so far is separated debug data: `clang/debug` and `llvm/debug` at 21 GiB each. Nobody installs those to use the system, and a push that waits for one holds back the flip of its repo, and of every repo after it in the run, for most of a day. So a push defers the payloads of every `debug` and `debugsrc` `pkg-meta` in the source tree: they go after every repo has flipped, and the verify step does not wait for them. Until one lands, the mirror serves its `pkg-meta` and answers `404` for its payload, so `pkg install foo/debug` fails against the mirror while it succeeds against the origin. A payload a non-debug `pkg-meta` of the current set also references is never deferred. What is still owed is kept per destination on the source host (`<key>.deferred`), so a run whose source has not rolled still spends its time on it.

**The run budget.** One run of the mirror stops starting transfers, and signals the ones in flight, once `max_runtime_secs` (default three hours) has passed. Only content transfers are cut short. The metadata, verify, flip and delete steps always finish, because cutting a flip in half is the one interruption the procedure cannot absorb. A repo whose own content runs out of time does not flip, and the repos after it wait for the next run, which resumes from the partial files. A run that ends on deferred payloads has already flipped everything.

Splitting debug subpackages out of the mirror, or off into their own repo, is **not** the answer and is not on the table: a mirror that omits what `targets.json` names is not a repo, and the layout is the contract. If the per-file floor has to go, the way out is a transfer that chunks a file's bytes across several connections and reassembles them at the destination -- this project's own protocol in place of rsync -- which is a larger change than the mirror and wants its own design. Until then a push is bounded below by (largest file) / (per-flow rate), and the heartbeat says which file that is while it runs.

repo-server ships the procedure as `dispatch-repo-mirror` (installed with the rest of the dispatch tools), which pushes several repos in one run in the order given and refuses an order that puts a repo before one it consumes: the consumer's new pins could otherwise name builds its floor has not published yet. The procedure assumes a repo that writes the consistent-snapshot names; a legacy-only repo is refused until it has rolled once. On the producer it runs from `dispatch-repo-mirror.timer` against the explicit repo list in `/etc/dispatcher/repo-mirror.toml`, skipping any repo whose `timestamp.json` has not moved since its last push; a repo left off the list is pushed by hand with the same binary.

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
- **GC is a separate pass.** A `Repo::gc(min_age)` operation walks `data/` and removes blobs older than `min_age` that have no references in the current `pkgs/` walk. Age is the blob's mtime, and a retraction restarts it on the payload it drops, the way a roll restarts a superseded chain's: the window protects a publish mid-write and a client still fetching from the chain a retraction superseded. `Repo::gc_plan(min_age)` reports per store what `gc` would delete, keep as too young, or hold for a source's license window, by the same rule.
- **GC never runs concurrently with publish.** It takes the same advisory lock as publish; an in-progress publish blocks GC and vice-versa.
- **GC is idempotent.** Running it twice in a row is a no-op on the second pass.

The stage repo has a different retention story (bounded by last-N runs / M weeks); see [`stage-repo.md`](stage-repo.md). The release repo's only retention rule is "until manually retracted".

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
