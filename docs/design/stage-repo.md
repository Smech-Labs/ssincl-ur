# Stage repo

A **stage repo** is the in-flight artifact store between the autobuilder
pipeline and downstream consumers (the next build layer, `pkg-install`,
`compose-*`). Each completed layer publishes atomically to a stage repo;
each downstream layer fetches from one.

Where [`repo.md`](repo.md) specifies the **release** repository (the
CDN-fronted, long-retention, release-key-signed target of `pkg install`),
this document specifies the staging area that feeds it. The two share
on-disk shape and verification mechanics; they differ in trust root,
retention, atomicity granularity, and who writes to them.

The stage repo is implemented by the `repo-server` crate; trust mechanics
are inherited from `pkg-tuf`.

## Goals

- Atomic per-layer publish from the orchestrator: either every artifact
  in a layer is visible, or none is.
- Same on-disk shape as the release repo so promotion is a re-sign, not
  a translate.
- Local-FS in v0, cleanly extensible to S3-shaped backends and HTTP
  mirrors without a format change.
- Single verification codepath shared with the release repo: TUF
  metadata, content-addressed payload, per-file hashes.

## Non-goals (v0)

- Off-host consumption. v0 stage repos live on the orchestrator host's
  filesystem; downstream consumers (subsequent build layers, local
  `compose-*` runs) read from the same FS. HTTP exposure deferred.
- Mirror network. The release repo gets `rsync` mirrors; the stage repo
  is local-only in v0.
- Cross-repo composition policy (overlay rules, priority, conflict
  resolution). The *who decides* lives in
  [`catalog.md`](catalog.md) (the `consumes` field on
  `[[recipe_registry]]` declares each registry's input stack);
  the *how it resolves* lives in
  [`../components/pkg-resolve.md`](../components/pkg-resolve.md)
  (shadow key, precedence, audit recording). This document only
  commits to the storage being layout-compatible and to per-path
  immutability holding within each repo.
- Promotion automation. Manual promotion only in v0 -- a maintainer
  runs a "promote these N artifacts to the release repo" tool. Automated
  promotion gates land later.

## Relationship to the release repo

| Aspect          | Stage repo                        | Release repo                  |
| --------------- | --------------------------------- | ----------------------------- |
| On-disk shape   | `pkgs/`, `data/`, `metadata/`     | `pkgs/`, `data/`, `metadata/` |
| TUF trust root  | per-stage hot key                 | offline release root          |
| Signing target  | per-stage hot key (rotated)       | release target key            |
| Retention       | bounded (last N runs / M weeks)   | indefinite (with GC of unreferenced data) |
| Atomicity unit  | layer publish                     | release publish               |
| Writers         | orchestrator (`dispatch` daemon)  | promotion tool + signing service |
| Readers         | next-layer worker, local `compose-*`, promotion tool | clients via CDN/mirror |
| Exposure (v0)   | local FS only                     | HTTPS via CDN                 |

Layout-compatible means a promotion is in principle just:

```
copy stage:pkgs/<x>/<y>/<v>/<r>/<a>/pkg-meta -> release:pkgs/<x>/<y>/<v>/<r>/<a>/pkg-meta
copy stage:data/<sha-shard>/<sha>            -> release:data/<sha-shard>/<sha>
re-sign manifest with release key            (replaces stage-key signature)
roll release-side targets.json + snapshot.json + timestamp.json
```

Detailed promotion semantics live in a future `promotion.md`; this
document only commits to the layouts staying compatible.

## On-disk shape

Identical to [`repo.md`](repo.md):

```
<stage-repo-root>/
  metadata/                                    # TUF, signed by stage key
    1.root.json
    targets.json
    snapshot.json
    timestamp.json
  pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/
    pkg-meta                                   # immutable per path
  data/<sha[:2]>/<sha[2:4]>/<sha>             # content-addressed; immutable
  sources/<sha[:2]>/<sha[2:4]>/<sha>          # upstream source archives; content-addressed; immutable
  runs/<run-id>/
    manifest.toml                              # provenance record (see below)
    manifest.sig
```

Additions over the release-repo layout:

- **`runs/<run-id>/`** -- one directory per orchestrator run, holding the
  signed provenance record (which registry git sha, which layers ran,
  which jobs succeeded, which artifact hashes were produced). Not
  consumed during build; consumed by audit, reporting, and the API.

The `runs/` directory does not exist in the release repo. Provenance
that survives promotion is recorded in the release-side manifests
themselves (see open questions).

## Identity

Multiple stage repos can coexist on one orchestrator host. Each has:

- A **name** (string, unique per host): e.g. `bootstrap-stage0`,
  `bootstrap-stage1`, `bootstrap-stage2`, `native-dev`,
  `release-candidate`.
- A **TUF root** (its own `1.root.json`). Stage repos do not share trust
  roots; a token authorising "write to repo X" does not authorise repo Y.
- A **signing key** (Ed25519, hot, rotated weekly). The key is delegated
  by the stage repo's TUF root and used for `targets.json`,
  `snapshot.json`, `timestamp.json`, and the per-manifest signatures of
  artifacts published into it.
- A **retention policy** (configurable; see [Retention](#retention)).

The orchestrator's per-registry config declares which stage repo(s) to
publish to.

## Atomic per-layer publish

Publish sequence for a single layer:

```
1. Write data blobs:
     For each new artifact:
       write payload bytes -> data/<sha-shard>/<sha>.tmp
       fsync
       rename data/<sha-shard>/<sha>.tmp -> data/<sha-shard>/<sha>
     (Content-addressed -> idempotent. Re-publishing the same hash is a
     no-op if the existing bytes match; an error if they differ.)

2. Write pkg-meta manifests:
     For each new artifact:
       write manifest bytes -> pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta.tmp
       fsync
       (Hold off on the rename until step 4.)

3. Build the new TUF metadata (in memory):
     - new targets.json = old targets.json + new manifest entries
     - new snapshot.json pins new targets.json hash
     - new timestamp.json pins new snapshot.json hash
     - sign all three with the stage key

4. Commit the publish:
     For each pkg-meta.tmp produced in step 2:
       rename pkg-meta.tmp -> pkg-meta
     Then, in order:
       write metadata/targets.json.tmp; rename -> targets.json
       write metadata/snapshot.json.tmp; rename -> snapshot.json
       write metadata/timestamp.json.tmp; rename -> timestamp.json
     The timestamp.json rename is the visible commit point. Until then,
     consumers verifying via TUF do not see the new artifacts.

5. Write the run record (idempotent, separate trust path):
     write runs/<run-id>/manifest.toml.tmp; rename -> manifest.toml
     write runs/<run-id>/manifest.sig.tmp; rename -> manifest.sig
```

Two invariants the writer enforces:

- **Content-addressed paths are immutable.** Re-publishing
  `data/<...>/<sha>` with bytes that hash to the same `<sha>` is a no-op
  by definition (the on-disk bytes already have that hash). A
  hypothetical sha collision attempt is detected because the existing
  file's bytes differ from what's being written -- treat as a hard error
  (refuse publish, alert operator).
- **Name-addressed paths are immutable per content.** Re-publishing
  `pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta` with byte-different
  content is **rejected**: a rebuild that produces different artifacts
  must bump `release`. A rebuild that produces byte-identical artifacts
  is idempotent; the rename is a no-op overwrite.

The second invariant is the contract that makes the reproducibility
gate's pass condition meaningful at the repo level: same name+ver+rel ->
same bytes, always.

## TUF integration

The stage repo's TUF metadata is a thin profile of full TUF:

- **`root.json`** -- delegates targets, snapshot, timestamp to the
  stage's hot signing key. Threshold = 1. The stage hot key is *not*
  the release root; a compromised stage cannot sign release artifacts.
- **`targets.json`** -- one entry per `pkgs/.../pkg-meta` currently
  visible in the stage. Hash + length per target.
- **`snapshot.json`** -- pins `targets.json` hash.
- **`timestamp.json`** -- pins `snapshot.json` hash, short TTL (1 hour
  in v0; tightenable).

Stage repos do *not* use delegations in v0 (one delegated target role
per stage, signed by one key). Delegation hierarchies are a release-repo
concern.

Rotation: weekly. New root.json signed by old root (via offline-held
delegation key for the stage's root tier; design TBD when rotation
ceremony lands) introduces the new hot key; old hot key continues
verifying for a grace period until the next rotation.

Verification on the read side uses the same `pkg-tuf` codepath as
release-repo consumption. There is no stage-specific verification.

## Run records (provenance)

Each orchestrator run lands one `runs/<run-id>/manifest.toml`. Shape:

```toml
[run]
id            = "01J6XYZ..."                # ULID
started_at    = "2026-05-15T12:00:00Z"
finished_at   = "2026-05-15T14:23:11Z"
trigger       = "registry-push"             # registry-push | scheduled | manual
mode          = "bootstrap"                 # bootstrap | release
operator      = "..."                       # token subject if manual; else "system"

[registry]
name          = "native"
git_url       = "..."
git_sha       = "..."
stage_min     = "native"
stage_max     = "native"

[[layers]]
index         = 0
recipes_total = 12
recipes_ok    = 12
recipes_fail  = 0
recipes_skip  = 0

[[jobs]]
recipe        = "m4"
layer         = 0
result        = "ok"
duration_s    = 47
artifacts     = [
  { name = "m4",  subpkg = "bin",  ver = "1.4.21", rel = 1, arch = "x86_64", sha = "..." },
  { name = "m4",  subpkg = "man",  ver = "1.4.21", rel = 1, arch = "x86_64", sha = "..." },
]
```

Signed by the stage key. Consumed by the API, by the audit log, and by
the promotion tool when deciding what to lift to the release repo.

Run records are **not** referenced from TUF `targets.json`. They are an
operational artefact, not a delivery artefact; verifying their signature
uses the stage key directly via `pkg-sign`. A consumer that only cares
about installable packages can ignore `runs/` entirely.

## Read protocol

Local consumers (v0): direct FS reads, verified through `pkg-tuf`:

```
1. Read metadata/timestamp.json, verify signature against stage root.
2. Read metadata/snapshot.json, verify against timestamp.
3. Read metadata/targets.json, verify against snapshot.
4. Look up target by path (pkgs/<...>/pkg-meta); fetch + verify hash.
5. Parse pkg-meta, fetch data/<sha-shard>/<payload-sha>, verify SHA.
6. Stream-extract payload, verify per-file hashes.
```

Identical to the release-repo read flow except the trust root is the
stage repo's, not the release repo's. The same `pkg-install` /
`compose-*` codepaths work against a stage repo by being pointed at a
different `root.json`.

Off-host consumption (deferred): the stage repo can be HTTP-served by
`repo-server` exactly as the release repo is. The read flow does not
change; only the byte transport does.

## Retention

Default policy (per stage repo, configurable):

- Keep `pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta` for at least
  the last N successful runs that referenced it, AND at least M days.
- A `data/<sha-shard>/<sha>` blob is retained as long as any retained
  manifest references it (mark-and-sweep against the union of retained
  `pkgs/` plus retained `runs/`).
- A `sources/<sha-shard>/<sha>` blob is retained as long as any retained
  provenance record names it (its `[[source]]` or primary
  `[recipe].source_sha256`); it rides the same sweep and lock as `data/`.
- A `runs/<run-id>/` is retained for at least P days regardless of
  package GC.

Defaults: N=10, M=30, P=90.

GC runs out of band (a scheduled job, not part of publish). GC must not
run while a publish is in progress; the orchestrator and the GC tool
take an advisory FS lock on `<stage-repo-root>/.lock`.

Retention (age/run-count) is the *only* removal axis here; the store has no
"current version" concept and publish is additive. A superseded N-V-R therefore
lingers until GC reclaims it, so consumers must never select by max over the
store -- selection reads a named pointer. Build-time selection for a closure is
specified in [`closure-resolution.md`](closure-resolution.md); the lingering
higher N-V-R is the "unreferenced history awaiting GC" of
[`downgrades.md`](downgrades.md), not a candidate.

`pkg-gc` is the natural home for stage-repo GC. The same crate handles
release-repo GC (much more conservative defaults there).

## Failure and recovery

Failure modes during publish:

- **Crash mid `data/<sha>.tmp` write.** Leftover `.tmp` file. Swept by a
  cold-start cleanup on next orchestrator boot.
- **Crash after data write, before `pkg-meta` rename.** Orphan blob in
  `data/`; reachable only when a future run produces the same hash and
  publishes a manifest referencing it (idempotent). Otherwise swept by
  GC as unreferenced.
- **Crash after `pkg-meta` rename, before TUF roll-forward.** Artifacts
  exist on disk but `targets.json` does not list them. Consumers
  verifying through TUF cannot see them; the layer is effectively not
  published. Next orchestrator boot detects the inconsistency
  (manifests present that targets.json does not enumerate) and either
  rolls TUF forward or refuses to start until an operator resolves it
  (config-controlled).
- **Crash mid TUF roll-forward.** TUF roles are written `.tmp` +
  rename, in order timestamp -> snapshot -> targets. Actually written
  in reverse: targets first, then snapshot pinning the new targets,
  then timestamp pinning the new snapshot. Until timestamp.json is
  swapped, consumers see the old snapshot, which pins the old targets.
  Atomic.
- **Crash mid `runs/<run-id>/` write.** Either both manifest.toml and
  its sig are present (publish recorded) or neither (provenance lost,
  artifacts still verifiable). Operator-detectable; not safety-critical.

Cold-start cleanup procedure runs on every orchestrator startup:
sweep `.tmp` files older than the daemon's PID lifetime, check TUF
consistency, log any anomalies.

## API exposure

The stage repo is queryable via the orchestrator API
(see [`autobuilder-pipeline.md`](autobuilder-pipeline.md)):

```
GET /api/v1/stage-repo/{name}/index            # current targets.json view
GET /api/v1/stage-repo/{name}/pkgs/{name}/...  # pkg-meta passthrough
GET /api/v1/stage-repo/{name}/data/{sha}       # payload passthrough
GET /api/v1/stage-repo/{name}/runs             # list run records
GET /api/v1/stage-repo/{name}/runs/{id}        # run record detail
```

The API serves the static files; it does not invent a new format. A
consumer that prefers raw FS or raw HTTP gets identical bytes.

The API is the off-host bridge: once enabled (post-v0), off-host
`compose-*` or off-host `pkg-install` against a stage repo goes through
the API, but verifies identically (TUF root + per-file hashes).

## Multi-stage-repo composition

Out of scope for this document; the contract here is per-stage. A
consumer (`compose-*`, or a build worker pulling from multiple repos)
that wants to overlay several stage repos specifies the overlay rules in
its own configuration. This document only commits that every stage repo
in such an overlay is independently verifiable.

## v0 vs future

**v0 (single host, local FS):**

- One orchestrator host, N stage repos as local directories.
- TUF metadata signed by per-stage hot key.
- Consumers read via FS path + `pkg-tuf` verify.
- API serves files for tooling/UI consumption.

**Future (off-host, mirrored, multi-region):**

- Stage repos backed by S3-shaped object stores.
- HTTP-served via `repo-server` with the same TUF read flow.
- Mirror replication via `rsync` (release-repo pattern).
- Stage hot keys rotated automatically; rotation orchestrated by a
  signing service (related to the airgap signing retrofit).

The on-disk shape and TUF schema are identical across both; only
backends and exposure change.

## Anti-patterns to avoid

- **Inventing a stage-specific manifest format or signature scheme.**
  The release repo's verification codepath is the only verification
  codepath. Anything else doubles audit surface and guarantees drift.
- **Writing `pkg-meta` with different content under the same path.**
  Path immutability per content is load-bearing for the reproducibility
  gate, for caching, and for promotion semantics. Bump `release` if
  bytes differ; never overwrite.
- **Letting GC run concurrently with publish.** Use the advisory lock;
  alternatively, defer GC to a maintenance window. Concurrent GC during
  publish can sweep a freshly-written data blob whose manifest hasn't
  landed yet.
- **Treating `runs/` as part of the trust chain.** Run records are
  operational, separately signed, and orthogonal to TUF. They must not
  affect whether a package is installable.
- **Single-trust-root across staging and release.** A compromised stage
  hot key must not be able to sign release artifacts. Trust roots
  separate from day one.
- **Pulling stage artifacts into the release repo by reference.** A
  release repo is self-contained: every artifact it serves is signed
  by the release key. Promotion copies and re-signs; it does not
  delegate to the stage's trust root.
- **Rolling TUF forward before manifest files are in place.** The
  visibility commit is `timestamp.json` swap; manifests and data must
  exist on disk before that swap.

## Open questions (deferred, tracked here)

- **Promotion mechanics.** Does promotion copy bytes (independent
  release repo) or symlink/reference them (shared backing store)? v0
  is manual + copy; long-term shape needs its own doc.
- **Where does provenance live after promotion?** Run records do not
  cross into the release repo. Either the release `pkg-meta` grows a
  `[provenance]` block pointing back at the stage's run-id (preserving
  the audit trail), or the release repo carries a parallel run-record
  store. Lean toward the former; defer.
- **Stage hot key delegation ceremony.** Rotating the per-stage hot
  key needs an offline-held delegation parent; that parent's custody
  story isn't fully specified.
- **Per-host vs per-cluster stage repos.** Single-machine v0 ducks
  this; a multi-builder future has to decide whether each builder owns
  its own stage repo or all builders publish to one shared repo.
- **GC interaction with in-flight downstream consumers.** If a
  `compose-*` run is mid-pull of a stage artifact and GC sweeps it, the
  consumer breaks. Likely answer: consumers take a read lock on the
  artifacts they're pulling; GC waits behind read locks. Defer to the
  `pkg-gc` design.
- **Stage repo discovery.** How does a worker know which stage repos
  to read from? Configured by the orchestrator at job dispatch; a
  recipe does not name its stage repo. This is the simple v0 answer;
  cross-registry or external-repo overlay scenarios may need richer
  discovery.
