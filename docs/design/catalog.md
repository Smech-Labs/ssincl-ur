# Catalog

The **catalog** is the orchestrator's single source of truth: a signed,
versioned declaration of every external input the orchestrator
consumes. Recipe registries, image registries, stage repos, release
repos, signing endpoints, and the trust roots that authenticate them
all live in one place and roll forward in one commit.

Where [`recipes.md`](recipes.md) defines how the build side declares
its inputs and [`images.md`](images.md) defines how the composition
side declares its inputs, this document defines how the orchestrator
discovers both. The catalog is the seam between operational
configuration and per-run declarative input -- the orchestrator
discovers the catalog at startup; everything else cascades from there.

## Catalog repo shape

The catalog lives in its own git repo, `ur-catalog`. Polyrepo, no
submodules, same pattern as recipe and image registries.

```
ur-catalog/
+-- catalog.toml
+-- catalog.toml.sig         # detached Ed25519 over catalog.toml
+-- trust/
|   +-- release.root.json
|   +-- stage-bootstrap-stage1.root.json
|   +-- ...
+-- STATUS.toml
+-- README.md
```

`catalog.toml` is the declaration; `catalog.toml.sig` is the detached
signature by the catalog-owner key; `trust/` holds the TUF root files
referenced by sha from `catalog.toml`.

## `catalog.toml`

Single file, all sections required (empty arrays allowed where noted):

```toml
[catalog]
name         = "ur-main"
schema       = 1
revision     = 47                          # monotonic, +1 per commit
generated_at = "2026-05-16T12:00:00Z"
arches       = ["x86_64"]

[catalog.signing]
owner_key_fingerprint = "ed25519:abcdef..."

[[stage_repo]]
name              = "bootstrap-stage1"
tuf_root_path     = "trust/stage-bootstrap-stage1.root.json"
tuf_root_sha256   = "..."
retention_runs    = 10
retention_days    = 30

[[release_repo]]
name              = "release"
url               = "https://repo.ur.example/release"
tuf_root_path     = "trust/release.root.json"
tuf_root_sha256   = "..."

[[recipe_registry]]
name          = "bootstrap"
git_url       = "https://example.com/ur-bootstrap.git"
ref           = "refs/heads/main"
shape         = "local"                    # local | federated
publishes_to  = "bootstrap-stage1"
consumes      = []                         # root: no upstream registries
stage_max     = "stage2"

[[image_registry]]
name      = "gnome"
git_url   = "https://example.com/ur-gnome.git"
ref       = "refs/tags/v2026.05"
shape     = "local"
consumes  = "release@2026-05-15"           # repo_snapshot per images.md

[signing]
farm_url = "https://sign.ur.example"
```

### `[catalog]`

- `name` -- catalog identifier, unique across the project. Lets one
  orchestrator host serve multiple disjoint catalogs (e.g.,
  `ur-main`, `ur-experimental`).
- `schema` -- integer schema version. Orchestrator refuses to load a
  catalog whose `schema` doesn't match its compiled-in expectation.
  This is the upgrade gate: bump the orchestrator first, then the
  catalog.
- `revision` -- monotonic counter, +1 per commit. Used in log lines,
  audit, and to detect rollbacks (refusing a catalog whose revision
  is lower than the last-seen revision is configurable; default off
  in v0).
- `generated_at` -- ISO 8601 UTC timestamp the catalog was authored.
  Audit only; not security-relevant.
- `arches` -- list of architectures the catalog targets. v0: always
  `["x86_64"]` (aarch64 is deferred until x86_64 is fully running
  end-to-end).

### `[catalog.signing]`

- `owner_key_fingerprint` -- the Ed25519 public-key fingerprint that
  `catalog.toml.sig` verifies against. Also hardcoded into
  orchestrator builds; both must match (catalog declares for
  self-documentation, orchestrator verifies against compiled-in).
  Rotation is a coordinated change: ship an orchestrator release with
  the new fingerprint, then commit a catalog signed by the new key.

### `[[stage_repo]]`

One entry per stage repo the orchestrator writes to or reads from.

- `name` -- unique within the catalog; how other entries reference
  this stage repo (`publishes_to`, `consumes`).
- `tuf_root_path` -- path inside the catalog repo (under `trust/`)
  pointing at this stage repo's TUF root.
- `tuf_root_sha256` -- sha256 of the file at `tuf_root_path`.
  Validated on load.
- `retention_runs`, `retention_days` -- overrides the stage repo's
  default retention. Defaults from [`stage-repo.md`](stage-repo.md) if
  omitted.

The on-disk root path for the stage repo is **not** in the catalog --
it's per-host orchestrator config. The catalog declares stage repos
by name; the orchestrator maps names to local paths (default
convention: `<host-stage-root>/<name>`).

### `[[release_repo]]`

One entry per release repo the orchestrator promotes to or reads
from. Same shape as `[[stage_repo]]` except:

- `url` -- canonical HTTPS URL for the release repo (release repos
  are publicly fetchable; stage repos aren't).
- No retention fields (release-repo retention is project-wide policy,
  not per-orchestrator).

### `[[recipe_registry]]`

One entry per recipe registry the orchestrator walks.

- `name`, `git_url`, `ref`, `shape` -- declarative inputs. `shape`
  must match the registry's own `registry.toml` declaration; mismatch
  is a hard error per the one-shape-per-registry rule in
  [`recipes.md`](recipes.md).
- `publishes_to` -- the `[[stage_repo]].name` this registry's outputs
  are written to. Must resolve.
- `consumes` -- ordered list of stage- or release-repo references
  read by this registry's resolver as additional build-input
  sources. Bare name (`"stage-baseos"`) follows that repo's live
  target list at resolve time; snapshot-pinned form
  (`"stage-baseos@2026-05-23"`) freezes it. Optional; defaults to
  `[]` (a root registry with no upstream).

  Resolver precedence, highest first: this registry's own outputs,
  then `consumes[0]`, `consumes[1]`, ... in declared order. Shadow
  key is `<name>/<sub>`: if this registry publishes any version of
  `foo`, every consumed `foo` is invisible to its resolver. That
  is how a downstream registry overrides an upstream recipe --
  e.g. `gnome` shipping an older `glibc-compat` than `baseos`.
  Sibling consumers are isolated: if `gnome` and `kde` both
  consume `stage-baseos`, neither sees the other.

  Every shadow hit is recorded in the build manifest --
  e.g. `stage-gnome:foo@1.2 shadowed stage-baseos:foo@2.0`.
  Resolver mechanics live in [`pkg-resolve.md`](../components/pkg-resolve.md);
  the catalog only declares the stack.

  Runtime mechanism (implementation note): the build-input layering a
  registry resolves against is no longer a registry->registry consume
  graph. It is the repo-to-repo floor chain -- this registry's own repo,
  then the deeper repos reached by transitive `buildroot_repo` edges,
  nearest-first -- which the dispatcher walks directly. The former
  per-daemon `registry-graph` runtime (registry->registry edges declared
  in designer/dispatcher config and resolved via `resolve_stack`) has been
  retired along with the `consumes` config field; the floor chain is a
  strict superset of it. This does not touch the richer catalog.toml
  registry->repo federation form above (stage/release-repo references,
  snapshot pins, shadow-audit rows), which is a separate, retained
  concept -- the catalog's own registry->repo shadow stack. The build
  side resolves
  the ordered repo stack through `pkg-sysroot`'s first-hit chain
  (dispatcher `assemble_overlay_repos`), which now shadows on the
  **name**: the first repo carrying a name owns every subpkg of it, and
  a subpkg the owning repo lacks is a hard miss rather than a fall-through
  to a lower repo. That closes the mixed-N-V-R hole the earlier
  per-`(name, subpkg)` walk left open. The full
  `pkg-resolve::from_overlay` resolver and `[[shadowed]]` manifest rows
  remain deferred.
- `stage_max` -- bootstrap stage ceiling for this registry. Defaults
  to `"native"`.

Two `[[recipe_registry]]` entries publishing to the same stage repo
is a hard error (would race on `pkg-meta` overwrites; the
content-immutability rule in stage-repo.md would catch it, but better
to refuse before starting). The write side stays one-to-one even
though `consumes` makes the read side a graph.

### `[[image_registry]]`

One entry per image registry the orchestrator walks.

- `name`, `git_url`, `ref`, `shape` -- same as recipe registries.
- `consumes` -- the `repo_snapshot` this registry resolves against.
  Must resolve to a declared `[[stage_repo]]` or `[[release_repo]]`
  at a valid snapshot identifier per images.md.

### `[signing]`

- `farm_url` -- `signing-farm-controller` endpoint. The orchestrator
  POSTs to this for stage-key and release-key signatures.
- Per-key delegation rules live in `signing-farm-controller` config,
  not here -- the catalog only declares the endpoint, not the
  authority hierarchy.

## Trust model

Single detached Ed25519 signature over `catalog.toml`, signed by an
offline-held catalog-owner key. The fingerprint of that key is:

1. Compiled into every orchestrator binary.
2. Declared in `catalog.signing.owner_key_fingerprint` for self-
   documentation.
3. Verified against (1), with (2) as a sanity check.

Verification chain at orchestrator startup:

```
1. Fetch catalog (git clone or pull at configured ref).
2. Read catalog.toml.
3. Verify catalog.toml.sig against compiled-in owner key.
   -- mismatch -> refuse to start.
4. Sanity-check catalog.signing.owner_key_fingerprint matches
   compiled-in. -- mismatch -> refuse to start.
5. For each [[stage_repo]] / [[release_repo]]:
     hash trust/<file>, compare to declared tuf_root_sha256.
     -- mismatch -> refuse to start.
6. Each trust root verified via pkg_tuf::verify_root (envelope,
     role type, spec version, version >= 1, threshold self-signature).
     -- failure -> refuse to start.
7. All trust roots loaded into pkg-tuf at known fingerprints.
```

Why detached Ed25519 and not TUF for the catalog itself:

- Catalog churn is slow (weeks-to-months). TUF's snapshot/timestamp
  machinery exists to handle high-cadence target rolls; it's
  over-engineering for a single file that rarely changes.
- The catalog's role is to *declare* trust roots. Wrapping that
  declaration in another TUF instance creates a chicken-and-egg
  problem (whose TUF roots authenticate the catalog's TUF roots?).
  A single offline-held Ed25519 key with a hardcoded fingerprint
  cuts the recursion cleanly.
- Migration path exists: if catalog updates become frequent enough
  that offline-signing ceremony hurts, swap in TUF for the catalog.
  The schema and on-disk shape can stay; only `catalog.toml.sig`
  becomes a small metadata tree.

## Validation rules

Parsing and validation is implemented by the
[`catalog`](../components/catalog.md) crate, a pure parser/validator
that takes a checked-out catalog directory plus the owner key and
returns a fully-validated `Catalog` value (or a typed error). The
orchestrator runs all of these at load before any other work:

- `schema` matches compiled-in expectation.
- `catalog.toml.sig` verifies against compiled-in owner key.
- Every `name` is unique within its kind (no two stage repos named
  the same, etc.).
- Every `publishes_to` resolves to a declared `[[stage_repo]].name`.
- Every `consumes` resolves to a declared `[[stage_repo]]` or
  `[[release_repo]]`; if a snapshot identifier is present, it
  must be valid per images.md. Cross-catalog `consumes` is not
  supported -- declare the upstream repo locally instead.
- The `[[recipe_registry]] consumes` graph is acyclic.
- Every `tuf_root_path` exists under `trust/`, resolves to a file
  inside `trust/` after symlinks, and its sha256 matches
  `tuf_root_sha256`.
- Every trust root verifies via `pkg_tuf::verify_root`. The sha256 pin
  and the TUF verification are independent: the pin covers the bytes
  the owner signed for, the verification covers what those bytes say.
- Every `arches` value is in the orchestrator's supported set
  (currently always `["x86_64"]`).
- No two `[[recipe_registry]]` entries share `publishes_to`.
- `revision` >= last-seen revision, if rollback protection is on
  (enforced by the orchestrator, not the `catalog` crate -- requires
  per-host state).

Any failure aborts startup; the orchestrator does not run with a
partially-validated catalog.

## Bootstrap discovery

Per-host orchestrator config (CLI flags or a small TOML file -- not
in the catalog itself):

```toml
[catalog]
url        = "https://example.com/ur-catalog.git"
ref        = "refs/heads/main"
local_path = "/var/lib/dispatcher/catalog"      # checkout location

[hosts]
stage_root = "/var/lib/dispatcher/stage"        # base for stage repos
```

The orchestrator clones (or pulls) the catalog repo to `local_path`
at startup, then validates and loads. Subsequent runs `git fetch` and
fast-forward to the configured `ref`; the on-disk `revision` is
checked against rollback policy.

This is the only configuration the orchestrator host owns. Everything
else is in the catalog.

## Lifecycle

How catalog updates land:

1. Author edits `catalog.toml` and commits to a branch.
2. CI in the catalog repo runs the orchestrator's `catalog validate`
   subcommand. Refuses anything that wouldn't load cleanly.
3. PR review (humans). For sensitive entries -- adding/removing
   registries, rotating trust roots, changing signing endpoint --
   review is required by policy.
4. On merge to the canonical branch, the catalog owner signs the new
   `catalog.toml` offline and commits `catalog.toml.sig` separately.
5. Orchestrators pick up the new revision on their next fetch.

Rotation events:

- **TUF root rotation** (stage or release): commit the new
  `trust/<file>.root.json` and update `tuf_root_sha256`. One catalog
  commit per rotation.
- **Owner-key rotation**: ship an orchestrator release with the new
  fingerprint, wait for fleet adoption, then commit a catalog signed
  by the new key. The old key keeps signing during the rollout
  window.
- **Schema bump**: ship an orchestrator release that accepts both the
  old and new schema, roll out, then commit a catalog with the new
  `schema` value. After fleet adoption, the next orchestrator release
  drops support for the old schema.

## Relationship to other inputs

```
                  catalog.toml (signed)
                         |
            +------------+------------+--------------+
            v            v            v              v
    [[stage_repo]]  [[release_repo]]  [[recipe_registry]]  [[image_registry]]
            ^            ^                      |              |
            |            |                      v              v
            |            |                  recipes.md     images.md
            |            +<-- promote ------    |              |
            |                                   v              v
            +<------- publish ---------- autobuilder-*   compose-*
```

The catalog binds names and trust roots; the registries declare
content; the repos are the storage for build outputs and image
inputs. Each layer is independent and replaceable without disturbing
the others, because the catalog is the only thing that knows them
all by name.

A `[[recipe_registry]]` can also *read* from one or more
`[[stage_repo]]` / `[[release_repo]]` entries via `consumes`,
turning the recipe-registry layer into a directed acyclic graph
over the repo layer. The write side (`publishes_to`) is still
one-to-one; only the read side is graph-shaped. Cross-registry
overlay semantics (precedence, shadow key, audit recording) are
described in the `[[recipe_registry]]` field reference above.

## Anti-patterns

- **Embedding credentials in the catalog.** Public fingerprints and
  endpoint URLs only. Anything secret lives in the signing farm or
  the orchestrator host's local config.
- **Dynamic resolution in the catalog.** No `${ENV_VAR}` substitution,
  no "fetch from this URL at parse time" fields. The catalog is the
  fully-resolved, static declaration; if it needs to vary by host,
  it's the wrong layer.
- **Mixing schema versions across the fleet.** If one orchestrator
  loads `schema = 1` and another loads `schema = 2` against the same
  registries, you get split-brain. Roll the fleet first, then bump
  the catalog.
- **Bypassing the catalog with per-orchestrator overrides.** Adding a
  registry to one orchestrator's local config without putting it in
  the catalog destroys the single-source-of-truth property and is
  not supported. Build a second catalog instead.
- **Two catalogs writing to the same stage repo.** Stage repos are
  owned by exactly one catalog. Cross-catalog publish breaks
  retention reasoning and the per-content-immutability invariant.
- **Putting build-asset pins in the catalog.** Build assets
  ([`build-assets.md`](build-assets.md)) live in the toolchain
  monorepo at a known sha; the orchestrator already knows its own
  checkout. Duplicating that pin in the catalog adds a synchronization
  burden for no real benefit.
- **Listing recipes or images directly in the catalog.** The catalog
  names *registries*. Pulling individual recipes or images up one
  level conflates orchestration with curation.

## What's deliberately not here

- **Worker pool configuration.** CPU limits, sandbox tuning,
  parallelism caps -- per-host orchestrator config, not catalog.
- **Per-run inputs.** PR sha to build, recipe to rebuild on demand,
  manual promote-this-artifact commands -- these arrive via the
  orchestrator API or trigger, not the catalog.
- **Signing-farm authority hierarchy.** Which key signs what, key
  rotation cadence, delegation depth -- spec'd in
  `signing-farm-controller`, referenced from the catalog only by
  endpoint URL.
- **Mirror configuration.** Release-repo rsync mirrors are
  release-side ops; they don't need a catalog declaration to function.
- **Catalog federation.** A single catalog per orchestrator instance
  is enough for v0. If "one orchestrator reads N catalogs" becomes
  needed, it gets its own design call -- not a v0 schema extension.
- **Per-architecture sub-catalogs.** When aarch64 lands, a catalog
  either declares both arches and the orchestrator filters, or two
  catalogs coexist. Decision deferred until the second arch is real.
