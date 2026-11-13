# dispatch-web

> **Crate name:** `dispatch-web`. **Binary name:** `dispatch-web`.

**Layer:** Ops infrastructure
**Sizing:** M
**Status:** In production. The read-only dashboard and the authenticated
RBAC write surface (proposal / test-verdict decisions, closure
pause / resume / abandon / reap, build cancel, upstream curate) have shipped.
v0 is long past; the "out of scope (v0)" notes below are retained only as a
record of what the first cut deferred.

## Purpose

The browser-facing surface of the dispatch daemon. Two responsibilities,
one binary:

- **Reverse proxy.** Browsers cannot speak to Unix domain sockets, but
  the daemon (`dispatcher`) binds UDS only in v0. `dispatch-web`
  listens on a TCP port (default `127.0.0.1:8081`; a `[web]` section in
  `dispatch.toml` widens it, see "Listener"), serves the SPA bundle from `/`, and
  proxies `/api/v1/*` and the SSE endpoints (`/jobs/{id}/events`,
  `/jobs/{id}/log?live=true`) to the daemon's UDS. The daemon stays
  UDS-only; the v0 invariant in [`dispatcher.md`](dispatcher.md) is
  preserved.
- **Static SPA host.** Ships a pre-built single-page app (vanilla
  TypeScript, no framework) that renders the read-only dashboard:
  activity feed (cross-source event stream, the default landing
  view at `#/`), builds list, build detail with a jobs table
  (each build is one dispatcher invocation -- a `run_id` on the
  wire -- and the jobs it ran), job detail
  with live event stream + live log tail, registries list,
  per-registry recipes list, recipe detail (verbatim TOML),
  audit tail, catalog (local), designer (local), packages (local,
  stage repo), rust supply chain (local), and trust (local TUF
  metadata). These views are
  read-only; the curator approve/reject/resolve actions go through the
  authenticated designer-api / license-api RBAC proxy (see Key
  invariants), not the dashboard's Viewer-token surface.
- **Activity feed (`#/`).** Default landing view: a chronological
  merge of build jobs (`/api/v1/jobs`, with `started_at` decoded
  client-side from the job's ULID since the wire shape carries
  none today), audit entries (`/api/v1/audit`), and the designer
  journal's recent attempts / pending proposals / open blocks
  (`/local/designer`), and any federated base sync running right
  now (`/local/federation`'s `syncing`, source `sync`, kind
  `repo-sync`). A completed sync is already in the feed as the
  daemon's `upstream-fetch` audit row; the in-flight row is what
  shows a fresh install's first sync, which holds every build.
  All four sources are fetched in parallel and merged in the
  browser; the feed also pulls `/api/v1/registries` and
  `/local/packages` once per poll to resolve recipe-name
  references into clickable links. Polls every 15s; the timer
  is cancelled when the user navigates away. Live SSE for
  activity is a separate (larger) lift -- it would need
  dispatcher-side SSE for run/audit events. Audit rows show
  the token-holder subject on a per-subject coloured chip
  (today: `dev` = operator/CLI, `designer` = autonomous loop).
  Designer proposals contribute two events each: a
  `wait`-outcome "filed" row at `created_at` plus a decision row
  at `decided_at` once an operator approves / rejects / withdraws
  (kinds `proposal.{approved|rejected|withdrawn}`; outcome `ok` /
  `fail` / `warn` respectively). The kind facet filters by the
  top-level verb -- `proposal`.
  MCP interactions are *not* surfaced as a distinct source:
  there is no `designer-mcp` crate yet, and audit currently
  has no `mcp` subject. When designer-mcp lands and holds its
  own PASETO, audit rows tagged `mcp` will appear in this feed
  automatically with their own chip colour -- no client change.
  Each row is single-line:
  `[when] [outcome] [chip] [kind] [entity]`. Outcome is a
  coloured geometric glyph (U+25CF black circle ok, U+25A0 black
  square fail, U+25D0 half circle running, U+25CB white circle
  waiting, U+25B2 black triangle warn) -- audit rows are informational and
  leave it blank. Kind is the verb (`build` / `dispatch` /
  `attempt` / `proposal` / `block`), with a dotted sub-tag
  where it carries real type info (`block.missing_dep`). Recipe
  references link to the recipe view; recipe references that
  have a published n-v-r link to the package view instead
  (the package shape wins because it's more specific).
  Designer `target_id` hashes are opaque and only link to
  `#/designer`.
- **Activity filters.** A faceted filter strip above the feed
  toggles values within three groups (source, outcome, kind)
  plus a free-text match on entity/kind/tooltip. Filters AND
  together; clicking a chip toggles it. State lives in the
  URL hash query string (`#/?source=job&outcome=fail`) so
  views are bookmarkable and survive refresh. Each chip
  carries a live count of matching events. The full router
  parses path and query separately, which also cleans up
  the prior audit-view `?limit=` special-case.
- **Rust supply chain (`#/supply-chain`).** Three gates over the
  `rustlib:` graph. Each one exists because it has to be run by hand
  today, and each one is a question the existing views cannot answer.
  **Coherence** lists every current manifest whose `rustlib:` requires
  name a hash no current manifest provides. A rustlib require is an
  exact hash match with no compatible fallback the way a lingering
  `.so.N` gives one, so a dangling require is a package that can no
  longer be rebuilt, and at promotion it is a refused flush. The count
  is the flush predictor and zero is the only good answer.
  **Wave heads** projects, per closure and per `plan_id`, the
  `members` / `decided` / `complete` / `waiting_on` figures a lock
  closure's flush holds on. A plan lands all-or-none, so the question
  is which member the set is still waiting for; the per-state target
  counts on the closure do not answer it, because one closure can hold
  several plans plus unplanned targets.
  **Recipe drift** compares, per package, the recipe tree the published
  build was actually cut from against the registry's tree today. A
  schema-5 provenance record pins the build's recipe by
  `recipe_bundle_sha256`, and `recipe-bundle`'s addresser recomputes
  that same address from a tree on disk, so the check is one hash
  comparison per package -- no history, no diff, no subprocess. A
  regenerated recipe that sheds a `[deps.subpackage_requires]` block or
  a WHY comment builds green and publishes wrong, and nothing
  downstream can see it. Rows are classed `modified`, `unbuilt` (a
  recipe with nothing published), `orphaned` (a published package whose
  recipe is gone) and `unreadable`. A record older than schema 5 pins
  no recipe at all; those are counted `unpinned` rather than folded
  into either clean or broken, because a package built before the
  attestation upgrade is neither.
  All three are read-only reporting; acting on a finding stays a
  designer-api call through the RBAC proxy, not a button here.
- **No epoch axis, deliberately.** "Which crates are stale against the
  current rustc" is the obvious fourth gate and is not offered, because
  nothing records it: the toolchain is an input to a crate's `-C
  metadata` hash but is not recoverable from it, and no manifest field
  carries the `rust` n-v-r a package was built against. Coherence finds
  an epoch break only once something rehashes and strands a consumer,
  which is after the fact. Answering it directly needs a producer-side
  change (record the toolchain in pkg-meta), and that belongs to
  `autobuilder-core`, not to a dashboard inferring it from release
  numbers.
- **Single-line lists everywhere.** Tables use a fixed layout
  with overflowed cells truncating via ellipsis; the full
  value is reachable through the cell's `title` tooltip.
  Only the key/value `table.meta` sidebars (recipe / package /
  trust / catalog detail pages) allow normal text wrapping --
  they are not lists.
- **Local reads under `/local/`.** Non-proxied endpoints that serve
  out of dispatch-web's own data tree rather than the dispatcher.
  `GET /local/catalog` validates the on-disk catalog under
  `<data-dir>/catalog/` using the `catalog` crate and projects
  it into flat JSON. `GET /local/designer` opens designer's
  SQLite journal under `<designer-dir>/journal.sqlite` (default:
  `<data-dir>/designer/journal.sqlite`; overridable via
  `--designer-dir`) read-only and projects a snapshot of
  closures + proposals + blocks + recent attempts. `GET /local/repos` enumerates every immediate child
  of `<data-dir>/repos/` carrying `metadata/targets.json` and
  projects per-repo TUF version/expires + package counts;
  `GET /local/repos/{name}` returns one repo's detail plus a
  `recent_runs` walk of `<stage_root>/runs/<run-id>/`;
  `GET /local/runs` flattens runs across every repo into a
  cross-repo timeline. `GET /local/packages` reads each stage
  repo's TUF `targets.json` under `<data-dir>/repos/<name>/`
  (overridable via `--stage-repo` for a single-repo pin) and
  projects a grouped package -> subpackage -> versions wire
  shape; every VersionView carries a `repo` tag, and `pinned:
  true` when it is the N-V-R that repo's pin file (`pins.json`,
  else `provisional_pins.json`) names as current, and the
  top-level `repos_included` lists the sources. The CVE page
  uses the flag to set every group of a version no stream repo
  pins apart as an old version; a `Buildroot-<g>.<r>` pin is the
  build floor's snapshot, not a shipped version, and does not
  count. The endpoint
  accepts `?repo=<name>` to narrow to one repo. The SPA
  flattens that tree into one row per (name, version,
  release) -- the unit of package identity in RPM-shaped
  repos -- and the detail URL is keyed the same way:
  `#/packages/<name>/<version>/<release>`. (Recipes are
  keyed by name alone; only packages take an n-v-r.)
  `GET /local/images` enumerates the
  [image store](../design/image-store.md) under `<data-dir>/images/`,
  reading each composition's `index.json`, and
  `GET /local/images/{composition}/{build}` projects one build's
  `image.json` -- identity, provenance, the recorded closure and the
  per-file hashes. Images are read locally for the same reason
  packages are: the store is a projection of files under the data
  dir, and the daemon holds nothing about a published build that the
  build's own manifest does not already say. Compositions are the
  other half of that pair and go the other way -- `#/compositions`
  calls the daemon's `/api/v1/compositions`, because a descriptor's
  drift state and its compose button are live daemon state, not
  files. `#/compositions/<name>` is the descriptor and its compose
  button, linking to `#/images/<name>`; `#/images/<name>` is the
  composition's build history, its newest 100 builds with their test
  headlines (the store's builds from `/local/images`, unioned with the
  dispatcher's results, which outlive a reaped build), linking back to
  the descriptor; `#/images` lists every composition's builds in the
  store, each with its compose button. That split mirrors registries (daemon) against packages
  (local). A closure's own images (image-store.md, "Closure images")
  read the same way: `GET /local/designer/closures/{name}/images`
  and `.../images/{composition}/{build}` load
  `<closures-root>/<name>/images/` with the same loader, and a
  closure that has composed nothing is an empty list, not a 404. The
  closure page shows its newest five in the `#/images` table and
  carries a "compose image" button that picks a composition, takes an
  optional package patch in a TOML box, and asks designer-api to compose
  it over the closure's store; a patched build carries a "patched" badge
  and its detail shows the patch.
  `GET /local/supply-chain` answers the three gates above from three
  sources it already has on disk: each stage repo's
  `metadata/resolve-index` for the `rustlib:` graph, the designer
  journal for wave heads, and the recipe registry plus each repo's
  provenance store for recipe drift. It takes `?repo=<name>` to narrow
  to one repo, the same way `/local/packages` does.
  `GET /local/scratch` walks the scratch-publish root
  (`Layout::scratch_repos`, overridable via `--scratch-root`) and
  projects each scratch job's published pkg-metas.
  `GET /local/stages` projects the bootstrap stage chain the catalog
  declares, with each stage's built state and fixed-point attestation;
  `GET /local/blessed` lists which repo each generation blessed
  (`<data-dir>/config/blessed-bases.list`).
  `GET /local/federation` and `GET /local/federated-repos` read the
  federated upstream views under `<data-dir>/state/upstream/`, the blob
  cache and `topology.toml` for the topology view. A view's
  `.federation-sync` marker, while fresh, becomes its `syncing`
  progress (`done` / `total` manifests); the federation tab polls
  every 3s while any base is syncing.
  `GET /local/search` queries the dispatcher's repo-search FTS5 index
  (`<data-dir>/state/search.sqlite`) read-only.
  The remaining local reads: `/local/candidates`, `/local/sets`,
  `/local/paths`, `/local/tests`, `/local/upstreams` (plus its curator
  writes), and the recipe inspectors `/local/recipe-nvr`,
  `/local/recipe-toml` and `/local/recipe-files`.
  `GET /local/trust`
  reads the rest of the TUF metadata in the same directory
  (root + snapshot + timestamp + targets) and projects versions
  / expiry / role threshold + keyids / the key set; `?repo=<name>`
  picks a repo by its `/local/repos` name instead of the default.
  `GET /local/trust/keys` projects the newest root of every
  published repo, since public repos each hold their own root key;
  the trust tab sets them side by side and lists each key's users.
  `GET /local/diskfree` statvfs's the data-dir filesystem and
  projects `{path, free_bytes, total_bytes}`; `free_bytes` is the
  unprivileged-usable figure (`f_bavail`, excluding the root
  reserve) so it matches what a build running as the dispatcher
  user can actually consume. The SPA polls it every 30s and renders
  a right-aligned "NN GB free" indicator in the header (red below
  5% free) -- an at-a-glance low-disk signal, since the autobuilder
  fills `<data-dir>/state/work/` with per-job build trees (paired
  with dispatcher's builder GC). None of the
  local reads verify signatures: the catalog view already
  validates the catalog signature chain, and a standalone TUF
  verify pass belongs in a future hardening surface; the local
  views are operator-facing introspection, not the source of
  trust. Each returns 404 with a JSON reason when the
  underlying files are missing or dispatch-web ran in
  explicit-config mode. The `/local/designer` read is a read-only projection
  of *what designer has proposed*; the decision actions
  (approve / reject / resolve) are not part of this projection.
  They POST through the authenticated designer-api RBAC proxy
  carrying the operator's pasted Curator token (see Key
  invariants), with an operator-driven commit still gating the
  canonical-tree promote.

The web UI does not consume the `autobuilder-api` Rust crate from the
browser; it speaks the JSON+SSE wire protocol directly via `fetch` and
`EventSource`. This is the design-doc constraint from
[`design/autobuilder-pipeline.md`](../design/autobuilder-pipeline.md):
"keeps the WASM toolchain out of the critical path."

## Position in architecture

Tier 5 (consumer of dispatcher's wire API; depends on no other Ur Project
crates for runtime behavior).

- **Depends on:**
  - Runtime: `tokio` (multi-thread runtime, and every `/local` handler
    that touches disk or SQLite runs on the blocking pool, so a slow
    local read cannot stall the proxy), `axum`
    (HTTP server + UDS client via `hyper` underneath), `hyper-util`
    for the UDS connector. Same dependency choices as `dispatcher`'s
    server side; matches the established pattern.
  - `autobuilder-api` for the claim types behind the viewer-token
    trust bridge, `dispatch-token` for in-process Viewer-token
    minting, `catalog` + `pkg-sign` for the `GET /local/catalog`
    endpoint's validate + project flow, `rusqlite` (bundled) for
    `GET /local/designer`'s read-only journal SELECTs,
    `serde_json` for `GET /local/packages` and
    `GET /local/trust`'s TUF metadata parsing. These are all
    read-only types/parsers; dispatch-web grows no business
    logic of its own.
  - Build-time only: a Node.js + `esbuild` toolchain to compile the
    SPA's TypeScript into a single `.js` bundle. The compiled bundle
    is checked in (under `dispatch-web/static/`) so `cargo build` on
    a fresh checkout does not require Node. A `make-spa.sh` (or
    `xtask`-style) helper regenerates the bundle when sources under
    `dispatch-web/spa/` change.
- **Depended on by:** browsers. No other Ur Project crate.

The relationship to `dispatcher` remains one-way and runtime-only:
at startup `dispatch-web` connects to the daemon's UDS. It does not
link against `dispatcher`'s lib crate and does not need to be
co-deployed in any tighter sense than "the daemon is running and
its socket is reachable." Local-only reads (catalog validation,
viewer-token mint) consume the same on-disk data tree the daemon
runs from but route through their own crates, not through the
daemon.

## Subcomponents

| Module       | Responsibility                                              |
| ------------ | ----------------------------------------------------------- |
| `config`     | TOML config: listen address (default `127.0.0.1:8081`),     |
|              | dispatcher UDS path, optional viewer-token file             |
|              | (trust-bridge shape, see below). Unknown keys are refused.  |
| `data_dir`   | Derives a `Config` + viewer token + every local root from   |
|              | the deployment layout (layout-mode `serve`).                |
| `mint`       | In-process mint of a 24h Viewer-role PASETO, renewed at     |
|              | half life, when layout-mode `serve` finds an auth seed and  |
|              | no pre-minted token.                                        |
| `proxy`      | Forward `/api/v1/*` and SSE endpoints to the dispatcher's   |
|              | UDS. Streams response bodies end-to-end (no buffering),     |
|              | so SSE frames reach the browser as they arrive. Injects a   |
|              | Viewer-role `Authorization: Bearer ...` on every proxied    |
|              | request that did not already carry one.                     |
| `assets`     | Serves the static SPA bundle from `static/`. In v0 the      |
|              | bundle is compiled into the binary via `include_bytes!`     |
|              | so the deployed binary is self-contained.                   |
| `server`     | Top-level wiring: build the runtime, start the HTTP server, |
|              | install signal handlers.                                    |
| `host_guard` | Refuses a `Host` naming another machine (421).              |
| local reads  | One module per `/local/*` family: `catalog`, `designer`,    |
|              | `packages`, `repos`, `scratch`, `stages`, `blessed`,        |
|              | `federation`, `trust`, `images`, `search`, `sets`, `paths`, |
|              | `package_tests`, `upstreams`, `supply_chain`, `sonames`,    |
|              | `diskfree`, `recipe_nvr`.                                   |

The SPA itself lives under `dispatch-web/spa/`:

| Path                     | Responsibility                                |
| ------------------------ | --------------------------------------------- |
| `spa/src/index.ts`       | Entry point; hash-based router.               |
| `spa/src/api.ts`         | Thin wrapper over `fetch` / `EventSource`     |
|                          | with typed responses mirroring                |
|                          | `autobuilder-api`'s JSON shapes.              |
| `spa/src/views/builds.ts`  | Builds list view.                           |
| `spa/src/views/build.ts`   | Build detail (jobs table).                  |
| `spa/src/views/job.ts`   | Job detail with live event + log tail.        |
| `spa/src/views/registries.ts` | Registries list view.                    |
| `spa/index.html`         | Shell HTML; loads bundle.                     |
| `spa/style.css`          | One stylesheet, no preprocessor.              |

The SPA's TypeScript types are kept hand-written and reviewed against
`autobuilder-api`'s Rust DTOs. Per
[`design/autobuilder-pipeline.md`](../design/autobuilder-pipeline.md):
the goal is to keep the WASM toolchain out, and that includes any
codegen-from-Rust pipeline. If drift becomes a problem, an
OpenAPI-driven TS type generator is the natural escape hatch
(post-MVP); for v0 the surface is small and review-able by hand.

## CLI surface (binary subcommands)

The single binary `dispatch-web` dispatches by subcommand. `serve`
has two forms; the first positional argument selects between them.

```
dispatch-web serve [--root DIR] [--listen ADDR] [--designer-dir PATH] [--stage-repo PATH]
                   [--scratch-root PATH] [--auth-verify-key-file PATH] [--allow-host NAME]...
    Layout mode. Every path comes from the deployment layout
    (deploy-env), re-rooted under --root DIR when given; <data-dir>
    below is the layout's state dir:

      /run/dispatcher/api.sock              -- UDS to proxy to
      <data-dir>/keys/viewer.token          -- pre-minted token (preferred)
      <data-dir>/keys/auth.seed             -- auth seed (`dispatch init`)
      <data-dir>/keys/auth-dev.seed.hex     -- dev auth seed
      <data-dir>/catalog/                   -- local catalog tree
      <data-dir>/keys/owner[-dev].pub.hex   -- catalog owner key
      <data-dir>/designer/journal.sqlite    -- designer journal
      <data-dir>/repos/<name>/metadata/     -- stage / release repo TUF metadata

    Token resolution priority is file > prod seed > dev seed > none.
    With a seed and no pre-minted token, dispatch-web mints a
    Viewer-role v4.public PASETO in-process (24h expiry, re-minted at
    half life). With neither, the server still starts but prints one
    stderr warning that dispatcher reads will return 401.

    The local reads are best-effort: missing files leave the
    corresponding /local/* endpoint returning 404 with a JSON reason;
    the proxied surface is unaffected.

    --listen overrides [web] listen, whose default is 127.0.0.1:8081.
    --allow-host adds to [web] allowed_hosts.
    --designer-dir PATH reads the journal from `<PATH>/journal.sqlite`.
    --stage-repo PATH pins /local/packages and /local/trust to
    `<PATH>/metadata/`.
    --scratch-root PATH overrides the scratch-publish root.
    --auth-verify-key-file PATH names the key that gates upstream
    curation writes; it must load or startup fails. Without it the
    key resolves from <data-dir>/keys.

dispatch-web serve [--config PATH] [--listen ADDR] [--socket PATH]
    Explicit-config mode. Reads TOML config from --config; falls
    back to /etc/dispatch/web.toml. An unknown key is an error. Binds an HTTP server on
    --listen (or config.listen; default 127.0.0.1:8081). Forwards
    API requests to the dispatcher's UDS at --socket (or
    config.socket_path; default /run/dispatch/api.sock).

dispatch-web check-config PATH
    Parse and validate a TOML config without starting the server.
    Exits 0 on success, prints a diagnostic on failure.

dispatch-web version
    Print the crate version. Includes the wire API version
    (autobuilder-api's API_VERSION) for compatibility checks.
```

`--config` or `--socket` selects explicit-config mode; anything else is
layout mode. A positional argument is refused: paths come from the
layout.

## Public API surface

Library crate is intentionally tiny: a `Config`, a `Server`
builder, and the trivial-startup helpers. Most users only run the
binary.

```rust
pub struct Config {
    pub listen:             SocketAddr,
    pub socket_path:        PathBuf,
    /// Pre-minted Viewer-role PASETO token, on disk. When set, the
    /// server reads + trims the file at startup and injects
    /// `Authorization: Bearer <token>` on every proxied request
    /// that did not already carry an Authorization header.
    /// Fail-fast: missing or empty file -> startup error.
    pub viewer_token_path:  Option<PathBuf>,
    /// Extra `Host` names accepted beside localhost, the machine's
    /// hostname (and its first label) and IP literals. Also
    /// `--allow-host NAME`, repeatable.
    pub allowed_hosts:      Vec<String>,
    /// RBAC upstreams; `None` leaves `/designer/v1/*`, `/license/v1/*`,
    /// `/cve/v1/*` or `/malware/v1/*` unmounted.
    pub designer_api_socket: Option<PathBuf>,
    pub license_api_socket:  Option<PathBuf>,
    pub cve_api_socket:      Option<PathBuf>,
    pub malware_api_socket:  Option<PathBuf>,
}

pub fn load_config(path: &Path) -> Result<Config, Error>;

pub struct Server { /* opaque */ }

impl Server {
    /// Resolves `viewer_token_path` from disk; returns Error if it
    /// is set but unreadable or empty.
    pub fn from_config(config: Config) -> Result<Server, Error>;

    /// Direct-injection constructor for the trivial-startup path.
    /// The caller has already resolved the token (in-process mint,
    /// pre-minted file load, or None) and the server bypasses
    /// `config.viewer_token_path`.
    pub fn with_token(config: Config, viewer_token: Option<ViewerToken>) -> Server;

    /// Attach a local catalog root + owner-key path. When both
    /// are `Some`, `GET /local/catalog` reads, validates, and
    /// projects the on-disk catalog. When either is `None`, the
    /// endpoint returns 404 with a JSON reason.
    pub fn with_local_catalog(self, lc: LocalCatalog) -> Server;

    /// Attach a local designer journal path. When `Some`,
    /// `GET /local/designer` opens the journal read-only and
    /// projects a snapshot. When `None`, the endpoint returns 404
    /// with a JSON reason.
    pub fn with_local_designer(self, ld: LocalDesigner) -> Server;

    /// Attach a local stage-repo metadata dir. When `Some`,
    /// `GET /local/packages` reads `targets.json` and projects a
    /// grouped package -> subpackage -> versions wire shape. When
    /// `None`, the endpoint returns 404 with a JSON reason.
    pub fn with_local_packages(self, lp: LocalPackages) -> Server;

    /// Attach a local TUF metadata dir. When `Some`,
    /// `GET /local/trust` reads root + snapshot + timestamp +
    /// targets and projects expiry / version / role / key
    /// info. When `None`, the endpoint returns 404 with a
    /// JSON reason.
    pub fn with_local_trust(self, lt: LocalTrust) -> Server;

    /// Attach the data-dir to stat for the header disk-free
    /// indicator. When `Some`, `GET /local/diskfree` returns free /
    /// total bytes on the backing filesystem. When `None`
    /// (explicit-config startup), the endpoint returns 404 and the
    /// header indicator stays hidden.
    pub fn with_local_diskfree(self, df: LocalDiskFree) -> Server;

    /// Builds the multi-thread runtime and blocks on `run_async`.
    pub fn run(self) -> Result<(), Error>;
    pub async fn run_async(self) -> Result<(), Error>;
}

/// Derive a Config + viewer token + every local root from the
/// deployment layout. See "CLI surface" for the paths and the token
/// resolution priority.
pub fn resolve_data_dir(layout: &deploy_env::Layout) -> Result<ResolvedDataDir, Error>;

pub struct ResolvedDataDir {
    pub config:       Config,         // socket from the layout, [web] applied
    pub viewer_token: Option<ViewerToken>,
    pub token_source: TokenSource,
    // One path per local read and proxied api socket (catalog, owner key,
    // designer journal, closures, repos, scratch, search index,
    // orchestrator db, federation roots, topology, blessed bases,
    // designer/license/cve/malware api sockets).
    ...
}

/// Each `with_local_*` takes a `Local*` struct of `Option<Arc<PathBuf>>`
/// roots; a `None` root leaves its endpoint answering 404.

pub enum TokenSource {
    File(PathBuf),
    Minted { seed_path: PathBuf },
    None,
}

/// Mint a fresh Viewer-role v4.public PASETO from a 32-byte
/// Ed25519 seed (hex-encoded). Used internally by `resolve_data_dir`
/// when only a seed is present.
pub fn mint_viewer_token(seed_hex: &str, exp_secs: i64) -> Result<String, Error>;
```

No wire-type DTOs are re-exported; the browser speaks the wire
protocol directly, and the proxy treats request/response bodies as
opaque byte streams.

## Key invariants

- **Daemon untouched.** `dispatch-web` does not require any change to
  `dispatcher`; it consumes the existing HTTP+SSE surface. If
  proxying needs the daemon to do something differently, that is a
  signal to revisit the design, not to grow daemon-side compatibility
  shims.
- **Read-only dashboard; writes only through the authenticated RBAC
  proxy.** The dispatcher-facing dashboard (`/api/v1/*`, `/local/*`) is
  read-only and injects the daemon's Viewer token. The one privileged
  surface is the RBAC approval path: when started with a designer-api /
  license-api socket, dispatch-web mounts `/designer/v1/{*rest}` and
  `/license/v1/{*rest}` and forwards every method (incl. POST/PUT/DELETE)
  plus the *operator's own* bearer token to those RBAC endpoints
  (approve/reject proposals, resolve blocks, resolve license verdicts).
  Authorization is enforced by the upstream service against the
  forwarded token's role; dispatch-web adds no privilege of its own and
  injects no Viewer token on these routes. The upstream `*-api`
  services buffer a request body before checking the token, so on these routes,
  and on `/cve/v1/*` and `/malware/v1/*`, dispatch-web reads the body
  first: over 16 MiB is 413 (unread when the length is declared), not
  complete within 30 s is 408, and it is forwarded with a
  Content-Length. `/api/v1/*` still streams. Dispatcher-side operator
  actions (submit, cancel, registry refresh) still wait for the
  browser-session story called out as post-MVP in `dispatcher.md`.
- **Viewer-token trust bridge.** The dispatcher requires a Viewer-role
  PASETO on every GET. The browser holds no credentials, so
  dispatch-web holds the token and injects it on proxied requests.
  Inbound `Authorization` headers always win on collision so a debug
  client can override.
- **Trusted-LAN deployment.** Anyone who can reach the TCP listener
  reads the dashboard (`/local/*`) and talks through the proxy with the
  daemon's Viewer token; every write needs the caller's own token. The
  listener is loopback unless the operator widens it (a build host whose
  remote `ur-test` hosts publish results through it must), and a widened
  listener's network must be trusted to read. Two guards keep that the whole of the exposure:
  `/local/*` path parameters are confined to the trees they serve (the
  recipe inspectors to candidates, registry recipes and scratch), and a
  `Host` header naming anything but this machine is refused with 421,
  so a page in a LAN browser cannot read the dashboard by DNS
  rebinding. Exposure beyond a trusted LAN remains out of scope.
- **The supply-chain graph is read from the resolution index, never
  from the manifest tree.** A repo's `metadata/resolve-index` is one
  zstd artifact (2.7 MiB over Common's ~19k manifests) carrying every
  current manifest minus the `[[files]]` bulk, and
  `pkg_format::index::decode` is its only reader. Walking
  `pkgs/**/pkg-meta` instead would be thousands of opens per request
  for the same answer -- the shape of the regression recorded in this
  component's `STATUS.toml`, where a per-target `recipe.toml` re-read
  cost ~57,800 `openat` calls per request. Reading the index is also
  what makes the view *correct*: it is the same projection the resolver
  itself consumes, so coherence here cannot disagree with what
  `pkg-resolve` will do at install time. A repo with no
  `resolve-index` reports as unavailable rather than falling back to a
  walk. Drift is driven from the same decoded set, so the build it
  compares is the current one by definition and no version comparator
  of dispatch-web's own -- which could disagree with the resolver's --
  decides which release to check.
- **Recipe drift compares bundle addresses, not recipe content.**
  `recipe_bundle::address` is the canonical addresser, and its input is
  the whole tree: `recipe.toml`, `patches/`, every in-tree source. A
  comparison written here instead would have to re-derive that, and the
  two ways it would get it wrong are both ways this project has already
  been bitten -- a TOML diff cannot see a dropped comment, and a
  `recipe.toml` diff cannot see a dropped `[[patch]]`.
- **Drift is a two-point current-state check, never a history walk.**
  The registry is a git repo and the temptation is to diff a recipe
  against its predecessor commit, which is what would catch content
  silently dropped by a regenerating tool. It is not offered: a
  provenance record's `registry_sha` is the field that would pin a
  package to a registry revision, and `autobuilder-core` writes it
  empty, so there is nothing to join a package to a commit with.
  Answering "what did this recipe lose" needs that producer-side fix
  first, not a subprocess on a request path.
- **Streaming end-to-end.** SSE responses are forwarded byte-stream to
  byte-stream. The proxy must not buffer a full SSE response (it never
  ends).
- **Listener.** Loopback by default: `127.0.0.1:8081`. In layout mode the
  operator widens it in `/etc/dispatcher/dispatch.toml`, never in a unit
  drop-in:

  ```
  [web]
  listen = "0.0.0.0:8081"
  allowed_hosts = ["ur-build.lan"]
  ```

  `listen` is the bind address; `allowed_hosts` adds `Host` names beside
  localhost, this machine's hostname and IP literals. `--listen` overrides
  `listen` and `--allow-host` adds to `allowed_hosts`. A missing file or
  section means the defaults; an unparseable file, an unknown `[web]` key
  or a bad address fails startup, so a typo cannot silently fall back to
  loopback. The dispatcher ignores the section.
- **Self-contained binary.** The compiled SPA bundle is embedded via
  `include_bytes!`. The deployed binary needs no static-files
  directory next to it.
- **No JS framework runtime.** Vanilla TypeScript + browser-builtin
  `fetch` / `EventSource`. `esbuild` is the only Node-side tool; it
  emits one `.js` file. The compiled bundle and source map are
  committed under `dispatch-web/static/`.
- **Reproducible SPA build.** `make-spa.sh` (or equivalent) runs
  `esbuild` with pinned options that produce byte-identical output
  given the same inputs. Reproducibility-as-CI-gate applies here too
  once `pkg-build` lands the workspace gate.
- **A CVE id opens its record.** Wherever the SPA shows a vulnerability
  id -- group lists, exposure and match tables, rulings, identity
  previews, the key and review pages -- a click opens
  `#/cve/vulns/<id>` in a dialog over whatever is open, another dialog
  included; a modified click opens the page. It shows the whole
  `GET /cve/v1/vulns/{id}` record: state, NVD status, CVSS, dates, tags,
  the full summary, every reference, and each source's statement under
  the key it names (linked to the key page, which lists the packages
  holding it), and the packages the record names through an identity. Advisory links sit at the top: NVD
  (`https://nvd.nist.gov/vuln/detail/<id>`), cve.org and osv.dev for a
  CVE, and each alias's own advisory (GitHub for GHSA, rustsec.org for
  RUSTSEC, osv.dev otherwise). Opened from a package (`?source=`) it adds
  that package's ruling on the record, with rule not affected (every
  version, or from a floor version typed in) or revoke; opened from a group (`&group=`) it adds the group's tier,
  statements, identities and fix for the record, the verdict on this
  record in that group (accept / waive / reject while it has none, else
  the verdict and undo), and "<version> and newer not affected", which
  rules from the group's version. No surface decides every vulnerability
  of a group at once: a target's review overview links the group page
  instead of offering verdict buttons.

## Test requirements

- **Unit:** Config parsing happy path + every documented error shape.
- **Smoke:** binary builds; `version` prints expected lines;
  `check-config` accepts a valid config and rejects a malformed one.
- **Integration:** End-to-end against a stub dispatcher that listens
  on a tempdir UDS. Exercise: GET / returns the SPA HTML; GET
  /api/v1/jobs returns the stub's response unchanged; GET
  /api/v1/jobs/{id}/events streams the stub's SSE frames as they
  arrive (test asserts frames are received incrementally, not in one
  buffered chunk).
- **Local reads:** `GET /local/diskfree` returns 200 with
  `free_bytes`/`total_bytes` when launched with a data-dir, and 404
  in explicit-config startup (header indicator hides). `load_diskfree`
  unit-tested for plausible space on a real dir and an error on a
  missing path.
- **Property:** Header round-trip -- arbitrary header sets on the
  daemon response reach the browser unchanged.
- **Concurrency:** Two browser tabs subscribe to the same job's event
  stream; both receive every frame in order.
- **Failure isolation:** Dispatcher UDS missing or refusing -> proxy
  returns 502 with a useful message; the proxy stays alive.
- **SPA lint:** `tests/bundle_lint.rs` holds the bundle's invariants as
  text: no HTML sink or string eval, every href a route, a same-origin
  path or `safeUrl()`-checked, no inline script in `index.html`, no
  top-level function declared twice, ASCII only, and `node --check`.
- **SPA routes:** `tests/js/smoke.mjs` loads the bundle in node under a
  small DOM shim (`tests/js/dom.mjs`) and renders every top-level route
  against responses recorded into `tests/js/fixtures/`, failing on an
  error block, a throw or a fetch with no fixture. It also runs one
  route race (an older view must not paint over a newer one) and unit
  checks of the pure helpers. `cargo test` runs it where node is
  installed. Fixtures are re-recorded by hand when a wire shape changes
  on purpose: `node tests/js/smoke.mjs --record http://127.0.0.1:8081`,
  with `DW_TOKEN` set for the token-gated reads, whose hand-written
  stand-ins are kept otherwise.

## Acceptance criteria for MVP

- [ ] `serve` brings up the server, binds the TCP listener, proxies
      to a live dispatcher's UDS.
- [ ] Static SPA bundle is embedded and served at `/`.
- [ ] All twelve dashboard views (activity / builds / build / job /
      registries / recipes-list / recipe-detail / audit / catalog
      / designer / packages / trust) render against a live
      dispatcher and update on live signals where applicable
      (job detail streams via SSE; activity polls every 15s).
- [ ] `check-config` covers every documented config error shape.
- [ ] Integration test against a stub dispatcher in CI.
- [ ] Reproducible SPA build (byte-identical bundle for the same
      sources).
- [ ] Workspace coverage >=90% (per `docs/design/testing.md`).

## Planned enhancements (absorbed from manifest-diff-ui)

`manifest-diff-ui` was retired 2026-06-24; its maintainer review-diff is
realized here via the proposal/source-diff surface (designer
`proposal_diff`). Two surfaces from that spec are not yet first-class and
are tracked as `dispatch-web` enhancements:

- **Soname / ABI-break panel.** Today added/removed/changed sonames are
  visible only inside the raw per-subpackage `pkg-meta` TOML diff. Promote
  the soname provides/requires delta to a dedicated panel and highlight an
  ABI-break warning when a soname is removed or major-version'd. The
  *detection* already exists upstream of the UI -- the designer soname-abi
  promotion gate and the autobuilder-rebuild ABI cascade
  (`abi_index::diff_abi`) -- so this surfaces an existing verdict rather
  than computing a new one.
- **License-delta panel.** Today the target detail shows `license_scans`
  rows. Add a baseline-vs-candidate SPDX delta (per-file changes + the
  aggregate change) computed from the two scans, mirroring the rest of the
  new-vs-update review.

Both stay within the existing read-only + human-gated-promote model; neither
needs a new write path.

## Landed since v0

The items the v0 cut deferred as "out of scope" have since shipped and are
now core, not future work:

- **Browser auth.** A token box in the header: the operator pastes their
  per-user PASETO v4 public approval token, kept in `localStorage`
  (`ur.designer.token`) and sent as the bearer on write calls. No
  cookie session; the signed token gates every decision, and a viewer
  token hitting a curator endpoint reads back the upstream 401/403 reason.
- **Privileged actions.** Build cancel (DELETE through the dispatcher
  proxy), proposal / test-verdict decisions, closure
  pause / resume / abandon / reap, and upstream curate (disable / assign) --
  all carrying the operator token, RBAC-gated upstream.
- **Recipe editor.** An in-browser CodeMirror editor for authoring and
  editing recipes (edit-existing, new-from-URL, live lint + format, save
  as candidate, build & preview), backed by the `designer-api` recipe
  language-server endpoints. It is the one bundled frontend asset
  (`static/editor.js`, built from `editor/` via esbuild; lazy-loaded on
  the editor routes). See [`submission-ui.md`](submission-ui.md).
- **Image test results.** The build tables on the images pages, and the
  closure page's images table, carry a tests column headlined "passes on N of M", or "fails on N
  of M" once any run fails, over (host, environment) pairs. Clicking it
  opens a modal with one button per run and that run's HTML report framed
  below; a reaped build's headline is plain text, its reports having gone
  with it. The frame loads the artifact by URL
  with an empty `sandbox` attribute and the SPA never reads or writes its
  document, so the server's bare sandbox CSP is what the report runs under.
  Each run also has a page of its own under `#/test-runs` (below);
  `#/image-tests` redirects to `#/images`. The closure page
  reads its closure's aggregates (`closure=<name>`); the others read the
  main store's. Reads the dispatcher's `/api/v1/image-tests`; see
  [`image-testing.md`](../design/image-testing.md).
- **Reproducibility.** `#/reproducibility`, under supply-chain: how many
  package builds test hosts have rebuilt from their provenance records and
  how many of each verdict, every build some (host, environment) pair's
  newest result did not reproduce with links to its evidence, and the
  recent runs with the builds each one rebuilt, coloured by verdict. A
  host / environment column appears only once more than one pair reports.
  Reads the dispatcher's `/api/v1/repro-tests`; see
  [`repro-testing.md`](../design/repro-testing.md).
- **Test runs.** `#/test-runs`, under supply-chain: every image,
  reproducibility and package test run test hosts uploaded, newest first,
  filtered by kind, host, result and a name or id
  (`?kind=&host=&result=failing&q=`). `#/test-runs/<kind>/<run id>` is one
  run: what it tested and why it was handed out, the host, environment,
  tool, test library revision and base image it ran on, every check with
  its messages and files (failures first), a repro run's builds, every
  uploaded file, and a package run's installed inputs. A run id, in fuchsia
  (`--c-test-run`), opens the run's HTML report in a modal the way the
  images page opens a build's: framed by artifact URL with an empty sandbox
  attribute, with an "open in a tab" link and a "run details" link to the
  run page; a modifier or middle click follows the id to the run page
  instead. The list, the run page, the audit log and the activity feed all
  open it so, and the tests page's functional host count opens the
  package's runs. Reads the dispatcher's
  `/api/v1/{image,repro,package}-tests/runs`; the web server lets each
  kind's artifact route be framed by its own origin only while the
  dispatcher serves it with its bare `sandbox` CSP.
- **Action list.** A tab on the left edge of every page carries a red
  dot with the summed count of failing or blocking items and a yellow
  dot with the summed count of waiting decisions, each shown only when
  non-zero; a lone green dot when every readable source is clear, grey
  before the first read. The tab is the right edge of a panel held off-screen; clicking
  it slides the two out together, and again slides them back. The panel
  has one line per non-empty kind, "N <what>", whose link shows those
  items and nothing else: one item opens its own page; a list page that
  also holds other rows opens with `?find=<a>|<b>`, which the page puts
  in the shown part's first filter box (`|` keeps a row matching either
  term) and swaps for that box's own `?filter=` key; items with no one
  list between them get a sub-link each under the line; a low-disk
  volume, having no page, links nowhere. Red: designer blocks needing a human (not `waiting_on_target`),
  targets `building` for over a day in an active closure, pending
  proposals a promotion gate refuses (split out by CVE identity and CVE
  review), recipes convergence suppressed with retries exhausted, a
  registry that failed to load, open repro findings that DIVERGED,
  compositions whose newest tested main-store image fails, failed jobs of
  `failure_kind` interrupted / sandbox / post_publish in the last two
  days, a volume under 5% free, compositions failing to compose
  (`suppressed`, `unresolvable`, `error`), a failing fixed point, malware
  scans whose current ruleset still has unwaived findings. Yellow: pending
  proposals, convergence failures awaiting retry, composes in backoff,
  flagged / unwatchable / not-picked-up upstreams, NeedsReview CVE groups
  on a pinned version (red when one is known-exploited or EPSS > 0.5),
  the identity gate queue, license scans needing review. It reads the
  same endpoints the pages do, every two minutes while the page is
  visible and again on opening; a source that cannot be read adds nothing
  to the dot and is named instead ("needs a token" for a 401/403). No job
  carries an infrastructure class yet, so the failure kinds that are never
  the recipe's fault stand in for one.
- **rust_plan group approval.** `/local/designer` carries `plans`: each
  `rustplan:<digest>` set in a live closure with its members' target
  ids and states, and its roots (the names the members' "of <root>"
  causes point at, else the members without one). The pending-proposals
  part and the closure page list every plan with a pending member: root,
  pending, decided of live members, and the members still building or
  blocked. One button approves a plan's pending proposals; a closure
  holding two or more such plans gets one more for all of them. Each
  asks for confirmation, sends plain approvals (never an override), and
  repeats passes over the refused ones until a pass approves nothing, so
  an ABI cascade that waits only on a sibling clears. What stays refused
  is listed with the server's reason.

## Out of scope

- **Multi-dispatcher.** Single dispatcher UDS per `dispatch-web`
  process. Federating views across multiple daemons is a separate
  design problem.
- **TLS termination.** Loopback only; if exposed off-host, do
  it behind a real reverse proxy that handles TLS.
- **JS framework.** Svelte / React / Vue / etc. are explicitly not
  used. Vanilla TS keeps the dependency surface minimal.
- **WASM frontend.** Ruled out by the pipeline design doc.

## Phase exits

- **Design -> Scaffolded:** Cargo manifest builds, `version`
  subcommand prints, a smoke test links the surface, an SPA stub
  (one HTML file, no TS yet) is served at `/`.
- **Scaffolded -> Implementing:** `proxy` module forwards
  `/api/v1/*` to a live dispatcher's UDS and returns the body
  unchanged. SSE forwarding works end-to-end. SPA grows beyond
  the stub.
- **Implementing -> MVP:** All twelve dashboard views render against
  a live dispatcher, with live SSE updates on job detail.
  Reproducible SPA build in CI. Integration tests against a stub
  dispatcher.

## BDFL note

The vanilla-TS + reverse-proxy + read-only-dashboard shape is a
deliberate choice over Svelte, htmx, WASM frontends, or teaching
the dispatcher itself to bind TCP. The reasoning, in short:

- Vanilla TS keeps the npm dependency surface to one binary
  (`esbuild`); compares favorably to any framework on supply-chain
  grounds and matches the project's "few well-audited deps" posture.
- Reverse-proxy via a separate binary keeps `dispatcher`'s v0
  invariant ("Unix socket only") intact and gives browser auth a
  natural home when it lands later.
- Read-only first is what the pipeline design doc calls "the single
  highest leverage UI" and avoids forcing the browser-auth question
  ahead of the dispatcher spec.

Each choice can be revisited; this section records why the current
shape is what it is.
