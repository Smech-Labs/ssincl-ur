# dispatcher

> **Crate name:** `dispatcher`. **Binary name (canonical UI):** `dispatch`.
> All CLI examples and operator-facing references use `dispatch`; crate-name
> references (dependency lists, file paths, Rust idents) use `dispatcher`.

**Layer:** Ops infrastructure
**Sizing:** L (~10 weeks)
**Status:** Stable (`api_stable = true`), running in production. The worker runs the real `autobuilder-core` pipeline behind the reproducibility gate; what remains is post-MVP (catalog-driven config, multi-key TUF root, CI).

## Status snapshot

What's shipped (in-tree, end-to-end-tested):

- **StateStore** -- `SqliteStateStore` (WAL, FK cascade, state-machine-aware `update_job_state`, autoinc-cursor `append_event`, `list_events` for replay).
- **Scheduler** -- `LocalScheduler` (dispatch + race-free cancel; emits `StateChange` events on cancel for SSE consumers).
- **WorkerHarness** -- `SubprocessWorkerHarness` (per-job subprocess, log capture to `<state_dir>/logs/<job-id>.log`, poll-based wait, signal-based cancel) + `NoopWorkerHarness` for dev/test.
- **StageRepoPublisher** -- `FilesystemPublisher` (content-addressed `data/`, name-addressed `pkgs/`, atomic per-file tmp+rename, optional TUF roll-forward signing targets/snapshot/timestamp + self-bootstrapped `1.root.json` when a signer is configured).
- **TokenVerifier** -- `PasetoTokenVerifier` v4 public + role hierarchy + scope glob.
- **SigningService** -- `HotSigningService` (in-memory Ed25519 keys per role; production swap target documented).
- **RunExecutor** -- runs a run's jobs in recipe order, mode-specific failure semantics (release abort vs bootstrap continue), publishes `StateChange` events to the in-process `EventBus`.
- **HTTP+SSE API** -- `axum` 0.8 over `tokio::net::UnixListener` at `config.socket_path` (plus a systemd-passed client socket when present). Endpoints under `/api/v1`, role in brackets:
  - Jobs and runs: `GET /jobs` [Viewer] (`?limit` default 1000, max 10000: the newest N by id, returned sorted by (recipe, id)), `POST /jobs` [Operator], `GET /jobs/{id}`, `DELETE /jobs/{id}` [Operator; cancels the run], `GET /jobs/{id}/events` (SSE replay then live tail; `?after=<cursor>`; `?limit` is the replay page size -- pages are read until a short page, then live -- not a cap), `GET /jobs/{id}/log` (SSE; bounded replay of at most 8 MiB: without `?after` the last `limit` lines, led by a `meta` event `{"skipped_bytes":N}` when earlier output was left out; with `?after=<byte offset>` at most `limit` lines forward; `?live=true` continues with a 200 ms file-poll tail from just past the last replayed line; a line longer than 8 MiB is cut into 8 MiB pieces, each its own event at its own offset, the same cut on replay and live tail; on both streams a `Last-Event-ID` header stands in for a missing `?after`, so a browser's reconnect resumes forward), `GET /jobs/{id}/repro` (a reproducibility failure's diverging paths: both runs' manifest entries per path and whether each side's bytes were kept; 404 when the job kept none) and `GET /jobs/{id}/repro/{1|2}/{path}` (that side's raw bytes, `1` the first build and `2` the re-build), `GET /runs`, `GET /runs/{id}`, `GET /check-result`, `GET /slots` (build-slot occupancy).
  - Convergence and rounds: `POST /converge` [Operator], `GET /converge/status`, `POST /round` [Operator; see "Bootstrap round"], `GET /closed-check`.
  - Registries: `GET /registries`, `GET /registries/{name}/recipes` (`{recipes, problems: [{recipe, error}]}`: recipe dirs walked in sorted order, a malformed `recipe.toml` lands in `problems` instead of failing the listing), `GET /registries/{name}/recipes/{recipe}` (verbatim `recipe.toml`, its `patches`, and every other file), `POST /registries/{name}/refresh` [Operator], `GET /buildroot/floor`.
  - Layout [Admin to mutate]: `GET /layout`, `GET /layout/audit`, `POST /layout/batch`, `POST /layout/reload-trust`, `POST /layout/registries`, `PATCH`/`DELETE /layout/registries/{name}`, `POST /layout/registries/{name}/primary`, `POST /layout/scratch-floor`, `POST /layout/repos`, `PATCH`/`DELETE /layout/repos/{name}`, `POST /layout/repos/{name}/trust-root` (federated repo only; URL and anchor path come from the repo's own config, never the body: walks `<url>/metadata/1.root.json` forward hop by hop to the newest root, each hop one version newer and signed by the previous root's root keys, and pins the NEWEST root verbatim at `trust_root_path`, never `1.root.json`. Body `{expect_sha256?}`: absent previews the newest root (version, expires, root key ids, threshold, sha256) plus `chain: [{version, sha256}]` for every root walked and writes nothing; present must equal, trimmed and case-insensitive, the sha256 of ANY root in the chain -- matching version k authenticates k and every later hop is signed by the one before, so a fingerprint published before a rotation still pins -- and the response names `matched_version`. A fingerprint matching no root is a 409 naming the newest root's version and sha256; a hop that does not verify is a 409 for preview and pin alike; a `1.root.json` that does not verify against itself previews with `self_consistent: false` and is never pinned. None of these writes anything. Audited as `trust-root-pin`, target `repo/<name>@v<newest>:sha256:<newest sha>`), `POST /layout/repos/{name}/install-root` (body: a ceremony-signed `N.root.json`, 64 KiB at most; see `docs/design/trust.md`, "Installing a root"). See `docs/design/topology-store.md`.
  - Compositions: `GET /compositions`, `GET /compositions/{name}`, `POST /compositions/{name}/compose` [Operator; ignores the hold-off and is audited].
  - Source diffs: `GET /source-diff/stat`, `GET /source-diff/file`.
  - Image tests: `GET /image-tests/runs`, `GET`/`PUT /image-tests/runs/{run_id}`, `GET /image-tests/runs/{run_id}/artifacts/{name}`, `PUT /image-tests/blobs/{sha256}` [tester], `GET /image-tests/builds`, `GET /image-tests/builds/{composition}/{build_id}`, `GET /image-tests/closure-images` [tester or viewer]. See "Image test results".
  - Reproducibility tests: `GET /repro-tests/runs`, `GET`/`PUT /repro-tests/runs/{run_id}`, `GET /repro-tests/runs/{run_id}/artifacts/{name}`, `PUT /repro-tests/blobs/{sha256}` [tester], `GET /repro-tests/summary`, `GET /repro-tests/builds`, `GET /repro-tests/builds/{record}`, `GET /repro-tests/next` [tester]. See "Reproducibility test results".
  - `GET /audit` [Viewer in v0].
- **Audit log** -- `audit_append` called on every successful privileged action (dispatch, cancel, converge, round, registry refresh, layout change, trust-root pin, root install, compose, image-test publish) with stable per-token fingerprint; the federation poll appends `upstream-fetch` rows as the synthetic `daemon` subject.
- **Worker pipeline** -- `dispatch worker --job <id>` runs `autobuilder_core::run` (fetch, unpack, patches, probes, build, classify, license, manifest) twice behind the reproducibility gate, signs, and publishes via `FilesystemPublisher`. When the gate fails, the worker copies both runs' bytes of each diverging regular file out of `build-{1,2}/staging/_merged` to `<state_dir>/logs/<job>.repro/{1,2}/<path>`, with an `index.json` (`repro_keep`): at most 64 MiB a file and 256 MiB a job, smallest pairs first, a pair kept whole or not at all, so the bytes outlive the job's work dir. `worker_run_pipeline = false` makes every build job fail with "worker pipeline disabled (worker_run_pipeline = false)" without building or publishing; compose jobs are unaffected.
- **Config** -- TOML round-trip; `worker_mode = noop | subprocess`; optional `signing_key_seed_hex` per stage repo, or an authoritative `trust_key_dir` holding `<repo>.seed` (see `docs/design/topology-store.md`, "Phase 5a").

What's deferred to MVP:

- Root/clerk split for public repos, the timestamp heartbeat with its dead-man alarm, and freezing a buildroot into `buildroots.json` ([`design/trust.md`](../design/trust.md), "Key custody" and "Freshness"). v0 self-bootstraps a single-key root.
- inotify-based live tail for `/log` (currently 200ms file-poll).

What's deferred to post-MVP (catalog-driven reframing):

- Catalog-driven configuration: replace inline `registries` / `stage_repos` in the daemon TOML with a [catalog](../design/catalog.md) URL/ref pair, parsed via the [`catalog`](catalog.md) crate. Inline config remains supported during the transition; catalog wins when present.
- Image-*registry* walking (the local and federated shapes) via [`compose-registry`](compose-registry.md). The descriptor-directory shape does not need it and is not deferred; see "Composition side" below.
- Per-host config shape: per catalog.md, the daemon owns only `catalog.{url,ref,local_path}` and `hosts.stage_root`; everything else (which registries to walk, which trust roots to load, which signing endpoint to hit) cascades from the catalog.

## Purpose

The orchestrator daemon for both halves of the Ur Project pipeline. At
startup it loads a signed [catalog](../design/catalog.md) -- the
single source of truth for every external input it consumes -- and
then walks two parallel paths:

- **Build side.** For each `[[recipe_registry]]` in the catalog,
  consumes a [recipe registry](../design/recipes.md), dispatches
  per-recipe builds in dependency order via
  [`autobuilder-deps`](autobuilder-deps.md), supervises worker
  subprocesses, publishes outputs to a
  [stage repo](../design/stage-repo.md), and drives the
  [bootstrap rebuild](../design/bootstrap-rebuild.md).
- **Composition side.** Scans the descriptor directory at
  `<state_dir>/compositions` ([images.md](../design/images.md),
  "Descriptor directory"), notices when a descriptor or its resolved
  closure has drifted, dispatches a compose job per composition, and
  publishes the artifact to the
  [image store](../design/image-store.md) at `<state_dir>/images`.
  A compose job runs `pkg compose --composition=<file>` as a
  subprocess rather than linking the `compose-*` backends; see
  "Composition worker" below.

Both paths share scheduler / worker / state / API machinery; only the
job kind (build vs compose) and the dispatch target differ. The
HTTP+SSE API defined by [`autobuilder-api`](autobuilder-api.md) is
exposed throughout.

This component is the integration point of the Ur Project orchestration
plane: nearly every autobuilder-side and composition-side crate is
consumed here. Authoritative orchestration spec lives in
[`design/autobuilder-pipeline.md`](../design/autobuilder-pipeline.md);
this document specifies how that spec is realised in code.

PR-runner functionality (running the autobuilder on PR diffs against
per-upstream git trees) is one **triggering source** in the larger
role, not the whole purpose. Earlier drafts of this document framed
the crate as a CI integration only (hence the older `pr-autobuilder-
runner` name); that framing is superseded by the catalog-driven
reframing above, and the crate was renamed accordingly.

## Position in architecture

Tier 4 in the dependency graph.

- **Depends on:**
  - `autobuilder-api` -- wire types and OpenAPI contract.
  - `catalog` -- catalog parser/validator, loaded at startup
    (post-MVP; the inline-config path remains during the transition).
  - `autobuilder-deps` -- recipe-registry parsing and DAG order.
  - `autobuilder-core` -- per-recipe build pipeline (invoked from the
    worker subprocess; the daemon imports its types).
  - `compose-registry` -- image-registry parsing, closure resolution,
    composition DAG order (post-MVP).
  - `compose-core` -- `Composer` trait and shared composition pipeline
    types; concrete backends are pulled in transitively by the
    compose-worker subprocess, not by the daemon.
  - `pkg-format` -- manifest types for stage-repo publishing.
  - `pkg-resolve` -- closure expansion (via `compose-registry`'s
    `ClosureResolver` trait).
  - `pkg-sign` -- signing service interface (hot v0; airgap-retrofittable).
  - `pkg-tuf` -- stage-repo and release-repo TUF metadata reads and writes.
  - `repo-server` -- stage-repo backing implementation (path-shared
    in v0; HTTP-fronted later).
  - Runtime: an async runtime (tokio), an HTTP server (axum), an
    embedded SQL store (rusqlite or sqlx), PASETO verification, and
    `tracing` for structured logs. These workspace-level dependency
    choices land alongside the implementing phase, not the scaffold.
- **Depended on by:**
  - `signing-farm-controller` (consumes published artefacts).
  - Clients of the API: `dispatch-cli`, `dispatch-tui`,
    `dispatch-web`.
  - Off-host consumers via HTTP exposure (post-v0).

## Subcomponents

The crate is internally a small set of well-separated concerns. Each
is a module today; whether any later splits to its own crate is a
post-MVP refactor decision.

| Module       | Responsibility                                              |
| ------------ | ----------------------------------------------------------- |
| `config`     | Load and validate the daemon TOML config (per-host shape:   |
|              | catalog pointer + stage_root); fetch the catalog repo and   |
|              | hand its path to the `catalog` crate.                       |
| `catalog`    | Wrapper around the `catalog` crate: hold the loaded         |
|              | `Catalog` value, expose lookups by name, react to refresh   |
|              | (re-fetch + re-validate; refuse to apply on validation      |
|              | failure).                                                   |
| `state`      | SQLite-backed state store: runs, jobs,                      |
|              | log_pointers, tokens, audit, signatures. Job rows carry a   |
|              | discriminant (build vs compose).                            |
| `scheduler`  | Mint a run per dispatch: a registry dispatch names exactly  |
|              | one recipe (convergence and `dispatch-cli rebuild`; there   |
|              | is no whole-registry dispatch, and the API refuses a        |
|              | registry dispatch without `recipe` with 400); write run     |
|              | records. Also dispatches scratch and compose jobs, one job  |
|              | per run. Build and compose runs are first-class peers.      |
| `compositions` | Scan `<state_dir>/compositions/*/composition.toml`.       |
|              | Identity-only parse (name, description, type, arch,        |
|              | version, and `[disk].format` because it names the          |
|              | published artifact) plus a sha256 over every file in the   |
|              | descriptor's directory -- a `seed/` is an input too.       |
|              | Unknown fields ignored. An unreadable descriptor is        |
|              | listed with its error, never fatal to the scan.            |
| `compose_converge` | The composition-side peer of `convergence`. Per       |
|              | composition, compares the descriptor hash and the resolved |
|              | closure fingerprint against the last published build;      |
|              | dispatches on drift, subject to `compose.hold_off_secs`.   |
| `worker`     | Spawn `dispatch worker --job <id>` subprocess               |
|              | for both job kinds; the subcommand discriminates internally |
|              | on the persisted job's kind. Capture stdout/stderr to log   |
|              | files; tail event stream.                                   |
| `publisher`  | Stage-repo writes for build jobs: content-addressed blobs,  |
|              | pkg-meta, TUF roll-forward, run-record write. Two publish   |
|              | shapes share the same `FilesystemPublisher`: canonical      |
|              | dispatch writes to the run's `stage_repo` with a TUF        |
|              | signer attached (immutability enforced); scratch dispatch   |
|              | (`Run.recipe_path.is_some()`) writes to a per-job root      |
|              | under `Config.scratch_repo_root` with no TUF signer and no  |
|              | path-immutability claim. `retract_package_nvra` is the      |
|              | inverse of a canonical publish: drops pkg-meta files +      |
|              | re-rolls TUF. Composed artifacts are not published here --  |
|              | see `publisher_images`.                                     |
| `publisher_images` | Image-store writes for compose jobs: stage the       |
|              | artifact under `<state_dir>/images/<composition>/builds/`, |
|              | write and sign `image.json`, swap `latest`, rewrite        |
|              | `index.json`. Separate from `FilesystemPublisher` because  |
|              | that type's whole contract is TUF roll-forward, which an   |
|              | image has nothing to do with. See                          |
|              | [`image-store.md`](../design/image-store.md).              |
| `api`        | HTTP+JSON+SSE server: routes, request handlers, SSE         |
|              | streams over `tokio::sync::broadcast`.                      |
| `auth`       | PASETO v4 public token verification; role + scope checks.   |
| `signing`    | Local signing service interface (hot key in v0); single     |
|              | trait, airgap retrofit swaps the backend. Endpoint URL is   |
|              | read from the catalog's `[signing]` table once catalog-     |
|              | driven config lands.                                        |
| `daemon`     | Top-level wiring: build the runtime, start the API server,  |
|              | start the scheduler, install signal handlers.               |
| `gc`         | Builder reclamation: a pure planner over the job            |
|              | snapshot + on-disk work/ and logs/ entries, plus the        |
|              | apply step. Drives eager reap (executor), the periodic      |
|              | daemon sweep, and the `dispatch gc` subcommand.             |

The `worker` module also drives the worker-subprocess entrypoint
itself (same binary, different subcommand) so build orchestration
logic doesn't escape to another crate.

## CLI surface (binary subcommands)

The single binary `dispatch` dispatches by subcommand. Paths are
fixed by `deploy-env` -- there is no `--config`, `--socket` or
`--state-dir`; every command reads `/etc/dispatcher/dispatch.toml`
(operator-owned) and `/var/lib/dispatcher/topology.toml`
(machine-written), with the state store in `/var/lib/dispatcher/state`
(`state_dir`), keys in `/var/lib/dispatcher/keys`, and regenerable
data under `/var/cache/dispatcher` (`cache_dir`). Run every command as
the service account (`sudo -u dispatch dispatch ...`); `subids` is the
one that needs root. `help`, `-h` or `--help` anywhere on the line
prints the usage and exits 0. An unknown subcommand, an unknown flag
or a stray positional exits 2 before anything runs. Every subcommand
also accepts a hidden `--root DIR` that re-roots the whole tree
(`deploy_env::Layout::under`); it exists for the test harnesses, and
deployed invocations pass nothing.

```
dispatch subids [--user NAME] [--count N]
    First-run, as root (dispatcher-init.service runs it before init).
    Append a subordinate range for NAME (default dispatch) of N ids
    (default 65536) to /etc/subuid and /etc/subgid, starting above
    every range already granted. An existing entry for NAME is left
    as it is.

dispatch init
    First-run provisioning (dispatcher-init.service). Idempotent:
    every step skips what exists. Mints keys/auth.seed and the
    image-signing seed, rewrites their auth.pub.hex / images.pub.hex
    on every run; writes topology.toml from /etc/pkg/repos.d (an
    existing non-empty topology is left untouched) and mints the Dev
    repo's seed; derives <repo>.pub.hex for each native repo; pins
    each federated repo's trust root from the /etc/pkg copy (never
    overwrites a pin); lays down the dev registry (registry.toml, a
    git repo); mints keys/designer.token (operator, ten years); runs
    `license-api seed-reference --if-empty` (best effort); and loads
    dispatch.toml when it is present.

dispatch serve
    Run the orchestrator daemon. Foreground. Binds the HTTP API on
    /run/dispatcher/api.sock, and also serves a socket-activated
    listener (dispatcher.socket, /run/dispatch-api/dispatch-api.sock)
    when systemd passes one. Loads /etc/dispatcher/probes.toml (or
    the built-in default) as the probe policy, and persists layout
    API changes to topology.toml.

dispatch worker --job ID
    Per-job subprocess entrypoint. Spawned by the daemon for one job
    (it appends a `--config` the worker ignores). Loads the same
    config, reads the job record from the state store, and for a
    build job runs the autobuilder-core pipeline behind the
    reproducibility gate and publishes via FilesystemPublisher. A
    compose job execs `pkg compose` instead. Exits on
    success/failure.

dispatch check-config
    Load dispatch.toml and the topology as the daemon would, check
    state_dir is a directory, the trust keys overlay and the auth
    verification key parses. Prints `ok: <path>` or the error.

dispatch token-mint [--role ROLE] [--sub SUB] [--name NAME]
                    [--email EMAIL] [--exp-secs N]
                    [--auth-key-hex SEED]
    Mint a PASETO v4 public token on stdout; a summary goes to
    stderr. ROLE is admin (default), operator, curator, submitter,
    viewer, signer or tester. SUB defaults to `dev`; a tester token's
    SUB must be a host name. --name/--email are the git author of
    promotions a curator or admin token approves. --exp-secs
    defaults to 8640000 (100 days). The signing seed is read from
    /var/lib/dispatcher/keys; --auth-key-hex overrides it, for
    minting against a key that is not this deployment's.

dispatch stage-repo retract --stage-repo NAME --name PKG --version V
                            --release R --arch A [--dry-run]
    Retract every `pkgs/<name>/<sub>/<v>/<r>/<arch>/pkg-meta`
    target (including `lang/<locale>` and other multi-segment
    subpkg variants) from a stage repo. Removes the pkg-meta
    files on disk and re-rolls targets.json / snapshot.json /
    timestamp.json (timestamp.json swap is the visible commit
    point, matching the publish path). Content-addressed data
    blobs are intentionally left in place (shareable; orphan
    sweep belongs to a separate GC pass). `--dry-run` lists the
    target keys + on-disk files without writing. Needs the stage
    repo's signing seed unless `--dry-run`.

dispatch base-sync [--force]
    Mirror every federated stage repo (one with a `url`) now:
    TUF-verify its metadata against the pinned root into the upstream
    cache (<cache_dir>/upstream) and its per-upstream view; payload
    blobs stay on demand. The daemon also polls. Without --force a
    repo whose upstream timestamp.json version has not advanced is
    skipped. Every remote is attempted; exits non-zero if any failed.

dispatch federation-gc
    One sweep of the upstream blob cache
    (/var/cache/dispatcher/upstream) under the [federation] policy.
    The manual trigger for the daemon's periodic federation GC.

dispatch gc [--dry-run]
    Reclaim builder scratch space: per-job work trees
    (<cache_dir>/work/<job-id>/) and per-job logs
    (<state_dir>/logs/<job-id>.log). Applies the [gc] retention policy
    (see "Builder garbage collection"). --dry-run prints the work dirs
    and logs that would be removed plus an estimated byte total without
    deleting. Runs regardless of `gc.enabled`, so a host with auto-GC
    off can still reclaim on demand. Distinct from `stage-repo gc`,
    which sweeps orphan content-addressed data/ blobs in a stage repo;
    this sweeps the builder's transient per-job trees.

dispatch reconcile-pins [--check | --dry-run]
    Bring each registry's primary stage repo's
    metadata/provisional_pins.json in line with the registry's pins
    and publish the pkg-sets -- the pass the daemon runs on the
    convergence interval, on demand. Needs the stage repos' signing
    keys. --check (alias --dry-run) is read-only: prints each drifted
    repo's `observed -> desired` names and exits non-zero on any
    drift.
    Neither this pass nor a build's own roll advances a name whose new
    build derives a floor on pkg above the pkg its stream pins: the
    name is held, logged, and advanced by a later pass once the stream
    pins a pkg that meets it (docs/design/manifest-schema-register.md,
    "A floor needs a pkg that meets it").

dispatch version          (also -V, --version)
    Print the crate version. Used by clients to discover the daemon
    version when API_VERSION (the wire version) is insufficient.
```

Subcommands deferred to implementing or MVP phase:

- `catalog-validate PATH [--owner-key HEX] [--schema N]` -- parse and
  validate a checked-out catalog directory via the `catalog` crate.
  Lands alongside catalog-driven daemon config (the daemon must
  depend on the `catalog` crate first, which it does not yet).
  Intended consumers: catalog-repo CI and operators verifying a
  candidate catalog before deploying it.
- `migrate` -- run state-store schema migrations.
- `stage-repo gc` -- sweep orphan data/ blobs after retracts. (Distinct
  from `dispatch gc`, which reclaims builder work dirs / logs and has
  shipped.)
- `dump-state` / `dump-events` -- forensic export.

## Public API surface

The lib crate exposes a small set of trait definitions, DTOs, and a
top-level `Daemon` builder. Concrete impls live behind the traits so
test doubles and future backend swaps stay clean.

```rust
pub struct Config {
    pub socket_path: PathBuf,
    pub state_dir: PathBuf,

    // Catalog-driven config (post-MVP). When `catalog` is Some, the
    // daemon fetches the catalog repo to `catalog.local_path` at
    // startup, validates it via the `catalog` crate, and ignores the
    // inline registries/stage_repos fields. When `catalog` is None
    // (v0), the daemon falls back to inline configuration.
    pub catalog: Option<CatalogConfig>,

    // Per-host shape. When catalog-driven, stage repos declared in the
    // catalog are mapped to local paths under `hosts.stage_root` by
    // convention (<stage_root>/<name>).
    pub hosts: HostsConfig,

    // Inline configuration (v0; kept during transition). Ignored when
    // `catalog` is set.
    pub registries: Vec<RegistryConfig>,
    pub stage_repos: Vec<StageRepoConfig>,

    pub max_parallel_builds: usize,
    pub max_parallel_composes: usize,
    pub auth_verify_key_hex: String,
    // Composition-side scheduler policy. Operator-owned, in
    // /etc/dispatcher/dispatch.toml: a descriptor says WHAT to compose,
    // this says how often the daemon is willing to. Never a descriptor
    // field -- see ComposeConfig below.
    pub compose: ComposeConfig,
    // The `pkg` binary a compose job execs. Default /usr/bin/pkg.
    pub pkg_binary: PathBuf,
    // Fleet-default seccomp deny action for every build sandbox:
    // "fatal" (default; blocked syscall -> SIGSYS + coredump), "softgap"
    // (dangerous syscalls still die, the unclassified gap tail returns
    // ENOSYS with no coredump), or "errno" (all blocked syscalls return
    // ENOSYS). A recipe's `[build] seccomp` overrides per package. Dial to
    // "softgap"/"errno" to stop coredump churn from `make check` suites
    // poking un-allowlisted syscalls. Threaded into the pipeline's
    // RunConfig; see pkg-sandbox's SeccompDenyAction.
    pub seccomp_deny_action: SeccompDenyAction, // default "fatal"
    pub gc: GcConfig,             // builder work-dir / log retention
    // ...
}

pub struct CatalogConfig {
    pub url:        String,
    pub git_ref:    String,
    pub local_path: PathBuf,
}

pub struct HostsConfig {
    pub stage_root: PathBuf,
}

// A registry's build overlay chain is derived from the repo-to-repo floor
// chain: this registry's own repo, then the deeper repos reached by transitive
// `buildroot_repo` edges (nearest-first), layered above the floor. The
// convergence planner is relaxed for deps any floor-chain repo already provides.
pub struct RegistryConfig { pub name: String, pub git_url: String, pub local_path: PathBuf, pub default_stage_repo: String, pub default_mode: BuildMode }
pub struct StageRepoConfig { pub name: String, pub root: PathBuf, pub trust_root_path: PathBuf, pub retention_days: u32 }
pub struct GcConfig { pub enabled: bool, pub work_retention_days: u32, pub max_kept_failures: usize, pub max_kept_scratch: usize, pub log_retention_days: u32, pub sweep_interval_secs: u64 }

/// Composition-side scheduler policy. Shaped like `ConvergeConfig`, and
/// every field defaults, so the `[compose]` section may be omitted.
///
/// `hold_off_secs` is the minimum gap between two builds of one
/// composition: drift seen inside the window is suppressed, not
/// forgotten, and the next pass past the window dispatches it. It lives
/// here rather than in a `composition.toml` because it is a property of
/// the machine doing the composing, not of the thing composed -- putting
/// it in the descriptor would mean retuning the fleet's cadence by
/// editing files a maintainer archives in git.
pub struct ComposeConfig {
    pub enabled: bool,              // default true
    pub interval_secs: u64,         // default 300
    pub max_in_flight: usize,       // default 1
    pub hold_off_secs: u64,         // default 3600
    pub retry_base_secs: u64,       // default 3600, doubling per consecutive failure
    pub max_auto_retries: u32,      // default 3: retries AFTER the first attempt (1 + N)
    pub keep_builds: usize,         // default 5; retention, per composition
    pub keep_test_history: usize,   // default 100: builds per composition whose test
                                    // results outlive them, without artifacts
    pub resolve_timeout_secs: u64,  // default 600: `pkg compose --dry-run` and the
                                    // --version/--help probes; 0 = no limit
    pub timeout_secs: u64,          // default 7200: one real `pkg compose`; 0 = no limit
    pub sbom: Vec<String>,          // default ["spdx", "cyclonedx"]
    pub licenses: bool,             // default true
    pub sbom_provenance: bool,      // default true: builder + provenance link per component
}

// `[converge].max_auto_retries` has the same meaning: a recipe gets 1 + N
// same-input attempts, then is suppressed until its inputs change or an
// operator rebuilds.

pub fn load_config(path: &Path) -> Result<Config, Error>;

pub trait StateStore: Send + Sync {
    fn create_run(&self, ...) -> Result<RunId, Error>;
    fn create_job(&self, ...) -> Result<JobId, Error>;
    fn update_job_state(&self, id: &JobId, new: JobState) -> Result<(), Error>;
    fn list_jobs(&self, filter: &JobFilter) -> Result<Vec<Job>, Error>;
    fn get_job(&self, id: &JobId) -> Result<Option<Job>, Error>;
    fn append_event(&self, id: &JobId, event: &JobEvent) -> Result<(), Error>;
    fn audit_append(&self, entry: &AuditEntry) -> Result<(), Error>;
    // ...
}

pub trait Scheduler: Send + Sync {
    fn dispatch_run(&self, req: DispatchRequest) -> Result<RunId, Error>;
    fn dispatch_compose(&self, req: ComposeDispatchRequest) -> Result<RunId, Error>;
    fn cancel_run(&self, id: &RunId) -> Result<(), Error>;
}

pub struct DispatchRequest {
    pub registry: RegistryName,
    pub recipe: RecipeName,            // required; no whole-registry dispatch
    pub mode: BuildMode,
    pub trigger: Trigger,
}

pub struct ComposeDispatchRequest {
    pub composition: CompositionName,  // one descriptor under <state_dir>/compositions
    pub trigger: Trigger,
}

pub trait WorkerHarness: Send + Sync {
    fn spawn(&self, job_id: &JobId) -> Result<WorkerHandle, Error>;
    fn cancel(&self, handle: &WorkerHandle) -> Result<(), Error>;
}

pub trait StageRepoPublisher: Send + Sync {
    fn publish_layer(&self, stage_repo: &StageRepoName, layer_artifacts: &[ArtifactRef], run_id: &RunId) -> Result<(), Error>;
    fn write_run_record(&self, stage_repo: &StageRepoName, record: &RunRecord) -> Result<(), Error>;
}

pub trait TokenVerifier: Send + Sync {
    fn verify(&self, bearer: &str) -> Result<TokenClaims, Error>;
}

pub trait SigningService: Send + Sync {
    fn sign_manifest(&self, key_role: SigningKeyRole, canonical_bytes: &[u8]) -> Result<Signature, Error>;
}

// `Image` signs an image store's `image.json`. Distinct from every repo
// key on purpose: a repo key attests "this package is what the build
// produced", the image key attests "this artifact is what the composition
// produced", and one key for both would let a compromise of either surface
// forge the other. See docs/design/image-store.md.
pub enum SigningKeyRole { Attestation, Image }

pub struct Daemon { /* opaque */ }

impl Daemon {
    pub fn from_config(config: Config) -> Result<Daemon, Error>;
    pub async fn run(self) -> Result<(), Error>;
}
```

All wire-shaped types (`Job`, `Run`, `JobEvent`, `TokenClaims`,
`BuildMode`, `Trigger`, etc.) come from
[`autobuilder-api`](autobuilder-api.md); the runner re-exports
selected items for ergonomic in-process use but never duplicates
shapes.

## Key invariants

- **Single-machine in v0.** Multi-builder coordination is future
  work; the v0 API is shaped to grow into it without breaking.
- **Catalog is the source of truth (post-MVP).** Once catalog-driven
  config is enabled, the orchestrator's view of the world is
  determined entirely by the loaded `Catalog`. No per-host overrides
  add registries, stage repos, or trust roots not declared in the
  catalog; the orchestrator refuses to start if validation fails.
- **Subprocess work only.** The daemon never executes build or
  composition code in-process; every recipe build and every image
  composition is a fresh subprocess. A panic in either path cannot
  kill the orchestrator.
- **Stage repo is source of truth.** No in-memory cache of "built
  artefacts." Re-asking the stage repo is always allowed.
- **Reproducibility gate is binary build-pass.** Divergence is a
  failure, never a warning. No allow-list.
- **Wire types are authoritative.** Every request and response
  serialises through `autobuilder-api` types; no in-crate DTO
  duplication.
- **Token verification is mandatory.** Every API request except
  `version` is gated; an absent or invalid token returns 401.
- **Audit on every privileged action.** Job submit/cancel, registry
  refresh, token mint (when added), GC trigger -- all append to the
  audit table, periodically signed by `pkg-sign`. This covers
  token-gated API actions; builder GC driven by the `dispatch gc` CLI
  or the daemon's own background sweep is operator-local (no token, no
  request context) and is logged to stderr rather than the audit
  table.
- **Per-publish atomicity.** A publish call either lands all its
  artefacts (TUF timestamp.json swap) or none.
- **Scratch publishes are per-attempt and never touch a canonical
  stage repo.** A scratch dispatch is identified by
  `Run.recipe_path.is_some()` (sentinel `Run.registry == "_scratch"`).
  Its build outputs land under
  `<scratch_repo_root>/<job-id>/pkgs/<name>/<sub>/<v>/<r>/<arch>/pkg-meta`
  (default `<cache_dir>/scratch-repos/<job-id>/`, configurable via
  `Config.scratch_repo_root`). No TUF metadata is written for
  scratch attempts. This is what lets two authors -- or one author
  with two open proposals -- iterate on the same `n-v-r` recipe in
  parallel without one claim refusing the other: the
  path-immutability rule only exists in canonical stage repos, and
  scratch namespaces are per-job. Promotion to a canonical stage
  repo happens only after a recipe lands in a `[[recipe_registry]]`
  and is built through the normal registry-dispatch path.
- **Path immutability in canonical stage repos.** The same
  `<name>/<sub>/<v>/<r>/<arch>/pkg-meta` cannot be republished with
  different bytes; the recipe must bump `release`. Removing a
  published tuple requires `dispatch stage-repo retract`, which
  drops the targets entries and re-rolls TUF in lockstep.
- **No release-key access from the build path.** Signing service is
  a separate trait; in v0 it holds the hot key, but the daemon's
  scheduler never sees raw key bytes.

## Bootstrap round

`POST /api/v1/round` evaluates one round of a bootstrap registry
(`docs/design/bootstrap-rebuild.md`) and answers a `RoundOutcome`,
externally tagged on the wire:

1. `Stage1Incomplete {built, remaining}` -- stage1 is still building.
2. `NotClosed(report)` -- the closed-set gate (`check_round_closed`)
   found stage1's closure escaping the registry. A resolution failure
   that is not a missing provider (a conflict, a version mismatch, a bad
   version) counts as an `<unresolvable>` escape naming the goal and the
   error, never as closed.
3. `Stage2Incomplete {built, remaining}` -- stage2 is still building.
4. `NothingToCompare {}` -- both stages are complete but hold no
   manifests. Refused and never attested: an empty comparison proves
   nothing.
5. `Diverged {fail_count, report}` -- not a fixed point.
6. `FixedPoint {total, attestation}` -- stage1 == stage2; a signed
   attestation was written at `attestation`.

A round whose stage1 and stage2 name the same repo is refused, and an
unparseable pkg-meta fails the fixed-point read rather than being
dropped from the comparison.

## Builder garbage collection

Each build job materialises a work tree at
`<cache_dir>/work/<job-id>/` holding `build-1/`, `build-2/`, a
`build` symlink, and an assembled `sysroot/` (the stage0 buildroot,
~250 MB) -- 250 MB to ~1 GB per job. Left uncollected these fill the
filesystem and surface as spurious `No space left on device` failures
at the sysroot-assembly stage, before any probe runs. The `gc` module
reclaims them under an operator-tunable retention policy.

Policy lives in an optional `[gc]` config section (`GcConfig`).
Defaults are sized for a single dev host; the section may be omitted:

| Field                 | Default | Meaning                                   |
| --------------------- | ------- | ----------------------------------------- |
| `enabled`             | `true`  | Master switch for eager reap + sweep. The `dispatch gc` CLI ignores it. |
| `work_retention_days` | `7`     | Max age a terminal work dir survives.     |
| `max_kept_failures`   | `20`    | Cap on retained failed-job work dirs.     |
| `max_kept_scratch`    | `20`    | Cap on retained Succeeded scratch-class work dirs. |
| `log_retention_days`  | `5`     | Max age a per-job log survives.           |
| `sweep_interval_secs` | `3600`  | Daemon background sweep cadence.          |
| `min_free_bytes`      | 50 GiB  | Disk-pressure floor; `0` disables the backstop. |
| `pressure_check_interval_secs` | `60` | Disk-pressure watchdog cadence (one `statvfs` per tick). |

Reap rules per `work/<job-id>/`:

- **Succeeded / Skipped:** always reapable. Artefacts are already
  published to the stage repo; the build tree is pure derived output.
  Exception: a scratch-class run's Succeeded tree is review-bound, so it
  is kept like a Failed one: only while it is BOTH within the most-recent
  `max_kept_scratch` such successes AND younger than
  `work_retention_days` (the executor's eager reap skips it too). The
  count bound matters because designer files closure members
  continuously; an age bound alone kept a week of them, 1.8 TB.
- **Cancelled:** reaped once older than `work_retention_days`.
- **Failed:** kept only while it is BOTH within the most-recent
  `max_kept_failures` failures (by `finished_at`) AND younger than
  `work_retention_days`; whichever bound trips first makes it
  reapable. This preserves recent novel-failure trees for inspection
  while bounding both their count and age.
- **Orphan (no matching job row):** reaped once older than
  `work_retention_days`.
- **Pending / Running / Interrupted:** never touched -- the job may
  still be writing, or (Interrupted) is about to be re-dispatched.

Per-job logs reap on their own `log_retention_days` clock, independent
of the work-dir lifecycle, so a succeeded job's log outlives its
eagerly-reaped work dir. A reproducibility failure's kept files
(`logs/<job>.repro/`) go with its log.

On top of the time+count policy sits a disk-pressure backstop
(`plan_disk_pressure`): a burst of crashed scratch compiles can fill the
filesystem long before the age and count bounds trip. When free space is
below `min_free_bytes`, the sweep also reaps non-live work dirs the normal
policy would have kept, until projected free space clears the floor.
Order is by disposability: `Cancelled` first (an operator discarded that
build), then orphans, then `Failed` last (kept longest for post-mortem);
oldest first within a tier. The watchdog loop costs one `statvfs` per
`pressure_check_interval_secs` and only sweeps when below the floor.

Three drivers share one pure decision core (`plan_sweep`):

1. **Eager.** The executor removes a job's work dir the instant it
   reaches `Succeeded`, except for a scratch-class run.
2. **Periodic.** The daemon spawns a sweep loop (interval =
   `sweep_interval_secs`, first tick immediate so a fresh daemon
   clears any backlog). Each sweep runs on a blocking thread; per-path
   removal errors are logged, not fatal.
3. **Manual.** `dispatch gc [--dry-run]`, the operator escape hatch.

Reclamation is intentionally narrow: it never touches the
content-addressed fetch cache (`<state_dir>/cache/`, shared across
jobs and cheap to keep) or any stage repo. Repo payloads are reclaimed
by the retention timer below.

## Repo retention

A standing payload-eviction policy for published stage repos
([design/repo.md](../design/repo.md#one-pass-or-a-standing-policy)).
It lives in an optional `[retention]` section (`RetentionConfig`) and
is off by default:

| Field              | Default | Meaning |
| ------------------ | ------- | ------- |
| `enabled`          | `false` | Master switch for the timer. |
| `dry_run`          | `false` | Plan and gc-plan only; nothing is evicted or deleted. |
| `interval_secs`    | `86400` | Time between passes. |
| `gc_min_age_secs`  | `86400` | gc's `min_age` for each pass's reap. |

One `[[retention.repo]]` per repo the timer manages:

| Field                | Default | Meaning |
| -------------------- | ------- | ------- |
| `name`               | --      | A native, published topology repo. |
| `signed_before_root` | unset   | Builds signed by a targets key only roots before `N` enroll. |
| `older_than_days`    | unset   | Builds published more than this many days before the pass. |
| `no_provenance`      | `false` | Builds with no provenance stub. |
| `buildroot_below`    | unset   | Builds whose record names `Buildroot-<G>` with `G` below this. |
| `superseded`         | `false` | With no selector: every superseded build past `keep`. |
| `keep`               | `2`     | Superseded builds kept per name, the revert guarantee. |
| `budget`             | `"50G"` | Per pass: `<N>M`, `<N>G`, `<N>T` or `<N>builds`. |

`validate()` refuses an entry with no selector and no `superseded`, a
budget that does not parse, a `signed_before_root` below 2, and the
same repo named twice.

The loop wakes every ten minutes and makes a pass when the newest
entry in `<state_dir>/retention.json` is at least `interval_secs` old,
so restarts do not add passes. A pass takes each entry in order, on a
blocking thread. For each one it:

1. resolves the repo against the live topology. It refuses a repo that
   is unknown, a federated mirror, listed in `blessed-bases.list`, or
   has no gated seed;
2. runs `Repo::gc(gc_min_age_secs)`;
3. plans with `repo_server::Repo::retention_plan`. The retired keys
   come from `repo_server::retired_targets_keys`, and the cross-repo
   guard from `repo_server::protected_inputs` over every other native
   repo;
4. runs `Repo::evict` with the repo's signer and the trust freshness
   publication uses.

A refusal or error skips that repo for the pass, is logged, and is
recorded, and the pass moves on to the next entry. Each pass appends
one entry per repo to `retention.json` (`repo_server::RetentionLog`,
the last 200 entries) and one audit row per eviction (`subject
"daemon"`, action `retention-evict`). The mirror push carries the
deletions to the public server.

## Trust heartbeat

Keeps every public repo's `timestamp.json` fresh, and raises the alarms
of [`design/trust.md`](../design/trust.md), "Freshness". A loop (first
tick immediate) reads the newest root of every local stage repo that has
one; a repo with no root has never been published and is passed over. A
repo whose timestamp key is also a root key is internal and nothing is
written. A public one is re-signed with `repo_server::Repo::refresh`, and
one that cannot be -- no seed, missing or unreadable metadata, a seed the
root does not enroll -- is a failure, not a skip.

A failure alerts High at once, again every 6 hours while it lasts, and
the next success says it recovered. A root inside the warning window
alerts once a day: Default, High within 14 days of expiry, Urgent once
expired (every client already refuses the repo, though the timestamp
still re-signs). A rise in priority alerts at once, and a new root that
moves the expiry out of the window says so once.

Every repo the dispatcher signs -- publishes, reconciles, root installs,
the heartbeat -- uses the same TTLs, from an optional `[trust]` section:

| Field                     | Default   | Meaning |
| ------------------------- | --------- | ------- |
| `timestamp_ttl_secs`      | 345600 (4 d)  | `timestamp.json` lifetime on a public repo. |
| `metadata_ttl_secs`       | 31536000 (365 d) | `targets.json` / `snapshot.json` lifetime on a public repo. |
| `heartbeat_interval_secs` | 21600 (6 h) | Heartbeat cadence; `0` disables the loop. |
| `root_expiry_warn_days`   | 90        | Warn when the newest root expires sooner. |
| `probe_urls`              | `[]`      | Public repo base URLs whose `metadata/timestamp.json` the daemon probes. |
| `probe_interval_secs`     | 3600      | Probe cadence. |

The daemon refuses to start on a TTL of 0 or over ten years, a warning
window over 3650 days, or a non-zero `heartbeat_interval_secs` that is not
under half of `timestamp_ttl_secs` (the probe would read every cycle as
stale).

The probe first checks that the served timestamp is signed by the
timestamp key of a local public repo's newest root (a mirror is
untrusted, and a fresh date under a foreign signature is refused by every
client), then reads its clock. It alerts High when the file cannot be
read, does not verify, or has under half of `timestamp_ttl_secs` left,
and Urgent once it has expired. It repeats every 6 hours while that
lasts, at once if it gets worse, and says when it clears. Text the mirror
chose reaches an alert only when one of our clerks signed it; errors are
cut to 200 visible ASCII characters.

Alerts go to ntfy when an optional `[alerts]` section names a topic:

| Field             | Default | Meaning |
| ----------------- | ------- | ------- |
| `ntfy_url`        | none    | Topic URL, e.g. `https://cloud.foo-projects.org:444/ur`. Unset: alerts are logged only. |
| `ntfy_token_file` | none    | File holding a bearer token, for a topic that needs one. Read once at startup, so a rotated token needs a restart; a file that is set but unreadable or empty refuses startup. |

A failed send is logged and never fails the caller. The dead-man for the
heartbeat itself is `repo-freshness-check` (`repo-server/contrib`), which
runs off this daemon.

A `[web]` section (`listen`, `allowed_hosts`) belongs to dispatch-web,
which reads it from the same file; the daemon ignores it. See
[`dispatch-web.md`](dispatch-web.md), "Listener".

## Event fanout

Persisted job events are the system of record; the in-process `EventBus`
(a bounded `tokio::sync::broadcast`) is a best-effort fanout over them for
the SSE live tail. Two producers partition the event kinds: the executor
publishes `StateChange` at transition time, and `event_republish_loop`
tails the persisted log to lift what the worker subprocess wrote
(`PhaseStart` / `PhaseEnd` and its `Diagnostic` progress lines, which it
cannot publish in-process) onto the bus, skipping `StateChange` so nothing is delivered twice. Without that
loop a live job's phase diagram would only move on reconnect. A
pending-job cancel recorded by the scheduler is published by neither path.

Every bus message carries the persisted row's cursor. The events SSE
handler subscribes before it reads the replay, then drops any live
message at or below the last replayed cursor, so an event in both streams
is delivered once. A subscriber that lags past the channel capacity
skips; a client recovers the gap by reconnecting with `?after=<cursor>`.

## Job lifecycle and restart recovery

A job moves `Pending -> Running -> {Succeeded, Failed, Cancelled,
Skipped}`. One more state, `Interrupted`, exists for the case the
daemon process dies while a job is still `Running` -- a restart, a
crash, a SIGKILL, or a host reboot. Without it a killed daemon leaves
the job frozen in `Running` forever: the work never completes, GC
never reaps the tree (Running is never touched), and a downstream
consumer such as `designer` waits on a job that will never reach a
terminal state.

`Interrupted` is recorded but not terminal -- it is the signal "this
job was running when the daemon went away, and was not finished." The
daemon both produces it and acts on it:

- **Best-effort at shutdown.** On a graceful SIGINT/SIGTERM, the
  daemon flips every still-`Running` job to `Interrupted` before it
  exits. This is advisory only; a hard crash or SIGKILL never runs it.
- **Authoritative at startup.** Before it begins serving, the daemon
  reconciles. Any job still `Running` in the store (whether the
  shutdown hook marked it or not) is treated as interrupted. This
  startup pass is the guarantee: it covers crash, SIGKILL, and power
  loss, which no shutdown hook can.

Reconciliation then decides per interrupted job, bounded by a retry
cap so a job that crashes the daemon on every boot cannot wedge the
autobuilder in a restart loop:

- The job carries an `interrupt_count`, incremented each time it is
  found interrupted.
- If `interrupt_count <= interrupt_retry_cap` (default 3), the job is
  returned to `Pending`. Builds are not checkpointed, so a resumed job
  re-runs from scratch; the per-job work dir is reset.
- If the cap is exceeded, the job is moved to `Failed` with
  `failure_kind = Interrupted`, so the consumer sees a real terminal
  state and the operator can inspect a job that refuses to complete.

A build whose packages published but whose later writes (source archives,
provenance record) failed ends `Failed` with `failure_kind = post_publish`:
the packages are live, and a retry republishes the same bytes (an identical
`pkg-meta` is not a release-bump conflict) and writes the missing record.
The success milestone stays after provenance, so every succeeded job has one.
Designer reads `post_publish` as an `error` verdict, not a compile failure.

After the reconcile pass, the daemon re-spawns `execute_run` for every
run that still has `Pending` jobs. `execute_run` only acts on
`Pending` jobs -- already-terminal jobs refuse the `Pending -> Running`
transition -- so resuming a run picks up exactly the interrupted and
not-yet-started work and leaves completed jobs alone.

GC treats `Interrupted` like `Running`: never reaped while in that
state, since it is about to be re-dispatched or has just been
re-classified.

## Data flow at MVP (build side)

```
[startup]   load per-host config; if catalog.url is set, fetch the
            catalog repo and validate via the `catalog` crate;
            otherwise fall back to inline Config registries/stage_repos;
            reconcile interrupted jobs (see "Job lifecycle and restart
            recovery") and resume runs with pending work.
    |
    v
[trigger]   registry push / scheduled / manual API request
    |
    v
[scheduler] load the registry (autobuilder-deps::load), check the recipe
            is a member, persist the Run + its one Job in SQLite
    |
    v
[executor]  for each job in the run (one today), in recipe order, once a
            build slot is free (max_parallel_builds, across all runs):
    spawn a worker subprocess
        the worker:
            fetch inputs (recipe.toml `[[source]]` + tarballs verified by sha256)
            materialise buildroot: floor (wholesale seed or curated
              [floor].base) + direct needed/host_only/probe-tool deps,
              then close that set under runtime Requires via pkg-resolve
              against the pinned overlay+floor chain -- staging any
              provider the floor lacks so a build tool's own runtime deps
              (dejagnu -> expect -> tcl) are present (see buildroot.md)
            invoke autobuilder-core (configure/build/install)
            run reproducibility gate (two builds, byte-compare)
            run package check ONCE post-gate against the retained build-1
              tree (non-fatal; records pass/fail/skip into the jobs row's
              check_* columns; see docs/design/package-testing.md)
            request signatures via signing service
            stream events back via the per-job event file
            choose publish target:
              - canonical (Run.recipe_path == None):
                  FilesystemPublisher::from_stage_repo_configs
                    + with_tuf_signers_from_configs
                  target StageRepoName = Run.stage_repo
                  -> writes pkgs/, data/, rolls TUF metadata
              - scratch  (Run.recipe_path == Some(path)):
                  per-attempt FilesystemPublisher with one root
                    at <scratch_repo_root>/<job-id>/
                  no TUF signer attached
                  target StageRepoName = "scratch:<job-id>"
                  -> writes pkgs/, data/ only; no metadata/
            exit 0 on success
    wait for the worker to exit; in release mode the first failure
      marks every remaining job Skipped
    loop
    |
    v
[end of run] write run record; emit bootstrap attestation if applicable
```

## Data flow (composition side)

```
[trigger]   compose_converge pass: an interval tick, or a wake on the
            event bus when a build completed (a publish may have landed).
            Also a manual POST /api/v1/compositions/{name}/compose.
    |
    v
[compose_converge] for each descriptor under <state_dir>/compositions:
            hash composition.toml; run `pkg compose --composition=<f>
            --json --dry-run` (bounded by compose.resolve_timeout_secs; on
            expiry the process group is killed and the composition reads
            Unresolvable) to resolve the closure; fingerprint it.
            Dispatch if either differs from the last published build AND
            that build finished more than compose.hold_off_secs ago.
    |
    v
[scheduler] persist Run + one Job (kind=Compose) in SQLite. No order:
            a descriptor directory has no inter-composition edges.
    |
    v
[worker]    spawn `dispatch worker --job <id>`, which for a compose job
            execs `pkg compose --composition=<f> --json --output=<staging>`
            (bounded by compose.timeout_secs, process group killed on
            expiry). Resolve once: the recorded closure is the one pkg's
            `compose-result` document reports composing, not the sweep's
            earlier dry run. A pkg too old to emit one falls back to its
            own `compose-plan`, re-resolved after the compose, and the job
            is refused if the fingerprint moved. A plan that is empty or
            gives any entry no payload digest is refused.
            pkg dispatches on [composition].type and runs the
            compose-core pipeline in its own user namespace:
                verify each pkg-meta signature
                write_files (per-file payload hash verified)
                apply_drops
                run_triggers (prebake)
                finalize
            stdout/stderr captured to the job log as for a build.
    |
    v
[publisher_images] rename staging into
            <state_dir>/images/<composition>/builds/<job-id>/;
            write image.json (identity, provenance, the full resolved
            closure, per-file hashes); sign it with SigningKeyRole::Image;
            swap `latest`; rewrite index.json. Record the build in
            composition_builds so the next drift check is one query.
    |
    v
[end of run] write run record. No stage-repo publish: a composed image
            is a terminal artifact, not a package. See
            [`image-store.md`](../design/image-store.md).
```

### Composition worker

A compose job execs the `pkg` binary rather than linking the four
`compose-*` backends into the daemon. Three reasons, in order of
weight:

1. It keeps the authoritative `composition.toml` parser and its
   refusal logic in exactly one place. A second parser in the daemon
   would drift, and the failure mode of that drift is composing
   something other than what `pkg compose` would have composed from
   the same file -- silently.
2. It satisfies "subprocess work only" without a second mechanism.
3. `pkg compose` already enters a user namespace as uid 0, with the
   `dispatch` account's subordinate ids mapped above it, which
   extraction needs for `chown` and set-id bits, so the daemon needs
   no privilege it does not already have.

The daemon therefore parses only *identity* out of a descriptor. Repos,
trust keys, closure resolution and backend config are the subprocess's
business.

One exception: whether the descriptor *names* a repo (`repos = ["Dev"]`).
If it does, the daemon passes `--repos-dir` pointing at the topology
rendered as `repos.d` drop-ins: each native repo as a `path` repo, each
federated one as `url` plus its pinned trust root, each consuming its
`buildroot_repo` when that repo is in the topology. `load_config` renders
them without writing anything; the compose writes them under
`state/compose-repos.d/<sha256 of the set>/`, so concurrent composes
share one directory and a topology change never rewrites files a running
`pkg` reads. A descriptor of tables, or of no repos, composes against
`/etc/pkg/repos.d` as before. See [`design/images.md`](../design/images.md).

The second exception is a closure compose
([`design/image-store.md`](../design/image-store.md), "Closure images").
`POST /api/v1/compositions/{name}/compose` takes an optional body
`{closure, closure_store, stage_repo, patch?}` (the first three all or
none); designer-api is the caller. `closure_store` is absolute on the
daemon host and ends in `/store`, and the build publishes into its sibling
`images/`. `patch` is the package patch's TOML text (at most 16 KiB),
accepted only with a closure: the route parses it, refuses an unknown key,
and dry-applies it to the descriptor on disk, answering 400 for any
refusal. The run records it in `runs.closure_patch`.

The worker copies the descriptor directory into staging and appends one
entry to its `repos` array, as an inline table so a list of named repos
takes it too: `{name = "closure", path = <view>, trust_key = <public key of
stage_repo's seed>}`. The view is a directory of symlinks to everything in
the store except its root-level `.toml` files, which `pkg` would read as
flat-layout manifests (designer keeps `pins.toml` there). Paths the
composer resolves against the descriptor's directory (`tuf_root`, `path`,
`trust_key_file`, `[seed].path`) are made absolute in the copy, since the
copy lives elsewhere. The array is edited as a TOML value, its other
entries never interpreted, and a descriptor with no `repos` is refused.
With a patch, the copy's `[packages]` then takes its removals and appends,
and the publisher writes the text into `image.json` as `patch` and marks
the `index.json` row `patched`.

The build publishes through the same `ImagePublisher` rooted at the
closure's `images/`, with the same `keep_builds` retention, and is not
recorded in `composition_builds`. The run carries the sentinel registry
`_closure-composition`, which the drift sweep's in-flight count and wake
filter ignore. The staging, descriptor and view directories
(`.staging-`, `.descriptor-`, `.repo-<job>`) are dot-dirs a static server
must not serve.

`POST /api/v1/closure-images/gc` (Operator) is retention over one such
store, `{closure_store, composition?, build_id?, keep?}`: a `build_id`
removes that build, `latest` included (the link moves to the newest build
left, and a composition with none left goes whole); otherwise each
composition keeps `keep` builds, `0` removing it entirely and no `keep`
meaning `[compose] keep_builds`. It answers the builds removed, and
deletes their image test results (runs, checks, artifact rows, then
unreferenced blobs) as compose retention does. The store must be one a
closure compose recorded, and both this and a closure compose refuse a
store path with `.` or `..` components, one that is not an existing
directory named `store`, and one whose `images/` sibling is the published
image store.

The cost is version skew between the daemon and the `pkg` on `PATH`.
That is why `image.json` records the composing binary's version string:
a skewed artifact stays identifiable after the fact. `Config.pkg_binary`
names the binary; it defaults to `/usr/bin/pkg`.

The API server runs throughout, exposing job/run state in real time
and serving SSE event/log streams to subscribed clients regardless of
job kind.

### Image test results

Test hosts running `ur-test` publish results for published builds back to
the dispatcher: `PUT /api/v1/image-tests/runs/{run_id}` with the report,
then `PUT /api/v1/image-tests/blobs/{sha256}` for each artifact the store
lacks. Both need the `tester` role, whose token `sub` is the host. Runs,
checks and artifact rows live in `orchestrator.db`; artifact bytes live
content-addressed under `<state_dir>/../test-results/blobs/`, never
web-served. When `publisher_images` reaps a build, the same step deletes
its results and unlinks blobs nothing else references. A closure image is
reported on the same way: ingest finds the build by its compose job, in the
main store or the `images/` sibling of the run's `closure_store`, and
records the closure's name in `image_test_runs.closure` (`NULL` for the
main store). The GC sweep prunes results of closure builds whose directory
is gone, since designer can reap a closure without the dispatcher.
`GET /api/v1/image-tests/closure-images` lists each closure's `latest`
builds for test hosts, from the closure stores its closure-compose runs
recorded. Wire contract, limits and views:
[`image-testing.md`](../design/image-testing.md).

### Reproducibility test results

The same hosts publish package rebuilds the same way, under
`/api/v1/repro-tests/`, keyed by provenance record: every result must name
that record's recipe name, version and release, and a result whose record
blob no stage repo of the topology holds is left out and listed in the
answer's `rejected` (the report is refused only when that leaves nothing). Artifact bytes live under
`<state_dir>/../repro-results/blobs/`. On the GC sweep interval the daemon
forgets the results of every record no stage repo holds any more, and the
blobs only they cited; with no stage repo root on disk it forgets nothing.
Contract: [`repro-testing.md`](../design/repro-testing.md).

`GET /repro-tests/next` is the one read a tester token makes: published
builds to rebuild next, picked by `repro_tests::pick_next` under
`[repro_tests]` in `dispatch.toml`. The universe is every build a stage
repo's `provisional_pins.json` names, read from one `provenance.toml` stub
per pinned name and costed by the `duration_s` of the job its `build_id`
names; the walk is cached for five minutes per set of repo roots. Nothing
is leased.

Package test results arrive on the one upload endpoint,
`PUT /api/v1/tests/runs/{run_id}` with `"kind": "package"` (image and repro
reports may use it too; their old paths stay), and blobs on
`PUT /api/v1/tests/blobs/{sha256}`, kept under
`<state_dir>/../package-results/blobs/`. `[package_tests]` names the test
library; `library_refresh_loop` re-reads its signed `index.json` and keeps
the last that verified. `GET /package-tests/next`
(`package_tests::pick_next`) hands out realizing-repo builds by class and
records an in-memory hold per subject. Contract:
[`package-test-results.md`](../design/package-test-results.md).

## Test requirements

- **Unit:** Config parsing happy path + every documented error
  shape. State store CRUD against an in-memory SQLite. Auth
  verifier with valid/invalid/expired/wrong-audience tokens.
  Scheduler dispatch against a stub worker harness.
- **Integration:**
  - End-to-end against a 3-recipe synthetic registry. Mode =
    bootstrap, expect all three to land in the stage repo.
  - Bootstrap-rebuild round (stage1 then stage2) against a 5-recipe
    synthetic; verify fixed-point check passes when recipes are
    deterministic; verify it fails (loudly, with a divergence report)
    when one recipe is deliberately non-deterministic.
  - API surface: every documented endpoint hit with a valid token;
    401/403/404 paths covered.
  - SSE streams: subscribe to a job's log and event streams; receive
    expected records.
- **Property:** State machine invariants (a job cannot transition
  from `Succeeded` back to `Running`, etc.).
- **Concurrency:** Two clients tail the same job's log; both receive
  every line in order.
- **Failure isolation:** A worker that panics or is SIGKILLed leaves
  the daemon healthy; the corresponding job lands in `Failed` state
  with the worker's exit signal recorded.
- **Reproducibility:** Two identical dispatches against the same
  registry git sha produce byte-identical run records (modulo run
  ids and timestamps).
- **Catalog (post-MVP):** Daemon refuses to start with a catalog
  whose signature fails / schema doesn't match / cross-references
  dangle / trust-root sha mismatches. Hot-reload via
  `POST /catalog/refresh` re-validates and atomically swaps; a
  validation failure keeps the prior catalog active.
- **Worker end-to-end:** `tests/worker_pipeline.rs` builds a real cc+make
  recipe only when `DISPATCHER_E2E_BUILDROOT` points at a buildroot;
  without one it skips loudly. A CI host must also set
  `DISPATCHER_REQUIRE_TOOLCHAIN=1` so the skip fails instead (no CI
  exists yet).
- **Compose:** The descriptor scan over a tempdir: a good descriptor,
  one with no `composition.toml`, one that does not parse -- the last
  two listed with their error rather than failing the scan.
  Drift detection against a stubbed closure fingerprint: no drift ->
  no dispatch; descriptor change -> dispatch; closure change ->
  dispatch; either, inside `hold_off_secs` -> suppressed, and
  dispatched by a later pass past the window (the suppression must be
  a delay, never a loss). Publish write-order: a reader following
  `latest` never sees a build lacking `image.json.sig`, and a crash
  before the `latest` swap leaves a reapable orphan rather than a
  visible half-image. Retention keeps N and never reaps `latest`.
  End-to-end against a synthetic descriptor with a stub `pkg` binary:
  the artifact, manifest and signature land, and the recorded closure
  round-trips.

## Acceptance criteria for MVP

- [x] `serve` brings up the daemon, binds the UDS, accepts
      requests, persists state across restarts.
- [x] Every endpoint in
      [`design/autobuilder-pipeline.md`](../design/autobuilder-pipeline.md)
      implemented and tested.
- [x] Schedule a run end-to-end against a synthetic registry;
      stage repo receives the publish.
- [ ] Bootstrap-rebuild round (stage1 then stage2) with fixed-point
      check passes against the synthetic registry; failure mode
      tested with a deliberately non-deterministic recipe. (The
      round driver and its gates are unit-tested over fakes; no
      synthetic-registry end-to-end yet.)
- [x] PASETO token verification gates every privileged endpoint;
      audit log records every privileged action.
- [x] Reproducibility gate runs per-recipe; divergence is a build
      failure (`failure_kind = repro`).
- [x] SSE streams deliver log lines and job events in order;
      multiple subscribers each receive the full stream
      (events: replay + live-tail via broadcast; log: replay +
      opt-in live tail via file-poll).
- [ ] Workspace coverage >=90% (per `docs/design/testing.md`).
      Measured ad-hoc during development; CI gate not yet wired.
- [ ] OpenAPI drift detector green in CI. (Not yet wired.)

## Out of scope (v0)

- **Multi-builder coordination.** API will grow to accept
  worker registrations; v0 ignores.
- **Off-host API exposure.** Unix socket only.
- **Airgapped release signing.** Hot signing only in v0 (per
  `design/autobuilder-pipeline.md`).
- **Plugin system or parameterised job templates.** Jobs are
  computed from the registry; not configured.
- **Web UI front-end code.** Separate crate (planned), depends on
  this daemon's HTTP API.
- **Browser-shaped auth (cookies, OAuth).** PASETO bearer only in
  v0; a separate session layer for browsers is post-MVP.
- **Cross-registry dependencies.** Each run targets one registry; the
  catalog ties multiple registries together at the orchestrator level
  but does not introduce cross-registry runs in v0.
- **Catalog-driven config.** Inline `registries` / `stage_repos` in
  Config remain the v0 path. Catalog-driven config is the post-MVP
  direction; the two coexist during transition.
- **Image registries.** The local and federated registry shapes, and
  the `compose-registry` walking they need, stay out. The
  descriptor-directory shape is what the daemon consumes; see
  "Composition side".
- **Backend linkage.** The daemon never links `compose-core` or a
  `compose-*` backend. A compose job execs `pkg compose`.
- **Image promotion.** Moving a published image between stores, or
  mirroring one, is not the daemon's job.

## Phase exits

- **Scaffolded -> Implementing:** Done. Public surface pinned,
  binary builds, `version` subcommand works, smoke tests link the
  surface. (commit 044e0de.)
- **Implementing -> MVP:** Done. The worker runs `autobuilder_core::run`
  behind the reproducibility gate and `WorkerMode` defaults to
  `Subprocess`.
- **MVP -> catalog-driven:** Add `Config.catalog` and the `catalog`
  module wrapping the `catalog` crate. Daemon optionally loads the
  catalog at startup; when present, it overrides inline registries
  and stage repos. `POST /catalog/refresh` re-validates and swaps.
  Existing inline-config paths keep working; the test matrix grows
  to cover both shapes.
- **Catalog-driven -> compose-capable:** Add the `compositions`
  descriptor scan, the `kind` discriminant on Job and Run rows, a
  `composition_builds` table, `ComposeDispatchRequest` +
  `Scheduler::dispatch_compose`, a worker branch that execs
  `pkg compose`, `publisher_images`, `SigningKeyRole::Image`, and the
  `compose_converge` drift sweep. Bootstrap acceptance criteria stay
  green for build side; new acceptance criteria for composition side.
