# pr-autobuilder-runner

**Layer:** Ops infrastructure
**Sizing:** L (~10 weeks)
**Status:** Implementing (~99%); all six trait slots have concrete impls; full real worker build pipeline is the remaining MVP gate.

## Status snapshot

What's shipped (in-tree, end-to-end-tested):

- **StateStore** -- `SqliteStateStore` (WAL, FK cascade, state-machine-aware `update_job_state`, autoinc-cursor `append_event`, `list_events` for replay).
- **Scheduler** -- `LocalScheduler` (dispatch + race-free cancel; emits `StateChange` events on cancel for SSE consumers).
- **WorkerHarness** -- `SubprocessWorkerHarness` (per-job subprocess, log capture to `<state_dir>/logs/<job-id>.log`, poll-based wait, signal-based cancel) + `NoopWorkerHarness` for dev/test.
- **StageRepoPublisher** -- `FilesystemPublisher` (content-addressed `data/`, name-addressed `pkgs/`, atomic per-file tmp+rename, optional TUF roll-forward signing targets/snapshot/timestamp + self-bootstrapped `1.root.json` when a signer is configured).
- **TokenVerifier** -- `PasetoTokenVerifier` v4 public + role hierarchy + scope glob.
- **SigningService** -- `HotSigningService` (in-memory Ed25519 keys per role; production swap target documented).
- **LayerExecutor** -- walks runs through layers, mode-specific failure semantics (release abort vs bootstrap continue), publishes `StateChange` events to the in-process `EventBus`.
- **HTTP+SSE API** -- `axum` 0.8 over `tokio::net::UnixListener` at `config.socket_path`. Every endpoint from `design/autobuilder-pipeline.md` wired and tested (`GET/POST /jobs`, `GET /jobs/{id}`, `DELETE /jobs/{id}`, `GET /jobs/{id}/events` (replay + live tail via broadcast), `GET /jobs/{id}/log` (replay; `?live=true` opt-in for file-poll live tail), `GET /registries`, `POST /registries/{name}/refresh`, `GET /audit`).
- **Audit log** -- `audit_append` called on every successful privileged action (dispatch / cancel / registry-refresh) with stable per-token fingerprint.
- **Worker pipeline (demo)** -- subprocess reads config + state, synthesises a deterministic payload + minimal pkg-meta TOML, hands to publisher. Real builds replace `synthesize_artifact`.
- **Config** -- TOML round-trip; `worker_mode = noop | subprocess`; optional `signing_key_seed_hex` per stage repo.

What's deferred to MVP:

- Full real worker pipeline: sources fetch via `sources.toml` URLs (verify sha256), `pkg-sandbox` setup, `autobuilder-core` phase runner, real reproducibility gate, `autobuilder-classify` subpackages, `autobuilder-license` discovery, real `pkg-format` canonical-bytes manifest, real `SigningService` signing.
- Multi-key TUF root (offline-held root delegates to hot signer). v0 self-bootstraps single-key Root.
- inotify-based live tail for `/log` (currently 200ms file-poll).
- Daemon-side `WorkerMode::Subprocess` as default (currently `Noop`; flips when the real pipeline lands).

## Purpose

The orchestrator daemon for the autobuilder pipeline. Consumes a
[recipe registry](../design/recipes.md), dispatches per-recipe builds
in dependency order, supervises worker subprocesses, publishes outputs
to a [stage repo](../design/stage-repo.md), drives the
[bootstrap rebuild](../design/bootstrap-rebuild.md), and exposes the
HTTP+SSE API defined by [`autobuilder-api`](autobuilder-api.md).

This component is the integration point of the autobuilder pipeline:
nearly every other autobuilder-side crate is consumed here.
Authoritative orchestration spec lives in
[`design/autobuilder-pipeline.md`](../design/autobuilder-pipeline.md);
this document specifies how the spec is realised in code.

PR-runner functionality (running the autobuilder on PR diffs against
per-upstream git trees) is one **triggering source** in the new role,
not the whole purpose. Earlier drafts of this document framed the
crate as a CI integration only; that framing is superseded.

## Position in architecture

Tier 4 in the dependency graph.

- **Depends on:**
  - `autobuilder-api` -- wire types and OpenAPI contract.
  - `autobuilder-deps` -- registry parsing and DAG order.
  - `autobuilder-core` -- per-recipe build pipeline (invoked from the
    worker subprocess; the daemon imports its types).
  - `pkg-format` -- manifest types for stage-repo publishing.
  - `pkg-sign` -- signing service interface (hot v0; airgap-retrofittable).
  - `pkg-tuf` -- stage-repo TUF metadata reads and writes.
  - `repo-server` -- stage-repo backing implementation (path-shared
    in v0; HTTP-fronted later).
  - Runtime: an async runtime (tokio), an HTTP server (axum), an
    embedded SQL store (rusqlite or sqlx), PASETO verification, and
    `tracing` for structured logs. These workspace-level dependency
    choices land alongside the implementing phase, not the scaffold.
- **Depended on by:**
  - `signing-farm-controller` (consumes published artefacts).
  - Clients of the API: `pr-autobuilder-cli` (planned), TUI (planned),
    web UI (planned).
  - Off-host consumers via HTTP exposure (post-v0).

## Subcomponents

The crate is internally a small set of well-separated concerns. Each
is a module today; whether any later splits to its own crate is a
post-MVP refactor decision.

| Module       | Responsibility                                              |
| ------------ | ----------------------------------------------------------- |
| `config`     | Load and validate the daemon TOML config; bind paths and    |
|              | retention defaults.                                         |
| `state`      | SQLite-backed state store: runs, jobs, layer_state,         |
|              | log_pointers, tokens, audit, signatures.                    |
| `scheduler`  | Consume `BuildOrder`, dispatch layer-by-layer, supervise    |
|              | per-layer barriers, write run records.                      |
| `worker`     | Spawn `pr-autobuilder-runner worker --job <id>` subprocess; |
|              | capture stdout/stderr to log files; tail event stream.      |
| `publisher`  | Stage-repo writes: content-addressed blobs, pkg-meta,       |
|              | TUF roll-forward, run-record write. Uses `pkg-tuf` for      |
|              | metadata; takes the advisory FS lock against GC.            |
| `api`        | HTTP+JSON+SSE server: routes, request handlers, SSE         |
|              | streams over `tokio::sync::broadcast`.                      |
| `auth`       | PASETO v4 public token verification; role + scope checks.   |
| `signing`    | Local signing service interface (hot key in v0); single    |
|              | trait, airgap retrofit swaps the backend.                  |
| `daemon`     | Top-level wiring: build the runtime, start the API server,  |
|              | start the scheduler, install signal handlers.               |

The `worker` module also drives the worker-subprocess entrypoint
itself (same binary, different subcommand) so build orchestration
logic doesn't escape to another crate.

## CLI surface (binary subcommands)

The single binary `pr-autobuilder-runner` dispatches by subcommand:

```
pr-autobuilder-runner serve [--config PATH] [--socket PATH] [--state-dir PATH]
    Run the orchestrator daemon. Foreground. Reads TOML config from
    --config; falls back to /etc/autobuilder/runner.toml. Binds an
    HTTP server on the Unix socket (default /run/autobuilder/api.sock
    in v0).

pr-autobuilder-runner worker --job ID --config PATH
    Per-build subprocess entrypoint. Spawned by the daemon for one
    recipe build. Reads the job record from the state store
    (located via the config's state_dir), looks up the recipe's
    registry, materialises an artifact, and publishes via
    FilesystemPublisher. Today the artifact body is a v0 demo
    synthesis (deterministic payload + minimal pkg-meta) -- the
    real autobuilder-core / sandbox / reproducibility-gate path
    drops in behind this entrypoint without changing the spawn
    contract. Exits on success/failure.

pr-autobuilder-runner check-config PATH
    Parse and validate a runner TOML config without starting the
    daemon. Exits 0 on success, prints a diagnostic on failure.

pr-autobuilder-runner version
    Print the crate version. Used by clients to discover the daemon
    version when API_VERSION (the wire version) is insufficient.
```

Subcommands deferred to implementing or MVP phase:

- `migrate` -- run state-store schema migrations.
- `token-mint` -- offline token minting (likely a separate binary).
- `dump-state` / `dump-events` -- forensic export.

## Public API surface

The lib crate exposes a small set of trait definitions, DTOs, and a
top-level `Daemon` builder. Concrete impls live behind the traits so
test doubles and future backend swaps stay clean.

```rust
pub struct Config {
    pub socket_path: PathBuf,
    pub state_dir: PathBuf,
    pub registries: Vec<RegistryConfig>,
    pub stage_repos: Vec<StageRepoConfig>,
    pub max_parallel_builds: usize,
    pub auth_verify_key_hex: String,
    // ...
}

pub struct RegistryConfig { pub name: String, pub git_url: String, pub local_path: PathBuf, pub default_stage_repo: String, pub default_mode: BuildMode }
pub struct StageRepoConfig { pub name: String, pub root: PathBuf, pub trust_root_path: PathBuf, pub retention_days: u32 }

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
    fn cancel_run(&self, id: &RunId) -> Result<(), Error>;
}

pub struct DispatchRequest {
    pub registry: RegistryName,
    pub recipe: Option<RecipeName>,    // None = full closure
    pub mode: BuildMode,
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

pub enum SigningKeyRole { StageHot, ReleaseTarget, Attestation }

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
- **Subprocess builds only.** The daemon never executes build code
  in-process; every recipe build is a fresh subprocess. A panic in
  the build path cannot kill the orchestrator.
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
  audit table, periodically signed by `pkg-sign`.
- **Per-layer publish atomicity.** A layer either publishes all its
  successful artefacts (TUF timestamp.json swap) or none.
- **No release-key access from the build path.** Signing service is
  a separate trait; in v0 it holds the hot key, but the daemon's
  scheduler never sees raw key bytes.

## Data flow at MVP

```
[trigger]   registry push / scheduled / manual API request
    |
    v
[scheduler] resolve registry git sha, call autobuilder-deps::order,
            persist Run + per-recipe Jobs in SQLite
    |
    v
[per-layer loop]
    spawn N worker subprocesses (one per recipe in this layer)
        each worker:
            fetch inputs (sources.toml + tarballs verified by sha256)
            materialise buildroot from prior stage repo
            invoke autobuilder-core (configure/build/check/install)
            run reproducibility gate (two builds, byte-compare)
            request signatures via signing service
            stream events back via the per-job event file
            exit 0 on success
    wait for all workers in layer to exit
    publisher.publish_layer(...)        # atomic per-layer
    record artefacts in stage repo TUF
    loop
    |
    v
[end of run] write run record; emit bootstrap attestation if applicable
```

The API server runs throughout, exposing job/run state in real time
and serving SSE event/log streams to subscribed clients.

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

## Acceptance criteria for MVP

- [x] `serve` brings up the daemon, binds the UDS, accepts
      requests, persists state across restarts.
- [x] Every endpoint in
      [`design/autobuilder-pipeline.md`](../design/autobuilder-pipeline.md)
      implemented and tested.
- [x] Schedule a run end-to-end against a synthetic registry;
      stage repo receives the per-layer publish. (Demo-pipeline
      artifact for now; real builds when the worker pipeline
      lands.)
- [ ] Bootstrap-rebuild round (stage1 then stage2) with fixed-point
      check passes against the synthetic registry; failure mode
      tested with a deliberately non-deterministic recipe. (Gated
      on real worker pipeline.)
- [x] PASETO token verification gates every privileged endpoint;
      audit log records every privileged action.
- [ ] Reproducibility gate runs per-recipe; divergence is a build
      failure. (Gated on real worker pipeline; v0 demo has a
      placeholder gate that compares synthesise-twice output.)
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
- **Cross-registry dependencies.** Each run targets one registry.

## Phase exits

- **Scaffolded -> Implementing:** Done. Public surface pinned,
  binary builds, `version` subcommand works, smoke tests link the
  surface. (commit 044e0de.)
- **Implementing -> MVP:** Mostly met. The remaining gate is the
  full real worker pipeline: replace `synthesize_artifact` in
  `worker_pipeline.rs` with sources fetch + sandbox + autobuilder-
  core invocation + real reproducibility gate + real pkg-format
  canonical-bytes manifest + real SigningService signing. Once that
  lands, the bootstrap-rebuild + reproducibility-gate acceptance
  rows above flip green and `WorkerMode` default flips to
  `Subprocess`.
