# autobuilder-api

**Layer:** Autobuilder
**Sizing:** S (~2 weeks)
**Status:** MVP (~95%); 8 crates compile against it

## Purpose

The wire-protocol crate for the autobuilder pipeline's HTTP+SSE API.
Defines every type that crosses the network: request/response DTOs,
SSE event records, auth claims, error shapes, and path helpers. Also
holds the canonical OpenAPI document (`openapi.yaml`) that is the
contract every implementation -- daemon, CLI, TUI, web -- agrees on.

This crate is **types and constants only**. It contains no HTTP server,
no HTTP client, no token signing, no business logic. Three reasons for
the split:

1. **Trust-domain minimum.** The web UI bundle and the TUI binary
   must not transitively depend on the daemon's storage code, signing
   keys, or registry parser. A types-only crate keeps the dependency
   closure minimal for every client.
2. **Schema versioning is contract-shaped.** Bumping the wire types is
   coordinated separately from bumping the daemon implementation. The
   types crate's version is the contract version.
3. **OpenAPI as a committed artefact.** Hand-written, reviewed in PR,
   compared against the Rust types in CI. Generating it from
   attributes is an option later; for v0 the hand-written file is the
   easier and clearer artefact.

Authoritative wire spec: [`docs/design/autobuilder-pipeline.md`](../design/autobuilder-pipeline.md).
The endpoint enumeration and auth model in that document is normative;
this crate's role is to encode it as Rust types.

## Position in architecture

- **Depends on:** nothing internal. External: `serde`, `serde_json`.
- **Depended on by:** `dispatcher` (daemon side, deserialises
  requests + serialises responses), and the future client crates
  (`dispatch-cli`, `dispatch-tui`, `dispatch-web`).

Tier 0 in the dependency graph: no internal Rust deps, can build the
day the workspace exists.

The crate deliberately does **not** depend on `autobuilder-deps`,
`autobuilder-core`, `pkg-format`, or any other domain crate. Names that
look identical between domain types (e.g., `RecipeName`) are
*independently* defined here as wire newtypes; the daemon converts
between domain types and wire types at the API boundary.

## Public API surface

The blocks below name the load-bearing types rather than every one.
`src/types.rs` is the living list; `openapi.yaml` mirrors it, and
`tests/openapi_contract.rs` fails the build when the two drift.

Types delivered beyond what this section spells out: `RecipeSummary`,
`RecipeDetail`, `RecipeFile`, `SourceDiffStatus`, `SourceDiffEntry`,
`SourceDiffStat`, `SourceDiffFile`, `CheckCounts`, `AuditEntry`,
`JobFailureKind`, `JobKind`, the composition views
(`CompositionSummary`, `CompositionDetail`, `ImageBuildSummary`), and
the image-test types (`ImageTestReport` and its parts, the
`ImageTestRun*` / `ImageTestBuild*` views, `ImageTestIngestResponse`,
the closure-images discovery `ImageTestClosureImages` /
`ImageTestClosure` / `ImageTestClosureComposition`,
`IMAGE_TEST_REPORT_SCHEMA`).

### Wire types (DTOs)

```rust
pub struct JobId(pub String);            // ULID
pub struct RunId(pub String);            // ULID
pub struct RecipeName(pub String);
pub struct RegistryName(pub String);
pub struct StageRepoName(pub String);

pub enum JobState {
    Pending,
    Running,
    Succeeded,
    Failed,
    Skipped,
    Cancelled,
    Interrupted,
}

pub enum BuildMode {
    Bootstrap,
    Release,
}

pub enum Trigger {
    RegistryPush { git_sha: String },
    Scheduled,
    Manual { operator: String },
}

pub struct ArtifactRef {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u64,
    pub arch: String,
    pub sha256: String,
}

pub struct Job {
    pub id: JobId,
    pub run_id: RunId,
    pub recipe: RecipeName,
    pub state: JobState,
    pub started_at: Option<String>,    // RFC3339
    pub finished_at: Option<String>,
    pub duration_s: Option<u64>,
    pub artifacts: Vec<ArtifactRef>,
}

pub struct RunSummary {
    pub recipes_total: u32,
    pub recipes_ok: u32,
    pub recipes_fail: u32,
    pub recipes_skip: u32,
}

pub struct Run {
    pub id: RunId,
    pub trigger: Trigger,
    pub mode: BuildMode,
    pub registry: RegistryName,
    pub registry_sha: String,
    pub stage_repo: StageRepoName,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub summary: RunSummary,
}

pub struct JobSubmitRequest {
    pub registry: RegistryName,
    pub recipe: Option<RecipeName>,    // required for registry dispatch (400 without)
    pub mode: BuildMode,
}

pub struct RegistrySummary {
    pub name: RegistryName,
    pub stage_repo: StageRepoName,
    pub recipes_total: u32,
    pub git_sha: Option<String>,
}

pub struct StageRepoIndex {
    pub name: StageRepoName,
    pub timestamp_signed_at: Option<String>,
    pub targets_count: u64,
    pub data_blob_count: u64,
    pub runs_count: u64,
}
```

### SSE events

```rust
pub enum LogStream { Stdout, Stderr }

pub struct LogEvent {
    pub ts: String,        // RFC3339
    pub stream: LogStream,
    pub line: String,
}

pub enum JobEvent {
    StateChange      { ts: String, from: JobState, to: JobState },
    PhaseStart       { ts: String, phase: String },
    PhaseEnd         { ts: String, phase: String, duration_s: u64 },
    ArtifactPublished{ ts: String, artifact: ArtifactRef },
    ReproduceFail    { ts: String, file: String, sha_a: String, sha_b: String },
    Diagnostic       { ts: String, message: String },
}
```

### Auth claims

```rust
pub enum Role { Viewer, Operator, Submitter, Curator, Admin, Signer, Tester }

pub struct Scope {
    pub registries: Vec<String>,    // glob patterns
    pub stage_repos: Vec<String>,
}

pub struct TokenClaims {
    pub sub: String,
    pub role: Role,
    pub scope: Scope,
    pub iat: i64,                   // unix seconds
    pub exp: i64,
    pub aud: String,                // must equal TOKEN_AUDIENCE
    pub name: Option<String>,       // optional; absent on machine tokens
    pub email: Option<String>,
}

impl TokenClaims {
    pub fn identity(&self) -> Option<(&str, &str)>;   // (name, email) when both set
}

pub const TOKEN_AUDIENCE: &str = "autobuilder-pipeline";
```

`Submitter` writes candidates and drives builds in closures it
created; `Curator` decides recipe-level outcomes; `Tester` is one test
host's credential and only publishes image test results. `identity()`
is what an action recording a durable author (a promotion commit)
requires; `name` and `email` are optional so older tokens still parse.

The crate defines claim *shape* (serde-compatible). PASETO token
minting and verification live in the daemon and in an offline minting
tool; this crate does not touch crypto.

### Paths

```rust
pub const API_V1: &str = "/api/v1";

pub fn jobs() -> String;
pub fn job(id: &JobId) -> String;
pub fn job_log(id: &JobId) -> String;
pub fn job_events(id: &JobId) -> String;
pub fn registries() -> String;
pub fn registry_refresh(name: &RegistryName) -> String;
pub fn audit() -> String;
pub fn registry_recipes(name: &RegistryName) -> String;
pub fn registry_recipe(registry: &RegistryName, recipe: &RecipeName) -> String;
pub fn source_diff_stat() -> String;
pub fn source_diff_file() -> String;
```

URL-encoding of path segments is the responsibility of the caller (or
of a thin client crate that wraps these). v0 names use ASCII identifiers
and do not require encoding; this is enforced by validation rules in
the daemon, not by this crate.

### Errors

```rust
pub struct ApiError {
    pub status: u16,            // HTTP status code
    pub code: String,           // machine-readable, e.g. "not-found"
    pub message: String,
    pub details: Option<serde_json::Value>,
}

pub const ERR_NOT_FOUND: &str = "not-found";
pub const ERR_UNAUTHORIZED: &str = "unauthorized";
pub const ERR_FORBIDDEN: &str = "forbidden";
pub const ERR_BAD_REQUEST: &str = "bad-request";
pub const ERR_CONFLICT: &str = "conflict";
pub const ERR_INTERNAL: &str = "internal";
pub const ERR_NOT_IMPLEMENTED: &str = "not-implemented";
pub const ERR_SOURCE_NOT_CACHED: &str = "source-not-cached";
```

### Version

```rust
pub const API_VERSION: &str = "1";
```

Bumps on a removed or renamed field; minor additions (new optional
fields, new enum variants in events) do not require a major bump if
they are tolerated by older clients. The daemon SHOULD include this
in responses as the `X-Autobuilder-Api-Version` header.

## OpenAPI document

`openapi.yaml` is the contract artefact. Properties:

- Hand-written, committed to the crate root.
- Validates against the OpenAPI 3.1 schema (`openapi-cli validate` or
  equivalent in CI).
- Every endpoint, request body, response body, and error shape that
  appears in `docs/design/autobuilder-pipeline.md` is enumerated.
- A CI check parses the YAML and asserts that every `$ref`-erenced
  schema corresponds to a Rust type in this crate (drift detector).

The Rust types are *not* generated from the YAML in v0. Both are
hand-written; CI catches drift. If hand-maintenance becomes painful
once the surface grows (>~80 endpoints), revisit code generation.

## Key invariants

- **No internal dependencies.** Adding a path-dependency on any other
  workspace crate is a build-break; this is what makes the crate
  consumable by light-weight clients.
- **All public types are `Serialize + Deserialize + Debug + Clone +
  PartialEq + Eq`.** Where `PartialEq + Eq` doesn't make sense (e.g.,
  floats), the type is deliberately structured to avoid them.
- **Canonical JSON serialisation.** Map keys sorted, no Unicode escapes,
  no trailing whitespace, ASCII-only output. Same canonical-bytes rule
  pkg-format uses for manifests, applied at this layer for any
  endpoint that ever participates in a signature (the audit log
  signature being the obvious case).
- **Wire-type stability.** Once an endpoint is in `openapi.yaml`,
  the request/response shape on that endpoint is stable. Adding
  optional fields is allowed; removing fields, renaming fields, or
  changing field types requires an API_VERSION major bump.
- **No domain crate dependencies.** `autobuilder-deps`,
  `autobuilder-core`, `pkg-format`, etc. are off-limits. Conversion
  between domain types and wire types lives in the daemon, not here.

## Test requirements

- **Unit:**
  - Every public DTO round-trips through `serde_json` byte-identically.
  - Enums (`JobState`, `BuildMode`, `Trigger`, `Role`, `LogStream`,
    `JobEvent`) serialise to documented strings/objects.
  - Path helpers produce expected URL strings for both empty and
    populated inputs.
  - `ApiError` round-trips with and without the optional `details`
    field.
  - `Scope` glob matching: trivial (`*` matches everything), prefix
    (`dev-*`), exact, none.
- **Integration:**
  - Parse a real OpenAPI 3.1 schema-validator pass against
    `openapi.yaml`.
  - Cross-check: every type named in `openapi.yaml` `components/schemas`
    exists as a Rust type with the same field set and field types.
- **Property:**
  - Round-trip property tests via `proptest`: arbitrary `Job`,
    `Run`, `JobEvent`, `LogEvent` survive JSON ser/de.

## Acceptance criteria for MVP

- [x] Every endpoint listed in
      [`docs/design/autobuilder-pipeline.md`](../design/autobuilder-pipeline.md)
      has typed request and response in the crate.
- [x] `openapi.yaml` validates against OpenAPI 3.1; covers every
      endpoint. Structural integrity and ref-resolution are checked
      in-crate by `tests/openapi_contract.rs`.
- [x] All DTOs round-trip via `serde_json` byte-identically.
- [x] PASETO `TokenClaims` serialise with the documented field names
      and the documented audience constant.
- [x] Coverage >=90% measured.
- [x] Zero internal `path = "../X"` dependencies.

The drift detector only sees a type it is told about. A field with
`skip_serializing_if` whose fixture is empty or `None` serializes away,
so the shape comparison never notices it missing from `openapi.yaml` --
which is exactly how `Job.check` stayed invisible. Fixtures in
`rust_shapes()` must populate every optional field.

## Out of scope

- **HTTP server.** Lives in `dispatcher`.
- **HTTP client.** A reqwest-based client crate (e.g., a future
  `autobuilder-api-client` or a `client` cargo feature) is post-MVP.
  The runner uses this types crate directly; CLI/TUI implementations
  do the same until a shared client is justified.
- **PASETO token minting and verification.** Lives in the daemon
  (verification) and in an offline minting tool (issuance). This crate
  defines claim shape only.
- **SSE stream parser/encoder.** A consumer-side helper for turning a
  byte stream into a `JobEvent` iterator is useful but not MVP.
- **Code generation from OpenAPI.** Hand-written Rust + hand-written
  YAML + a drift-detector CI check. Generator revisit happens only if
  hand-maintenance becomes painful at scale.
- **gRPC, MessagePack, or any non-JSON encoding.** The wire is
  JSON-only by design; alternative encodings are out of scope and
  there is no abstraction layer for them.
- **Stream protocol for off-host artefact fetch.** Stage-repo HTTP
  passthrough endpoints exist but raw blob streaming is HTTP-shaped,
  not API-typed; the daemon serves bytes directly without a wrapping
  Rust type.
