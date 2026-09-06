# catalog

**Layer:** Orchestration
**Sizing:** S (~1-2 weeks)
**Status:** Not started

## Purpose

Parse and fully validate a checked-out [catalog](../design/catalog.md)
repo. Verify the detached signature, load and verify trust roots,
cross-check every reference, and emit a typed `Catalog` value the
orchestrator can hand to downstream planners (`autobuilder-deps`,
`compose-registry`).

Pure parser/validator over a local-FS checkout. No network I/O, no
sandbox, no git operations -- the caller (orchestrator binary, CLI)
owns fetching the repo and points this crate at the resulting
directory.

Kept as a separate crate (rather than a `mod catalog` inside
`dispatcher`) because:

- Multiple consumers. The orchestrator reads catalogs at startup; the
  CLI's `pkg catalog validate` subcommand uses the same parser; a future
  catalog-signing tool reuses the read-then-verify path; CI on the
  catalog repo runs validation as a gate.
- Test surface is small and isolated. Inputs are bytes-on-disk + an
  owner key; outputs are a typed value or a typed error. No network,
  no spawning, no environment.
- Trust-anchor isolation. The catalog parser is the load-bearing
  trust pivot for the orchestrator's whole world view. Confining the
  signature-and-cross-reference logic to one small crate makes that
  surface auditable.

## Position in architecture

- **Depends on:** pkg-sign (Ed25519 verification), pkg-tuf (parsing
  trust roots into `Root` values), pkg-format (manifest name semantics
  for cross-references).
- **Depended on by:** dispatcher, pkg-cli, future catalog
  tooling (sign / promote / lint).

## Public API surface (planned)

```rust
pub struct Catalog {
    pub schema:       u32,
    pub name:         String,
    pub revision:     u64,
    pub generated_at: String,             // ISO 8601 UTC; opaque to validation
    pub arches:       Vec<Arch>,
    pub owner_key:    KeyFingerprint,

    pub stage_repos:        BTreeMap<RepoName, StageRepoDecl>,
    pub release_repos:      BTreeMap<RepoName, ReleaseRepoDecl>,
    pub recipe_registries:  BTreeMap<RegistryName, RecipeRegistryDecl>,
    pub image_registries:   BTreeMap<RegistryName, ImageRegistryDecl>,
    pub signing:            SigningDecl,
}

pub struct StageRepoDecl {
    pub name:           RepoName,
    pub tuf_root:       TrustRoot,
    pub retention_runs: u32,
    pub retention_days: u32,
}

pub struct ReleaseRepoDecl {
    pub name:     RepoName,
    pub url:      String,
    pub tuf_root: TrustRoot,
}

pub struct RecipeRegistryDecl {
    pub name:         RegistryName,
    pub git_url:      String,
    pub git_ref:      String,
    pub shape:        RegistryShape,      // Local | Federated
    pub publishes_to: RepoName,           // resolved against stage_repos
    pub consumes:     Vec<RepoSnapshotRef>, // NOT YET IMPLEMENTED -- see note below
    pub stage_max:    Stage,
}

pub struct ImageRegistryDecl {
    pub name:     RegistryName,
    pub git_url:  String,
    pub git_ref:  String,
    pub shape:    RegistryShape,
    pub consumes: RepoSnapshotRef,        // resolved against stage_repos/release_repos
}

// GAP: `RecipeRegistryDecl.consumes` is specified in design/catalog.md
// (an ordered registry->repo list with shadow semantics) but not yet
// parsed or validated by this crate -- only `ImageRegistryDecl.consumes`
// (a single ref) exists today. This is the catalog's own registry->repo
// federation shadow stack; it is unrelated to build-input layering, which
// now walks the repo-to-repo floor chain (transitive `buildroot_repo`
// edges) and no longer runs through the retired `registry-graph` consume
// graph. Closing this gap means adding the field here, populating it in
// the raw->decl build, and checking every ref resolves. Until then the
// catalog does not drive cross-registry resolution.

pub struct TrustRoot {
    pub path:      PathBuf,               // relative to catalog root
    pub sha256:    String,
    pub root_json: pkg_tuf::Root,         // parsed via pkg-tuf
}

pub struct SigningDecl {
    pub farm_url: String,
}

/// Load and fully validate a catalog from a local checkout.
///
/// Verifies the detached signature against `owner_key`, cross-checks
/// every trust root sha, validates every reference, and rejects
/// mixed-shape, duplicate-name, and schema-mismatch.
///
/// The caller (orchestrator binary, CLI) is responsible for:
/// - fetching the catalog repo to disk
/// - supplying the `owner_key` it expects (compiled-in for the
///   orchestrator; flag-supplied for CLI dry-runs)
/// - supplying `expected_schema` so it can refuse a catalog newer or
///   older than it knows how to consume.
pub fn load(
    root:            &Path,
    owner_key:       &pkg_sign::PublicKey,
    expected_schema: u32,
) -> Result<Catalog, Error>;

pub enum Error {
    // I/O / format
    Io(io::Error),
    Toml(toml::de::Error),

    // Trust / signature
    SignatureMissing,
    SignatureUntrusted,
    SignatureInvalid,
    OwnerFingerprintMismatch { declared: KeyFingerprint, expected: KeyFingerprint },

    // Schema
    SchemaMismatch { expected: u32, found: u32 },

    // Trust roots
    TrustRootMissing(PathBuf),
    TrustRootHashMismatch { path: PathBuf, expected: String, found: String },
    TrustRootInvalid { path: PathBuf, reason: String },

    // Cross-references
    DanglingPublishesTo { registry: RegistryName, target: RepoName },
    DanglingConsumes    { registry: RegistryName, target: RepoSnapshotRef },
    InvalidConsumesSnapshot { registry: RegistryName, target: RepoSnapshotRef },
    DuplicateName       { kind: &'static str, name: String },
    DuplicatePublishTarget { repo: RepoName, registries: Vec<RegistryName> },

    // Field validation
    ArchUnsupported(Arch),
    MixedRegistryShape(RegistryName),
}
```

`KeyFingerprint`, `Arch`, `RepoName`, `RegistryName`, `Stage`,
`RepoSnapshotRef`, and `RegistryShape` are small newtype-wrapped
strings/enums; nothing in this crate is parametric over them.

## Key invariants

- **Atomic load.** Either the returned `Catalog` is fully validated
  against every rule in [`catalog.md`](../design/catalog.md), or `load()`
  returns a typed `Error` and no partial `Catalog` value is exposed.
- **Pure.** No network I/O, no subprocess, no environment reads. Inputs
  are the catalog directory + the caller-supplied `owner_key` +
  `expected_schema`.
- **Deterministic.** Same on-disk inputs + same `owner_key` + same
  `expected_schema` produce the same `Catalog` (or the same `Error`)
  byte-identically.
- **Trust-anchor isolation.** The owner key is supplied by the caller.
  The crate does not hold a compiled-in fingerprint or hardcoded
  default. That keeps the binary-side "which key do we trust" decision
  separate from the parsing logic, which makes both auditable and
  testable.
- **Schema fence.** A schema mismatch is a hard error, not a warning.
  The orchestrator that loads schema 1 must refuse schema 2 (and vice
  versa) so a partial fleet rollout never produces split-brain
  decisions.
- **No transitive validation.** This crate does NOT git-fetch the
  registries the catalog names, does NOT verify the snapshot in
  `consumes` actually exists in a stage/release repo, does NOT contact
  the signing farm. Those are downstream concerns.

## Validation rules implemented

Per [`catalog.md`](../design/catalog.md) section "Validation rules":

- `schema` matches `expected_schema`.
- `catalog.toml.sig` verifies against `owner_key`.
- `catalog.signing.owner_key_fingerprint` matches the fingerprint of
  `owner_key`.
- Every `name` is unique within its kind.
- Every `publishes_to` resolves to a declared `[[stage_repo]].name`.
- Every `consumes` resolves to a declared `[[stage_repo]]` or
  `[[release_repo]]` with a valid snapshot identifier.
- Every `tuf_root_path` exists under `trust/`, resolves to a file
  inside `trust/` after symlinks (a lexical check is not sufficient),
  and its sha256 matches `tuf_root_sha256`.
- Every trust root verifies as a TUF root via `pkg_tuf::verify_root`:
  a `Signed<Root>` envelope whose `_type` is `root`, whose
  `spec_version` is supported, whose `version` is `>= 1`, and which
  self-verifies at threshold against its own declared root-role keys.
  The sha256 pin and this verification are independent guarantees --
  the pin covers the bytes the owner signed for, the verification
  covers what those bytes say -- and neither substitutes for the
  other.
- Every `arches` value is in a compiled-in supported set (currently
  always `["x86_64"]`; aarch64 deferred).
- No two `[[recipe_registry]]` entries share `publishes_to`.
- Each `[[recipe_registry]]` and `[[image_registry]]` has the
  fields appropriate to its declared `shape` (local: `path` not
  expected here since the registry lives off-host; federated:
  `git_url` + `ref`). Mixed-shape declarations are rejected.

Rollback protection (refuse `revision` lower than last-seen) is NOT
implemented in this crate -- it requires per-host state and belongs
in the orchestrator. The crate surfaces `revision` so the caller can
enforce it.

## Test requirements

- **Unit:**
  - Every `Error` variant has a test that constructs the exact input
    triggering it.
  - Round-trip parse a known-good fixture catalog; assert all fields
    populate.
  - Signature paths: good sig, bad sig, missing sig, sig over wrong
    bytes, sig by wrong key.
  - Trust-root paths: correct sha, mismatched sha, missing file,
    valid TOML but invalid TUF JSON.
  - Cross-references: dangling `publishes_to`, dangling `consumes`,
    duplicate names within each kind, duplicate publish targets.
  - Schema mismatch (lower and higher).
  - Owner-fingerprint mismatch (declared vs `owner_key`).
- **Integration:**
  - Load a fixture catalog from `test-corpus` with every section
    populated and at least one entry per kind; assert the resulting
    `Catalog` is structurally complete.
- **Property:**
  - Generate random *valid* catalogs (within the schema's bounds);
    assert they all round-trip.
  - Generate random *invalid* catalogs with exactly one rule violation
    each; assert the right `Error` variant fires every time.
- **Reproducibility:**
  - Same on-disk inputs + same key + same schema -> byte-identical
    `Catalog` after a serde round-trip. Loading the same catalog twice
    in one process produces equal values.

## Acceptance criteria for MVP

- [ ] `load()` returns either a fully-validated `Catalog` or a typed
      `Error`; never a partial value.
- [ ] Every documented error mode is reachable from at least one test.
- [ ] No network, sandbox, or subprocess I/O (verified by an integration
      test that runs `load()` in a network-disabled environment).
- [ ] Coverage >=90%.
- [ ] Reproducibility: identical input -> identical output bytes after
      serde round-trip.

## Out of scope

- **Fetching the catalog repo.** Git clone / pull / ref pinning is the
  orchestrator's responsibility. This crate takes a `&Path`.
- **Catalog signing.** A separate offline tool produces
  `catalog.toml.sig`. This crate only verifies.
- **Owner-key custody and rotation.** The orchestrator binary holds the
  compiled-in fingerprint; rotation is a release event coordinated
  outside this crate.
- **Registry walking.** Once the catalog is loaded, the orchestrator
  hands each `RecipeRegistryDecl` to `autobuilder-deps` and each
  `ImageRegistryDecl` to `compose-registry`. This crate does not load
  registries.
- **TUF chain verification.** `pkg-tuf` verifies snapshot/timestamp/
  targets chains against a `Root`. This crate verifies each `Root`
  itself -- role type, spec version, version floor and threshold
  self-signature, via `pkg_tuf::verify_root` -- and hands the
  resulting values to downstream consumers (pkg-tuf, pkg-install,
  compose-*), which verify the chains hanging off them. Loading a
  root without verifying it would make every downstream chain check
  rest on an unchecked anchor.
- **Signing-farm communication.** The catalog declares the endpoint;
  `signing-farm-controller` and its client are separate components.
- **Rollback protection.** The orchestrator owns the last-seen-revision
  state.
- **Per-host config (`UR_CATALOG_URL`, stage_root, ...).** Spec'd
  in catalog.md as orchestrator config; parsed by the orchestrator
  binary, not by this crate.
