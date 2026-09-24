# catalog

**Layer:** Orchestration
**Status:** MVP (~95%); `api_stable = true`. See [`STATUS.toml`](../../catalog/STATUS.toml).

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
  CLI (a `pkg catalog validate` subcommand), a catalog-signing tool
  and CI on the catalog repo are all meant to reuse the same
  read-then-verify path. Today only `dispatch-web` links it.
- Test surface is small and isolated. Inputs are bytes-on-disk + an
  owner key; outputs are a typed value or a typed error. No network,
  no spawning, no environment.
- Trust-anchor isolation. The catalog parser is the load-bearing
  trust pivot for the orchestrator's whole world view. Confining the
  signature-and-cross-reference logic to one small crate makes that
  surface auditable.

## Position in architecture

- **Depends on:** pkg-sign (Ed25519 signature and key encoding),
  pkg-tuf (`verify_root` and the `Root` type). Externals: serde,
  serde_json, toml, thiserror, sha2, hex. pkg-format is not a
  dependency; names are opaque newtype strings.
- **Depended on by:** dispatch-web (`GET /local/catalog`, loads and
  projects the catalog into a view). dispatcher and pkg-cli do not
  link it today; future catalog tooling (sign / promote / lint) is
  expected to.

## Public API surface

```rust
pub fn load(
    root:            &Path,
    owner_key:       &pkg_sign::PublicKey,
    expected_schema: u32,
) -> Result<Catalog, Error>;

// All Decl structs derive Clone, Debug, PartialEq, Eq (no Serialize).
pub struct Catalog {
    pub schema: u32, pub name: String, pub revision: u64,
    pub generated_at: String,             // opaque to validation
    pub arches: Vec<Arch>,
    pub owner_key: KeyFingerprint,
    pub stage_repos:       BTreeMap<RepoName, StageRepoDecl>,
    pub release_repos:     BTreeMap<RepoName, ReleaseRepoDecl>,
    pub recipe_registries: BTreeMap<RegistryName, RecipeRegistryDecl>,
    pub image_registries:  BTreeMap<RegistryName, ImageRegistryDecl>,
    pub signing: SigningDecl,
}

pub struct StageRepoDecl   { name: RepoName, tuf_root: TrustRoot,
                             retention_runs: u32 /* default 10 */,
                             retention_days: u32 /* default 30 */ }
pub struct ReleaseRepoDecl { name: RepoName, url: String, tuf_root: TrustRoot }
pub struct RecipeRegistryDecl { name: RegistryName, git_url: String, git_ref: String,
                                shape: RegistryShape, publishes_to: RepoName,
                                stage_max: Stage }
pub struct ImageRegistryDecl  { name: RegistryName, git_url: String, git_ref: String,
                                shape: RegistryShape, consumes: RepoSnapshotRef }
pub struct TrustRoot  { path: PathBuf, sha256: String, root_json: pkg_tuf::Root }
pub struct SigningDecl { farm_url: String }

pub enum Error {
    Io(io::Error), Toml(toml::de::Error),
    SignatureMissing, SignatureUntrusted, SignatureInvalid(String),
    OwnerFingerprintMismatch { declared, expected: KeyFingerprint },
    SchemaMismatch { expected: u32, found: u32 },
    TrustRootMissing(PathBuf),
    TrustRootHashMismatch { path, expected, found },
    TrustRootInvalid { path: PathBuf, reason: String },   // pkg_tuf error text
    TrustRootOutsideTrustDir(PathBuf),
    DuplicateTrustRootPath { path, sha_a, sha_b },
    DanglingPublishesTo { registry, target: RepoName },
    DanglingConsumes { registry, target: RepoSnapshotRef },
    InvalidConsumesSnapshot { registry, target: RepoSnapshotRef },
    DuplicateName { kind: &'static str, name: String },
    DuplicatePublishTarget { repo: RepoName, registries: Vec<RegistryName> },
    ArchUnsupported(Arch),   // reserved; unreachable while Arch = {X86_64}
}
```

Small types: `KeyFingerprint` (`ed25519:<64 hex>`, lowercased;
`parse`, `from_pubkey`), `Arch` (`X86_64`), `Stage` (`Stage0`,
`Stage1`, `Stage2`, `Native`), `RegistryShape` (`Local`,
`Federated`), `RepoName` / `RegistryName` (opaque strings), and
`RepoSnapshotRef` (verbatim `[stage:]<repo>@<id>` with `repo_name`,
`snapshot_id`, `snapshot_id_valid`). Each has `as_str` and `Display`.

Not implemented:

- `RecipeRegistryDecl.consumes` -- the ordered registry->repo shadow
  list in [`catalog.md`](../design/catalog.md) is neither parsed nor
  validated; only `ImageRegistryDecl.consumes` (a single ref) exists.
  This is unrelated to build-input layering, which walks the
  repo-to-repo floor chain (`buildroot_repo` edges). Until it lands
  the catalog does not drive cross-registry resolution.
- `MixedRegistryShape` -- removed. Checking a declared shape against
  the registry's own `registry.toml` needs to read the registry,
  which is out of this crate's scope; `autobuilder-deps` owns it.

## Key invariants

- **Atomic load.** Either the returned `Catalog` is fully validated
  against every rule in [`catalog.md`](../design/catalog.md), or `load()`
  returns a typed `Error` and no partial `Catalog` value is exposed.
- **Pure.** No network I/O, no subprocess, no environment reads. Inputs
  are the catalog directory + the caller-supplied `owner_key` +
  `expected_schema`. The only files read are `catalog.toml`,
  `catalog.toml.sig` and trust roots that canonicalize to a path
  under `<root>/trust`.
- **Signature before parse.** The detached signature is verified over
  the raw `catalog.toml` bytes before TOML parsing. Load order is:
  read, signature, TOML (value-shape errors for arch / stage / shape /
  fingerprint surface here as `Toml`), trust roots, schema, owner
  fingerprint, cross-references.
- **Deterministic.** Same on-disk inputs + same `owner_key` + same
  `expected_schema` produce equal `Catalog` values (or the same
  `Error`). Maps are `BTreeMap`, so iteration order is stable.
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
  `consumes` actually exists (only its shape is checked) in a stage/release repo, does NOT contact
  the signing farm. Those are downstream concerns.

## Validation rules implemented

Per [`catalog.md`](../design/catalog.md) section "Validation rules":

- `schema` matches `expected_schema`.
- `catalog.toml.sig` verifies against `owner_key`.
- `catalog.signing.owner_key_fingerprint` matches the fingerprint of
  `owner_key`.
- Every `name` is unique within its kind.
- Every `publishes_to` resolves to a declared `[[stage_repo]].name`.
- Every `[[image_registry]].consumes` contains `@`, resolves (after
  stripping a `stage:` prefix) to a declared `[[stage_repo]]` or
  `[[release_repo]]`, and has a non-empty snapshot id of
  `[A-Za-z0-9._-]` only.
- A `tuf_root_path` declared by two repos must carry the same sha256
  (identical pins are a legitimate shared anchor; differing pins are
  `DuplicateTrustRootPath`).
- Every `tuf_root_path` is lexically `trust/<normal components>` (no
  `..`, not absolute), exists, resolves to a file
  inside `trust/` after symlinks (a lexical check is not sufficient),
  and its sha256 matches `tuf_root_sha256` (case-insensitive on the
  declared side).
- Every trust root verifies as a TUF root via `pkg_tuf::verify_root`:
  a `Signed<Root>` envelope whose `_type` is `root`, whose
  `spec_version` is supported, whose `version` is `>= 1`, and which
  self-verifies at threshold against its own declared root-role keys.
  The sha256 pin and this verification are independent guarantees --
  the pin covers the bytes the owner signed for, the verification
  covers what those bytes say -- and neither substitutes for the
  other.
- Every `arches` value is in a compiled-in supported set (currently
  only `x86_64`; aarch64 deferred). An unknown arch is a `Toml` error
  at parse time, not `ArchUnsupported`. An empty list is accepted.
- `stage_max` is one of `stage0|stage1|stage2|native`; `shape` is
  `local|federated`; the owner fingerprint is `ed25519:<64 hex>`.
  Violations surface as `Toml` errors.
- No two `[[recipe_registry]]` entries share `publishes_to`.
- Every `[[recipe_registry]]` and `[[image_registry]]` requires
  `git_url` and `ref` whatever its `shape`. There is no per-shape
  field set and no mixed-shape check (see "Not implemented").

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

- [x] `load()` returns either a fully-validated `Catalog` or a typed
      `Error`; never a partial value.
- [x] Every documented error mode is reachable from at least one test,
      except the reserved `ArchUnsupported`. 79 tests across 7 files;
      `tests/public_surface.rs` pins every exported item.
- [ ] No network, sandbox, or subprocess I/O verified by an integration
      test in a network-disabled environment. The code does none, but
      no such test exists.
- [x] Coverage >=90%: 96.3% lines, 94.8% regions
      (`cargo llvm-cov -p catalog`, 2026-09-24).
- [ ] Reproducibility after serde round-trip: not possible as written,
      the Decl types do not derive `Serialize`. What is tested instead:
      loading twice yields equal values, and a whitespace-only rewrite
      of `catalog.toml` (re-signed) yields an equal `Catalog`.

Not done from the test requirements above: property tests, and a
shared fixture catalog under `test-corpus` (fixtures are built in
`catalog/tests/common`).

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
