# pkg-format

**Layer:** Format & primitives
**Sizing:** M (~4 weeks)
**Status:** Implementing (~95%); `api_stable = true`, consumed by 13 crates

## Purpose

The TOML manifest schema, parser, writer, and canonical-bytes serializer for `.pkg-meta`. This crate defines the shape of the wire format; everything else operates on the types it exposes.

## Position in architecture

- **Depends on:** `repo-layout`, for the two path-encoding helpers the
  content and index modules need (`encode_subpkg_path`,
  `pkgs_target_key`). Nothing else. It is the foundation crate for the
  *wire format*, not a leaf of the dependency graph.
- **Depended on by:** pkg-sign, pkg-payload, pkg-tar, pkg-tuf, pkg-state, pkg-resolve, pkg-install, pkg-build, autobuilder-core, compose-core, pkg-cli, signing-farm-controller, repo-server.

## Public API surface

```rust
pub struct Manifest {
    pub package: PackageHeader,
    pub payload: PayloadRef,
    pub deps: Deps,
    pub multi_installable: MultiInstallable,   // { enabled: bool }, not a bare bool
    pub drops: Drops,
    pub license: License,
    pub meta: Meta,        // description/homepage/summary; [meta] omitted from canonical bytes when all empty
    pub files: Vec<FileEntry>,
    pub signature: Signature,
}

pub fn parse(bytes: &[u8]) -> Result<Manifest, Error>;
pub fn write(m: &Manifest) -> Vec<u8>;
pub fn canonical_bytes(m: &Manifest) -> Vec<u8>;

/// A strict parse that drops the `[[files]]` bulk, keeping everything
/// outside it plus the entries `keep` selects. Resolution reads a file
/// list in exactly one place (`interp:` capabilities), so a caller that
/// only resolves can skip most of a manifest's bytes.
pub fn parse_head(bytes: &[u8], keep: &dyn Fn(&str) -> bool) -> Result<Manifest, Error>;

/// Schema versioning; contract in design/manifest-schema.md. `parse`
/// and `parse_head` check the line-1 declaration before parsing and fail
/// with SchemaTooNew / SchemaRetired / SchemaMismatch / InvalidSchemaLine
/// rather than a TOML error. `write` emits line 1 from `schema_of`.
pub const SCHEMA: u32;        // newest schema read and written
pub const SCHEMA_MIN: u32;    // oldest accepted from a repo
pub fn schema_of(m: &Manifest) -> u32;                   // derived from content
pub fn declared_schema(bytes: &[u8]) -> Result<u32, Error>;  // line 1 only
/// `parse` for an installed record: reads every schema down to 1.
pub fn parse_installed(bytes: &[u8]) -> Result<Manifest, Error>;
```

Five further modules ship beside the manifest codec. Each is the single
definition of a format that crosses a process boundary, held here so a
producer and a consumer downstream cannot drift apart:

```rust
/// The resolution index a repo publishes so a client fetches one
/// artifact instead of every current pkg-meta. `retains_file` is the
/// published predicate defining what an entry keeps; `facet` is the
/// only way to make one. Order is the caller's -- `encode` never sorts,
/// so a publisher calls `canonical_order` first and a local cache keeps
/// its build order.
/// Two containers: v1 (`encode`, `decode`; schema-1 entries only, and
/// `encode` panics on anything newer) and v2 (`encode_v2`, `decode_v2`),
/// whose entries carry a schema so an unreadable one decodes as a `Stub`
/// (`StubReason::TooNew` / `Retired`) beside the `Decoded` manifests.
pub mod index;       // retains_file, facet, canonical_order, encode, encode_uncompressed, decode,
                     // encode_v2, encode_v2_uncompressed, decode_v2, Decoded, Stub, StubReason

/// Buildroot attestation records and their discovery stubs.
pub mod provenance;  // Record, Stub, parse_record, parse_stub, stub_bytes

/// Plain-text `[[files]]` listings for operator review (dispatch-web,
/// designer), including the stage-tree walk that finds pkg-meta.
pub mod contents;    // build_contents_view_filtered, build_subpkg_contents_view, render_entry

/// SPDX expression parsing and comparison.
pub mod spdx;

/// The table of client-rule changes (design/manifest-schema-register.md,
/// "Client rules") and the floor on pkg a repo's content derives from it,
/// which repo-server writes as the pins file's `min_pkg`. `Version` is
/// the `x.y.z` both the producer and pkg-cli parse it with. A test in
/// pkg-cli compares each rule with `newest(rule).fingerprint`.
pub mod floor;       // Version, Rule, Content, Relied, Change, CHANGES, derive, newest, highest_since
```

Canonical-bytes serialization must be deterministic across platforms: stable key ordering, stable whitespace, stable number formatting. Round-trip: `parse(write(m)) == m` and `canonical_bytes(parse(canonical_bytes(m))) == canonical_bytes(m)` byte-identically.

Two known exceptions to `parse(write(m)) == m`, both unreachable for real
manifests and both recorded in the crate's STATUS.toml: a `PayloadRef.size`
above `i64::MAX` writes but does not parse (TOML integers are i64), and
`[meta].description` accepts any `String` from a constructor but only
single-line printable ASCII from the parser. The invariant is stated
unconditionally above because that is the contract downstream should code
to; the gap is in the types, not the intent.

## Key invariants

- Round-trip equality: parse -> write -> parse yields semantically equal manifests.
- Canonical bytes are platform-independent (no system-locale, time-, or hash-randomization-dependent ordering).
- Strict parsing: malformed input fails loudly with line-and-column information.
- `[package]` path fields: `name` is `[A-Za-z0-9._+-]`, `version` has no whitespace, control byte or `/`, and neither is empty or begins with `.`; each `/`-separated `subpkg` segment is non-empty and does not begin with `.`. A manifest breaking these is refused at parse.
- File entry consistency validated (e.g., `type=symlink` requires `target` and forbids `sha256`).

## Test requirements

- **Unit:** every parser branch, every writer branch, every error path.
- **Round-trip:** parse -> write -> parse, byte-identical for canonical input,
  over the corpus and over generated manifests (`tests/round_trip_prop.rs`).
- **cargo-fuzz:** fuzz target for parser, fed by `test-corpus`. Run continuously in CI.
- **Conformance vectors:** maintained in `test-corpus`. Anchor cross-implementation correctness.

## Acceptance criteria for MVP

- [x] Schema in [`design/format.md`](../design/format.md) fully parseable.
- [x] >=30 fixtures: happy path + malformed input + structural errors.
      (51 in `test-corpus/manifests`: 28 malformed, 15 happy, 8 canonical.)
- [x] Round-trip fixtures byte-identical. (`tests/corpus.rs`
      `corpus_happy_parses_and_round_trips` and
      `corpus_canonical_round_trips_and_canonical_idempotent`, the latter
      also pinning canonical-bytes hashes.)
- [ ] cargo-fuzz runs 24h without crashes. Harnesses exist for
      `parse`, `index::decode` and `provenance::parse_record`; running them
      continuously is blocked on `test-fuzz`'s CI runners, not on this crate.
- [x] Coverage >=90%; mutation kill rate >=80%. 98.97% line / 97.48%
      region (2026-09-26, every module included). cargo mutants: 603
      mutants, 5 survivors, all unreachable scanner boundaries in `head`.
