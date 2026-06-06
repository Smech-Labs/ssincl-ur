# pkg-format

**Layer:** Format & primitives
**Sizing:** M (~4 weeks)
**Status:** Not started

## Purpose

The TOML manifest schema, parser, writer, and canonical-bytes serializer for `.pkg-meta`. This crate defines the shape of the wire format; everything else operates on the types it exposes.

## Position in architecture

- **Depends on:** nothing (foundation crate).
- **Depended on by:** pkg-sign, pkg-payload, pkg-tar, pkg-tuf, pkg-state, pkg-resolve, pkg-install, pkg-build, autobuilder-core, compose-core, pkg-cli, signing-farm-controller, repo-server.

## Public API surface (planned)

```rust
pub struct Manifest {
    pub package: PackageHeader,
    pub payload: PayloadRef,
    pub deps: Deps,
    pub multi_installable: bool,
    pub drops: Drops,
    pub license: License,
    pub meta: Meta,        // description/homepage/summary; [meta] omitted from canonical bytes when all empty
    pub files: Vec<FileEntry>,
    pub signature: Signature,
}

pub fn parse(bytes: &[u8]) -> Result<Manifest, Error>;
pub fn write(m: &Manifest) -> Vec<u8>;
pub fn canonical_bytes(m: &Manifest) -> Vec<u8>;
```

Canonical-bytes serialization must be deterministic across platforms: stable key ordering, stable whitespace, stable number formatting. Round-trip: `parse(write(m)) == m` and `canonical_bytes(parse(canonical_bytes(m))) == canonical_bytes(m)` byte-identically.

## Key invariants

- Round-trip equality: parse -> write -> parse yields semantically equal manifests.
- Canonical bytes are platform-independent (no system-locale, time-, or hash-randomization-dependent ordering).
- Strict parsing: malformed input fails loudly with line-and-column information.
- File entry consistency validated (e.g., `type=symlink` requires `target` and forbids `sha256`).

## Test requirements

- **Unit:** every parser branch, every writer branch, every error path.
- **Round-trip:** parse -> write -> parse, byte-identical for canonical input.
- **cargo-fuzz:** fuzz target for parser, fed by `test-corpus`. Run continuously in CI.
- **Conformance vectors:** maintained in `test-corpus`. Anchor cross-implementation correctness.

## Acceptance criteria for MVP

- [ ] Schema in [`design/format.md`](../design/format.md) fully parseable.
- [ ] >=30 fixtures: happy path + malformed input + structural errors.
- [ ] Round-trip fixtures byte-identical.
- [ ] cargo-fuzz runs 24h without crashes.
- [ ] Coverage >=90%; mutation kill rate >=80%.
