# pkg-tar

**Layer:** Format & primitives
**Sizing:** S (~2 weeks)
**Status:** Not started

## Purpose

`.pkgtar` offline bundle reader and writer. A `.pkgtar` is a tar wrapping a closure of `pkg-meta` files, content-addressed `data/` blobs, and a frozen TUF metadata snapshot. Self-verifying.

## Position in architecture

- **Depends on:** pkg-format, pkg-payload, pkg-tuf.
- **Depended on by:** pkg-cli, repo-server, signing-farm-controller.

## Public API surface (planned)

```rust
pub fn read_bundle<R: Read>(reader: R) -> Result<BundleReader<R>, Error>;
pub fn write_bundle<W: Write>(closure: &Closure, tuf_snapshot: &TufSnapshot, out: W) -> Result<(), Error>;

pub struct Closure {
    pub manifests: Vec<Manifest>,
    pub data_blobs: HashMap<Sha256, Vec<u8>>,
}

impl<R: Read> BundleReader<R> {
    pub fn manifests(&self) -> &[Manifest];
    pub fn extract_to_repo(&mut self, dest: &Path) -> Result<(), Error>;
}
```

## Key invariants

- Bundle is self-contained: TUF metadata inside verifies the manifests; manifests verify the data blobs.
- Layout inside the tar matches the published-repo layout exactly (`pkgs/<name>/<subpkg>/.../pkg-meta`, `data/<sha[:2]>/<sha[2:4]>/<sha>`).
- Compression: zstd inside the tar (or rename suffix `.pkgtar.zst`).

## Test requirements

- **Unit:** write/read round-trip with multi-package closures.
- **Self-verification:** bundle from another instance verifies cleanly.
- **Tampering:** modified `.pkgtar` files surface errors at the right layer (TUF / manifest sig / file hash).

## Acceptance criteria for MVP

- [ ] Closure-bundling: given a target package, emit a `.pkgtar` containing it + transitive closure.
- [ ] Bundle extracts cleanly into a fresh repo directory, installable from there.
- [ ] Tampered bundles fail verification at the appropriate layer.
- [ ] Coverage >=90%.
