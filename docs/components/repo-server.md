# repo-server

**Layer:** Ops infrastructure
**Sizing:** M (~3 weeks)
**Status:** Not started

## Purpose

Static-files repository layout generator. Takes a set of signed packages + TUF metadata and produces the on-disk layout suitable for `rsync`-pushing to S3-shaped object storage and serving via CDN.

## Position in architecture

- **Depends on:** pkg-format, pkg-tuf.
- **Depended on by:** signing-farm-controller (publishes via this).

## Public API surface (planned)

```rust
pub struct Repo {
    pub root: PathBuf,
}

pub fn open(root: &Path) -> Repo;

impl Repo {
    pub fn add_package(&mut self, manifest: Manifest, payload: Vec<u8>) -> Result<(), Error>;
    pub fn remove_package(&mut self, id: &PackageId) -> Result<(), Error>;
    pub fn update_metadata(&mut self, signer: &TufSigner) -> Result<(), Error>;
    pub fn validate(&self) -> Result<RepoStats, Error>;
}
```

The on-disk layout is documented in [`design/repo.md`](../design/repo.md). This crate enforces it.

## Key invariants

- Output strictly conforms to the documented layout. No extra files, no missing files.
- Adding a package writes both `pkgs/<name>/<subpkg>/.../pkg-meta` and the corresponding `data/<sha[:2]>/<sha[2:4]>/<sha>` blob.
- Removing a package deletes its `pkg-meta` but keeps the `data/` blob if other packages still reference it.
- TUF metadata regeneration is atomic: `metadata/.tmp/` writes complete, then atomic rename.

## Test requirements

- **Unit:** add/remove/validate; layout conformance.
- **Property-based:** random sequences of add/remove preserve invariants.
- **Integration:** push the output to a local MinIO instance, fetch from it via HTTP, verify clients work.

## Acceptance criteria for MVP

- [ ] Layout conforms to spec.
- [ ] Atomic TUF metadata rotation.
- [ ] `data/` deduplication works (same payload referenced by multiple manifests = one blob).
- [ ] Coverage >=90%.
