# repo-layout

**Layer:** Foundational utility
**Sizing:** XS (~3 days)
**Status:** Scaffolded

## Purpose

The single source of path computations and atomic-write semantics
for the canonical repo layout from
[`design/repo.md`](../design/repo.md). Pure-function helpers; no
policy, no I/O orchestration. Lives at the bottom of the dep
graph so every writer and every reader of the canonical layout
agrees on the same paths.

## Why a tiny crate

Three callers already compute the same paths:

- **`dispatcher`** (`FilesystemPublisher`) writes the stage repo:
  `data/<sha[:2]>/<sha[2:4]>/<sha>` +
  `pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`.
- **`pkg-cli`** (`common::store::FilesystemStore`, `common::repo::load`)
  reads the same layout when an operator points `pkg --repo` at a
  canonical root.
- **`pkg-fetch-blob`** (`HttpStore::blob_url`) constructs HTTP URLs
  for the same paths over the network.

Without a shared crate, each caller duplicates the path
arithmetic. A change to the layout (say a third shard level, or
an extension suffix on `data/`) would have to land in three
places at once. With this crate, the path is computed in one
place; everything else is a `use repo_layout::data_path` away.

## Position in architecture

Tier 0 utility. Reverse deps:

- **`repo-server`** (planned) -- writer side of the canonical
  layout for both stage and release repos.
- **`dispatcher`** -- until repo-server lands, uses repo-layout
  directly; migrates onto repo-server once that's ready.
- **`pkg-cli`** -- reader side. `FilesystemStore::canonical_path`
  and `repo::load`'s canonical walk both go through this crate.
- **`pkg-fetch-blob`** -- HTTP-URL builder side.

## Public API surface (planned)

```rust
/// Compute `<root>/data/<sha[:2]>/<sha[2:4]>/<sha>`.
/// `sha256` is the raw 64-char lowercase hex; no validation
/// happens here -- the caller is responsible for handing in a
/// well-formed sha.
pub fn data_path(root: &Path, sha256: &str) -> PathBuf;

/// Compute `<root>/pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`.
/// Independent of any specific ArtifactRef type; the caller passes
/// the five strings the path needs.
pub fn pkgs_path(root: &Path, name: &str, subpkg: &str,
                 version: &str, release: u64,
                 arch: &str) -> PathBuf;

/// Compute the URL-path form of the same `pkgs_path` (forward
/// slashes; no leading slash; suitable for `targets.json` keys
/// and for HTTP fetch URLs).
pub fn pkgs_target_key(name: &str, subpkg: &str, version: &str,
                       release: u64, arch: &str) -> String;

/// Atomic write: ensure parent, write `bytes` to `<path>.tmp`,
/// fsync, then `rename(2)`. On any failure the tmp file is
/// removed. Returns the canonical io::Error surface so callers
/// can wrap into their own error enum.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()>;

/// `<path>.tmp` sibling for staged writes.
pub fn tmp_path(path: &Path) -> PathBuf;
```

## Key invariants

- **Pure functions.** Path helpers do no I/O. They take strings
  in, produce paths out.
- **Sha case-sensitivity.** All path helpers assume lowercase
  hex; mixed-case input produces a different-cased directory
  name. Callers must lowercase before calling.
- **`atomic_write` is the single rename helper.** Anything in
  the workspace that writes to a path that must be visible to
  concurrent readers atomically goes through here.
- **No policy.** This crate does not know the difference between
  stage and release repos. It does not know about TUF. It does
  not know about retention. Its only job is the on-disk paths
  + the rename-on-commit dance.

## Test categories required

- **Unit:** every path helper with a representative input;
  edge cases (multi-char subpkg, large release number, arch
  variants).
- **Round-trip:** `pkgs_target_key` and `pkgs_path` must agree on
  the same components (the path is the URL key relative to
  root).
- **Atomic write:** failure mode coverage (parent missing, tmp
  collision, fsync failure surfaced).
- **Property-based:** any path computed by `data_path` /
  `pkgs_path` round-trips through a parser that re-extracts the
  components.

## Acceptance criteria for MVP

- [x] Path helpers cover `data/` + `pkgs/` and the URL-key form.
- [x] `atomic_write` matches the existing dispatcher pattern.
- [ ] dispatcher's `FilesystemPublisher` calls into this crate
      and deletes its local copies.
- [ ] pkg-cli's `FilesystemStore::canonical_path` calls
      `data_path`; `repo::load`'s canonical walk uses
      `pkgs_path`-shape conventions.
- [ ] pkg-fetch-blob's `HttpStore::blob_url` calls into the URL
      form of `data_path`.
- [ ] Coverage >=90%.

## Anti-patterns

- **Path string concatenation outside this crate.** Once
  repo-layout exists, computing a `data/<sha>` path by hand
  anywhere else is duplication. Add a helper here if a caller
  needs a new path shape.
- **Embedding TUF roles, signing policy, or trust roots.** Those
  belong in `repo-server` (writer) or `pkg-tuf` (verifier).
  repo-layout stays at the path layer.
- **Growing this crate beyond paths + atomic_write.** If a new
  utility doesn't fit those two categories, it probably belongs
  in `repo-server` or in the caller.

## Notes on dependencies

- No deps beyond `std`. (`thiserror` is fine if a typed error is
  warranted, but the current surface returns `std::io::Result`.)
