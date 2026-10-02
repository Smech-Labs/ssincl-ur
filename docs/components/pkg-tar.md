# pkg-tar

**Layer:** Format & primitives
**Status:** MVP (~80%); `api_stable = false`. See [`STATUS.toml`](../../pkg-tar/STATUS.toml).

## Purpose

`.pkgtar` offline bundle reader and writer. A `.pkgtar` is a zstd-compressed tar wrapping a closure of `pkg-meta` files, content-addressed `data/` blobs, and a frozen TUF metadata snapshot (`targets.json`, `snapshot.json`, `timestamp.json`; `root.json` deliberately does not travel inside -- trust roots arrive out of band). Self-verifying at the structural layer: the reader checks shape, digests and sizes on construction.

pkg-tar serializes a closure it is handed; it does not compute one. Walking a target package's dependency closure is the caller's job (`pkg bundle create`, `pkg offline` in pkg-cli).

## Position in architecture

- **Depends on:** pkg-format (manifest type, parse, canonical bytes), pkg-tuf (`validate_snapshot` for the role envelopes), repo-layout (canonical `pkgs/` and `data/` keys). Externals: `tar`, `zstd`, `sha2`, `hex`, `thiserror`.
- **Depended on by:** pkg-cli (`pkg bundle`, `pkg offline` write and read bundles).

## Public API surface

```rust
pub type Sha256 = [u8; 32];

pub struct Closure { pub manifests: Vec<Manifest>, pub data_blobs: HashMap<Sha256, Vec<u8>> }
pub struct TufSnapshot { pub targets: Vec<u8>, pub snapshot: Vec<u8>, pub timestamp: Vec<u8> }

pub fn write_bundle<W: Write>(closure: &Closure, tuf_snapshot: &TufSnapshot, out: W) -> Result<(), Error>;  // flushes `out`; a flush error is Io

pub fn read_bundle<R: Read>(reader: R) -> Result<BundleReader, Error>;
pub fn read_bundle_with<R: Read>(reader: R, options: &ReadOptions) -> Result<BundleReader, Error>;

pub const MAX_ENTRY_BYTES: u64;      // 8 GiB
pub const MAX_TOTAL_BYTES: u64;      // 64 GiB
pub const MAX_ENTRIES: u64;          // 1_048_576
pub const MAX_ZSTD_WINDOW_LOG: u32;  // 27
pub struct ReadOptions { pub max_entry_bytes, pub max_total_bytes, pub max_entries, pub zstd_window_log_max }
impl ReadOptions { pub const fn defaults() -> Self; }  // also Default

impl BundleReader {
    pub fn manifests(&self) -> &[Manifest];
    pub fn into_closure(self) -> Closure;          // moves manifests + blobs out
    pub fn closure(&self) -> Closure;              // deep clone; kept until callers move to into_closure
    pub fn tuf_snapshot(&self) -> &TufSnapshot;
    pub fn extract_to_repo(&self, dest: &Path) -> Result<(), Error>;
}

pub enum Error { Io, IoAt, InvalidPayloadSha256Hex, MissingBlob, OrphanBlob, BlobHashMismatch,
    BlobSizeMismatch, InvalidTufEnvelope, MissingMetadataFile, UnknownTarEntry, DuplicateTarEntry,
    ManifestParse, ManifestPathMismatch, BadBlobPath, BlobPathHashMismatch, EntryTooLarge,
    TotalBytesExceeded, TooManyEntries, PathTooLong, StreamTooLarge, UnsafeExtractPath,
    ExtractCommitFailed }
```

`read_bundle` consumes the whole stream and buffers every entry in memory; `BundleReader` can only be built by it, so holding one means every in-bundle check passed.

**Reading a bundle is not installing one.** `into_closure()` hands back the manifests and blobs so a caller can serve them from memory -- an index and a payload store -- which is how `pkg bundle install` and `pkg offline upgrade` install onto a system without writing a repository first. `extract_to_repo` is the other, rarer direction: materialize the bundle *as* a repository directory, for a mirror or an archive. The client uses the closure; nothing in the install path extracts.

## Key invariants

- **Layout matches the published repo.** Tar entries are `pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`, `data/<sha[:2]>/<sha[2:4]>/<sha>`, and `metadata/{targets,snapshot,timestamp}.json`, keyed through repo-layout. Any other path is `UnknownTarEntry`; a repeated path is `DuplicateTarEntry`.
- **Compression:** the tar is wrapped in a single zstd frame (tar.zst, level 0, matching pkg-payload). The reader caps the zstd window log before decoding.
- **Deterministic output.** Entries are sorted by path; headers carry mtime 0, uid/gid 0, empty owner names, mode 0644. Identical inputs give byte-identical bundles.
- **A bundle carries exactly the blobs its manifests reference.** Writer and reader both refuse a missing or orphan blob. The writer also refuses a blob whose bytes do not hash to its key, a size that disagrees with `[payload].size`, and a `payload.sha256` that is not 64 lowercase hex chars. All validation runs before the first byte is written, so `out` is untouched on error.
- **What the reader verifies:** zstd/tar framing, entry paths, each `pkg-meta` parses and sits at the `manifest_key` of its own contents (`ManifestPathMismatch`), each role envelope parses as its pkg-tuf `Signed<T>` (an empty role is `MissingMetadataFile`), each blob hashes to its path, each manifest's payload is present at the declared size, and no blob is unreferenced.
- **What the reader does not verify:** manifest signatures and the TUF chain (targets binding, root trust anchor). Those need a trust root that does not travel in the bundle; pkg-cli runs `verify_manifests` against its trusted keys after `read_bundle`.
- **Bounded read.** Entry count, per-entry size and running total are checked before any entry body is read, against the size tar will actually read (a PAX `size` record or GNU sparse `real_size`, not the raw ustar field). Paths over 4096 bytes are `PathTooLong`. The decoded stream as a whole is capped at `max_total_bytes` plus per-entry header framing (`StreamTooLarge`), which bounds the long-name and PAX bodies tar reads before the caller sees an entry. Every entry is buffered in memory, so the caps bound a read; they do not make a whole-distro bundle fit a small host.
- **Extraction cannot escape `dest`.** `extract_to_repo` re-derives every path from parsed manifest fields and rejects any non-plain component (`..`, a root, a leading `.`) or an embedded NUL (`UnsafeExtractPath`) before creating anything.
- **Extraction atomicity is two-regime.** Files stage to sibling `.pkgtar-tmp.<n>` names; a failure before any rename unlinks every tmp. A rename failure mid-commit leaves the already-renamed files in place, unlinks every remaining tmp, and surfaces `ExtractCommitFailed { target, committed_count }`. Blobs commit in key order, so the same failure lands the same subset; the recovery is a fresh extraction into a clean directory.

## Test requirements

- **Unit:** write/read round-trip with multi-package closures.
- **Self-verification:** bundle from another instance verifies cleanly.
- **Tampering:** modified `.pkgtar` files surface errors at the right layer (framing / TUF envelope / manifest parse / blob hash / payload reference). Signature-layer tampering is caught by the caller, not here.

## Acceptance criteria for MVP

- [x] Closure-bundling: `write_bundle` emits a deterministic `.pkgtar` for a caller-supplied closure (the transitive walk lives in pkg-cli).
- [x] A bundle's closure reads back in memory: manifests as an index, blobs as a payload store, enough for a caller to install from it with no repository on disk (`closure()` / `into_closure()`, used by pkg-cli).
- [x] Bundle extracts cleanly into a fresh repo directory, for the mirror/archive case.
- [x] Tampered bundles fail verification at the appropriate structural layer (tests pin the `Error` variant per tamper class).
- [x] Coverage >=90% (97.13% regions, 98.07% lines, measured 2026-09-26).
