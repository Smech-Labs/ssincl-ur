# pkg-payload

**Layer:** Format & primitives
**Status:** MVP (~92%); `api_stable = false`. See [`STATUS.toml`](../../pkg-payload/STATUS.toml).

## Purpose

The `.pkg-data` payload format (tar.zst) and per-file hash verification at extraction time. Streams payload through hash verification without buffering the whole tree.

## Position in architecture

- **Depends on:** pkg-format (the `Manifest` / `FileEntry` list with expected sizes and hashes, plus the outer `payload.size` / `payload.sha256`). Externals: `tar`, `zstd`, `sha2`, `hex`, `thiserror`. `#![forbid(unsafe_code)]`.
- **Depended on by:** pkg-install, pkg-sysroot, pkg-cli, compose-core, compose-disk, compose-slice, autobuilder-core, dispatch-tui.

## Public API surface

```rust
pub struct PayloadReader<'m, R: Read> { /* ... */ }

pub fn open<'m, R: Read>(reader: R, manifest: &'m Manifest) -> PayloadReader<'m, R>;

impl<'m, R: Read> PayloadReader<'m, R> {
    // extract_to_with(dest, Fsync::Each)
    pub fn extract_to(&mut self, dest: &Path) -> Result<(), Error>;
    pub fn extract_to_with(&mut self, dest: &Path, fsync: Fsync) -> Result<(), Error>;
    // for many packages into one shared dest: directory modes are returned, not applied
    pub fn extract_to_deferred_dir_chmod(&mut self, dest: &Path, fsync: Fsync,
        conflict: SymlinkDirConflict) -> Result<Vec<(PathBuf, u32)>, Error>;
    pub fn verify_only(&mut self) -> Result<(), Error>;
}

pub fn apply_pending_dir_chmods(dirs: &[(PathBuf, u32)]) -> Result<(), Error>;

pub enum Fsync { Each, Skip }
pub enum SymlinkDirConflict { Fail, KeepDir }

// emit a payload from a staging directory
pub fn write_payload<W: Write>(staging: &Path, manifest: &Manifest, out: W) -> Result<(), Error>;
pub fn write_payload_with<W: Write>(staging: &Path, manifest: &Manifest, out: W,
    opts: PayloadOpts) -> Result<(), Error>;
pub struct PayloadOpts { pub workers: u32 }   // default 1

pub enum Error { /* Io, path, correspondence, size/hash, hardlink, StalePayloadTmp,
                    CommitRolledBack, CommitRollbackIncomplete, UnsafePathComponent, ... */ }
```

A `PayloadReader` is single-use: a second extract or verify returns `Error::Io`.

`Fsync::Skip` is for callers that make the whole tree durable at once afterwards (pkg-install's once-per-root sync) or that extract into ephemeral scratch (build sysroots). `SymlinkDirConflict::KeepDir` drops a manifest symlink whose destination is already a real directory (usrmerge skew in a build sysroot); every other entry point uses `Fail`.

## Key invariants

- Streaming: the payload is never buffered whole. Bytes flow through the outer SHA-256 counter, the zstd decoder and the tar reader in fixed 64 KiB chunks; per-file hashing happens as bytes flow.
- Outer bound: the reader refuses to read past the manifest's declared `payload.size` (`OuterSizeExceeded`), drains any bytes after the zstd frame into the outer hash, and checks the exact size and `payload.sha256` before anything is committed.
- Per-file bound: a regular file is refused as soon as it streams past its declared size (`OversizedFile`); a tar header size that disagrees with the manifest fails before streaming.
- Verification before commit: regular files and symlinks are staged to sibling `*.pkg-payload-tmp.*` files and renamed into place only after every entry and the outer hash have verified. On error the staged tmps are unlinked. Directories are created as they stream and are not removed on failure, so an error can leave empty directories behind but no files.
- Transactional commit: each rename records its undo (a pre-existing destination is moved aside first). A failed rename unwinds in reverse: `CommitRolledBack` means dest is as it was; `CommitRollbackIncomplete` carries how many destinations could not be restored. A live directory is never moved aside.
- A leftover tmp from a crashed prior extract is refused (`StalePayloadTmp`), never overwritten.
- Strict tar/manifest correspondence: a tar entry with no manifest entry (`ExtraTarEntry`), a manifest entry with no tar entry (`MissingTarEntry`), a duplicate, or a type mismatch is an error. Two documented exceptions: the manifest `/` directory has no tar entry (the dest root materializes it), and symlink targets compare by lexical equivalence ignoring no-op `.` and `//` components (the `tar` crate collapses them); `..` and normal components still must match.
- Hardlinks: a tar `Link` against a manifest regular file is accepted only if the target is an earlier regular entry with the same size and sha256.
- Path safety: manifest paths must be absolute and canonical (no `.`, `..`, `//`, trailing `/`), checked upfront before decoding; tar paths may not contain `..` or be absolute. Directories under dest are created one component at a time without following symlinks, so a symlink committed by an earlier package in a shared dest cannot redirect a later one outside dest (`UnsafePathComponent`). Symlink targets themselves are written verbatim, not validated.
- Directory modes are applied after commit, deepest-first, and never to dest itself.
- Deterministic output: `write_payload` zeroes mtime/uid/gid/owner names and pins zstd multithread framing (JobSize, OverlapSizeLog), so the bytes are independent of the worker count.

## Test requirements

- **Unit:** every file-type branch (regular, symlink, directory, hardlink).
- **Tampered payloads:** flipped bytes detected; no partial extraction.
- **Truncated payloads:** detected, no resource leak.
- **Round-trip:** write_payload -> open -> verify is byte-identical.

## Acceptance criteria for MVP

- [x] Streaming extraction works; memory use bounded regardless of payload size. (By construction -- fixed read buffer, no whole-payload buffering; no test measures memory.)
- [x] All tampering scenarios surface errors before destination commit (`tests/tampering.rs`, `tests/coverage_gaps.rs`, `tests/corpus.rs`; files only -- empty directories may remain).
- [x] tar-bomb / zip-bomb resistance (size limits enforceable): compressed input capped at the declared `payload.size`, each file at its declared size, entry count by the manifest.
- [x] Round-trip, determinism across zstd worker counts, and path-safety tests (`tests/round_trip.rs`, `tests/mt_determinism.rs`, `tests/path_safety.rs`, `tests/commit_rollback.rs`).
- [ ] Coverage >=90%. Not confirmed: `cargo llvm-cov --summary-only` reports 66% lines, while the per-line `--text` report of the same run leaves 29 of 783 instrumented lines unexecuted (~96%); the two need to agree before this is ticked.
