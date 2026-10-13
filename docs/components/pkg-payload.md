# pkg-payload

**Layer:** Format & primitives
**Status:** MVP (~95%); `api_stable = false`. See [`STATUS.toml`](../../pkg-payload/STATUS.toml).

## Purpose

The `.pkg-data` payload format (tar.zst) and per-file hash verification at extraction time. Streams payload through hash verification without buffering the whole tree.

## Position in architecture

- **Depends on:** pkg-format (the `Manifest` / `FileEntry` list with expected sizes and hashes, plus the outer `payload.size` / `payload.sha256`). Externals: `tar`, `zstd`, `sha2`, `hex`, `thiserror`. `#![forbid(unsafe_code)]`.
- **Depended on by:** autobuilder-core, compose-core, compose-fhs, compose-oci, compose-slice, dispatch-tui, pkg-cli, pkg-fetch-blob, pkg-install, pkg-sysroot; the `test-fuzz/harnesses/pkg-payload-open` harness.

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

pub enum Error { /* Io, IoAt { op, path, source }, path, correspondence, size/hash,
                    hardlink, OversizedTarMetadata, MalformedTarMetadata,
                    DecompressedSizeExceeded, StalePayloadTmp, CommitRolledBack,
                    CommitRollbackIncomplete, UnsafePathComponent, ... */ }
```

A `PayloadReader` is single-use: a second extract or verify returns `Error::Io`. A filesystem operation that fails on a known path is `Error::IoAt`, naming the operation and the path; stream-level failures (zstd, tar framing) stay `Error::Io`.

`Fsync::Skip` is for callers that make the whole tree durable at once afterwards (pkg-install's `syncfs` before and after the promote) or that extract into ephemeral scratch (build sysroots). `SymlinkDirConflict::KeepDir` drops a manifest symlink whose destination is already a real directory (usrmerge skew in a build sysroot); every other entry point uses `Fail`.

## Key invariants

- Streaming: the payload is never buffered whole. Bytes flow through the outer SHA-256 counter, the zstd decoder and the tar reader in fixed 64 KiB chunks; per-file hashing happens as bytes flow.
- Extension headers: pkg-payload reads GNU long-name/long-link and PAX members itself (raw tar iteration) and refuses one whose declared body exceeds its cap -- 4096 bytes for a long name or link, 16 KiB for PAX -- before reading any of it (`OversizedTarMetadata`). PAX `path`, `linkpath` and `size` are honoured with tar's own precedence; a PAX size that disagrees with the header, a PAX global header, a repeated extension for one member, or an extension with no member after it is `MalformedTarMetadata`.
- Decoded bound: the decompressed stream may not exceed what the manifest accounts for -- every regular body padded to a block, per-member framing for a header and one of each extension, the end-of-archive blocks and 64 KiB of slack (`DecompressedSizeExceeded`). A member declaring a huge body the reader skips (a directory, a symlink) cannot make tar decompress it.
- Outer bound: the reader refuses to read past the manifest's declared `payload.size` (`OuterSizeExceeded`), drains any bytes after the zstd frame into the outer hash, and checks the exact size and `payload.sha256` before anything is committed. Once the whole payload has been read, a size or hash mismatch is reported ahead of whatever the altered bytes broke in the tar walk; a read that failed part way reports its I/O error instead.
- Per-file bound: a regular file is refused as soon as it streams past its declared size (`OversizedFile`); a tar header size that disagrees with the manifest fails before streaming.
- Verification before commit: regular files and symlinks are staged to sibling `*.pkg-payload-tmp.*` files (regular files created 0600, chmod'd to the manifest mode only after they verify) and renamed into place only after every entry and the outer hash have verified. On error the staged tmps are unlinked. Directories are created as they stream with mode 0755 masked by the process umask (a 077 umask gives 0700; `pkg compose` pins it to 022). A directory the payload declares is chmod'd to its manifest mode afterwards (`apply_pending_dir_chmods`); an undeclared parent keeps the masked mode. Created directories are not removed on failure, so an error can leave empty directories behind but no files.
- Transactional commit: each rename records its undo (a pre-existing destination is moved aside first). A failed rename unwinds in reverse: `CommitRolledBack` means dest is as it was; `CommitRollbackIncomplete` carries how many destinations could not be restored. A live directory is never moved aside.
- A leftover tmp from a crashed prior extract is refused (`StalePayloadTmp`), never overwritten.
- Strict tar/manifest correspondence: a tar entry with no manifest entry (`ExtraTarEntry`), a manifest entry with no tar entry (`MissingTarEntry`), a duplicate, or a type mismatch is an error. Two documented exceptions: the manifest `/` directory has no tar entry (the dest root materializes it), and symlink targets compare by lexical equivalence ignoring no-op `.` and `//` components (the `tar` crate collapses them); `..` and normal components still must match.
- Hardlinks: a tar `Link` against a manifest regular file is accepted only if the target is a regular entry whose content already streamed and verified earlier in the tar (in `verify_only` too), with the same size, sha256 and mode. No workspace producer emits `Link` entries today.
- Path safety: manifest paths must be absolute, UTF-8 and canonical (no `.`, `..`, `//`, trailing `/`; `/` only for a directory), checked upfront before decoding; tar paths may not contain `..` or be absolute. Directories under dest are created one component at a time without following symlinks, so a symlink committed by an earlier package in a shared dest cannot redirect a later one outside dest (`UnsafePathComponent`). Symlink targets themselves are written verbatim, not validated.
- Directory modes are applied after commit, deepest-first, and never to dest itself.
- Deterministic output: `write_payload` zeroes mtime/uid/gid/owner names and pins zstd multithread framing (JobSize, OverlapSizeLog), so the bytes are independent of the worker count.

## Test requirements

- **Unit:** every file-type branch (regular, symlink, directory, hardlink).
- **Tampered payloads:** flipped bytes detected; no partial extraction.
- **Truncated payloads:** detected, no resource leak.
- **Round-trip:** write_payload -> open -> verify is byte-identical.

## Acceptance criteria for MVP

- [x] Streaming extraction works; memory use bounded regardless of payload size. (Fixed read buffer, no whole-payload buffering, extension bodies capped before they are read; `tests/extension_headers.rs` refuses a 1 GiB long-name claim without reading it. No test measures RSS.)
- [x] All tampering scenarios surface errors before destination commit (`tests/tampering.rs`, `tests/coverage_gaps.rs`, and `tests/corpus.rs`, which runs every test-corpus payload vector through both entry points; files only -- empty directories may remain).
- [x] tar-bomb / zip-bomb resistance (size limits enforceable): compressed input capped at the declared `payload.size`, decoded output at the manifest-derived budget, extension headers at fixed caps, each file at its declared size, entry count by the manifest.
- [x] Round-trip, determinism across zstd worker counts, and path-safety tests (`tests/round_trip.rs`, `tests/mt_determinism.rs`, `tests/path_safety.rs`, `tests/commit_rollback.rs`).
- [x] Coverage >=90%: 95.7% lines on 2026-09-26, every file >= 94%. Run `cargo llvm-cov clean --workspace` first; stale instrumented binaries from earlier builds pull the summary down to ~60%.
