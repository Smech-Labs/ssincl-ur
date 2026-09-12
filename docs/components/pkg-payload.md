# pkg-payload

**Layer:** Format & primitives
**Sizing:** M (~3 weeks)
**Status:** Not started

## Purpose

The `.pkg-data` payload format (tar.zst) and per-file hash verification at extraction time. Streams payload through hash verification without buffering the whole tree.

## Position in architecture

- **Depends on:** pkg-format (for FileEntry list with expected hashes).
- **Depended on by:** pkg-tar, pkg-install, compose-core, autobuilder-core.

## Public API surface (planned)

```rust
pub struct PayloadReader<R: Read> { /* ... */ }

pub fn open<R: Read>(reader: R, manifest: &Manifest) -> PayloadReader<R>;

impl<R: Read> PayloadReader<R> {
    pub fn extract_to(&mut self, dest: &Path) -> Result<(), Error>;
    // extract_to with durability chosen by the caller; extract_to is Fsync::Each
    pub fn extract_to_with(&mut self, dest: &Path, fsync: Fsync) -> Result<(), Error>;
    pub fn verify_only(&mut self) -> Result<(), Error>;
}

pub enum Fsync { Each, Skip }

// emit a payload from a staging directory
pub fn write_payload<W: Write>(staging: &Path, manifest: &Manifest, out: W) -> Result<(), Error>;
```

## Key invariants

- Streaming: never load the full payload into memory. Per-file hashing happens as bytes flow.
- Verification before commit: a file is hashed and compared to the manifest entry *before* being moved into place. No partially-verified state on disk.
- tar entries with no matching manifest entry are an error (extra files in payload = invalid).
- Manifest entries with no matching tar entry are an error (missing files).

## Test requirements

- **Unit:** every file-type branch (regular, symlink, directory).
- **Tampered payloads:** flipped bytes detected; no partial extraction.
- **Truncated payloads:** detected, no resource leak.
- **Round-trip:** write_payload -> open -> verify is byte-identical.

## Acceptance criteria for MVP

- [ ] Streaming extraction works; memory use bounded regardless of payload size.
- [ ] All tampering scenarios surface errors before destination commit.
- [ ] tar-bomb / zip-bomb resistance (size limits enforceable).
- [ ] Coverage >=90%.
