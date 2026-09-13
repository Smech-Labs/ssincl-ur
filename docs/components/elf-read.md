# elf-read

**Layer:** Foundational utility
**Sizing:** XS (~2 days)
**Status:** Implemented (extracted 2026-06-06; pkg-gc, pkg-strip, autobuilder-core migrated)

## Purpose

The shared ELF preamble: magic check, EI_CLASS dispatch, and
FileHeader32/FileHeader64<Endianness> setup on the `object` crate
-- reading only the bytes a question needs. pkg-gc (DT_NEEDED /
DT_SONAME), pkg-strip (build-id), and autobuilder-core (autodep
scan) each carried their own copy of this dispatch, and two of
them slurped whole files to test a 4-byte magic before the
2026-06-04 in-lane fixes (see
[`design/foundations.md`](../design/foundations.md)). This crate
owns the workspace `object` pin.

## Public API surface

```rust
/// Check the 4-byte magic by reading exactly 4 bytes from an open
/// file. Never reads more. Short files are simply not ELF.
pub fn is_elf_file(f: &mut File) -> io::Result<bool>;
pub fn is_elf(prefix: &[u8]) -> bool;

/// Class dispatch: hand the full file bytes to a callback typed
/// for the right header width. Callers bring their own question
/// (dynamic section walk, note walk) on top.
pub enum Class { Elf32, Elf64 }
pub fn class(data: &[u8]) -> Option<Class>;

/// The common questions, shared:
/// DT_NEEDED + DT_SONAME of a parsed ELF (pkg-gc, autobuilder-core).
pub fn dynamic_deps(data: &[u8]) -> Result<DynInfo, Error>;
pub struct DynInfo { pub needed: Vec<String>, pub soname: Option<String> }
/// GNU build-id note (pkg-strip, pkg-build).
pub fn build_id(data: &[u8]) -> Result<Option<Vec<u8>>, Error>;
/// The .gnu_debuglink section: the separated debug file's basename
/// and the CRC-32 of its contents (pkg-strip's debuginfo linkage
/// check).
pub fn gnu_debuglink(data: &[u8]) -> Result<Option<DebugLink>, Error>;
pub struct DebugLink { pub name: String, pub crc: u32 }
```

## Consumers

pkg-gc, pkg-strip, autobuilder-core (autodep + symlink-target
gates). pkg-build reaches build-id via pkg-strip.

## Constraints

- External deps: `object` (default-features off; read_core + elf +
  std), pinned here once for the workspace.
- No writing, no mutation, no stripping -- read-only questions.
- Never reads file bytes beyond what the question requires at the
  API boundary (`is_elf_file` reads 4 bytes; full parses take
  caller-provided buffers so the caller controls IO).

## Testing

Fixture ELFs (32/64, both endians, with/without soname, with
build-id) checked in small; malformed-header fuzz corpus reused
from pkg-gc's existing tests. KATs against `readelf -d` output for
the fixtures.
