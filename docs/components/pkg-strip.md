# pkg-strip

**Layer:** Build
**Status:** Implemented; consumed by `pkg-build`. See [`STATUS.toml`](../../pkg-strip/STATUS.toml).

## Purpose

ELF stripping and debug-symbol separation for package builds: find the
ELF files in a staging tree, read their GNU build-ids, copy the
DWARF-referenced sources into the `debugsrc` subpackage, split debug data
into `/usr/lib/debug`, and verify every `.gnu_debuglink`. Design and
layout: [`docs/design/debuginfo.md`](../design/debuginfo.md).

The two external tools (`eu-strip`, `debugedit`) run inside pkg-build's
sandbox; this crate only drives them through caller-supplied traits and
owns the layout and the bookkeeping.

## Position in architecture

- **Depends on:** `elf-read` (ELF magic, class dispatch, the build-id
  note); `thiserror`, `hex`. No unsafe code.
- **Depended on by:** `pkg-build` (its strip pass and the sandboxed
  `Separator` / `DebugEditor` implementations).

## Public API surface

```rust
pub fn read_build_id(data: &[u8]) -> Result<Option<String>, Error>;
pub fn scan(staging: &Path) -> Result<Vec<ElfScan>, Error>;           // sorted
pub fn generate_debugsrc(staging, binaries: &[ElfScan], editor: &dyn DebugEditor,
                         config: &DebugsrcConfig) -> Result<DebugsrcOutcome, Error>;
pub fn strip_entries(staging, entries: &[ElfScan], separator: &dyn Separator,
                     config: &StripConfig) -> Result<StripOutcome, Error>;
pub fn verify_debug_links(staging, stripped: &[StrippedBinary])
    -> Result<Vec<StripWarning>, Error>;

pub trait Separator   { fn separate(&self, input, debug_out) -> Result<(), Error>; }   // eu-strip
pub trait DebugEditor { fn rewrite_and_list(&self, elf, base_dir, dest_dir, list_out)
                            -> Result<(), Error>; }                                  // debugedit

// Layout helpers: debug_file_path, build_id_link_path, build_id_link_target,
// debugsrc_dir, debugsrc_dest_path, eu_strip_argv, debugedit_argv, is_strip_exempt.
```

## Key invariants

- **Pass order is load-bearing:** `scan` -> `generate_debugsrc` ->
  `strip_entries` -> `verify_debug_links`. The `.gnu_debuglink` CRC is
  stamped at the split, so nothing may edit the DWARF after it.
- **Deterministic:** `scan` sorts; a hardlink alias is stripped once under
  its first name; distinct files sharing a build-id share one
  `.build-id` symlink, the first entry winning.
- **Nothing is written outside staging.** A debug-source path that is
  absolute or escapes the build tree, a destination already occupied by a
  symlink in staging, or a source missing on disk is skipped with a
  `StripWarning`, never a build failure: the cost is one missing file in
  `debugsrc`, and generated sources are routinely absent.
- **Warnings are data.** Missing build-ids, skipped sources and debuglink
  mismatches are returned as `StripWarning`s for the build's warning list.
