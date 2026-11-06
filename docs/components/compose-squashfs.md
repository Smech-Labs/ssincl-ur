# compose-squashfs

**Layer:** Composition
**Status:** Implemented (2026-11-05). This document was the implementation
brief and is now the spec.

## Purpose

The squashfs backend. Composes a closure into one read-only squashfs
image of a complete root filesystem, published as a single file.

The consumer is a system that boots a squashfs root through its own
initramfs and updates by replacing the whole image file: appliance
operating systems that keep `<name>-<version>.squashfs` on a data volume
and swap it, and live media whose root is a squashfs loop-mounted from
the boot medium. Those systems already have a boot path, an update path
and a release-signing step. What they need from a composition is the
root filesystem image, built reproducibly from signed packages.

That is all this backend does. It does not build a bootloader, a
partition table, an initramfs or an ISO, and it does not sign anything
(see Non-goals).

Why a backend and not something else:

- `type = "fhs"` plus an external `mksquashfs` publishes a directory
  tree and moves the final, artifact-defining step outside the
  dispatcher's rebuild tracking, so a changed closure would not produce
  a new image on its own.
- `type = "slice"` is erofs with slice semantics (base/additive, path
  ownership, `sign_slice`). None of that applies, and bolting a second
  filesystem format onto it would blur what a slice is.
- squashfs rather than erofs because the consumers mount squashfs
  today, and changing what they mount is a change to every deployed
  device. A consumer free to choose should use `slice` or `disk`
  with `filesystem_root = "erofs"`.

## Position in architecture

- **Depends on:** compose-core (`Composer`, `extract_closure`,
  `run_prebake_triggers`, `record_installed`, `exit_code`,
  `spawn_missing`), pkg-install (`PayloadStore`), pkg-resolve
  (`Closure`, `RepoIndex`), thiserror.
- **Depended on by:** pkg-cli (`pkg compose squashfs`, and
  `pkg compose --composition` for `type = "squashfs"`). The dispatcher
  reaches it only through pkg-cli, as it does every backend.
- **Host tool:** `mksquashfs` from squashfs-tools >= 4.6, on `PATH`.
  squashfs-tools is packaged (Sandcastle Common carries 4.7.5). On a
  build host it has to be installed by the operator, as `mkfs.erofs`
  and `qemu-img` are; the crate never fetches or builds it.

## Public API surface

```rust
#![forbid(unsafe_code)]

pub use pkg_install::PayloadStore;
pub use pkg_resolve::RepoIndex;

/// What every inode timestamp and the superblock time are pinned to.
/// Equal to compose-disk's `mtime::ROOT_EPOCH_SECS`, for the same reason.
pub const IMAGE_EPOCH_SECS: u64 = 1;

/// Oldest squashfs-tools whose mksquashfs has `-reproducible`,
/// `-root-uid`/`-root-gid`/`-root-mode` and `-mkfs-time`/`-all-time`.
pub const MIN_MKSQUASHFS: (u32, u32) = (4, 6);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    Gzip { level: Option<u8> },   // 1..=9
    Xz,
    Zstd { level: Option<u8> },   // 1..=22
    Lz4,
    Lzo { level: Option<u8> },    // 1..=9
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SquashfsOptions {
    pub compression: Compression,
    /// Bytes. A power of two from 4 KiB to 1 MiB.
    pub block_size: u32,
}

impl Default for SquashfsOptions {
    /// gzip at mksquashfs's own default level, 128 KiB blocks:
    /// mksquashfs's defaults, and readable by any kernel with
    /// CONFIG_SQUASHFS (zlib is the one decompressor it always has).
    fn default() -> Self;
}

impl SquashfsOptions {
    /// Rejects an out-of-range level, a level on xz or lz4, and a block
    /// size that is not a power of two in range. Called by `open`.
    pub fn validate(&self) -> Result<(), Error>;
}

pub struct SquashfsComposer<'r, 's> { /* staging, output, opts, repo, store */ }

/// `output` is the artifact path, taken literally. It must not lie
/// inside `staging_dir` (checked on resolved paths, as compose-oci's
/// `open_at` does).
pub fn open<'r, 's>(
    staging_dir: &Path,
    output: &Path,
    opts: SquashfsOptions,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> Result<SquashfsComposer<'r, 's>, Error>;

impl SquashfsComposer<'_, '_> {
    pub fn output_path(&self) -> &Path;
}

impl Composer for SquashfsComposer<'_, '_> { /* see Pipeline */ }

/// Build `output` from an already-staged tree. Returns the image size.
/// Public so a caller with a staged tree can image it without a closure.
pub fn build_squashfs(staging: &Path, output: &Path, opts: &SquashfsOptions)
    -> Result<u64, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    Io { path: PathBuf, source: std::io::Error },
    MksquashfsMissing,                                  // "install squashfs-tools"
    MksquashfsTooOld { found: String },                 // names MIN_MKSQUASHFS
    Mksquashfs { code: i32, stderr: String },
    Spawn { tool: PathBuf, source: std::io::Error },
    OutputInsideStaging { output: PathBuf, staging: PathBuf },
    InvalidOption(String),
}
// plus `fn into_compose_core(self) -> compose_core::Error` (boxed as
// `Error::Backend`), matching the other backends.
```

Names may move during implementation; the behaviour below may not.

## Pipeline

The materializer methods, in the order `compose_core::compose` calls
them:

1. **`write_files`**: `compose_core::extract_closure` into
   `staging_dir`, then `compose_core::record_installed`, so the package
   database at `var/lib/pkg` is inside the image and is hashed with
   it. Same order as compose-oci: before prebake, so triggers see it.
2. **`apply_drops`**: no-op. sysusers.d, tmpfiles.d, presets and
   factory files are staged payload files; the prebake triggers realize
   them. A read-only root makes this matter more than usual: whatever
   `/etc` the image boots with is what the triggers left, so the
   image's consumer must not rely on first-boot realization against
   the root.
3. **`run_triggers(Prebake)`**: every staged file and symlink as a
   logical `/`-rooted path, handed to `compose_core::run_prebake_triggers`.
   `Online` returns empty results, as in every offline backend.
4. **`finalize`**: `build_squashfs(staging, output, opts)`, returning
   `CompositionOutput { artifact: output, triggers: empty }`.

### The mksquashfs invocation

`finalize` first runs `mksquashfs -version` and refuses anything older
than `MIN_MKSQUASHFS` with `MksquashfsTooOld`. An older mksquashfs fails
on an unknown option with a usage dump that does not say which version
is needed.

A pre-existing `output` is removed first (an `output` that is a
directory is an `Io` error naming it). Then, in this order:

```
mksquashfs <staging> <output>
    -noappend -reproducible -quiet -no-progress
    -mkfs-time 1 -all-time 1
    -root-mode 0755 -root-uid 0 -root-gid 0
    -no-xattrs
    -comp <gzip|xz|zstd|lz4|lzo> [-Xcompression-level <n>]
    -b <block_size>
```

Each flag, and why:

- `-noappend`: never extend an existing image.
- `-reproducible`: explicit, so a squashfs-tools built with it off
  cannot quietly produce a non-reproducible image. Its output does not
  depend on the thread count, so `-processors` is never passed.
- `-mkfs-time` / `-all-time`: `IMAGE_EPOCH_SECS`. Payload mtimes are
  not trusted to be uniform after prebake triggers have written into
  the tree, and the wall clock must never reach the image.
  squashfs stores one timestamp per inode (mtime) and one in the
  superblock; there is no ctime or atime to pin. A mounted image
  reports `IMAGE_EPOCH_SECS` for all three.

  Flattening mtimes invalidates anything that checks a file's mtime
  against a value recorded at prebake time. Two known cases: `.pyc`
  files in timestamp mode (hash-based `.pyc`, which `py_compile`
  writes when `SOURCE_DATE_EPOCH` is set, do not care) and
  fontconfig caches, which record directory mtimes. On a read-only
  root a stale cache cannot be rewritten, so every use pays the full
  cost again. The integration tests below cover both.
- `-root-*`: the staging directory's own mode and owner come from
  however it was created, not from any package. Pin them.
- `-no-xattrs`: the package payload format carries no xattrs, so any
  xattr in the staging tree came from the host filesystem (an SELinux
  label, for example) and would make the image depend on where it was
  composed.
- `-comp`, `-Xcompression-level`, `-b`: from `SquashfsOptions`.
  `-Xcompression-level` is passed only when a level was set.

Defaults left alone on purpose: duplicate detection, fragments, tail
packing and NFS export tables are all on in mksquashfs, all
deterministic, and match what existing consumers' images carry.

Ownership is not handled here. pkg-cli enters a user namespace
(`pkg-cli/src/common/userns.rs`) before composing, extraction gives
each path its manifest owner, and mksquashfs, running in that same
namespace, records those owners. Do not pass `-all-root` or
`-force-uid`: they would turn util-linux's setgid-tty `wall` into
setgid root. This is the same rule compose-disk's `build_erofs_image`
follows.

## Descriptor and CLI

### `composition.toml`

```toml
[composition]
name = "appliance-root"
type = "squashfs"
arch = "x86_64"
version = "26.2.2"

[[repos]]
# as for every other type

[packages]
needed = ["+sys", "linux-kernel-stable/boot", "..."]

[squashfs]                 # optional; absent means all defaults
compression = "gzip"       # gzip | xz | zstd | lz4 | lzo
level = 9                  # gzip, zstd and lzo only
block_size_kib = 128       # power of two, 4..=1024
```

- An absent `[squashfs]` table means `SquashfsOptions::default()`.
- `[squashfs]` under any other type, or another backend's table under
  `type = "squashfs"`, is refused by the existing one-table-matching-
  the-kind check in `CompositionToml::validate`.
- Unknown keys are refused (`deny_unknown_fields`, like every other
  table). Invalid values are refused at parse time with a message
  naming the key, not at mksquashfs time.
- No kernel is required. A squashfs that boots needs one, but so does
  not every squashfs, and the backend cannot tell which is meant.

### `pkg compose squashfs`

```
pkg compose squashfs --output PATH --closure SPEC... --trust-key HEX...
    [--compression ALG] [--level N] [--block-size-kib N]
    [--sbom FORMAT] [--licenses] [--dry-run]
```

- `--output` is the artifact path, taken literally. The staging tree
  is `--output` with its extension replaced by `.staging`, exactly as
  the `oci` and `image` subcommands do it. It is cleared before each
  compose through the existing `clear_staging`, so a smaller closure
  never inherits the files of a larger one and a tree with mounts
  under it is refused. The staging tree is left in place afterwards.
  (`pkg compose slice` once took `--output` as the staging directory
  and wrote the image beside it, so a descriptor's `<name>.erofs`
  became `<name>.erofs.erofs`; it now stages the same way.)
- SBOM and licence sidecars go through `sbom::emit_sidecars` with kind
  `"squashfs"`. `--json` output and `print_result` work as for the
  other subcommands.
- `--target` is refused, as for every kind but `disk`.
- The descriptor form builds the same `ComposeSquashfsArgs` and calls
  the same function. The default output extension is `squashfs`.

## Changes outside the new crate

The maintainer has asked for this work, so these cross-component edits
are in scope. Nothing else outside `compose-squashfs/` is.

| Where | Change |
|---|---|
| `Cargo.toml` (workspace) | add `compose-squashfs` to `members`, in a commit of its own once the crate builds standalone |
| `pkg-cli/Cargo.toml` | depend on `compose-squashfs` |
| `pkg-cli/src/common/composition_toml.rs` | `Kind::Squashfs` (`"squashfs"`), `SquashfsTable` with the keys above, `squashfs` in the backend-table check, parse-time validation, tests including the kinds list near the end of the file |
| `pkg-cli/src/cli.rs` | `ComposeSquashfsArgs` and the `Squashfs` subcommand |
| `pkg-cli/src/cmd/compose.rs` | `squashfs()` beside `slice()`/`oci()`, the `Kind::Squashfs` arm in `from_composition`, `"squashfs"` in the default-output match |
| `dispatcher/src/compositions.rs` | `Kind::Squashfs`, `as_str`, `artifact_extension` -> `Some("squashfs")`, `publishes_artifact` true, the kinds lists in tests |
| `dispatcher/src/publisher_images.rs` | a publish test for a squashfs composition, beside the existing per-kind ones |
| `docs/design/images.md` | `squashfs` in the type list and a `[squashfs]` table section |
| `docs/man/pkg/pkg-compose.1.md` | SYNOPSIS, BACKENDS, the type list under "What does type do?" |
| `docs/components/compose-core.md` | "All four backends" becomes five; add compose-squashfs to "Depended on by" |
| `docs/dependency-graph.md` | the new crate and its edges |

Keep the dispatcher change to the enum and its tables. The dispatcher
invokes `pkg compose --composition` and publishes whatever single file
comes back; it needs no squashfs-specific logic and must not grow any.

## Key invariants

- **Reproducible:** the same closure, repos and options give a
  byte-identical image, whatever the wall clock, staging path, host
  thread count or host filesystem. This is a gate, not a goal.
- **Owners and set-id bits are the manifests',** as extraction left
  them. Nothing in this crate chowns or masks modes.
- **One artifact, one file.** No sidecars from the backend itself;
  SBOM and licence sidecars are pkg-cli's, as for every kind.
- **The output is never inside the tree being imaged**, checked on
  resolved paths before anything is staged.
- **Verification before mutation** is compose-core's and is not
  repeated: a signature failure aborts before `write_files`.
- **No host leakage:** no xattrs, no timestamps, no `/proc` scan, no
  host ids.

## Non-goals

- **Signing.** Consumers sign with their own release keys, in their own
  release step, after publication. A build host must not hold those
  keys. If a native detached signature is wanted later, it follows
  `compose_slice::sign_slice` (sign the image bytes with `pkg_sign`)
  and is a separate change.
- **Kernel, initramfs or bootloader handling.** If the image carries
  `/boot/vmlinuz-*` and an initramfs, that is because packages put
  them there. Building an initramfs is a package's job; trigger rules
  are a fixed built-in set and packages cannot add one.
- **Exporting files beside the image** (kernel, initramfs, version
  stamps). A consumer that wants them runs `unsquashfs` on the
  artifact.
- **Device nodes, pseudo files, `-sort` files.** A squashfs root is
  booted with devtmpfs. The payload format has no device nodes to
  carry.
- **Layering, slices, erofs.** See Purpose.
- **`[packages].excluded`.** Refused for every kind today; not changed
  here.

## Test requirements

Per `docs/design/testing.md` for a composition backend.

- **Unit:** `SquashfsOptions::validate` for every compression and
  level edge, and block sizes 2 KiB, 4 KiB, 1 MiB, 2 MiB, 96 KiB; the
  argument vector for each compression with and without a level (a
  pure function, asserted in full, so a dropped determinism flag fails
  a test); `open` refusing an output inside staging, including through
  a symlinked parent; the `-version` parser on real 4.5, 4.6, 4.7.5 and
  garbage strings; `spawn_missing` -> `MksquashfsMissing`.
- **Integration (real mksquashfs, fixture closure):** compose a small
  closure with a regular file, a directory, a symlink, a hardlink pair,
  an executable, a setgid file with a non-root group, and a
  sysusers.d drop. List the image with `unsquashfs -lln` and assert
  each path's mode, uid, gid, mtime (1) and symlink target; assert the
  hardlink pair shares an inode; assert `var/lib/pkg` is present and
  that prebake dispatched the sysusers rule. The fixture carries no
  `systemd-sysusers` to run, so realization of the drop is asserted by
  the live test below. The owner assertions re-run the test as uid 0 in
  a user namespace (`unshare --map-root-user --map-auto`), as
  `pkg compose` composes; skip the setgid assertion with a message when
  the test runner has no subordinate id range.
- **mtime-sensitive caches:** with a closure that carries systemd,
  Python and fontconfig, extract the image and, with it as `/`, assert
  that sysusers.d was realized into `/etc`, that `python3 -v` importing
  stdlib modules (with `PYTHONDONTWRITEBYTECODE=1`) accepts the packaged
  `.pyc` files and compiles none from source, and that `fc-list` with
  `FC_DEBUG=16` finds every cache's directory checksum equal to the
  directory's mtime. Not `PYTHONPYCACHEPREFIX`: with a prefix set, Python
  reads its caches from the prefix rather than the image's `__pycache__`,
  so it would not exercise them. A failure here is a finding to fix, in
  the backend or in the prebake trigger. Do not drop the test. It lives in
  `pkg-cli/tests/compose_squashfs_live.rs`, gated on
  `COMPOSE_SQUASHFS_LIVE=1`, because it needs a real repo. The font
  caches hold only because triggers-runner pins prebake read paths to the
  same mtime as `IMAGE_EPOCH_SECS`.
- **Reproducibility:** compose the fixture twice into different
  staging and output paths, with at least a second between the runs and
  a host xattr set on one staged file (where the test filesystem allows
  user xattrs), and assert the two images' sha256 are equal. Repeat for
  each compression.
- **Errors:** `mksquashfs` absent from `PATH`; a fake `mksquashfs` that
  reports 4.5 (`MksquashfsTooOld`); one that exits non-zero with stderr
  (`Mksquashfs`, stderr carried through); `output` that is a directory.
- **pkg-cli:** descriptor parsing (absent table -> defaults; wrong
  table; unknown key; bad level; bad block size); an end-to-end
  `pkg compose --composition` of a fixture descriptor that produces
  `<name>.squashfs` plus requested SBOM sidecars; a stale staging tree
  from a larger closure leaves no files behind.
- **Dispatcher:** the extension and publish tests listed in the table
  above.
- **Optional, gated like compose-disk's live tests:** mount the image
  with `squashfuse`, or loop-mount it under real root, and compare its
  file list and hashes against the staging tree.
- Coverage >= 90% region for the crate. `cargo mutants -p
  compose-squashfs` should leave no surviving mutant in the argument
  builder or option validation.

## Acceptance criteria

- [x] `compose-squashfs` builds standalone and is a workspace member.
- [x] `pkg compose squashfs` and `type = "squashfs"` descriptors produce
      a single `.squashfs` artifact with the owners, modes and package
      database of the closure.
- [x] Two composes of the same closure are byte-identical (test above).
- [x] The dispatcher composes and publishes a `type = "squashfs"`
      descriptor with no backend-specific code beyond the `Kind` arms.
- [x] Docs listed above updated in the same series of commits.
- [x] Coverage >= 90% (94.3% regions, 95.7% lines).

## Implementation notes for the agent

- Read first: `AGENTS.md`, `docs/components/compose-core.md`,
  `compose-slice/src/lib.rs` (closest structure: staged tree, prebake,
  one external mkfs), `compose-oci/src/lib.rs` (the `open_at`
  output-inside-staging check, and `record_installed` placement),
  `compose-disk/src/gpt.rs` `build_erofs_image` and
  `compose-disk/src/mtime.rs` (the ownership and timestamp reasoning
  this spec reuses), `pkg-cli/src/cmd/compose.rs`.
- The staged-tree walk for prebake's changed paths exists privately in
  compose-slice and compose-oci. Write a small private one here rather
  than editing either crate. Then add a `[followups]` entry to
  `STATUS.toml` proposing one shared walker in compose-core, and do the
  same for `IMAGE_EPOCH_SECS` vs compose-disk's `ROOT_EPOCH_SECS`.
  Neither is in scope for this change.
- Suggested commit sequence: (1) crate scaffold with options,
  validation, argument builder and unit tests; (2) `Composer` impl and
  integration tests; (3) workspace membership; (4) pkg-cli descriptor
  and subcommand; (5) dispatcher `Kind`; (6) docs. Each commit builds
  and passes `cargo test -p` for what it touches.
- If `mksquashfs` is missing from the host, stop and ask the operator
  to install squashfs-tools. Do not vendor or download it.
- ASCII only, no tool attribution in commits, never push. Keep
  `STATUS.toml` current (gitignored, written atomically).
