# Debuginfo, stripping, and build-id

Every shipped ELF binary is stripped of its debug information at
build time. The separated debug data is collected into a single
`debug` subpackage per package, laid out so that gdb,
elfutils, and a future debuginfod find symbols by build-id with no
extra configuration.

This document specifies the policy and the integration points. It
spans three components -- `pkg-format` (one wire field), `pkg-build`
(the strip phase), `autobuilder-classify` (one rule) -- plus a new
foundation crate, `pkg-strip`, that owns the ELF work.

## Why strip at all

- **Payload size.** Debug sections dwarf the code they describe.
  Shipping them in the runtime package multiplies every install
  and every closure for data almost no production system reads.
- **Separation, not deletion.** The data is not thrown away; it is
  relocated into an opt-in companion package. A developer debugging
  a crash installs `foo/debug` and gdb resolves symbols
  transparently.
- **Build-id is the join key.** ld's `--build-id` writes a
  content-derived sha1 into `.note.gnu.build-id`. It is stable
  across reproducible builds (see [`build.md`](build.md)) and is
  the identifier that ties a stripped binary, its core dump, and
  its separated debug file together. We build the whole scheme
  around it.

## Where it runs -- the load-bearing constraint

Stripping mutates binary content, which changes the file's sha256.
The per-file hashes in a `pkg-meta` manifest (see
[`format.md`](format.md)) must describe the *stripped* binary that
actually ships. Therefore the strip pass must run **before**
`pkg-build`'s `walk_staging` captures hashes.

`walk_staging` runs at the end of the build phase, inside
`pkg-build`; the autobuilder orchestrator only ever receives
already-walked `FileEntry` values, never a live tree. So the strip
pass cannot live in `autobuilder-core` between build and classify.
It runs inside `pkg-build`, in the build phase:

```
configure -> build -> check -> install -> STRIP -> walk_staging
```

After install populates the staging tree and before the walk, the
strip pass:

0. removes GCC LTO bytecode from shipped static archives (see "What
   gets stripped");
1. walks the staging tree for ELF files;
2. rewrites the DWARF comp-dir of each unstripped binary, when a
   `debugsrc` subpackage is requested (below);
3. for each, separates debug data into `/usr/lib/debug/...`
   (below) and strips the original in place, leaving a
   `.gnu_debuglink` and the original `.note.gnu.build-id`;
4. verifies that each stripped binary's `.gnu_debuglink` CRC still
   matches the `.debug` file shipped beside it, and fails the build
   if it does not.

Step 2 before step 3 is load-bearing, not a preference. `eu-strip`
computes the `.gnu_debuglink` CRC over the `.debug` file at the moment
it writes it; gdb recomputes that CRC and **silently discards** a debug
file that disagrees. Any edit to the DWARF after the split therefore
ships a `debug` subpackage that cannot be used, with no diagnostic
anywhere. Step 4 is the check that keeps the two from drifting apart.

The existing `walk_staging` then captures the stripped binaries'
new hashes *and* the freshly written debug tree in one pass. No
second walk, no special-casing in the orchestrator.

## Crate split: `pkg-strip`

All ELF logic lives in a new foundation crate, `pkg-strip`,
depended on by `pkg-build`. Rationale:

- ELF parsing is parsing of untrusted input and deserves its own
  fuzz and proptest surface, isolated from the sandbox code.
- It keeps `pkg-build` free of object-file knowledge; `pkg-build`
  calls one entry point and gets back the list of debug files
  written plus the build-ids it observed.

### Tooling: Rust-native read, eu-strip separation

A deliberate split, matching the two distinct jobs:

- **Read the build-id Rust-native.** `pkg-strip` parses
  `.note.gnu.build-id` through `elf-read` (the shared ELF reader on
  the `object` crate) -- a cheap,
  well-audited read we need anyway for the debug-tree layout and
  for the manifest field. No external process for this.
- **Separate debug data with `eu-strip`.** The actual
  section-split, `.gnu_debuglink` insertion, and CRC computation
  are done by `eu-strip` (elfutils), invoked inside the build
  sandbox. This is exactly what Fedora's `find-debuginfo.sh`
  relies on; it handles the DWARF split and debuglink correctly
  and deterministically. Reimplementing a DWARF splitter in Rust
  is a large surface we do not take on now.

This may move fully Rust-native later once the behavior is proven
and pinned; the crate boundary makes that swap local. elfutils is
a build-time dependency of the autobuilder, not a runtime
dependency of shipped systems -- no Python enters anywhere.

## Layout: standard build-id debug tree

`pkg-strip` writes the canonical elfutils/gdb layout into staging:

```
/usr/lib/debug/.build-id/ab/cdef0123...456.debug   -> symlink
/usr/lib/debug/<original-path>.debug               -> the debug file
```

where `abcdef0123...456` is the binary's build-id (first byte as
the `ab` directory, remaining bytes as the filename stem). The
stripped binary keeps its `.note.gnu.build-id` and gains a
`.gnu_debuglink` section pointing at `<basename>.debug`. gdb
resolves either by build-id (the `.build-id` symlink) or by
debuglink (the path-mirrored file); both point at the same data.

Debug files are mode `0644`, owned `0:0`.

## Classification: single debug subpackage

Because the debug data lands in the staging tree under a fixed
prefix, it flows through the existing path-glob classifier (see
[`autobuilder-classify`](../components/autobuilder-classify.md)
for the rule machinery) with two rules, placed
ahead of the lib rule:

```rust
Rule::fixed("/usr/lib/debug/**", "debug"),
Rule::fixed("/usr/lib*/lib*-gdb.py", "debug"),
Rule::fixed("/usr/src/debug/**", "debugsrc"),
```

The third rule routes the DWARF-referenced sources (see
[Debugsrc](#debugsrc-dwarf-referenced-sources) below) to their own
`debugsrc` subpackage, symmetric to the `/usr/lib/debug` rule.

No new "split" concept in the classifier. Everything under
`/usr/lib/debug` -- both the real `.debug` files and the
`.build-id` symlinks -- routes to the `debug` subpackage, as do
the gdb auto-load pretty-printer scripts some upstreams (isl,
libstdc++) install next to the shared object: they are debugger
support, only useful when the debug payload is present, and the
lib glob would otherwise misfile them as sonames. The stripped
runtime binaries route to `bin`/`lib` as before.

**One `debug` subpackage per package**, covering the debug
data for binaries from *all* of that package's runtime subpackages
(bin, lib, ...). The DWARF-referenced sources ship separately in a
`debugsrc` subpackage (see [Debugsrc](#debugsrc-dwarf-referenced-sources)).
Per-subpackage debug splits (Fedora's `foo-libs-debuginfo`) remain a
modern-Fedora refinement that does not earn its complexity during
bring-up; the build-id layout chosen here keeps the door open for it
without a format change.

### No auto-Requires

The `debug` subpackage carries no automatic `Requires` on its
runtime counterparts. It is build-id-addressed and self-locating;
its only purpose is to be present on disk (or served by a future
debuginfod) when a developer wants symbols. Installation is an
explicit operator opt-in, never pulled in as a dependency.

## Manifest: `build_id` on ELF file entries

`pkg-format`'s `RegularFile` gains an optional field:

```toml
[[files]]
path     = "/usr/lib64/libfoo.so.1"
type     = "regular"
mode     = "0755"
sha256   = "..."
size     = 123456
build_id = "abcdef0123...456"   # optional; present only on ELF with a build-id
```

- **Optional**, absent by default, so manifests written before the
  field existed continue to parse and round-trip -- the same
  compatibility rule the `uid`/`gid` fields follow in
  [`format.md`](format.md).
- Recorded on the **stripped runtime binaries** (in bin/lib),
  not on the `.debug` files (whose build-id is already encoded in
  the `.build-id` symlink path).
- Enables a build-id -> package index and a debuginfod endpoint
  later without any further schema work.

`format.md` is updated in lockstep with this field; the doc leads,
`pkg-format` follows.

## What gets stripped

- **ELF executables and shared objects** -- stripped, debug
  separated.
- **Non-ELF files** -- skipped untouched.
- **Recipe `[build] strip_exclude` matches** -- skipped untouched,
  exactly like the built-in rustlib and firmware prefixes: no debugedit
  pass, no debug split, no build-id recorded. For objects a rewrite
  breaks (rr's librrpage.so, whose section layout is fixed up after
  link). A pattern matching no ELF file fails the build; see
  [`recipes.md`](recipes.md).
- **Static archives (`.a`)** -- left intact, except for GCC LTO
  bytecode. They live in `staticdev` and carry their debug data for
  link-time use. An archive with an ELF member that has a `.gnu.lto_*`
  or `.gnu.debuglto_*` section (what `[build] lto = true` produces) is
  rewritten in the build sandbox with `objcopy -D -R '.gnu.lto_*' -R
  '.gnu.debuglto_*' -N __gnu_lto_v1 -N __gnu_lto_slim`. The machine
  code, symbols and DWARF stay, so a consumer links it with or without
  `-flto`. The bytecode goes because only the GCC that wrote it can
  read it (a `-flto` consumer fails on the version mismatch after a GCC
  bump), because it is most of the archive (`libssl.a` drops from 18 MB to
  8 MB), and because its section names carry the `-frandom-seed`,
  which is one more thing for the repro gate to trust. A slim member
  (`__gnu_lto_slim`: bytecode and no code) fails the build, since
  stripping it would ship an archive with nothing to link. Afterwards
  no LTO section may remain. A missing `objcopy` is an error whenever
  such an archive exists: only GCC and binutils produce one. Archives
  without LTO sections are not touched, and Rust rlibs never carry
  these sections.
- **Already-stripped ELF** (no debug sections) -- no `.debug`
  produced; the binary is left as-is and stays in its normal
  subpackage. A no-op, not an error.
- **Hardlinked binaries** -- one inode installed under several
  names (qttools ships `qtdiag` and `qtdiag6` that way) is separated
  **once**, under the first name in install-path order.
  `.gnu_debuglink` lives in the inode, not in the name, so a second
  pass finds an already-stripped binary, writes a stub `.debug`, and
  repoints *every* name at that stub -- orphaning the real debug file
  the first pass wrote, with both tools reporting success. The other
  names ship no `.debug` of their own: they resolve through the one
  the shared debuglink names and through the single `.build-id`
  symlink. Byte-identical files at *distinct* inodes (glibc's
  `getconf` spec helpers) are deliberately not folded together --
  each is its own file once installed and gets its own `.debug`.
- **ELF lacking a build-id** -- both toolchains are configured to emit
  one (`[env.repro] ldflags_prepend` for C/C++, `rustflags_prepend`
  for Rust; see [`toolchain-flags.md`](toolchain-flags.md)), so this
  should not occur for anything we compile; enforce it. For a prebuilt blob that slips through, fall back to
  debuglink-only (no `.build-id` symlink) and emit an autobuilder
  `Warning` so it surfaces for review.
- **Symlinks** -- never followed; only real ELF files are
  processed.

## Debugsrc: DWARF-referenced sources

A separated `.debug` file carries DWARF line tables, so gdb can map
an address to `main.c:170` and step by line -- but the DWARF records
only *paths* (`/build/...` comp-dir plus relative names like
`./bc/main.c`), not source text. Without the sources on disk gdb
reports `No such file or directory` at every step. The `debugsrc`
subpackage ships those sources under `/usr/src/debug/<name>-<version>/`
so a developer who installs `debug` + `debugsrc` gets full
source-level stepping.

**Owned by `pkg-strip`.** It runs whenever strip does; there is no switch to
turn it off, so a replay never has to guess whether a build ran it.
Generation runs at the same pipeline hook
as the strip pass -- after install, while the build tree is still
present at `/build`, before `walk_staging` hashes staging -- but
*ahead of* the debug-section split, against the unstripped binaries,
for the CRC reason in "Where it runs" above. For each ELF:

1. Enumerate the source files its DWARF references.
2. Copy those files out of the build tree into
   `/usr/src/debug/<name>-<version>/...` in staging. With a
   `[build] subdir` the source tree is `/build/<subdir>`, so the paths
   are read from the host's `<work_root>/<subdir>`, not its root.
3. Rewrite `DW_AT_comp_dir`/`DW_AT_name` in the binary so the recorded
   paths resolve to the shipped `/usr/src/debug` location. `eu-strip`
   then carries the rewritten DWARF into the `.debug` file, and the
   `.gnu_debuglink` CRC it stamps is correct by construction.

`debugedit` is invoked without `-i`, so the build-id note is untouched
and the binary and its `.debug` keep the same id.

The byte-level DWARF rewrite (step 3) and the source-list extraction
(step 1) are delegated to **`debugedit`** (elfutils), behind a trait
the way the section split is delegated to `eu-strip` via `Separator`.
The external tool stays swappable for a future Rust-native DWARF
editor; `pkg-strip` owns the orchestration and the staging layout.

Classification needs no new concept: `/usr/src/debug/** -> debugsrc`
is one path-glob rule (see [Classification](#classification-single-debug-subpackage)
above), symmetric to the `/usr/lib/debug` rule. Like `debug`, the
`debugsrc` subpackage carries no automatic `Requires`; it is an
explicit operator opt-in.

## Reproducibility

Stripping is exactly the kind of step that silently introduces
nondeterminism, so it is held to the same CI gate as the rest of
the build (see [`build.md`](build.md)):

- Build-ids are content-derived sha1, already deterministic given
  deterministic input (`-frandom-seed` and the `/build` pivot are
  already in place).
- `.gnu_debuglink` embeds a CRC32 of the debug file, which is
  deterministic when the debug file is.
- `eu-strip` output is deterministic for deterministic input;
  `SOURCE_DATE_EPOCH` is already exported into the build
  environment.

The reproducibility gate runs **post-strip**: a twice-built
package must produce byte-identical stripped binaries *and*
byte-identical `.debug` files. Drift in either blocks merge. This
is enforced from the first commit of the strip work, not bolted on
later.

The `debugsrc` payload and the `debugedit` comp-dir rewrite fall
under the same gate: the copied sources and the rewritten `.debug`
files must both be byte-identical across a twice-built package. The
`/build` pivot already pins the comp-dir string the rewrite reads
from, so the rewritten paths are deterministic given deterministic
DWARF.

## Deferred

- **Per-subpackage debug splits** -- the layout supports it; split
  only if a single `debug` proves too coarse in practice.
- **debuginfod endpoint** and a **build-id -> package index** --
  both fall out of the recorded `build_id` field; future repo-side
  work, out of scope here.
- **Fully Rust-native separation** -- replace the `eu-strip` and
  `debugedit` invocations once the behavior is pinned and a Rust
  DWARF splitter/editor is worth maintaining.
