# Per-subpackage architecture

Every emitted manifest carries an `arch` field. The path-component
naming scheme puts arch *per subpackage*, not per package:

```
gcc/bin/13.2.0/1/x86_64/pkg-meta
gcc/doc/13.2.0/1/noarch/pkg-meta
```

The autobuilder picks each subpackage's arch from its file contents,
not from the build host's `uname -m` or the package-level `arch`
declared in the recipe's `[recipe]` table. The package-level value
remains, but acts as the *target arch* for arch-specific subpackages
-- it is not copied verbatim onto every emitted subpackage.

This document specifies the detection rule.

## Why per-subpackage

A `doc` or `man` subpackage that contains only `/usr/share/doc/**`
or `/usr/share/man/**` is byte-identical regardless of which target
arch built it. The same is true of `lang/<L>` subpackages
(`/usr/share/locale/<L>/**`) and `data` subpackages holding only
arch-neutral payload (icons, fonts, configuration drops).

Emitting these under the build host's arch wastes CDN storage at the
cost of one full duplicate per supported arch, complicates
cross-arch installs (a foreign-arch box should be able to pull
`doc/.../noarch/` directly), and turns `pkg-resolve` into the
arbiter of which arch's `doc` is canonical when arches diverge.

`noarch` is already a first-class value in
[`pkg-format::SUPPORTED_ARCHES`](../../pkg-format/src/lib.rs); the
[naming scheme](naming.md#path-component-naming) already uses
`python3-requests/data/.../noarch/pkg-meta` as a canonical example.
Detection wires up what the schema already permits.

## Detection rule

A subpackage is `noarch` if and only if zero regular files in its
file list match any of the [arch-specific magic-byte
signatures](#arch-specific-magic-bytes) below, ignoring files an
[`arch_neutral`](#override-path) glob excludes.

Otherwise, the subpackage inherits the package-level target arch
(today: the value of `[recipe].arch`, defaulted to `x86_64`).

Detection runs on the merged staging tree the pipeline already
materializes for `pkg-payload`. The cost is one open + 16-byte
read per regular file in the subpackage; symlinks and directories
are skipped.

### Arch-specific magic bytes

A file is arch-specific iff its first 16 bytes match one of:

| Format | Pattern | Notes |
|--|--|--|
| ELF | `7F 45 4C 46` (`\x7FELF`) at offset 0 | All Linux native binaries, `.so`, `.ko`. Static archives `.a` contain ELF object members but the archive header itself is `!<arch>\n`; detection includes that variant to cover `.a` files. |
| PE / PE32+ | `4D 5A` (`MZ`) at offset 0, plus `50 45 00 00` (`PE\0\0`) at the little-endian u32 offset stored at bytes `0x3C..0x40` | mono / wine-mono ship `.exe` and `.dll` whose machine field is arch-specific. The PE header check excludes bare DOS MZ headers (none ship in real Linux packages, but the check is cheap). |
| a.out | First u16 (little-endian) is one of `0x0107` (OMAGIC), `0x0108` (NMAGIC), `0x010B` (ZMAGIC) | Legacy but still emitted by a handful of old toolchains. QMAGIC (`0x00CC`) is omitted -- the byte pattern is generic enough to false-positive. |
| ar archive | `! < a r c h > \n` (`21 3C 61 72 63 68 3E 0A`) at offset 0 | Catches `.a` static archives without having to descend into ELF object members. |

Out of scope for v1: Mach-O, COFF objects without `ar` wrapping,
raw kernel images. Mach-O in a Linux staging tree is itself a
packaging bug; if one shows up, the subpackage gets misclassified as
noarch (the operator notices on install). The signature set extends
without a schema change when needed.

### Arch-neutral formats not to trip on

These look executable but encode no specific CPU. They must *not*
flag a subpackage as arch-specific:

- **JVM `.class` / `.jar`** -- magic `CA FE BA BE`. Bytecode for the
  JVM; runs anywhere a JVM does.
- **Python `.pyc`** -- magic varies by minor version; arch-neutral.
- **WebAssembly `.wasm`** -- magic `00 61 73 6D`; defined to be
  arch-neutral.
- **Pure-MSIL .NET assemblies** -- valid PE files whose COFF machine
  field is `IMAGE_FILE_MACHINE_UNKNOWN` (0x0000). In practice these
  are rare in isolation: mono packages bundle MSIL with native
  helpers, so detection treats *all* PE files as arch-specific.
  Pure-MSIL-only subpackages are an explicit operator override
  (see below).

The detection rule above only fires on the four magic patterns
listed; everything else (including the formats here) is treated as
arch-neutral content.

## Mixed-arch contents

If a subpackage's file list contains arch-specific files for more
than one machine (e.g. an x86_64 ELF and an aarch64 ELF in the same
staging tree), that is a packaging bug. v1 does not introspect
`e_machine` or PE's `Machine` field; the whole subpackage gets the
package-level target arch, and the operator catches the mismatch on
install.

A future revision can split mixed-arch staging into per-arch
subpackages, but the cleaner answer is to fix the build so it does
not emit foreign-arch binaries.

## Override path

The recipe's `[recipe].arch` field is optional and unchanged in
meaning: it is the "target arch for arch-specific subpackages."

Forcing -- "these bytes are an architecture object, but they are
payload this host never executes" -- is `[classify].arch_neutral`:

```toml
[classify]
arch_neutral = [
    "/usr/share/doc/gettext/examples/build-aux/csharpexec-test.exe",
]
```

A regular file matching one of these globs contributes nothing to the
build's arch-object set. Two consequences follow from that one
subtraction:

- detection above skips the file, so it cannot by itself make its
  subpackage arch-specific; and
- the classifier's `[elf]` rules stop matching it, so it falls through
  to whichever path rule claims it (usually the `data` catch-all)
  rather than being pulled into `lib`.

Both effects are wanted together in every real case. `[classify]
prepend` still evaluates first, so a recipe that wants such a file
routed somewhere specific can say so and keep the noarch stamp.

The glob alphabet is the classifier's (`*`, `**`); see
[`autobuilder-classify`](../components/autobuilder-classify.md).

### Why a file glob and not a subpackage force

The obvious alternative -- `{ subpkg = "doc", arch = "noarch" }` -- is
rejected. It suppresses detection for that subpackage permanently: a
genuine host-arch binary landing in `doc` next release would ship from
a noarch slot with nobody the wiser. The glob form excludes exactly
the files the recipe author examined; anything new stays subject to
detection, so the subpackage flips back to the target arch and the
change is visible.

### Loudness

A pattern in a recipe's `arch_neutral` that matches no staged regular
file is a hard build error, not a silent no-op -- the same policy
`[[permissions]]` and `overrides.lua`'s `emit_package` already set for
a mistyped path. The build log reports every pattern in effect and how
many staged files it covers.

### Defaults

`/usr/lib/firmware/**` is in the default set, so no recipe has to
declare it.

Device firmware is the case that forced this mechanism.
`linux-firmware` stages 7344 files, 245 of them ELF -- Hexagon, ARM,
RISC-V, Xtensa, MIPS, SPARC and friends, not one of them `EM_X86_64`.
They are images handed to a device at probe time, byte-identical
whichever host built the package, and every distribution ships them
noarch. Without the default, one Hexagon blob stamps an 855 MB tree
`x86_64` and duplicates it once per supported arch.

### Rejected: deciding from `e_machine`

Reading the ELF `e_machine` (and PE `Machine`) field and counting a
file only when it matches the package target would get firmware and
pure-MSIL right with no declaration at all. It is still wrong: a
cross-toolchain package ships genuine target libraries for another
architecture, and those must stay arch-stamped. "Foreign machine" and
"device payload" are the same bytes; only the recipe author knows
which is on disk. Machine-awareness may still arrive later as a
diagnostic -- flagging a subpackage whose objects disagree with its
stamp -- but not as the decision.

## Pipeline change

```
classify (subpkg -> files)
  -> [new] detect_subpackage_arch (subpkg -> arch)
  -> emit_manifests (one Manifest per subpkg, arch from detection)
```

`emit_manifests` today reads `identity.arch` and copies it onto
every subpackage manifest
([`autobuilder-core/src/pipeline.rs:429`](../../autobuilder-core/src/pipeline.rs)).
The new step replaces that single source with a per-subpackage map
built by walking the staging tree.

## Reproducibility

Detection reads bytes that are already part of the manifest's
sha256 file table. The result is a pure function of the staging
tree contents. Two runs of the same upstream sources -- which the
[reproducibility gate](build.md) already enforces -- produce the
same per-subpackage arch assignments.

## Consumer impact

- `pkg-resolve` already understands `noarch` (the
  [naming scheme](naming.md) requires it). The resolver picks
  `<name>/<subpkg>/.../noarch/` if present, falling back to the
  target arch's slot.
- `compose-fhs` and other composers materialize whichever arch slot
  the resolver hands them; the noarch slot is a normal payload.
- The repo layout
  [`<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`](naming.md#path-component-naming)
  needs no change. `<arch>` was already designed to vary per
  subpackage.

## See also

- [`naming.md`](naming.md) -- the path-component scheme that puts
  arch per subpackage.
- [`format.md`](format.md) -- manifest schema; `arch` is per-manifest.
- [`autobuilder.md`](autobuilder.md) -- classify pipeline this step
  slots into.
- [`build.md`](build.md) -- reproducibility gate that guarantees
  detection is deterministic.
