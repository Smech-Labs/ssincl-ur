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
file list are arch-binding. A regular file is arch-binding iff it
matches one of the [arch-specific magic-byte
signatures](#arch-specific-magic-bytes) below, or an
[`arch_specific`](#declaring-a-file-arch-binding) glob names it --
and in either case no [`arch_neutral`](#override-path) glob names it.
`arch_neutral` wins over `arch_specific`, because a recipe that says
both about one path is stating a contradiction and the safe reading is
the one that does not stamp a whole tree.

Otherwise, the subpackage inherits the package-level target arch
(today: the value of `[recipe].arch`, defaulted to `x86_64`).

Detection runs on the merged staging tree the pipeline already
materializes for `pkg-payload`. The cost is one open + 64-byte
read per regular file in the subpackage (plus one seek + 4-byte read
for a PE file whose header lies past that window); symlinks and
directories are skipped.

### Arch-specific magic bytes

A file is arch-specific iff its leading bytes match one of:

| Format | Pattern | Notes |
|--|--|--|
| ELF | `7F 45 4C 46` (`\x7FELF`) at offset 0 | All Linux native binaries, `.so`, `.ko`. Static archives `.a` contain ELF object members but the archive header itself is `!<arch>\n`; detection includes that variant to cover `.a` files. |
| PE / PE32+ | `4D 5A` (`MZ`) at offset 0, plus `50 45 00 00` (`PE\0\0`) at the little-endian u32 offset stored at bytes `0x3C..0x40` | mono / wine-mono ship `.exe` and `.dll` whose machine field is arch-specific. The PE header check excludes bare DOS MZ headers (none ship in real Linux packages, but the check is cheap). |
| ar archive | `! < a r c h > \n` (`21 3C 61 72 63 68 3E 0A`) at offset 0 | Catches `.a` static archives without having to descend into ELF object members. |

One predicate decides this set for both consumers: subpackage arch
detection here, and the classifier's arch-object set that the `[elf]`
routing rules match. A file that stamps a subpackage with the target
arch is therefore also one the classifier keeps out of a noarch
subpackage, and the reverse.

a.out is not detected. No toolchain in the distribution emits it, and
its magics are two-byte values (`07 01`, `08 01`, `0B 01`, `CC 00`)
that a data file starts with by chance often enough to stamp a whole
data package with the target arch.

Out of scope: Mach-O and COFF objects without `ar` wrapping. Mach-O in
a Linux staging tree is itself a packaging bug; if one shows up, the
subpackage gets misclassified as noarch (the operator notices on
install). The signature set extends without a schema change when
needed.

Raw and containerised kernel images were listed here too, and are now
handled by declaration rather than by magic -- see
[`arch_specific`](#declaring-a-file-arch-binding). A bare `bzImage` or
a kernel packed inside an erofs, squashfs or cpio has no signature at
offset 0 to key on, and adding one per container format would mean
descending into arbitrary filesystem images to decide a packaging
question the recipe author already knows the answer to.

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

The detection rule above only fires on the three magic patterns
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

### Declaring a file arch-binding

The opposite forcing -- "these bytes carry no signature we key on, but
the file is built for one machine and nothing else" -- is
`[classify].arch_specific`:

```toml
[classify]
arch_specific = [
    "/usr/lib/kernels/*.erofs",
]
```

A regular file matching one of these globs counts as arch-binding, so
its subpackage inherits the package-level target arch exactly as an
ELF would.

The case that forced it is the kernel. `linux-kernel-stable` ships the
whole kernel as one self-contained erofs image -- `vmlinuz`, its
`System.map` and `config`, and the depmod'd module tree, some 2489
modules. Every byte inside is x86_64. None of it is visible at offset
0, where an erofs superblock sits, so detection sees an arch-neutral
file and stamps the subpackage `noarch`: a noarch slot holding an
x86_64 kernel, duplicated across no arches and installable on the
wrong one. The same shape recurs for any kernel packed in a container
-- squashfs, cpio, a UKI -- and for a bare `bzImage`, whose header is
a boot sector.

#### Not a mirror of `arch_neutral`

`arch_neutral` makes two subtractions: from detection, and from the
classifier's arch-object set so the `[elf]` routing rules stop
claiming the file. `arch_specific` makes **one** addition, to
detection only.

The asymmetry is deliberate, and the names invite the wrong
assumption, so: a file that carries no arch magic was never in the
arch-object set to begin with. Adding it would put the erofs in front
of the `[elf]` routing rules and pull the kernel into `lib`. Routing
stays a question for `[classify] prepend`, which is where a recipe
already says where a file belongs.

#### Why not read the arch off the package

A tempting shortcut is to skip the glob and let a subpackage that is
otherwise empty inherit the package arch anyway. That is wrong in the
direction that matters: a `doc` or `lang/<L>` subpackage is *correctly*
noarch precisely because it holds nothing arch-binding, and the whole
point of per-subpackage detection is that emptiness of arch content is
the signal. The glob names the files the recipe author examined and
leaves every other file subject to detection, the same bargain
`arch_neutral` strikes.

Nor is `[recipe].arch` an answer. It is already the *value* detection
stamps when it fires; setting it does not make detection fire, and
hardcoding it to a literal breaks the moment a second architecture is
supported. The declaration a recipe is missing here is "this file
binds", never "this arch is x86_64".

#### Loudness and defaults

A pattern matching no staged regular file is a hard build error, on
the same policy as `arch_neutral` above.

The default set is empty. `/usr/lib/kernels/**` was considered and
rejected: it is a path from the boot-manager kernel-package contract,
and baking a consumer's layout into the classifier makes the
classifier wrong the day that contract moves. A kernel recipe declares
it, in one line, where a reader of the recipe can see it.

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
