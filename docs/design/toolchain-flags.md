# Toolchain and compiler flags

The build target a distribution commits to is a contract: the minimum
CPU every package is allowed to assume, the optimization posture, and
the hardening floor. The Ur Project is greenfield with no legacy install base,
so the contract is chosen for 2026-era hardware, not 2003 compatibility.

This document is authoritative for the flag policy. `pkg-build` and the
build-system probes follow it; recipe overrides extend it but never
relax the hardening floor.

## Decisions at a glance

| Axis | Decision |
|--|--|
| Minimum ISA | **x86-64-v2** (SSE4.2, Nehalem 2009+) |
| Default optimization | **`-O2`** + `-fno-semantic-interposition`, hardening floor |
| Aggressive opt (`-O3`/LTO/PGO) | **per-recipe opt-in only** (LTO: `[build] lto = true`) |
| Multilib (32-bit) | **none** -- pure 64-bit LP64 |
| Optimized library variants | **glibc-hwcaps v3/v4: architect now, build later** |

## Minimum ISA: x86-64-v2

The floor is `x86-64-v2`: the psABI microarchitecture level adding
CMPXCHG16B, LAHF/SAHF, POPCNT, SSE3, SSSE3, SSE4.1, and SSE4.2 on top of
baseline x86-64. First shipped on Intel Nehalem (2009) and AMD Bulldozer
(2011).

```
-march=x86-64-v2
```

Rationale:

- v1 (K8/Prescott, 2003) is pointless ballast. A from-scratch distro has
  zero users on pre-SSE4.2 silicon to protect.
- v3 (Haswell/AVX2, 2013) as a *floor* is too aggressive -- it excludes
  Sandy/Ivy Bridge, the entire Bulldozer family, and every Atom before
  Gracemont (2021). Fedora explicitly calls a v3 floor "not tenable" for
  a general distribution. We chase v3 speed through optional variants
  (below), not by raising the floor.
- v2 is the industry-converging floor (RHEL 9, openSUSE Leap, Arch under
  discussion) and is exactly where Clear Linux's own hard SSE4.2
  requirement sits.

### Consequence for Atom / embedded SoCs

The v2 floor drops only the *ancient* Atoms -- Bonnell and Saltwell
(2008-2012 netbook cores, no SSE4.2). It keeps Silvermont (2013),
Airmont, Goldmont, Tremont, and Gracemont -- every Atom SoC anyone is
realistically deploying today. Dropping pre-2013 Atom is a free
consequence of the floor, not a separate policy. A v3 floor would have
cut nearly all Atom in the field; another reason v2 is the right line.

## Optimization posture

Two tiers. A conservative, reproducible, widely-tested global default,
and a surgical per-recipe opt-in for hot packages -- the Clear Linux
playbook applied selectively rather than blanket.

### Global default

```
-O2 -fno-semantic-interposition
```

- `-O2` is the universal default across Fedora, RHEL, Arch, and Gentoo.
  Blanket `-O3` (Clear Linux's default) regresses a non-trivial set of
  packages, inflates size, and demands a QA fleet we do not have early.
- `-fno-semantic-interposition` is the one aggressive Clear Linux flag
  worth making global: it lets the compiler assume our own symbols are
  not interposed at runtime, a real codegen win with no semantic change
  for the way the Ur Project links.

### Link-level defaults

```
-Wl,--hash-style=gnu
-Wl,-z,pack-relative-relocs
```

Both are baseline rather than hardening: they are link posture, not a
security control, and are not subject to the `[build] hardening = false`
opt-out.

- The linker emits both a sysv `.hash` and a `.gnu.hash` by default.
  glibc prefers `.gnu.hash`, and a greenfield distribution has no
  sysv-only consumer to protect -- the same argument that retired the v1
  ISA floor. Measured over 424 installed ELF files totalling 2.4 GiB,
  `.hash` is 2092 KiB of table nothing reads.
- RELR encodes a relative relocation in roughly one bit rather than 24
  bytes, cutting both on-disk size and startup relocation processing.
  Relative relocations dominate on reloc-heavy libraries
  (`libcrypto.so.3`: 24904 of 25063 relocations relative, about 583 KiB
  recovered). Requires glibc >= 2.36 and binutils >= 2.38, both long
  satisfied by this toolchain.

The RELR win scales with relocation count and is therefore tied to PIE:
a non-PIE executable has almost no relative relocations to pack. The two
land together.

### Hardening floor (non-negotiable, global)

```
-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3
-fstack-protector-strong
-fstack-clash-protection
-fcf-protection=full
-Wl,-z,relro -Wl,-z,now
```

Plus PIE for executables and PIC for shared objects, which is not a
CFLAGS token -- see "PIE is a driver decision" below.

These match modern Fedora's hardening set. Recipe overrides may add to
the flag set but may not remove a hardening flag; a recipe that needs to
(e.g. a package that breaks under FORTIFY) records an explicit,
reviewed exception rather than silently dropping the flag.

#### The `-U_FORTIFY_SOURCE` half of the pair

The floor is appended last, so a package that already sets
`-D_FORTIFY_SOURCE=2` on its own compile line receives both definitions
and gcc warns `'_FORTIFY_SOURCE' redefined`. Under `-Werror` that is a
hard failure. The floor therefore emits the unset immediately before the
define, as one adjacent pair.

Adjacency is the contract: the two must stay in that order and must
remain the last word on the flag, or an append from a later layer
re-introduces the conflict. This strengthens the floor rather than
relaxing it -- a package pinning `=2` previously won the warning but
kept `=3` in effect, and now `=3` is unambiguous.

The unset reaches the command line only. A package that sets the level
in its own source or a header redefines it again, and that stays a
per-recipe exception rather than driving any change to the floor.

#### Package-scoped vs link-contract flags

The floor splits on a property that is invisible in the flag list but
decides whether a per-recipe opt-out is safe.

Most of these flags affect only the package that carries them. Build
one package without `-D_FORTIFY_SOURCE=3` and exactly that package is
unfortified.

`-fcf-protection=full` is different. It emits
`GNU_PROPERTY_X86_FEATURE_1_AND`, and the linker **AND-merges** that
property across every input object. One object without it zeroes the
result for the whole output. glibc's `crt1.o`, `crti.o` and `crtn.o`
are linked into every executable in the distribution, so a
*package*-scoped opt-out on glibc silently becomes a
*distribution*-scoped one.

Measured on 2026-09-10: no binary in the distribution carried IBT or
SHSTK. `grep` built 2026-09-06 on the then-current floor had a property
note with ISA fields and no CET. The cause was that chain and nothing
else -- gcc's own `crtbegin.o` does carry IBT+SHSTK, so the toolchain
was willing; glibc's crt files, built under `[build] hardening = false`,
were not.

Resolved by the contract block, confirmed 2026-10-13: published glibc
2.44-8 carries `x86 feature: IBT, SHSTK` in `libc.so.6` and in
`Scrt1.o`, `crt1.o` and `crti.o`, and a consumer inherits it --
`util-linux` 2.42.4-4 `/usr/bin/ldattach` is a PIE with IBT+SHSTK and
`ISA needed: x86-64-v2`. The chain is intact. What remains is that most
of the distribution has not been rebuilt since the floor landed.

So `-fcf-protection=full` is **always applied**, on the same footing as
`-march`, and is not reachable by `[build] hardening = false`.
`probe-config.md` materializes this as a third arch-keyed block,
`[env.contract.<arch>]`.

aarch64 inherits the rule unchanged when it lands:
`-mbranch-protection=standard` emits
`GNU_PROPERTY_AARCH64_FEATURE_1_AND` and AND-merges identically, so it
belongs in `[env.contract.aarch64]`, not in the hardening block.

#### The link contract needs a gate, but not on the link line

That failure mode is invisible without one. `-fcf-protection=full` is
on the command line, the build is green, and the property is absent
from the output; nothing in the pipeline reads the emitted note, so the
only evidence is a binary nobody inspects.

`-Wl,-z,cet-report=<level>` looks like the answer: `ld` reports an
input object carrying no CET property, which puts the diagnostic at the
link that performs the AND-merge. **It was tried in
`[env.contract.x86_64].ldflags` on 2026-10-13 and reverted on
2026-10-14.** It cannot live in the floor, for a reason that is not
about CET at all: it is a *report*, and a package that compiles a
deliberately CET-free translation unit and links it with
`-Wl,--fatal-warnings` turns that report into a failed link.

systemd is the archetype rather than an edge case. `src/boot/meson.build`
builds sd-boot and sd-stub with `-fcf-protection=none`, because EFI
firmware cannot use CET, and links them with `-Wl,--fatal-warnings`. At
`=warning` the floor killed the bootloader build; at `=error` it would
have killed it louder. And `[env.contract]` is by design the one tier a
recipe may not relax, so there was no recipe-side escape -- the tier
that correctly refuses to be opted out of is the wrong place for a flag
that needs per-link exemptions.

The gate belongs **after** the link: an assertion in
`autobuilder-core::elf` that the emitted ELF carries IBT+SHSTK. That
checks the outcome instead of the inputs, so a deliberately exempt
object is only interesting when it actually costs the output its
property, and no other package's linker flags can escalate it. It needs
`elf-read` to expose `e_type` and the `.note.gnu.property` contents,
which it does not today (`dynamic_deps`, `build_id`, `class`, `is_elf`
only), so it is a separate piece of work rather than a one-line floor
edit.

#### PIE is a driver decision, not a flag

`-fPIE` and `-fPIC` are output-type-dependent, and CFLAGS does not know
the output type: a single autotools package compiles objects for both
an executable and a shared library. Putting `-fPIE` in the global
CFLAGS and `-pie` in the global LDFLAGS is not a workable substitute --
`-shared -pie` is contradictory, and the CFLAGS half only survives
because build systems happen to append `-fPIC` later on the command
line for shared objects.

The gcc driver is the only component that knows the output type, so PIE
is set there:

```
gcc --enable-default-pie
```

This is a deliberate exception to "flags are data". The information
needed to make the decision does not exist at the point where the data
is applied. The build log still records it -- `gcc -v` prints the
configure line -- and provenance pins the builder that produced it.

Measured on 2026-09-10: this gcc is configured with neither
`--enable-default-pie` nor `--enable-cet`, and `grep` built on the
current floor is `ET_EXEC`. Of 246 binaries in `/usr/bin`, 25 are
`ET_DYN` and all 25 are Rust (rustc defaults to PIE) or glibc's own.

**Hand-written Makefiles get the floor too, but not for free.** Every
C/C++ probe -- autotools, cmake, meson and `make` -- injects the full
floor; see [`probe-config.md`](probe-config.md). The `make` probe is the
awkward one, because an exported `CFLAGS` *replaces* a Makefile's own
`CFLAGS ?=` default instead of extending it. Auditing the cohort with
`make -n` showed that is survivable in practice: the functional flags
(`-D_FILE_OFFSET_BITS=64`, `-DCONFFILE=`, include paths) live in
`CFLAGS +=` sections or a separate `ALL_CFLAGS`/`CPPFLAGS` indirection
and still append on top, while only the warning and `-O` defaults are
displaced.

Two residues fall to the recipe, and both are load-bearing:

- **A semantic flag displaced from the `?=` default** is restored with
  an `[env] CFLAGS.append` op -- `libbpf` builds as `-std=gnu89`,
  `dracut` needs `-std=gnu99 -D_FILE_OFFSET_BITS=64`. An ops table
  *edits* the inherited value; a scalar would replace it and drop the
  floor entirely.
- **A Makefile that hard-assigns `CFLAGS`** (`CFLAGS =` or `:=`, as
  opposed to `?=`) beats the environment outright, so the floor never
  arrives. Those pass it as a make command-line variable, which does
  win, routed through the `UR_CFLAGS` mirror rather than by
  hand-copying the flag list.

Diagnose which case a package is in with `make -n` before writing
either: run it once bare and once with the injection, and diff the
compile line. A static read of the Makefile misses the semantic losses.

### Per-recipe opt-in (hot packages only)

Surgical, declared per recipe, never global:

- `-O3` and the Clear Linux speed set: `-falign-functions=32`.
- Link-time optimization: `[build] lto = true` appends the policy's
  `[env.lto.<arch>]` tier, `-flto=auto -ffat-lto-objects` on
  CFLAGS/CXXFLAGS and `-flto=auto` on LDFLAGS. Fat objects, not a
  `gcc-ar`/`gcc-ranlib`/`gcc-nm` swap: they carry real code beside the
  GIMPLE, so plain `ar` indexes them without the LTO plugin (no
  `/usr/lib/bfd-plugins` entry ships, and cmake ignores `$AR`), and a
  `.a` still links for a non-LTO consumer. The strip pass removes the
  bytecode from every shipped `.a` (see
  [`debuginfo.md`](debuginfo.md#what-gets-stripped)), so a shipped
  archive carries plain code only. The price is a second
  codegen at compile time. The tier is data in `probes.toml`, so moving
  to LTO-by-default with a per-recipe `lto = false` opt-out later is a
  default flip, not a new mechanism. Rust is not covered: it keeps
  per-recipe `-C lto`.
- PGO (`-fprofile-generate` then `-fprofile-use`) and AutoFDO
  (`-fauto-profile`).

The recipe schema grows a place to declare an optimization tier so these
are data, not ad-hoc shell in a recipe.

### Explicitly not global

`-ffast-math`, `-fno-math-errno`, `-fno-trapping-math`, `-funroll-loops`.
These change observable floating-point behavior or bloat code and break
real packages. Available as per-recipe opt-in for packages that document
they tolerate relaxed FP semantics; never on the global line.

### Interaction with the reproducibility gate

Flags are injected by *appending* to recipe `CFLAGS` / `CXXFLAGS` /
`RUSTFLAGS`, never by reserving the whole variable (see
[`build.md`](build.md#build-path-canonicalization)). Build-path
determinism stays the job of the sandbox `/build` pivot; the
`-f*-prefix-map` family remains complementary, not load-bearing. The
global line uses `-fmacro-prefix-map` (only `__FILE__`/assert strings),
deliberately *not* `-ffile-prefix-map`: the latter also rewrites the
DWARF comp-dir, and `debugsrc` generation needs the comp-dir to stay the
absolute `/build/...` the pivot pins so `debugedit` can rewrite it to
`/usr/src/debug/<N>-<V>` (see [`debuginfo.md`](debuginfo.md)). The pivot
alone already makes `/build` host-invariant, so keeping it in the debug
info costs no reproducibility.
`-frandom-seed=$pkg_name-$pkg_version` is on the repro prepend for
every package. GCC treats a seed of `0` as unset and falls back to
`/dev/urandom`, so the seed must be a non-zero string; LTO names its
`.gnu.lto_*` sections from it, so without it every LTO-built static
archive differs build to build. It keys on name and version but not
release, so a release-only rebuild of the same sources keeps the same
section names and diffs cleanly against the build it replaces. One seed
serves every object in the package; GCC asks for a per-file seed only
so that `ld -r` of two LTO objects cannot merge same-named sections,
which no recipe does today. LTO is reproducible under the gate but doubles
build time; that cost is part of why LTO is opt-in.

### Rust

`RUSTFLAGS` gets the parallel treatment. Pin the codegen target to the
v2 floor:

```
-C target-cpu=x86-64-v2
```

rustc does not pass `--build-id` to the linker on its own, and cargo adds
nothing, so the link arg is injected explicitly:

```
-C link-arg=-Wl,--build-id=sha1
```

This is the Rust half of the same contract `-Wl,--build-id=sha1` gives C
packages, and it is not optional: the build-id is the join key the
separate-debuginfo scheme rests on (see [`debuginfo.md`](debuginfo.md)), so
without it no `.build-id` symlink is written and gdb's build-id lookup path
is dead for the whole package. `sha1` is content-derived and survives the
reproducibility gate; `--build-id=uuid` is not and must never be used.

`-C target-feature` opt-ins for hot crates are the per-recipe analogue of
`-O3`. Reproducibility requires care with `codegen-units` and any
embedded build paths; the `/build` pivot covers the latter.

## -mtune target

Independent of the v2 floor. The global default is:

```
-mtune=generic
```

`-mtune` does not change which instructions are emitted (that is
`-march`); it only biases scheduling. `generic` is Arch's safe choice and
avoids pessimizing any one core family. We chase newer-core speed through
the hwcaps variants below, not by biasing the baseline build toward a
specific recent core. (Clear Linux tunes for haswell/skylake; we
deliberately keep the baseline neutral because the variant builds are
where that bias belongs.)

## Multilib: none

The Ur Project is pure 64-bit LP64. No 32-bit (i686) toolchain, no
`/usr/lib32`, no parallel 32-bit library tree.

- It is nearly forced by the layout: the Ur Project is `/usr`-native with
  `/lib64` and `/sbin` as filesystem-package symlinks (see the usr-merge
  work). Multilib needs a parallel 32-bit `/usr/lib` tree that fights
  that directly.
- It would double every library build and double the reproducibility
  surface, for the sole benefit of legacy wine / steam / 32-bit games.
- Even Fedora is retiring 32-bit. A 2026 greenfield distro has no reason
  to carry it.

## Optimized library variants (glibc-hwcaps)

Clear Linux's performance story is building the same library more than
once -- generic, AVX2 (`-march=haswell`), AVX512
(`-march=skylake-avx512`) -- and letting the dynamic linker pick the best
at load time via `glibc-hwcaps` plus function multi-versioning. The
hwcaps directories map onto the same psABI levels as our floor:
`/usr/lib64/glibc-hwcaps/x86-64-v3/` and `.../x86-64-v4/`.

Posture: **architect now, build later.**

- The naming scheme and per-subpackage arch detection
  ([`arch.md`](arch.md)) already accommodate variant `.so` slots; reserve
  them so adding variant builds later is not a schema change.
- Defer actually emitting v3/v4 builds until the baseline v2 pipeline is
  green end-to-end. Building three copies of every library before the
  single-copy path is solid is premature. Same posture as the aarch64
  defer.
- When enabled, a v3/v4 variant is an additional output of the same
  recipe targeting a higher `-march`, materialized into the hwcaps
  directory -- not a separate recipe.

## See also

- [`probe-config.md`](probe-config.md) -- the central probe build-flag
  policy that materializes this floor as data: the arch-keyed
  `[env.baseline]` (ISA/opt), `[env.contract]` (AND-merged link
  contract) and `[env.hardening]` (security) blocks and the per-recipe
  `[build] hardening` opt-out, which reaches only the last of the
  three.
- [`build.md`](build.md) -- sandbox, phases, reproducibility gate, the
  `/build` pivot and flag-append rule this policy rides on.
- [`arch.md`](arch.md) -- per-subpackage arch detection; the variant
  slots the hwcaps decision reserves.
- [`distribution-principles.md`](distribution-principles.md) -- the
  /usr-native layout that forecloses multilib.
