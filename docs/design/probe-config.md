# Central probe build-flag configuration

Every `autobuilder-probe-*` crate emits a build plan: a sequence of
phase commands (`configure`, `build`, `install`) plus an environment.
Today each probe hardcodes the flags, paths, and env vars it emits as
string literals in its `build_plan()`. The same FHS prefix is written
three times in three dialects (autotools `--prefix=/usr`, cmake
`-DCMAKE_INSTALL_PREFIX=/usr`, meson `--prefix=/usr`); the
reproducibility flag set is injected by autotools but rolled
differently (or not at all) by every other probe; the parallelism
level `4` and the optimization baseline `-g -O2` are bare literals.

This document is authoritative for the **mechanism**: a single
per-distro data file, `data/config/probes.toml`, that defines every
flag, path, and environment variable the probes emit, and a templating
engine in `autobuilder-core` that renders it. After this lands, the
probe crates are pure template assemblers -- they decide *which* phases
run and own build-system quirks (out-of-tree builds, install-var
propagation), but they hold no flag strings.

`probes.toml` is **not committed to the Ur Project tree.** It is a
per-distro artifact: the Ur Project tree ships a *default*, `make` setup
installs it once into `data/config/probes.toml` if absent, and from
then on leaves it alone. A distro built on the Ur Project's machinery owns
and edits its own copy -- the flag contract is the distro's to set,
not the Ur Project's to impose. See "Default installation and ownership".

Authority split:

- **This doc** owns *where* probe flags live and *how* they are
  rendered and layered.
- [`toolchain-flags.md`](toolchain-flags.md) owns the *values* of the
  compiler-flag policy (ISA floor, optimization posture, hardening
  floor). `probes.toml` is the data materialization of that policy;
  when the two disagree, `toolchain-flags.md` wins and `probes.toml`
  is corrected.
- [`recipes.md`](recipes.md) owns the *per-recipe override* surface
  (`[probe_args]`, `[env]`, `[build]`). Those layer on top of the
  defaults this file provides; nothing here removes a recipe's ability
  to override.

## Why central, why `data/config`

The flags fall into four buckets, and all four argue for one file:

| Bucket | Examples | Problem when hardcoded |
|---|---|---|
| FHS install paths | `--prefix=/usr`, `--sysconfdir=/etc`, `--localstatedir=/var`, `--libdir` | Triplicated across autotools/cmake/meson in three syntaxes; a layout change touches N crates |
| Reproducibility | `-fmacro-prefix-map`, `-frandom-seed`, `-Wl,--build-id=sha1`, `AR=ar -D`/`RANLIB=ranlib -D` | Injected inconsistently -- only autotools sets the CFLAGS/LDFLAGS pair; each language probe invents its own env |
| Hermeticity | `--offline`, `--no-audit`, `--ignore-scripts`, `--no-daemon`, `--no-build-isolation` | Per-probe, but identical intent; no single audit point for "is the build network-free" |
| Tuning | `-j4`, `-g -O2` | Bare literals; no distribution-wide knob |

`data/config/` is the right home: it already holds the other
per-machine generated config (`config/dispatch.toml`) that `make init`
materializes and `data/.gitignore` excludes. `probes.toml` joins it as
a per-distro artifact -- but with a crucial difference in idempotency:
`dispatch.toml` is *regenerated* on every `make init` (it embeds the
clone's absolute paths), whereas `probes.toml` is the distro's flag
contract, so setup installs the default *once* and never overwrites a
file that already exists. See "Default installation and ownership".

The live file is gitignored (`data/.gitignore` gains
`config/probes.toml`); the *default* the installer copies is what
ships in the Ur Project tree.

## Default installation and ownership

The tracked **default** is the reference policy compiled into
`autobuilder-core` at `autobuilder-core/contrib/factory/probes.toml` (the
engine embeds it as `ProbePolicy::builtin()` via `include_str!`).
`make init` copies that one file into place, install-once, the way it
generates dev keys -- not the way it regenerates `dispatch.toml`:

```
# in the init target, alongside generate_key():
install_default() {
    if [ ! -f "$2" ]; then cp "$1" "$2"; echo "  installed default $2"; fi
}
install_default "$(REPO)/autobuilder-core/contrib/factory/probes.toml" \
                "$(CONFIG)/probes.toml"
```

The `if [ ! -f ]` guard is the whole point: an existing
`probes.toml` is the distro's, and setup must never clobber it. Unlike
`dispatch.toml` (machine-path-bearing, regenerated every run),
`probes.toml` holds no absolute build paths -- the FHS values are
policy and every machine-specific path is a runtime-injected variable
(see "Reserved runtime variables") -- so there is nothing in it that a
re-run would need to refresh. Install once, then hands off.

Copying the engine's own embedded asset (rather than an inline
Makefile heredoc or a separate `*.default` file) means there is
exactly **one** copy of the default policy in version control --
`contrib/factory/probes.toml` -- and it is the same bytes the engine falls
back to when no per-distro file is installed. So a fresh `make init`
install and an un-installed clone build identically; there is no drift
surface between "what ships" and "what the code defaults to." The live
`data/config/probes.toml` is gitignored and never committed
(`data/.gitignore` needs only that one line).

Ownership consequence: a downstream distro forks the default, tunes
its flag contract, and that file is theirs. The Ur Project ships a sane
reference (the buckets above, byte-for-byte today's behaviour during
migration), and otherwise stays out of the way.

## The file: `data/config/probes.toml`

Four kinds of section: shared substitution `[vars]`, `[tuning]`, the
shared env-injection sets (`[env.always]`, `[env.repro]`,
`[env.baseline]`, `[env.contract]`, `[env.hardening]`, `[env.lto]`), and
one `[probe.<name>]` block
per probe.

```toml
schema_version = 1

# ---- Shared substitution values -------------------------------------
# Referenced as $name (or ${name}) in any template string below.
# Compile-time policy; the FHS install layout.
[vars]
prefix        = "/usr"
sysconfdir    = "/etc"
localstatedir = "/var"

[tuning]
# Default make/ninja/cmake parallelism. A recipe with [build] serial =
# true forces serial: $jobs_flag renders empty (or -j1 where the tool
# needs an explicit count). See "Reserved runtime variables" below.
jobs = 4

# ---- Shared environment injection -----------------------------------
# Always emitted, every probe.
[env.always]
SOURCE_DATE_EPOCH = "$source_date_epoch"
DISTRO_PKG_NAME    = "$pkg_name"
DISTRO_PKG_VERSION = "$pkg_version"
DISTRO_PKG_RELEASE = "$pkg_release"
# The ISA floor for Go, which reads neither CFLAGS nor [env.baseline].
# Set here and not in [probe.go.env] because not every Go package
# builds through the go probe. Unkeyed by arch: Go consults GOAMD64
# only when GOARCH is amd64. Reserved in recipe [env].
GOAMD64 = "v2"

# Reproducibility CFLAGS/CXXFLAGS/LDFLAGS for probes with inject_repro =
# true. cflags_prepend is always prepended; cflags_default is the tail
# used only when the recipe sets no CFLAGS (a recipe CFLAGS shadows the
# default tail but keeps the prepend). VALUES governed by
# toolchain-flags.md. See "Environment layering".
[env.repro]
cflags_prepend  = ["-fmacro-prefix-map=$src=.", "-frandom-seed=$pkg_name-$pkg_version"]
cflags_default  = ["-g", "-O2"]
ldflags_prepend = ["-Wl,--build-id=sha1"]

# The Rust counterpart, for probes with inject_rustflags = true.
# Prepended to RUSTFLAGS, so a recipe RUSTFLAGS extends it rather than
# replacing it. VALUES governed by toolchain-flags.md.
rustflags_prepend = ["-C", "link-arg=-Wl,--build-id=sha1"]

# The toolchain-flags.md floor for probes with inject_floor = true,
# appended LAST to CFLAGS/CXXFLAGS/LDFLAGS so it wins (a recipe may add
# to it, not relax it). Keyed by target arch: -march / -fcf-protection
# (Intel CET) are x86_64-specific, so an arch with no block gets none
# (not another arch's flags); aarch64 adds its own blocks when it lands.
#
# baseline = the ISA + optimization posture. ALWAYS on for inject_floor
# probes -- not subject to the hardening opt-out (every package builds
# for the CPU baseline).
[env.baseline.x86_64]
cflags  = ["-march=x86-64-v2", "-mtune=generic", "-fno-semantic-interposition"]
# Link posture, not a security control: also exempt from the opt-out.
ldflags = ["-Wl,--hash-style=gnu", "-Wl,-z,pack-relative-relocs"]

# contract = flags whose ELF property the linker AND-merges across every
# input object, so one package opting out de-hardens every consumer.
# ALWAYS on for inject_floor probes, like baseline.
[env.contract.x86_64]
cflags = ["-fcf-protection=full"]
# No ldflags: -Wl,-z,cet-report belongs after the link, not on it. A
# package that links a CET-free object with --fatal-warnings turns the
# report into a failed link, and this tier cannot be opted out of.
# See toolchain-flags.md.

# hardening = the security floor. On for inject_floor probes UNLESS the
# recipe sets [build] hardening = false (the bootstrap toolchain escape
# hatch: glibc cannot FORTIFY itself).
[env.hardening.x86_64]
# The -U stays immediately before the -D: the floor is appended after
# the recipe's own CFLAGS, so a package setting =2 itself would hit a
# redefinition warning, fatal under -Werror.
cflags  = ["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
           "-fstack-protector-strong", "-fstack-clash-protection"]
ldflags = ["-Wl,-z,relro", "-Wl,-z,now"]

# lto = link-time optimization. On for inject_floor probes ONLY when the
# recipe sets [build] lto = true (opt-in). Fat objects keep plain ar and
# cmake working without the LTO plugin. See toolchain-flags.md.
[env.lto.x86_64]
cflags  = ["-flto=auto", "-ffat-lto-objects"]
ldflags = ["-flto=auto"]
```

### Per-probe blocks

A `[probe.<name>]` block declares the phases the probe runs and, for
each, a `command` plus an `args` template list. Optional `wrapper`
handles a shell shim; optional `[[probe.<name>.env]]` entries hold
ordered fixed env vars; `inject_repro`, `inject_floor` and
`inject_link` (all default false) opt a probe into the shared
`[env.repro]` injection and the `[env.baseline]` + `[env.contract]` +
`[env.hardening]` floor. autotools, cmake, meson, make, perl and gem are the `inject_repro` +
`inject_floor` set -- every probe that drives a C/C++ compile. (perl and
gem are in that set for XS modules and C extensions, which compile C
against the interpreter; a pure-perl or pure-ruby package has no compile
step and ignores the flags.)

`inject_link` is the **link half on its own**: the `[env.repro]`
`ldflags_prepend` (the build-id) plus the floor's ldflags --
`[env.baseline]` (gnu hash, RELR), `[env.contract]`, and
`[env.hardening]` (relro/now) unless the recipe opted out -- with
CFLAGS/CXXFLAGS left untouched. It exists for a probe
driving a build system whose CC step the autobuilder does not control,
where exporting CFLAGS would *replace* the build system's own default
rather than extend it -- but where the link line must still carry a
build-id, because `pkg-strip` skips the `.build-id` symlinks without one
and ELF detection keys off `build_id` rather than scanning files.

`inject_rustflags` composes `RUSTFLAGS` from `[env.repro]`
`rustflags_prepend` plus the recipe's own value, prepend-first, the way
`LDFLAGS` is composed -- so a recipe that sets `RUSTFLAGS` cannot silently
drop the build-id link arg. `cargo` is the only probe that sets it. It is
independent of `inject_repro`, whose CFLAGS/LDFLAGS say nothing to rustc,
and `RUSTFLAGS` is folded into the flag composition *only* for a probe that
opts in: for any other probe it stays an ordinary env key, or a recipe's
`RUSTFLAGS` on (say) a meson package with a Rust subproject would be
swallowed. No `UR_*` mirror is emitted for it; the mirror exists for
hand-written Makefiles.

A probe that drives `rustc` directly cannot use `RUSTFLAGS` at all -- rustc
never reads it, only cargo does. `autobuilder-probe-rustcrate` therefore
appends `ProbePolicy::rustflags_prepend()` to the rustc argv for its bin
and cdylib plans, so both routes read one list.

No shipped probe sets `inject_link` today. `make` used it during the
period when its cohort had the link half but not the compile half; once
that cohort was audited it took the full floor instead, and
`inject_repro` + `inject_floor` subsume the knob (they already supply
the build-id prepend and the hardening ldflags respectively). The knob
stays because "link floor without compile floor" is a real shape a
future probe may need; its contract is pinned by a unit test against a
synthetic policy rather than by any live probe's configuration.

A flag variable whose composition comes out empty is **not exported at
all**. Exporting a bare `CFLAGS=` would clobber a hand-written
Makefile's `CFLAGS ?=` default with the empty string -- the exact hazard
an `inject_link`-only probe exists to route around. The `inject_floor`
probes are unaffected: with the baseline and repro tail always present,
none of the three ever composes empty.

### The `UR_*` mirror

Whenever a flag variable is exported, it is **also exported under a
`UR_`-prefixed name**: `UR_CFLAGS`, `UR_CXXFLAGS`,
`UR_LDFLAGS`, each carrying the identical composed value.

The mirror was named `URLINUX_*` before the project was named. Both
prefixes are exported for now so recipes still spelling the old name keep
building; new recipes use `UR_*`, and the old prefix is dropped once the
registry has been swept. As of 2026-10-02 ten live `common` recipes still
read `URLINUX_*`: blktrace, dnsmasq, iptraf-ng, keyutils, lshw, lua,
mdadm, pciutils, perf, wpa_supplicant.

The mirror exists for build systems that ignore the standard variable.
A Makefile that hard-assigns `CFLAGS = ...` beats the environment, so
the floor never reaches the compile line; passing it as a make
command-line variable does win, because a command-line assignment beats
a makefile one. The recipe writes:

```toml
[probe_args]
make = ["OPT=$(UR_CFLAGS)"]          # pciutils
make = ["RPM_OPT_FLAGS=$(UR_CFLAGS)"] # lshw
make = ["EXTRA_CFLAGS=$(UR_CFLAGS)"]  # perf, wpa_supplicant
```

Recipe `probe_args` are spliced verbatim -- the engine performs no
`$var` substitution on them -- so `$(UR_CFLAGS)` arrives at `make`
literally and *make* expands it from the environment. A Makefile has no
reason to assign these names, so unlike `CFLAGS` they survive to the
command line.

The point is that the recipe **references** the floor instead of
restating it. Hand-copying the flag list into a recipe duplicates policy
that lives in this file, and the copy silently drifts the next time
`toolchain-flags.md` changes.

```toml
# autotools: out-of-tree configure + make + make install.
[probe.autotools]
phases       = ["configure", "build", "install"]
inject_repro = true

# The out-of-tree shim. {command} and {args} are filled with the
# rendered configure line; $-vars are substituted first. The pipeline
# wraps this in `/bin/sh -c`. Without a wrapper a phase runs command +
# args directly.
[probe.autotools.configure]
wrapper = "mkdir -p $build_dir && cd $build_dir && exec {command} {args}"
command = "$src/configure"
args = [
  "--prefix=$prefix",
  "--sysconfdir=$sysconfdir",
  "--localstatedir=$localstatedir",
  "--libdir=$prefix/$libdir",
  "--build=$arch-pc-linux-gnu",
  "--host=$arch-pc-linux-gnu",
  "$probe_args",          # recipe [probe_args].autotools, splatted
]

[probe.autotools.build]
command = "/usr/bin/make"
cwd     = "$build_dir"
args    = ["$jobs_flag"]

[probe.autotools.install]
command = "/usr/bin/make"
cwd     = "$build_dir"
args    = ["DESTDIR=$staging", "$jobs_flag", "install"]
```

```toml
# cmake: -S/-B out-of-tree; note the split -j <n> form.
[probe.cmake]
phases = ["configure", "build", "install"]

[probe.cmake.configure]
command = "/usr/bin/cmake"
args = [
  "-S", "$src",
  "-B", "$build_dir",
  "-DCMAKE_BUILD_TYPE=Release",
  "-DCMAKE_INSTALL_PREFIX=$prefix",
  "-DCMAKE_INSTALL_SYSCONFDIR=$sysconfdir",
  "-DCMAKE_INSTALL_LOCALSTATEDIR=$localstatedir",
  "-DCMAKE_INSTALL_LIBDIR=$libdir",
  "-DCMAKE_DISABLE_PRECOMPILE_HEADERS=ON",   # PCH .gch varies per build
  "$probe_args",
]

[probe.cmake.build]
command = "/usr/bin/cmake"
args    = ["--build", "$build_dir", "-j", "$jobs"]   # $jobs -> "4"/"1"

[probe.cmake.install]
command = "/usr/bin/cmake"
args    = ["--install", "$build_dir"]
```

```toml
# make: no configure phase; deterministic ar/ranlib; install-var
# propagation. Takes the same full floor as the configure-driven probes.
# An exported CFLAGS does REPLACE a Makefile's own `CFLAGS ?=` default
# rather than extend it, but the functional flags almost always ride
# `CFLAGS +=` sections that still append on top; the exceptions are
# handled per recipe (an [env] CFLAGS.append op, or a make command-line
# variable fed from the UR_CFLAGS mirror).
[probe.make]
phases       = ["build", "install"]
inject_repro = true
inject_floor = true

[probe.make.build]
command = "/usr/bin/make"
args    = ["$jobs_flag", "AR=ar -D", "RANLIB=ranlib -D", "$probe_args"]

[probe.make.install]
command = "/usr/bin/make"
# $probe_args_files first: the makefile-selection flag, so `make
# install` runs the same makefile the build phase did -- without it a
# [build] makefile = "Makefile.custom" package builds from its driver
# and installs from upstream's Makefile. $probe_args_vars: the
# VAR=value subset of recipe probe_args (see "Reserved runtime
# variables"). DESTDIR after, so a stray DESTDIR= in probe_args can't
# shadow staging (last make assignment wins).
args = ["$probe_args_files", "AR=ar -D", "RANLIB=ranlib -D",
        "$probe_args_vars", "DESTDIR=$staging", "install"]
```

```toml
# perl: a CPAN distribution's configure step is a perl program --
# Makefile.PL WRITES the Makefile the build phase then runs. INSTALLDIRS
# and the .packlist/perllocal suppression are policy, not per-recipe
# choices; before this probe existed each perl-* recipe carried them in a
# patched-in placeholder Makefile, and the one that got INSTALLDIRS wrong
# installed a module at the filesystem root.
#
# The floor reaches an XS module only through MakeMaker's own knobs:
# the generated Makefile compiles with `$(CCFLAGS) $(OPTIMIZE)` and links
# with `$(LDDLFLAGS) ... $(OTHERLDFLAGS)`, both makefile assignments that
# only a make command-line variable beats. Fed from the UR_* mirror
# so the floor is referenced, not restated ($$( renders a literal $( for
# make to expand). CCFLAGS stays perl's own -- an XS object keeps the
# interpreter's ABI flags.
[probe.perl]
phases       = ["configure", "build", "install"]
inject_repro = true
inject_floor = true

[probe.perl.configure]
command = "/usr/bin/perl"
args    = ["Makefile.PL", "INSTALLDIRS=vendor", "NO_PACKLIST=1",
           "NO_PERLLOCAL=1", "$probe_args"]

[probe.perl.build]
command = "/usr/bin/make"
args    = ["$jobs_flag", "OPTIMIZE=$$(UR_CFLAGS)",
           "OTHERLDFLAGS=$$(UR_LDFLAGS)"]

[probe.perl.install]
command = "/usr/bin/make"
args    = ["DESTDIR=$staging", "OPTIMIZE=$$(UR_CFLAGS)",
           "OTHERLDFLAGS=$$(UR_LDFLAGS)", "install"]
```

```toml
# gem: unpack lays a released .gem out as its payload (data.tar.gz,
# extracted in place) plus the top-level metadata.gz spec, so patches and
# every scan see the gem's real files. The wrapper rebuilds data.tar.gz
# from that tree -- every file and symlink except metadata.gz and its own
# .gem-build dir, sorted, fixed ustar metadata, gzip -n -- and the .gem
# around it; the copy rubygems keeps in cache/ is then byte-stable too.
# checksums.yaml.gz and *.sig are not carried: they cover the original
# data.tar.gz, and a patched tree no longer matches it. --build-root
# stages under $staging while every path inside the payload (gem dir,
# bindir, extension dir) stays the interpreter's own version-scoped
# Gem.default_dir. $probe_args go after `--` to every extconf.rb.
#
# The floor needs no lever here: mkmf merges the environment's CFLAGS and
# LDFLAGS into the Makefile it writes, so an extension gets the full
# floor and build-id from inject_floor alone. A MAKEFLAGS override of
# optflags/dldflags is what NOT to do -- it breaks rubygems' own make
# invocation.
[probe.gem]
phases       = ["install"]
inject_repro = true
inject_floor = true

[probe.gem.install]
wrapper = "cd $src && mkdir .gem-build && find . -path ./.gem-build -prune -o -path ./metadata.gz -o \\( -type f -o -type l \\) -print | sed 's,^[.]/,,' | LC_ALL=C sort > .gem-build/files && tar --format=ustar --no-recursion --verbatim-files-from --mtime=@$source_date_epoch --owner=0 --group=0 --numeric-owner -cf .gem-build/data.tar -T .gem-build/files && gzip -9n .gem-build/data.tar && tar --format=ustar --mtime=@$source_date_epoch --owner=0 --group=0 --numeric-owner -cf .gem-build/source.gem metadata.gz -C .gem-build data.tar.gz && exec {command} {args}"
command = "/usr/bin/gem"
args    = ["install", "--local", "--ignore-dependencies", "--no-document",
           "--no-user-install", "--build-root", "$staging",
           "$src/.gem-build/source.gem", "--", "$probe_args"]
```

```toml
# go: install-only, env-heavy, no configure flags.
[probe.go]
phases       = ["install"]
inject_repro = false

[probe.go.install]
command = "/usr/bin/go"
args    = ["install", "-mod=vendor", "-trimpath", "-buildvcs=false",
           "-buildmode=pie", "./..."]

[probe.go.env]
GOBIN       = "$staging/usr/bin"
GOFLAGS     = "-mod=vendor"
GO111MODULE = "on"
CGO_ENABLED = "0"
```

### The check phase

A `[probe.<name>.check]` block declares the command that runs the
package's own test suite (`make check`, `ctest`, `meson test`,
`cargo test`). It has the same shape as any other phase block (`command`,
`args`, optional `wrapper`/`cwd`), but it is **not** listed in the
probe's `phases` array and is therefore never part of the normal build
plan; the loader rejects a `phases` entry of `"check"`
(`PolicyError::CheckInPhases`). The autobuilder renders it on demand, after the reproducibility
gate, via `ProbePolicy::check_phase_for`, and runs it as a separate
non-fatal stage against the built tree -- see
[`package-testing.md`](package-testing.md). A probe with no `check` block
has no autobuilder-runnable suite (recorded as `no-suite`).

```toml
[probe.autotools.check]
command = "/usr/bin/make"
cwd     = "$build_dir"
args    = ["check"]
```

The recipe `[check]` table (`enabled`, `command`/`args` override) layers
on top of this default exactly as `[probe_args]`/`[env]` layer on the
phase commands. A recipe `[check].cwd` naming an unknown variable (or an
unterminated `${`) is not dropped: the check renders as a command that
exits 1 with ``check not run: unknown variable `$x` in [check].cwd``, so it
is recorded as `failed_to_run` in the check result. The check stays
advisory; the build does not fail.

The remaining probes follow the same shape; their phase maps:

| Probe | Phases | Notable fixed env | inject_repro |
|---|---|---|---|
| meson | configure (setup), build (ninja), install | -- | true |
| cargo | build (`--release --locked --frozen`), install (`--root=$staging/usr`) | `CARGO_TERM_COLOR=never` | false |
| pep517 | install (`pip install . --prefix=$prefix --root=$staging`) | `PYTHONDONTWRITEBYTECODE=1`, `PYTHONHASHSEED=0`, `PIP_NO_INPUT=1` | false |
| setuptools | build, install (`--root=$staging`) | `PYTHONDONTWRITEBYTECODE=1`, `PYTHONHASHSEED=0` | false |
| npm | build (`npm ci`), install (`-g --prefix=$staging/usr`) | `npm_config_audit=false`, ... | false |
| yarn | build (`yarn install`), install | `YARN_ENABLE_TELEMETRY=0`, ... | false |
| maven | build (`mvn package`), install (`mvn install`) | `MAVEN_OPTS=...` | false |
| gradle | build (`gradle assemble`), install (`gradle installDist`) | `GRADLE_OPTS=...` | false |

## Templating engine

A small, deliberately non-Turing-complete substitution. Lives in
`autobuilder-core` as `ProbePolicy::render`.

### Variable syntax

- `$name` or `${name}` in any `args` entry, `command`, `wrapper`,
  `cwd`, or env value is replaced by the named value.
- `$$` is a literal `$`.
- An unterminated `${name` (no closing `}`) is a load-time error
  (`PolicyError::UnterminatedVar`).
- An unknown variable name is a **load-time** error (the policy is
  validated once at pipeline start, not per-build), so a typo can
  never silently render an empty flag.
- Substitution happens before shell-quoting. Each fully-substituted
  `args` token is then single-quoted as one shell word (reusing the
  probes' existing `shell_single_quote`), so a value containing spaces
  or metacharacters can never split into two arguments or inject
  shell. The one exception is the splat tokens below.

### Splat tokens

Five tokens expand to *zero or more* arguments rather than one word:

| Token | Expands to |
|---|---|
| `$probe_args` | every entry of the recipe's `[probe_args].<this-probe>`, each its own shell word |
| `$probe_args_vars` | the `VAR=value`-shaped subset of `$probe_args` (no leading `-`, contains `=`) -- the make-install propagation rule, now data |
| `$probe_args_files` | the makefile-selection subset of `$probe_args` (`-f`/`--file`/`--makefile`, separate or joined or `=`-joined) -- the install phase re-extracts what `[build] makefile` prepended, so build and install run the same makefile |
| `$jobs_flag` | `-j<jobs>` when not serial, nothing when serial (autotools/make) |
| `$jobs_serial` | `-j 1` (two words) only when serial, nothing otherwise (meson: ninja is parallel by default, constrained only under serial) |

A splat that expands to nothing leaves no empty argument behind (it is
dropped, not rendered as `''`).

### Reserved runtime variables

These are *not* set in `probes.toml`; the pipeline injects them into
the render context per build. Setting one in `[vars]` is a load-time
error (they are pipeline-owned).

| Variable | Source |
|---|---|
| `$libdir` | `detect_libdir(sysroot)` -- the filesystem recipe's on-disk layout |
| `$arch` | the build target (e.g. `x86_64`) |
| `$staging` | the DESTDIR staging root |
| `$src` | the unpacked source tree root |
| `$build_dir` | `$src/build` (out-of-tree probes) |
| `$source_date_epoch` | the run's pinned SOURCE_DATE_EPOCH |
| `$pkg_name` | the resolved package name |
| `$pkg_version` | the resolved package version |
| `$pkg_release` | the resolved package release, as a decimal string |
| `$jobs` | `[tuning].jobs`, or `1` when the recipe is serial |
| `$jobs_flag` | derived from `$jobs` + serial (splat above) |

The `$pkg_*` trio is the recipe's own `[recipe]` identity, resolved
once per run by the pipeline and handed to every probe. Exported as
`DISTRO_PKG_NAME` / `DISTRO_PKG_VERSION` / `DISTRO_PKG_RELEASE` through
`[env.always]` above, and reserved in `[env]` so a recipe cannot make
a build lie about which package it is.

`DISTRO_` rather than `UR_`/`URLINUX_`: that spelling is a closing
deprecation window, and a vendor name -- a possible future trademark --
does not belong in the environment of every build the distribution
ships. Nor `BUILD_`, which is already crowded with ordinary build knobs
(`BUILD_SHARED_LIBS`, `BUILD_TESTING`) in the packages we build, and
these land in every one of them.

Identity in the build env is what lets a package bake its own release
into an artifact whose consumers key on it -- the kernel bakes it into
`CONFIG_LOCALVERSION`, so a release-only bump moves `uname -r` and
boot-manager (which imports `/usr/lib/kernels/<kver>.erofs`
copy-if-absent) actually picks the new kernel up. Before it, the only
identity-derived value reaching a build was `$source_date_epoch`, a
hash: it changes per release but cannot be read back.

This is reproducibility-safe by the same argument
[`build.md`](build.md) makes for the epoch: the values are the package
identity verbatim, so any reproducer holding the N-V-R has them
exactly, with nothing to store or recover. What it does change is the
policy text, and therefore `probe_policy_sha256` in the provenance
record -- which is precisely the field's job. An artifact built before
the change names the old policy and reproduces against it; one built
after names the new one. Byte equality across that boundary is not
promised for any package whose build records its environment, and does
not need to be.

**Deploy the binary before the policy.** An added `$name` is a
load-time error on a pipeline that does not know it (unknown variables
are rejected when the policy loads, not per build), so a new
`probes.toml` against an old `autobuilder-core` turns the farm red.
The reverse -- new binary, old policy -- is inert: the variable simply
goes unreferenced.

`$prefix`, `$sysconfdir`, `$localstatedir` come from `[vars]`;
everything else above is runtime. This keeps the policy file free of
machine- and run-specific paths, so it stays reproducible and
reviewable.

## Environment layering

A probe's final `BuildPlan::env` is composed in this fixed order
(later entries shadow earlier ones for the same key, except the
CFLAGS-family special case):

1. `[env.always]` -- `SOURCE_DATE_EPOCH`, `DISTRO_PKG_*`, `GOAMD64`.
   Always, every probe. Every key here is reserved in recipe `[env]`:
   a duplicate would fail plan validation, and `GOAMD64` is the ISA
   floor for Go, which a recipe may raise in its own build invocation
   but not relax.
2. **CFLAGS/CXXFLAGS/LDFLAGS composition**, when the probe sets
   `inject_repro`, `inject_floor` and/or `inject_link`. A variable
   composing to empty is skipped entirely rather than exported blank.
   The order within each variable
   is: `[env.repro].cflags_prepend` (if `inject_repro`), then the
   recipe's CFLAGS or `[env.repro].cflags_default` (so a recipe value
   shadows the default tail where the option is later-wins, e.g. `-O0`
   after `-O2`), then the floor appended **last** (if `inject_floor`):
   `[env.baseline].cflags` (the ISA/opt posture, always) and
   `[env.hardening].cflags` (the security set, unless the recipe opted
   out), then `[env.lto].cflags` (only when the recipe set
   `[build] lto = true`). Appending last means the floor wins -- a recipe may add to it
   but not relax it. LDFLAGS follows the same shape (`ldflags_prepend`,
   recipe value, hardening `ldflags`; the baseline has no LDFLAGS), and
   an `inject_link` probe takes that LDFLAGS shape while contributing
   nothing to CFLAGS/CXXFLAGS. Each variable exported here is also
   exported as `UR_<name>` with the identical value (see "The
   `UR_*` mirror").
3. `[[probe.<name>.env]]` -- the probe's fixed env (`CGO_ENABLED=0`, ...).
4. Recipe `[env]` -- two forms, per `recipes.md`. A **scalar** replaces
   (does not append to) any key above. An **ops table**
   (`{ erase, prepend, append }`) edits the inherited value instead:
   erase whole tokens, then prepend, then append, in that fixed order.
   For the flag triple the inherited value is the repro default tail
   (step 2's middle slot); for any other key it is the probe default
   (step 3), or empty. Ops are folded into the composition at the same
   slot the scalar occupies, so the floor still rides last and an
   `erase` cannot remove a floor token. Reproducibility-reserved keys
   (LANG, TZ, PATH, HOME, PWD, DESTDIR, RANLIB, SOURCE_DATE_EPOCH) are
   rejected at recipe-parse time in both forms.

The CFLAGS prepend/append composition is the one place env composition
is not plain last-wins. The **hardening opt-out** is a per-recipe
`[build] hardening = false` (default true), threaded to the engine via
`BuildEnv.hardening`: it drops the `[env.hardening]` security append for
that build but **keeps the `[env.baseline]` ISA/opt floor and the
`[env.contract]` link contract** -- the toolchain core still builds for
x86-64-v2 and still emits the CET property. It exists for the bootstrap
core (glibc cannot FORTIFY itself); `toolchain-flags.md` forbids
relaxing the *hardening* floor generally, and this is the explicit,
recorded exception that doc anticipates.

The opt-out reaching only one of the three blocks is the correction of
a real distribution-wide failure, not a tidiness argument: see
"Package-scoped vs link-contract flags" in `toolchain-flags.md`.

## How the pipeline and probes consume it

The policy is a **process-global** the dispatcher installs once at
startup, not a value threaded through every `BuildEnv`. The probes'
only input is `&BuildEnv`, constructed by full struct literals in a
dozen crates' test fixtures; adding a `policy` field there would force
edits across all of them. A set-once global keeps the dataflow to the
two seams that matter -- where the dispatcher loads the file, and where
a probe renders -- and leaves the other probe crates untouched.

```rust
impl ProbePolicy {
    /// Parsed-once reference policy (the embedded contrib/factory/probes.toml).
    pub fn builtin() -> &'static ProbePolicy;
    /// The active policy: what a caller set; the first read with none
    /// set latches builtin().
    pub fn active() -> &'static ProbePolicy;
    /// Install the per-distro policy, once per process, before any
    /// active() read. false if a policy or the latched default is in place.
    pub fn set_active(policy: ProbePolicy) -> bool;
    /// Read + validate a probes.toml from disk.
    pub fn load(path: &Path) -> Result<ProbePolicy, PolicyError>;
    /// SHA-256 (hex) of the source text -- the provenance stamp.
    pub fn fingerprint(&self) -> &str;
    /// Render a probe's whole plan: phases + composed env + BuildPlan.
    pub fn build_plan_for(&self, probe: &str, source_tree: &Path,
                          env: &BuildEnv) -> BuildPlan;
}
```

Flow:

- **The dispatcher**, in `serve` and `worker` (the two entry points
  that build), loads `<config-dir>/probes.toml` (sibling of
  `dispatch.toml`) and calls `set_active` before any build runs. An
  **absent** file leaves `builtin()` in place -- which is byte-for-byte
  the bytes `make init` would have installed, so an un-installed clone
  builds identically to a fresh install rather than failing. A
  **present-but-malformed** file is a hard error: a broken policy must
  never silently degrade to the default. (This is the one deliberate
  softening from the field-threading design: with the field there was
  no in-pipeline default, so a missing file *had* to be fatal; the
  global's safe default makes "absent -> builtin" correct, not a silent
  half-init.)
- **A probe's `build_plan()`** shrinks to one line:
  `ProbePolicy::active().build_plan_for("<name>", source_tree, env)`.
  It holds no flag strings. The autotools out-of-tree shim and the make
  install-var filter are expressed *in the config* (`wrapper`,
  `$probe_args_vars`), so even those quirks leave the crate.

`set_active` is set-once (a `OnceLock`), and the first `active()` read
with nothing set latches `builtin()` into it, so one process never
renders some probes under the default and later ones under the
per-distro policy. A `set_active` after that returns `false`, and the
dispatcher refuses to start (`ConfigInvalid`, "... was already active;
refusing to start") rather than build under the latched default. Unit
tests never call `set_active`, so the global reads as `builtin()`
everywhere in the suite; a test that does runs in its own test binary.

This does **not** violate autobuilder-core's "no probe-specific logic"
rule: `ProbePolicy` is a generic, data-driven renderer keyed by the
probe-name string from the config. The probe-specific knowledge lives
in TOML, not in orchestrator code.

## Reproducibility and provenance

`probes.toml` is a **build input**. Its content hash joins the inputs
that determine a build's identity, exactly like the recipe and the
sources: changing a global flag must invalidate cached artifacts and
show up in provenance, never silently re-flag an unchanged-looking
build. The reproducibility gate continues to compare two runs that
share the *same* `probes.toml`; a policy change is a new build, not a
non-determinism failure.

Because the file is per-distro and *not* in version control, recording
its hash in the build's provenance is not a nicety -- it is the audit
trail. With the recipe and sources, git is the record of what changed;
for the flag policy there is no such record unless something captures
the policy hash. `ProbePolicy::fingerprint()` exposes the SHA-256 of
the policy's source text for exactly this.

Two levels, by cost:

- **Build-log stamp (done).** The dispatcher logs the active policy's
  fingerprint (and whether it came from a file or the builtin default)
  at startup, before any build. That line lands in the job's build
  log, so every build's audit trail names the flag contract that
  produced it.
- **Provenance record (done, schema 7).** The per-build buildroot
  attestation ([`buildroot-attestation.md`](buildroot-attestation.md))
  carries the policy hash as `probe_policy_sha256`, and the policy
  *text* is published content-addressed under `policies/<sha>` so the
  hash resolves to bytes rather than being merely comparable. A
  consumer of the artifact, not just whoever holds the build log, can
  now read and fetch the flag contract that produced it. Schema 7 pins
  every policy including the compiled-in default; on schema 1-6 an
  empty field is legacy and replay cannot verify which default ran.
- **Manifest embed (deferred).** Embedding the pointer in the emitted
  pkg-meta itself -- so the policy is reachable without first resolving
  the provenance stub -- still needs a new provenance section in the
  `pkg-format` wire format (`format.md` is authoritative; the
  struct/parser/writer/canonical-bytes/conformance vectors all follow).
  The canonical embed is a one-line `provenance =` pointer in pkg-meta.
  Lower value now that the record carries the hash, and tracked
  separately.

A build is only reproducible *relative to* the policy it was built
under; the audit trail must name which one.

## Convergence with toolchain-flags.md

`toolchain-flags.md` mandates an x86-64-v2 ISA floor, `-O2
-fno-semantic-interposition`, and a hardening floor -- three distinct
categories. They are now **materialized** as three arch-keyed blocks
applied to every C/C++ probe (autotools, cmake, meson, make) via
`inject_floor = true`, closing the long-standing doc/code drift:

- `[env.baseline.<arch>]` -- the ISA + optimization posture
  (`-march=x86-64-v2`, `-mtune=generic`, `-fno-semantic-interposition`).
  These are **not** hardening flags, so they live in their own block and
  are *not* subject to the `[build] hardening` opt-out -- every package,
  including the toolchain core, builds for the CPU baseline.
- `[env.contract.<arch>]` -- flags whose ELF property the linker
  AND-merges across every input object (`-fcf-protection=full`; on
  aarch64, `-mbranch-protection=standard`). Also *not* opt-outable, for
  a different reason: the opt-out would not be package-scoped. One
  object without the property zeroes it for the whole link, and glibc's
  crt files are inputs to every executable in the distribution.
- `[env.hardening.<arch>]` -- the security floor (`-D_FORTIFY_SOURCE=3`,
  `-fstack-protector-strong`, `-fstack-clash-protection`,
  `-Wl,-z,relro -Wl,-z,now`), opt-outable.
- `[env.lto.<arch>]` -- link-time optimization (`-flto=auto
  -ffat-lto-objects`, `-flto=auto` at link), opt-in per recipe with
  `[build] lto = true` and threaded as `BuildEnv.lto`. Appended after
  hardening and independent of its opt-out.

The values live in one place (the policy data); changing them is a data
edit reviewed against the authoritative doc -- not a 12-crate code
change.

All four blocks are **arch-keyed**: `-march=x86-64-v2` and
`-fcf-protection` (Intel CET) are x86_64-specific, so the engine selects
the block matching the build's target arch and an arch with no block
gets no floor (rather than another arch's invalid flags). Only `x86_64`
is defined today; aarch64 adds `[env.baseline.aarch64]` (its own
`-march`) and `[env.contract.aarch64]`
(`-mbranch-protection=standard`, which AND-merges exactly as CET does)
when it lands -- the "architect now, build later" extension point, as a
pure data edit.

The `make` probe converged last, and in two steps, because a
hand-written Makefile is not a build system the autobuilder drives the
CC step of. It originally injected *nothing*, so its cohort linked with
no build-id at all: `pkg-strip` skipped the `.build-id` symlinks,
`debug` subpackages lost them, and ELF detection (which keys off
`build_id` rather than scanning files) could not see those binaries.
`inject_link` closed that half first, on the reasoning that LDFLAGS has
no makefile-supplied default to clobber.

The compile half was withheld longer because an exported `CFLAGS`
*replaces* a `CFLAGS ?=` default rather than extending it, and dropping
what upstream builds with (`-std=gnu99`, `-D_FILE_OFFSET_BITS=64`) is a
correctness risk, not a cosmetic one. Auditing the cohort with `make -n`
resolved it: those functional flags almost always sit in `CFLAGS +=`
sections or an `ALL_CFLAGS`/`CPPFLAGS` indirection and survive the
injection, so `make` now takes `inject_repro` + `inject_floor` like the
configure-driven probes, with the two residues (a displaced semantic
flag; a Makefile that hard-assigns `CFLAGS`) handled per recipe as
described in `toolchain-flags.md`.

All four C/C++ probes therefore deliver the same floor today. What
distinguishes them is only how much help the recipe has to give.

Two pieces stay outside this policy, both noted in
`toolchain-flags.md`:

- **PIE/PIC** is output-type-dependent (`-fPIE` for executables,
  `-fPIC` for shared objects) and is not expressible as a single global
  CFLAGS token, because CFLAGS does not know the output type and one
  package produces both. It is therefore not a probe-policy flag at
  all: the gcc driver is the only component that knows, so PIE comes
  from `--enable-default-pie` on the toolchain. `probes.toml` stays out
  of it deliberately -- an `inject_pie` probe knob was considered and
  rejected, because a probe does not know the output type either.
- **glibc-hwcaps variants** (v3/v4 optimized library builds) stay
  "architect now, build later" per that doc -- a separate output of the
  same recipe, not a flag-floor change.

The bootstrap rollout is handled by the per-recipe `[build] hardening =
false` opt-out (see "Environment layering"): the toolchain core builds
with the security floor off until it can satisfy FORTIFY, then drops
the opt-out. It never turns off `[env.contract]`, so the CET property
survives the bootstrap.

## Migration

1. **Done.** `ProbePolicy` + the templating engine + the embedded
   `contrib/factory/probes.toml` reproducing *today's* hardcoded flags
   byte-for-byte. The existing per-probe `build_plan` tests are the
   oracle: rendered plans are identical to the pre-migration ones.
2. **Done.** The per-distro wiring: `active()`/`set_active()`/`load()`,
   the dispatcher loading `<config-dir>/probes.toml` at startup, the
   `make init` install-once (cp of the embedded default), and the
   `data/.gitignore` entry. Until a distro edits its installed copy,
   the default *is* current behaviour, so the suite stays green.
3. **Done.** Convert autotools and make (the quirks worth validating:
   the shim and the install-var filter); each `build_plan()` is now one
   line through the engine and holds no flag strings.
4. **Done.** Convert the remaining 10 probes (cmake, meson, cargo, go,
   npm, yarn, pep517, setuptools, maven, gradle). Each `build_plan()`
   is now one line; all 12 probes hold no flag strings. Two engine
   features landed for them: ordered per-probe env (`[[probe.x.env]]`,
   for go/npm/yarn whose env order is observable) and the
   `$jobs_serial` splat (meson's serial-only `-j 1`).
5. **Done (build-log).** The dispatcher stamps the active policy
   fingerprint into the build log. The pkg-meta wire-format embed
   remains deferred (a `pkg-format` change; see "Reproducibility and
   provenance").
6. **Done.** Materialize the toolchain-flags.md floor: arch-keyed
   `[env.baseline]` (ISA/opt, always) + `[env.hardening]` (security,
   opt-outable) + engine `inject_floor` + the per-recipe `[build]
   hardening = false` opt-out, applied to autotools/cmake/meson and (as
   of the make-cohort audit) make. See "Convergence with
   toolchain-flags.md".

A loaded per-distro `probes.toml` **replaces** the policy wholesale --
it is not an overlay on `builtin()`. So a hand-trimmed file must define
every probe a build will use; `build_plan_for` panics (loudly, by
probe name) on a probe absent from the active policy. An overlay
semantics ("define only the probes you override, inherit the rest")
is a possible future refinement, deliberately not taken now to keep
"the file is the whole policy" simple.

## Anti-patterns

- **Per-recipe flags in `probes.toml`.** This file is distribution
  policy. Anything that varies by package belongs in the recipe
  (`[probe_args]`, `[env]`). If a flag is in `probes.toml`, every
  package gets it.
- **Logic in the template.** The engine is substitution + three
  splats, intentionally. No conditionals beyond serial, no loops, no
  arithmetic. A flag that needs real logic stays a (documented) quirk
  in the probe crate -- do not grow the template language to absorb
  it.
- **Probe crates that still hold flag strings after migration.** The
  end state is zero flag literals in any `build_plan()`. A literal
  that survives is either an un-migrated quirk (document it) or a bug.
- **The Ur Project's reference default overriding `toolchain-flags.md`.** The
  doc is authoritative for the flag *values* the shipped default
  materializes. Diverge in the doc first, then in the default. (A
  downstream distro's own `probes.toml` is theirs; the constraint is
  on what the Ur Project ships.)
- **`make` setup clobbering an existing `probes.toml`.** The install
  step is install-once (`if [ ! -f ]`). Regenerating it the way
  `dispatch.toml` is regenerated would silently revert a distro's flag
  contract on the next `make init`. The two files have deliberately
  different idempotency.
- **Committing a live `data/config/probes.toml`.** Only the *default*
  is tracked; the installed file is gitignored and per-distro. A
  committed live file would impose one distro's flags on every clone --
  the exact coupling this design removes.
- **A build whose provenance omits the policy hash.** Since the file
  is not in git, the manifest's recorded `probes.toml` hash is the
  only record of which flag contract produced the artifact. Dropping
  it makes builds irreproducible-in-practice: you cannot tell which
  policy a given artifact was built under.

## See also

- [`toolchain-flags.md`](toolchain-flags.md) -- authoritative for the
  compiler-flag *values* this file materializes.
- [`recipes.md`](recipes.md) -- the per-recipe override surface
  (`[probe_args]`, `[env]`, `[build]`) that layers on these defaults.
- [`autobuilder.md`](autobuilder.md) -- the pipeline that loads the
  policy and dispatches probes.
- [`../components/autobuilder-probes.md`](../components/autobuilder-probes.md)
  -- the `Probe` trait the renderer feeds.
- [`build.md`](build.md) -- sandbox phases, the `/build` pivot, and
  the reproducibility gate this policy is an input to.
