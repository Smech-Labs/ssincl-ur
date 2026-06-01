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

`probes.toml` is **not committed to the urlinux tree.** It is a
per-distro artifact: the urlinux tree ships a *default*, `make` setup
installs it once into `data/config/probes.toml` if absent, and from
then on leaves it alone. A distro built on urlinux's machinery owns
and edits its own copy -- the flag contract is the distro's to set,
not urlinux's to impose. See "Default installation and ownership".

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
| Reproducibility | `-ffile-prefix-map`, `-frandom-seed=0`, `-Wl,--build-id=sha1`, `AR=ar -D`/`RANLIB=ranlib -D` | Injected inconsistently -- only autotools sets the CFLAGS/LDFLAGS pair; each language probe invents its own env |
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
ships in the urlinux tree.

## Default installation and ownership

The tracked **default** is the reference policy compiled into
`autobuilder-core` at `autobuilder-core/src/default_probes.toml` (the
engine embeds it as `ProbePolicy::builtin()` via `include_str!`).
`make init` copies that one file into place, install-once, the way it
generates dev keys -- not the way it regenerates `dispatch.toml`:

```
# in the init target, alongside generate_key():
install_default() {
    if [ ! -f "$2" ]; then cp "$1" "$2"; echo "  installed default $2"; fi
}
install_default "$(REPO)/autobuilder-core/src/default_probes.toml" \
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
`default_probes.toml` -- and it is the same bytes the engine falls
back to when no per-distro file is installed. So a fresh `make init`
install and an un-installed clone build identically; there is no drift
surface between "what ships" and "what the code defaults to." The live
`data/config/probes.toml` is gitignored and never committed
(`data/.gitignore` needs only that one line).

Ownership consequence: a downstream distro forks the default, tunes
its flag contract, and that file is theirs. urlinux ships a sane
reference (the buckets above, byte-for-byte today's behaviour during
migration), and otherwise stays out of the way.

## The file: `data/config/probes.toml`

Four kinds of section: shared substitution `[vars]`, `[tuning]`, the
shared env-injection sets (`[env.repro]`, reserved `[env.hardening]`),
and one `[probe.<name>]` block per probe.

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
# The reproducibility set every compiling probe injects. VALUES are
# governed by toolchain-flags.md; this is the materialization. These
# are APPENDED to the recipe's CFLAGS/CXXFLAGS/LDFLAGS, never replacing
# (see "Environment layering").
[env.repro]
cflags  = ["-ffile-prefix-map=$src=.", "-frandom-seed=0", "-g", "-O2"]
ldflags = ["-Wl,--build-id=sha1"]

[env.repro.vars]
SOURCE_DATE_EPOCH = "$source_date_epoch"

# Reserved, not yet wired: the hardening + ISA floor from
# toolchain-flags.md. Architected here so materializing it later is a
# data change, not a schema change. See "Convergence with
# toolchain-flags.md".
# [env.hardening]
# cflags  = ["-march=x86-64-v2", "-mtune=generic",
#            "-fno-semantic-interposition", "-D_FORTIFY_SOURCE=3",
#            "-fstack-protector-strong", "-fstack-clash-protection",
#            "-fcf-protection=full"]
# ldflags = ["-Wl,-z,relro", "-Wl,-z,now"]
```

### Per-probe blocks

A `[probe.<name>]` block declares the phases the probe runs and, for
each, a `command` plus an `args` template list. Optional `wrapper`
handles a shell shim; optional `[probe.<name>.env]` holds fixed env
vars; `inject_repro` (default true) opts a probe in or out of the
shared `[env.repro]` injection.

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
# propagation. inject_repro = false -- a plain Makefile has no
# autobuilder-controlled CC step, so the recipe supplies any compiler
# flags via [env].
[probe.make]
phases       = ["build", "install"]
inject_repro = false

[probe.make.build]
command = "/usr/bin/make"
args    = ["$jobs_flag", "AR=ar -D", "RANLIB=ranlib -D", "$probe_args"]

[probe.make.install]
command = "/usr/bin/make"
# $probe_args_vars: the VAR=value subset of recipe probe_args (see
# "Reserved runtime variables"). DESTDIR after, so a stray DESTDIR= in
# probe_args can't shadow staging (last make assignment wins).
args = ["AR=ar -D", "RANLIB=ranlib -D", "$probe_args_vars",
        "DESTDIR=$staging", "install"]
```

```toml
# go: install-only, env-heavy, no configure flags.
[probe.go]
phases       = ["install"]
inject_repro = false

[probe.go.install]
command = "/usr/bin/go"
args    = ["install", "-mod=vendor", "-trimpath", "-buildvcs=false", "./..."]

[probe.go.env]
GOBIN       = "$staging/usr/bin"
GOFLAGS     = "-mod=vendor"
GO111MODULE = "on"
CGO_ENABLED = "0"
```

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
- An unknown variable name is a **load-time** error (the policy is
  validated once at pipeline start, not per-build), so a typo can
  never silently render an empty flag.
- Substitution happens before shell-quoting. Each fully-substituted
  `args` token is then single-quoted as one shell word (reusing the
  probes' existing `shell_single_quote`), so a value containing spaces
  or metacharacters can never split into two arguments or inject
  shell. The one exception is the splat tokens below.

### Splat tokens

Three tokens expand to *zero or more* arguments rather than one word:

| Token | Expands to |
|---|---|
| `$probe_args` | every entry of the recipe's `[probe_args].<this-probe>`, each its own shell word |
| `$probe_args_vars` | the `VAR=value`-shaped subset of `$probe_args` (no leading `-`, contains `=`) -- the make-install propagation rule, now data |
| `$jobs_flag` | `-j<jobs>` when not serial, nothing when serial |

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
| `$jobs` | `[tuning].jobs`, or `1` when the recipe is serial |
| `$jobs_flag` | derived from `$jobs` + serial (splat above) |

`$prefix`, `$sysconfdir`, `$localstatedir` come from `[vars]`;
everything else above is runtime. This keeps the policy file free of
machine- and run-specific paths, so it stays reproducible and
reviewable.

## Environment layering

A probe's final `BuildPlan::env` is composed in this fixed order
(later entries shadow earlier ones for the same key, except the
CFLAGS-family special case):

1. `[env.repro.vars]` -- `SOURCE_DATE_EPOCH`. Always.
2. **CFLAGS/CXXFLAGS/LDFLAGS repro injection**, only when the probe's
   `inject_repro = true`. The `[env.repro].cflags` list is *prepended*
   to any recipe-supplied CFLAGS so the recipe's flags can shadow a
   default where the option is later-wins (`-O0` after `-O2`); when
   the recipe sets no CFLAGS, the repro list stands alone. Same for
   LDFLAGS. This preserves today's autotools behaviour exactly,
   generalized to any opted-in probe.
3. `[probe.<name>.env]` -- the probe's fixed env (`CGO_ENABLED=0`, ...).
4. Recipe `[env]` -- replaces (does not append to) any key above, per
   `recipes.md`. Reproducibility-reserved keys (LANG, TZ, PATH,
   DESTDIR, SOURCE_DATE_EPOCH) are still rejected at recipe-parse time.

The CFLAGS prepend-and-shadow rule is the one place env composition is
not plain last-wins; it is called out explicitly because it is the
behaviour recipes already depend on (see `compose_repro_env` in the
autotools probe today).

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
    /// Parsed-once reference policy (the embedded default_probes.toml).
    pub fn builtin() -> &'static ProbePolicy;
    /// The active policy: what a caller set, else builtin().
    pub fn active() -> &'static ProbePolicy;
    /// Install the per-distro policy, once per process. true if set.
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

`set_active` is set-once (a `OnceLock`): a daemon that also runs an
in-process worker stays consistent, and tests never call it, so the
global reads as `builtin()` everywhere in the suite (no cross-test
pollution).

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
- **Manifest embed (deferred).** Embedding the fingerprint in the
  emitted pkg-meta itself -- so a *consumer* of the artifact, not just
  the build log, can read which policy built it -- needs a new
  provenance section in the `pkg-format` wire format (`format.md` is
  authoritative; the struct/parser/writer/canonical-bytes/conformance
  vectors all follow). That is a foundation-crate format change, out
  of scope for the probe work and tracked separately.

A build is only reproducible *relative to* the policy it was built
under; the audit trail must name which one.

## Convergence with toolchain-flags.md

`toolchain-flags.md` mandates an x86-64-v2 ISA floor, `-O2
-fno-semantic-interposition`, and a hardening floor -- and today the
probes implement almost none of it (autotools injects only the repro
trio plus `-g -O2`). That is live doc/code drift. This design does not
fix the drift by itself, but it provides the single place the policy
becomes data: the reserved `[env.hardening]` block. Materializing the
toolchain-flags.md floor then becomes a data edit to `probes.toml`
plus flipping `inject_hardening`, reviewed against the authoritative
doc -- not a 12-crate code change. Sequencing the actual rollout
(which the toolchain-flags.md "architect now, build later" posture
governs) is out of scope here; the schema is the enabler.

## Migration

1. **Done.** `ProbePolicy` + the templating engine + the embedded
   `default_probes.toml` reproducing *today's* hardcoded flags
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
6. Only after all 12 are converted and green: consider materializing
   the `[env.hardening]` floor per the section above.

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
- **urlinux's reference default overriding `toolchain-flags.md`.** The
  doc is authoritative for the flag *values* the shipped default
  materializes. Diverge in the doc first, then in the default. (A
  downstream distro's own `probes.toml` is theirs; the constraint is
  on what urlinux ships.)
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
