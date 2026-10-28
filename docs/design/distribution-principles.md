# Distribution principles

The non-negotiable design commitments of the Ur Project. Every recipe,
every composition, every tool decision must be consistent with
these. When designer is uncertain, default to the principle, not
upstream's preference.

Aesthetic preferences live in [`vision.md`](vision.md). This doc
is for choices that propagate into every recipe -- the rules
that make the Ur Project *the Ur Project* rather than a Yet Another Distro.

## How to read this doc

Each principle has a stable slug (kebab-case anchor), a one-line
imperative, a "why," and an "applies to" pointer. Slugs are
citable from patch headers, recipe overrides, and block detail.
Numbering is avoided so insertions don't renumber the world; the
slug is the stable reference.

When a principle and an upstream convention disagree, the
principle wins. Carry a patch. Note it in the recipe's
`recipe.toml`. If the patch is large or the upstream gap is
permanent, surface it as a block.

---

## Init and service management

### `init-systemd-only`. systemd is the only init system.

**Why:** systemd's primitives (sysusers, tmpfiles, preset,
factory, units, generators) are what make the Ur Project's
no-scriptlets install model possible. There is no fallback to
sysvinit, OpenRC, runit, or s6. Recipes that ship init scripts
strip them at install-classify time.

**Applies to:** packaging anything with a service. Convert
sysvinit -> systemd unit; do not ship both. Reject `--with-sysv`
configure flags on principle, not on need.

### `enable-via-preset`. systemd-preset is the only enable mechanism.

**Why:** the package's job is to install the unit. The
*distribution's* job is to decide what's enabled. Mixing those
two leaves "default-on" services scattered across recipes.

**Applies to:** any recipe whose upstream `make install` runs
`systemctl enable`. Strip it. Add a preset drop to the
distribution-level preset tree if the service should be on by
default.

**Default is off.** The systemd package ships `99-default.preset`
with `disable *`, so a unit no preset names stays disabled. A unit
with an `[Install]` section that should run by default needs an
`enable` line in its own package's
`/usr/lib/systemd/system-preset/<NN>-<pkg>.preset`; an opt-in
daemon needs nothing, though a `disable` line records the choice.
Upstream installs that catch-all for the initrd only. Without it,
systemd enables any unit no preset names, and until 2026-10-23
every packaged unit was enabled on install. The trigger presets
with `--preset-mode=enable-only` ([`triggers.md`](triggers.md)),
so a new `disable` reaches fresh installs and newly added units,
never a host that already enabled the unit.

### `no-scriptlets`. No scriptlets, ever.

**Why:** install-time code is a security risk, a reproducibility
hazard, and a class of compatibility break that doesn't exist if
the install is pure file placement. The fixed system-level
trigger ruleset (cache regen) plus sysusers/tmpfiles/preset/
factory replaces what scriptlets historically did.

**Applies to:** every recipe. If upstream's install needs to
"do something," push it upstream as a sysusers/tmpfiles drop,
or as service first-run logic.

---

## State boundary

### `usr-immutable`. /usr is immutable and regenerable.

**Why:** the slice / OCI / disk-image composition shapes rely on
/usr being content-addressable and write-once. Anything that
writes to /usr at runtime breaks the immutability contract.

**Applies to:** services that "cache" generated files. They
write to /var/cache or /run, never to /usr. Reject upstream
defaults that put state in /usr/share/<app>/.

### `stateless-etc`. /etc belongs to the administrator; the distribution writes nothing there.

**Why:** a vendor file in /etc is frozen the moment it lands. A
later /usr ships a new default and the machine never sees it, and
an image update has to three-way merge every such file. When /etc
holds only what the admin wrote, an update replaces vendor
defaults in /usr and has nothing in /etc to merge, and
`rm -rf /etc/<app>` is a factory reset. This is Clear Linux OS's
"stateless" model. [`stateless.md`](stateless.md) has the full
rule, the examples, and the hard cases (nsswitch, nss_files,
ld.so.cache, resolv.conf).

**Applies to:** every recipe. No payload path under /etc, no
tmpfiles.d line targeting /etc (`C`, `L`, `f`, `d`, any type), no
/usr/share/factory/etc. Programs read compiled-in defaults, then
upstream's vendor dir (/usr/lib/..., /usr/share/...), then
/usr/share/defaults/etc/<path>, with /etc consulted first as the
override. Where upstream reads only /etc, carry the fallback
patch. Generated caches go to /var/cache, never /etc. Machine
identity (machine-id, host keys) and files a tool writes at the
admin's request are the only other residents. Accounts are an
open decision; see [`stateless.md`](stateless.md).

### `var-regenerable`. /var is regenerable runtime state.

**Why:** /var being treated as durable-but-rebuildable means
backups are clearer (back up the data you care about, not the
caches) and slice-based composition can wipe-and-rebuild /var
without losing user intent.

**Applies to:** services. If a service stores something it
genuinely cannot regenerate (mail spool, database files), the
recipe documents that explicitly. If the service stores caches /
indexes / generated content, tmpfiles populates it from
factory; service handles regen on its own.

### `run-ephemeral`. /run for truly ephemeral state.

**Why:** what's in /run dies at reboot. Use it. Don't ship
recipes that work around lack of tmpfs lifetime by writing PID
files into /var.

**Applies to:** services with runtime sockets, pidfiles, lock
files. tmpfiles drop -> /run/<app>; service uses it.

---

## Toolchain and language

### `toolchain-rust-lua-only`. Rust + lua-5.4 only in the toolchain. No Python.

**Why:** every Python dependency in a toolchain is a transitive
liability (interpreter version pinning, pip/venv leakage, slow
startup, ImportError-at-runtime debugging). Rust + a hand-bound
Lua C API is sufficient and decisively bounded.

**Applies to:** the Ur Project toolchain itself (pkg-*,
autobuilder-*, dispatch, designer) -- the code that *builds* the
distribution. That code is Rust + lua-5.4, with minor
shell/Makefile carve-outs; no Python interpreter is a build or
runtime dependency of any of our tools.

**Does NOT apply to:** distribution *content* that is itself about
Python. Packaging Python itself, Python-ecosystem software, and
setup.py / PEP-517 builds are all fully in scope -- that is normal
distribution work, not a rule violation. The autobuilder ships
probes (setuptools, pep517) for exactly this.

**The operative test:** do not insert a Python script (or a
Python build/runtime dependency) into a recipe *unless the package
relates to Python packaging* -- i.e. the package is Python, a
Python module, or genuinely requires Python to build upstream. A
gratuitous Python helper bolted onto an otherwise Python-free
package is a rule violation; Python in a Python package is not.
The rule is "no *gratuitous* Python," not "never touch anything
Python-shaped." It never blocks legitimate Python-packaging work.

### `manifest-not-hand-authored`. The package format is not hand-authored.

**Why:** the TOML schema for `.pkg-meta` is optimized for
cheap-to-emit, not pleasant-to-read. Humans nudge via recipe
overrides; the autobuilder emits manifests.

**Applies to:** designer. Designer never asks a human to edit a
manifest. Humans edit recipes; manifests are mechanical output.

---

## Filesystem layout

### `fhs-canonical-paths`. FHS paths are canonical.

**Why:** `/usr/bin/foo` lives at `/usr/bin/foo`. Nix-style
hashed paths fragment the install surface and break the "every
binary is at the path it was named" contract that operators
expect. Composition can produce other shapes downstream; the
canonical artifact is FHS.

**Applies to:** every recipe. Patch upstreams that hardcode
unusual paths. Reject `--prefix=/opt/<app>/` configures.

### `usr-merged`. /usr-merged. /bin = /usr/bin, /lib = /usr/lib, etc.

**Why:** the split is historical and breaks slice composition.
We start /usr-merged; we never carry the compat symlinks beyond
what glibc and a few legacy tools demand.

**Applies to:** every recipe. Files install under /usr/.
Recipes that produce /bin/<x> get classified to /usr/bin/<x>;
the symlink is a runtime concern of compose-fhs, not a recipe
concern.

### `sbin-distinct`. /usr/sbin is a real directory; sbin is not merged into bin.

**Why:** /usr-merge collapses /bin into /usr/bin, but the bin/sbin
split is orthogonal and worth keeping. /usr/sbin holds
administrative tools that require root (often CAP_SYS_ADMIN) and
have no purpose on an unprivileged user's $PATH; keeping them off
the default user PATH is a small but real least-surprise and safety
win. The split is widely mismanaged upstream (binaries land on the
wrong side), but that is a reason to classify carefully, not to drop
the distinction.

**Applies to:** the filesystem recipe ships /usr/sbin as a real
directory and /sbin -> /usr/sbin (never /usr/sbin -> /usr/bin).
Recipes install admin tools under /usr/sbin (e.g. glibc's ldconfig
and sln via rootsbindir=/usr/sbin). The classifier keeps the
/usr/sbin/** -> bin rule; /usr/sbin is a distinct path, not a
symlink into /usr/bin.

---

## Kernel

### `kernel-streams-not-singleton`. The kernel is a family of streams, not one package.

**Why:** different deployment shapes have different kernel
priorities. A bare-metal server wants LTS stability; a cloud VM
wants a minimal, virtio-oriented build with smaller attack
surface; a developer workstation wants mainline drivers for new
hardware. Pinning one canonical "the kernel" forces a tradeoff
that the architecture
([`one-artifact-many-shapes`](#one-artifact-many-shapes))
was specifically designed to avoid. Streams sit alongside each
other as separate recipes; composition picks one.

**Applies to:** kernel packaging from day one. The package name
disambiguates the stream (`kernel-lts`, `kernel-main`,
`kernel-vm`); the same path-component identity rules
([`version-no-epoch-no-dash`](#version-no-epoch-no-dash)) apply.
No "default kernel" symlink that hides which stream is
installed; the composition target's recipe registry pins the
stream explicitly.

**Initial streams:**

| Stream         | Source               | Use case                              | Config bias                          |
|----------------|----------------------|---------------------------------------|--------------------------------------|
| `kernel-lts`   | latest LTS tag       | Servers, appliances, slow-changing    | Broad hardware, conservative options |
| `kernel-main`  | latest stable tag    | Workstations, dev hosts               | Broad hardware, current features     |
| `kernel-vm`    | latest LTS or stable | Cloud / hypervisor guests             | virtio + minimal driver set, no fb   |

Future streams (not in v0; add when there's a deployment target
that needs them):

- `kernel-hardened` -- KSPP-style hardening, performance trade-offs accepted.
- `kernel-rt` -- PREEMPT_RT, real-time workloads.
- `kernel-edge` -- bleeding-edge rc kernels for hardware enablement testing.

Each stream is a recipe like any other, with its own
`recipe.toml`, its own `[[source]]` block, its own config delta
([`kernel-config-per-stream`](#kernel-config-per-stream)), and
its own release cadence.

### `kernel-config-per-stream`. Each kernel stream owns its config.

**Why:** a shared base kernel config with per-stream overlays
sounds tidy on paper and is a maintenance trap in practice -- the
"base" config drifts toward whichever stream the maintainer
touches most, and the others quietly inherit choices that don't
fit them. Each stream's config is the source of truth for that
stream. Cross-stream config diffs are a review tool, not a
build artifact.

**Applies to:** every kernel recipe. Config lives in the recipe
tree (e.g., `recipes/kernel-lts/config.x86_64`), not in a shared
location. autobuilder-probes treats the kernel as a special
build system (custom probe), and the probe reads the recipe's
config verbatim -- no `make defconfig + patches` chain.

### `kernel-in-tree-modules-only`. Only in-tree modules ship.

**Why:** out-of-tree modules are a licensing and maintenance
liability category the Ur Project deliberately avoids. ZFS (CDDL/GPL
conflict), NVIDIA (proprietary), DKMS-style stacks generally --
they fight the signed-manifest, reproducible-build, declarative-
install model on every axis. If the kernel doesn't ship it,
The Ur Project doesn't ship it.

**Applies to:** every kernel recipe. No `kmod-*` subpackages,
no packaged out-of-tree module sources, no module signing exceptions
for third-party blobs. Hardware that requires a proprietary module is
unsupported.

**Exception: the DKMS tool itself ships, best effort.** A user may
build their own out-of-tree modules locally. The `dkms` package finds
the kernel build tree under `/usr/src/linux-<kver>` and installs into
the writable overlay boot-manager stacks over `/lib/modules/<kver>`,
so the signed kernel image is never touched. No module source is
packaged, nothing in the distribution depends on a DKMS-built module,
and a kernel update that breaks a local module build is not a
distribution bug.

---

## Patches and upstream relationship

### `patches-unify-not-fork`. Patches unify; they do not fork.

**Why:** a distro-specific patch is technical debt that
compounds every upstream release. A unifying patch is one that
moves the Ur Project *closer* to upstream's idiom, or pushes upstream
closer to ours. Forking patches create permanent maintenance
liability.

**Applies to:** every patch in `patches/`. Classes in
preference order:

1. **Backport from upstream HEAD.** Upstream has already
   accepted the fix; we just want it sooner. No long-term
   carrying cost.
2. **Proposed upstream.** Submitted, awaiting merge. Note the
   upstream PR/MR URL in the patch header. Drop the patch when
   it lands.
3. **Distribution-specific necessity.** Required by an Ur Project design
   choice that upstream will never accept (e.g., stripping
   sysvinit). Note the principle slug in the patch header
   (`Required by init-systemd-only`).
4. **Workaround for an upstream bug we haven't reported yet.**
   Treat as TODO. Patch header carries `UR-TODO: report
   upstream`.

Patches in class 4 should be rare. Designer surfaces a block
when about to create one and there's no upstream issue link in
sight.

### `patch-header-rationale`. Patch headers carry rationale, not just diff.

**Why:** "why" survives rebases; "what" is in the diff.

**Applies to:** every patch file. Header format (free-form, but
must include):

```
Subject: <one-liner>
Origin: <upstream-commit-sha | upstream-PR-url | ur>
Reason: <one paragraph; references a principle slug or upstream bug>
Drop-when: <upstream-version | "<principle-slug> permanent" | "never">
```

---

## Versioning and naming

### `version-no-epoch-no-dash`. No epoch in versions. No `-` as separator.

**Why:** epoch is almost always used incorrectly when used at
all; `-` is ambiguous as both a separator within name and within
version. Path-component identity
(`<name>/<subpkg>/<ver>/<rel>/<arch>`) is unambiguous and
CDN-natural.

**Applies to:** every recipe. Recipes that name an upstream
with `-` in its name must pick a single canonical replacement
(usually concatenation; sometimes `_`). Document the rename in
`recipe.toml`. How a downgrade (a version that sorts lower than
what shipped) is handled without epoch: [`downgrades.md`](downgrades.md).

### `classify-mechanical`. Subpackage split is mechanical, not editorial.

**Why:** the classify ruleset (bin / lib / dev / staticdev /
doc / man / info / lang / debug / data) is fixed and applied
uniformly. Editorial subpackage splits create exceptions that
compose-time conflict checking can't easily reason about.

**Applies to:** every recipe. Overrides in the recipe's
`[classify]` table exist for genuine ambiguity, not for "I think
this should be a different package."

---

## Trust

### `trust-cryptographic`. Trust is cryptographic, not procedural.

**Why:** signature over canonical manifest bytes is verifiable
by anyone. "I trust the maintainer's process" is not. Every
package signed; every payload hash in the signed manifest; every
build reproducible from source.

**Applies to:** every recipe. Recipes do not bypass signing.
Reproducibility-gate failures block promotion.

### `reproducibility-as-recovery`. Reproducibility is the recovery path.

**Why:** if the signing key is compromised, anyone with the
source can rebuild and verify the published bytes. That's the
backstop. It only works if reproducibility is real, not
aspirational.

**Applies to:** every recipe. SOURCE_DATE_EPOCH respected.
Build-system flags that introduce non-determinism (parallel
compile orderings producing different .a archives, embedded
build paths, embedded hostnames) get patched out.

---

## Composition

### `one-artifact-many-shapes`. One canonical artifact, many deployment shapes.

**Why:** FHS install, slice, OCI image, disk image -- these are
*output formats*, not separate pipelines. compose-core owns the
common path; backends differ only in materialize/triggers/
finalize.

**Applies to:** any new composition target. Don't add a fifth
backend by forking compose-core; add a Materializer impl.

---

## Federation

### `derivatives-first-class`. Derivatives consume signed bytes verbatim; they don't rebuild the world.

**Why:** an architecture that forces every downstream to rebuild
and re-sign everything is one that doesn't actually get
downstreams. TUF targets delegation, the repo on-disk shape, and
the catalog's `[[upstream_repo]]` primitive are designed so a
derivative reuses upstream's signed bytes, overrides what it
wants, and runs build-farm capacity proportional to what it
actually owns. Per-package provenance remains visible to the end
user via the original signing key, not laundered through the
derivative's key.

**Applies to:** TUF metadata (must support delegation, not just
flat targets); catalog schema (`[[upstream_repo]]`,
`delegate_into`, `delegate_prefixes`, `priority` remain first-
class entries); recipe and image registries (federated shape and
`repo_snapshot` pinning must accommodate unified views across
multiple upstreams); the on-disk release-repo layout (delegated
targets files live alongside the derivative's own). When
extending any of these, the test is: *could a derivative still
consume this without re-signing every byte?* See
[`federation.md`](federation.md) for the v1 design.

---

## Anti-patterns

- **Carrying a distro-specific patch with no rationale.**
  See [`patches-unify-not-fork`](#patches-unify-not-fork),
  [`patch-header-rationale`](#patch-header-rationale).
- **Recipes that install to /etc or /var directly.**
  See [`stateless-etc`](#stateless-etc),
  [`var-regenerable`](#var-regenerable).
- **Seeding /etc from tmpfiles or /usr/share/factory.**
  See [`stateless-etc`](#stateless-etc).
- **A service that writes to /usr at runtime.**
  See [`usr-immutable`](#usr-immutable).
- **Recipes that ship sysvinit scripts "for compatibility."**
  See [`init-systemd-only`](#init-systemd-only),
  [`enable-via-preset`](#enable-via-preset).
- **"This package needs a scriptlet for X."**
  See [`no-scriptlets`](#no-scriptlets).
- **Subpackage exceptions for aesthetic reasons.**
  See [`classify-mechanical`](#classify-mechanical).
- **Reproducibility gate yellow-lighted "just this once."**
  See [`reproducibility-as-recovery`](#reproducibility-as-recovery).
- **One kernel package that tries to serve every deployment shape.**
  See [`kernel-streams-not-singleton`](#kernel-streams-not-singleton).
- **Shared kernel base config with per-stream overlay patches.**
  See [`kernel-config-per-stream`](#kernel-config-per-stream).
- **Packaged out-of-tree kernel modules (DKMS module packages,
  proprietary blobs).**
  See [`kernel-in-tree-modules-only`](#kernel-in-tree-modules-only).
- **Re-signing upstream bytes into a derivative repo instead of
  delegating.**
  See [`derivatives-first-class`](#derivatives-first-class),
  [`federation.md`](federation.md).
