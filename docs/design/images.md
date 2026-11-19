# Images

An **image** is a per-deployment-shape config that tells the composition
pipeline what packages to compose, with what backend, into what artifact.
An **image registry** is a named collection of images that an automated
runner walks to produce a coherent set of deployable artifacts (e.g.,
the GNOME desktop bundle, the minimal cloud image, a stack of developer
slices).

Where a recipe is "how to build one upstream into a package," an image
is "how to compose N packages into one deployable shape." This document
is the peer to [`recipes.md`](recipes.md) for the composition side.

This document covers:

1. The per-image directory shape (`composition.toml`, optional drop-in
   dirs, `STATUS.toml`).
2. Image-registry shape -- how the runner enumerates N images, and
   whether it pins them to a repo snapshot or lets each descriptor
   name its own repos.
3. The seam into the `compose-*` backends.

Where composed artifacts go once they exist -- the published store,
its manifest, its signature and its retention -- is
[`image-store.md`](image-store.md).

Anything about a backend's internal pipeline lives in
[`composition.md`](composition.md) and the per-component docs in
`docs/components/compose-*.md`. Those are authoritative for backend
behavior; this doc only specifies the declarative input.

What a `type = "disk"` descriptor has to get right beyond the schema --
console ordering, `rootwait`, where the kernel modules come from, how a
seed reaches the guest -- is
[`bootable-images.md`](bootable-images.md).

## Per-image directory shape

```
images/<name>/
+-- composition.toml
+-- STATUS.toml
+-- README.md
+-- triggers.d/           (optional, rarely used)
+-- firstboot.d/          (optional, disk and oci kinds only)
```

### `composition.toml`

Identity and type first; packages next; backend-specific config in its
own table. `pkg compose --composition=<file>` reads it and dispatches on
`[composition].type`, so the descriptor is self-describing and needs no
backend subcommand.

The table was `[image]` with a `kind` field in the first draft of this
document. Renamed to `[composition]`/`type` before anything was written
against it, so there is one vocabulary rather than a file called a
composition whose contents call it an image.

```toml
[composition]
name        = "gnome-desktop"
description = "GNOME 46 desktop session, base slice"
type        = "slice"                # slice | disk | oci | wsl | pkgtar | fhs | pins | squashfs
arch        = "x86_64"
version     = "2026.05"

# Where packages come from. Chain order is file order, LOWEST precedence
# first, matching the `consumes` edges a guest bakes into /etc/pkg/repos.d.
# Same shape as an /etc/pkg/repos.d drop-in, because a composition and a
# running system answer the same question. Omit entirely to fall back to the
# command line (--repo / --repos-dir / --repo-url).
#
# Trust is per repo because it is per repo in reality: Base and Common are
# signed by different keys. An entry that names no key trusts every key its
# repo's verified root chain enrolled for the targets role, walked forward
# from its tuf_root anchor (a path repo's from its own metadata/1.root.json).
# That covers a clerk rotation with no edit here, and packages a retired
# clerk signed stay composable while they are published, as long as the
# anchor predates that clerk. An explicit key replaces the walk for that repo.
[[repos]]
name           = "Base"
path           = "/data/repo/Base"
trust_key_file = "/data/keys/stage-dev.pub.hex"

[[repos]]
name      = "Common"
path      = "/data/repo/Common"
trust_key = "543df494..."          # hex, or trust_key_file = "..."
# A trust_key_file holds one key per line (# comments allowed): after a
# signing-key rotation it lists every key that signed a package still published.
```

A repo can also be named rather than spelled out. A string entry takes the
repo of that name from the configured `repos.d` (`--repos-dir`), together
with every repo it consumes, transitively, and trusts their root chains:

```toml
# A top-level key, so it goes above [composition]; after a table header it
# would belong to that table.
repos = ["Dev"]                      # Dev, and the floor it consumes
```

Under the dispatcher, a descriptor that names a repo composes against a
`repos.d` the daemon writes from its topology: every native repo as a `path`
repo, every federated one as `url` plus its pinned `tuf_root`, each consuming
its `buildroot_repo`. So `repos = ["Dev"]` resolves Dev over Sandcastle-Common
over Sandcastle-Base with no key or URL in the file. A descriptor with only
tables, or no repos at all, resolves exactly as before. Without
`[[repos]]` and without `--trust-key`, the keys come from walking the
command line's configured chain the same way. Named and table entries may
be mixed in one inline array.

```toml
[packages]
# Names match the `name` field of pkg-meta manifests. Subpackage
# selection is implicit; pkg-resolve expands the closure.
needed = [
    "gnome-shell",
    "gnome-control-center",
    "gnome-terminal",
    "mutter",
    "gtk4",
]

# Optional. Hard-cuts a transitive dep that pkg-resolve would
# otherwise pull in. Use sparingly -- prefer fixing the upstream
# Requires edge at the recipe level.
excluded = []

# Optional. Subpackage selectors added to every bare name and set
# member, as pkg.toml's [install] include_subpkgs is on a machine.
include_subpkgs = ["lang"]
```

Backend-specific tables. Exactly one is required, matching `[composition].type`:

```toml
[slice]
mode = "additive"                    # base | additive
base = "os-base@2026.05"             # image ref, required for additive

[disk]
size_mib         = 4096
esp_mib          = 512               # holds the kernel, bootloader, BLS entries
firmware         = "uefi"            # uefi | bios | hybrid
bootloader       = "systemd-boot"    # systemd-boot | grub
filesystem_root  = "ext4"            # ext4 | xfs | btrfs | erofs
encrypt_root     = "luks2"           # optional; --target only, passphrase on stdin
overlay_size_mib = 256
esp_label        = "ESP"
root_label       = "ur-root"
machine_id       = "0ec1a5d4b7f24c0e9a3b6d8f10245c37"
cmdline          = "root=PARTUUID=... rw console=ttyS0,115200"

[oci]
layer_strategy = "merged"            # merged | per-slice
labels         = { "org.opencontainers.image.source" = "..." }

[squashfs]                           # optional; absent means all defaults
compression    = "gzip"              # gzip | xz | zstd | lz4 | lzo
level          = 9                   # gzip, zstd and lzo only
block_size_kib = 128                 # power of two, 4..=1024

[pkgtar]
# No extra config; the closure is the bundle.

[fhs]
# No extra config; the live system is the target.
```

#### `[packages]`

- `needed` is a flat list of Ur Project package names. pkg-resolve walks
  the closure (manifest -> Requires -> manifests) against the repo
  snapshot pinned by the registry. Subpackage selection is automatic.
- A `needed` entry may be a **set reference** `+name` instead of a
  package name (`needed = ["+gnome-desktop", "extra-tool"]`). It is
  unioned across the pinned snapshot's chain and expanded to member
  names before the closure walk, exactly as [`package-sets.md`](package-sets.md)
  specifies. Because an image must be deterministic, a set member that
  no repo in the chain pins is a **compose-time error** here -- the
  interactive `pkg install` "held and reported" leniency does not apply
  to composition.
- `include_subpkgs` widens what a bare name (or a set member) takes,
  with the selector grammar of pkg.toml's `[install] include_subpkgs`:
  a bare class (`lang`) takes that class and every variant of it, a
  `class/variant` (`lang/de`) only that variant. A selector a name does
  not ship is skipped, not an error, so `["lang"]` is how an image says
  "every translation" without listing thousands of `name/lang/xx`
  entries. An explicit `name/subpkg` entry is unaffected. It governs the
  compose only: the composed system's own pkg reads its own
  configuration, and keeps what was composed because the sweep is
  name-level.
- `excluded` removes a package the closure walk would otherwise have
  pulled in. Compose-time error if an excluded package is also a hard
  Requires of something still in the closure.
- Versions are not pinned at the image level. Resolution against the
  registry's pinned `repo_snapshot` is the answer -- same rationale as
  recipes.md not pinning in `[build_deps]`, and the same rationale sets
  do not pin versions.

#### `[slice]`

`base = "<name>@<version>"` references another image in the same
registry. Required for `mode = "additive"`. The runner validates that
the base image was composed against the same `repo_snapshot` the
current run is reading from. Per-path conflict checks (every path
owned by exactly one slice) happen at compose time per
[`composition.md`](composition.md).

#### `[disk]`

The kernel and initramfs must appear in the resolved closure (either
directly in `[packages].needed` or transitively). `bootloader = "grub"`
is supported only for BIOS legacy; new designs default to
systemd-boot + UEFI.

`filesystem_root` takes `ext4`, `xfs`, `btrfs` or `erofs`. The first three are
**what compose-disk builds today**: a single writable root, the Milestone A
shape that boots. `btrfs` is the one with structure -- `/` is the `@`
subvolume and `/home` is `@home`, the names grub-btrfs, snapper and timeshift
expect -- and it is the one whose `cmdline` must carry both
`rootflags=subvol=@`, since with no initramfs that is the only channel naming
the subvolume that is root, and `rootfstype=btrfs`, since mount data is
filesystem-specific and a kernel told no type offers `subvol=@` to every
filesystem it has, failing on the first that does not understand it rather
than trying the next. `xfs` names its type for the same reason; `ext4` needs
neither. `xfs` grows onto a larger medium and can never be shrunk back, which
constrains nothing here because nothing shrinks a root. `erofs` is the spec
layout (signed read-only `/usr` + writable `/etc`,`/var`) and is still
scaffold, so an image asking for it is refused by name rather than silently
given ext4. `overlay_size_mib` applies only to `erofs`.

**`xfs` and `btrfs` are refused for an image file and allowed only for a
device target.** Neither is byte-reproducible with the packaged xfsprogs
7.1.1 and btrfs-progs 7.1, and not for want of pinning: mkfs.xfs draws every
inode's `di_gen` from `getrandom(2)` with no knob to seed it, and mkfs.btrfs
generates a `chunk_tree_uuid` and a UUID per subvolume and stamps the wall
clock into the objects it invents, reading no `SOURCE_DATE_EPOCH`. Everything
with a knob is pinned and both superblocks are stable, but roughly 2 KiB per
512 MiB still moves between two builds of the same closure.

The line is drawn at the target rather than at the filesystem because that is
where the gate's purpose runs out. Byte-identical rebuilds exist so a third
party can take a published artifact and confirm it matches its source; an
image file is exactly such an artifact, and the image store carries it. An
install is not: nobody rebuilds the disk in a laptop and diffs it, and there
is no artifact to verify. So `pkg compose --target <device>` accepts all four,
and a composition producing a file accepts only `ext4` and `erofs`.
compose-disk enforces this, so a descriptor cannot opt out of it. Closing the
gap for real needs upstream work in xfsprogs and btrfs-progs.

`encrypt_root = "luks2"` puts a writable root inside a LUKS2 volume. It is
for `--target` only: every copy of a published image would share one key, so
an encrypted image file protects nothing, and compose-disk refuses it, along
with an erofs root and a guest without `initrd = "dracut"`. The descriptor
names only the scheme; the passphrase is never in it and reaches `pkg
compose` on stdin (`docs/components/pkg-cli.md`, "Encrypted installs").
Absent means no encryption. See `docs/components/compose-disk.md`, "An
encrypted root is for an install only".

`esp_mib` is sized independently of the disk because the ESP carries the
kernel -- 16 MiB of it -- alongside the bootloader and the BLS entries.

`format` is what the artifact is published as: `qcow2` (the default) for a
VM, `raw` for a medium written byte for byte, or `iso` for a hybrid ISO9660
image that boots as a CD and from a stick. `iso` requires
`filesystem_root = "erofs"`, takes `root_label` as the ISO volume id the
cmdline's `root=live:LABEL=` must name, ignores `size_mib` and `esp_mib`,
refuses a `[seed]`, and with `firmware = "hybrid"` adds isolinux for BIOS.
See [`bootable-images.md`](bootable-images.md), "The hybrid ISO".

`cmdline` is not optional in practice for any writable root + UEFI. These
images carry no initramfs, and a bare kernel cannot resolve a filesystem label
(that needs udev), so the root must be named by `PARTUUID` -- and for `btrfs`
the cmdline must also carry `rootflags=subvol=@`, which compose-disk refuses
to compose without. `machine_id` is pinned because
it is boot-manager's default entry token: leaving it to chance renames every
BLS entry on each rebuild and breaks the reproducibility contract below.

#### `[oci]`

`merged` produces a single OCI layer from the flat closure.
`per-slice` is valid only when the image's input is itself a stack of
slices; that variant is deferred until cross-image slice composition
lands (see "What's deliberately not here").

#### `wsl`

No backend table and no knobs. A `wsl` composition is the `oci` merged
layer delivered as WSL takes a distribution: the same staged tree, the
same prebaked triggers and package database, written as one
deterministic gzip tar with a `.wsl` extension instead of an image
layout. `wsl --import` and `wsl --install --from-file` both take it.

There is no kernel, initramfs or bootloader in it: WSL supplies the
kernel and injects its own `/init`. What makes the tree behave as a WSL
distribution -- `/etc/wsl.conf`, `/etc/wsl-distribution.conf`, the
first-run account script, units conditioned off under WSL -- is package
content (`wsl-setup`), not composer code, so the descriptor names it in
`[packages].needed` like anything else. `/etc/resolv.conf` must not be
in the tree; WSL writes it.

#### `[squashfs]`

A `squashfs` composition is one read-only squashfs image of the whole
root filesystem, published as a single `.squashfs` file. It is for systems
that boot a squashfs root through their own initramfs and update by
replacing the image file: appliance operating systems that keep
`<name>-<version>.squashfs` on a data volume, and live media that
loop-mount their root. The backend builds the root image and nothing else:
no bootloader, partition table, initramfs or ISO, and no signature --
consumers sign with their own release keys after publication. A consumer
free to choose its root filesystem should use `slice` or `disk` with
`filesystem_root = "erofs"`. Spec:
[`compose-squashfs.md`](../components/compose-squashfs.md).

The table is optional and every key in it is optional; absent means gzip
at mksquashfs's own level in 128 KiB blocks, which any kernel with
`CONFIG_SQUASHFS` reads. `level` is refused for `xz` and `lz4`, and
outside 1..=9 (gzip, lzo) or 1..=22 (zstd). `block_size_kib` is a power
of two from 4 to 1024. Every bad value is refused when the descriptor is
parsed, naming the key. No kernel is required: a squashfs that boots needs
one, but not every squashfs boots.

The image is byte-reproducible: every inode and the superblock are dated
1, the root directory is 0755 root:root, and no xattrs are stored. Owners
and set-id bits are the manifests'. The package database is inside the
image. Whatever `/etc` prebake left is what boots, since the root cannot
be written to realize anything at first boot.

#### `[pkgtar]`, `[fhs]`

No knobs. pkgtar wraps the closure with frozen TUF metadata per
[`format.md`](format.md). fhs installs onto the live `/` and has no
declarative knobs beyond the closure.

#### `pins`

No backend table and no knobs. A `pins` composition composes nothing:
its artifact is the resolved closure written as a pins file, the same
format `pkg offline export-pins` writes from an installed system
([`offline-update.md`](offline-update.md)), one entry per
`(name, subpkg)` with its payload digest. It reproduces like any other
artifact: `hostname` is the composition name and `generated` is
`SOURCE_DATE_EPOCH`, or the epoch when unset, never the wall clock.

It exists for hosts that test a repository state rather than an image.
A bare-metal machine is not reinstalled per build: it updates in place
from the live repos, and needs to be told that the repos moved and what
they moved to. A `pins` build is that notice. Its `[packages].needed`
names what the machine runs -- in practice the union of the image
compositions' lists -- so the drift sweep publishes a build exactly
when something those machines carry changes.

The artifact is a pins file rather than nothing because the file is
what such a host converges onto. `pkg upgrade --to <file>` installs
every entry at exactly the digest the file names, in one transaction:
upgrades, downgrades, same-N-V-R rebuilds and entries the host lacks
alike, while packages the host has beyond the build are left alone. So
the build a host reports against is the build it was told to run, not
whatever the repos pinned by the time it looked -- see
[`image-testing.md`](image-testing.md). The build's `image.json`
carries the same entries in its `closure[]`, and `--to` takes either.

The digests select and nothing more. Every manifest still verifies
against the host's configured repo chain, exactly as a plain `pkg
upgrade`'s does; the file's `repos` and `trust_keys` are advisory, and a
digest no configured repo serves is refused by name rather than
replaced. An entry is matched by its exact label at that digest: the
current pins are tried first, and only the entries they do not name are
looked up in each repo's superseded history, so converging onto a build
that equals the repos' current state costs what a plain upgrade costs.
A same-digest build under another label is a last resort for a label no
repo serves any more, never a substitute found first: a release bump that
reproduced a subpkg's bytes leaves its siblings requiring the old label
by `=`.

The same file is also the input `pkg offline bundle-create --pins`
takes, so a delta bundle from one build to the next needs no second
format.

### Drop-in directories

`triggers.d/` and `firstboot.d/` are image-level augmentation that gets
copied into the staged tree before composition's prebake step.

- `triggers.d/*` -> `/usr/lib/triggers.d/` (rare; image-level trigger
  injection, not the package-level mechanism).
- `firstboot.d/*` -> `/usr/lib/firstboot.d/` (disk and oci kinds only).

Slice, wsl and pkgtar kinds ignore `firstboot.d/`. fhs and pins ignore both. Empty
or absent directories are fine.

## Image registry

Three shapes:

| Shape | Layout | Use |
|---|---|---|
| **Descriptor directory** | A plain directory of `<name>/composition.toml`; no manifest | The dispatcher-managed set. Enumerated by scan; each descriptor names its own repos. |
| **Local** | One git repo holds both `registry.toml` and `images/` | Tightly-curated bundles (GNOME desktop, cloud-base); single review surface. |
| **Federated** | `registry.toml` lists per-image polyrepo URLs + refs | Independent cadence across many shapes maintained by different teams. |

Local and federated are the two registry shapes, and share the
trade-offs `recipes.md` describes for recipe registries. A single
registry must not mix `path = "..."` (local) and `git_url = "..."`
(federated) entries -- choose one shape per registry, the same rule
that applies to recipe registries.

### Descriptor directory

The shape `dispatch` consumes. A directory whose immediate children
each hold one `composition.toml`, enumerated by scanning it:

```
/var/lib/dispatcher/compositions/
+-- container-base/
|   +-- composition.toml
+-- generic-cloud/
    +-- composition.toml
    +-- seed/
```

There is no `registry.toml` and no `repo_snapshot`. Both are absent for
the same reason: a `composition.toml` already carries `[[repos]]` with
per-repo trust keys, so the descriptor is self-contained and a
manifest above it would restate what the descriptor already says. The
determinism contract is met per descriptor rather than per registry --
the same descriptor against the same repo contents produces the same
artifact -- and the runner records the resolved closure in each
published image's manifest so what a given artifact was built from
stays answerable after the fact. See
[`image-store.md`](image-store.md).

This shape trades the registry's curation surface for the ability to
add a composition by creating a directory. That is the right trade
while the set is small and one maintainer owns it, and the wrong one
as soon as composition definitions need review by people who are not
the operator -- at which point a local registry over the same
descriptors is the upgrade, and the descriptors themselves do not
change.

The scan is not a glob over image *names* inside a manifest (see
"Anti-patterns"): the directory is the enumeration, so there is no
manifest that could disagree with what is on disk.

### Local registry

```
<registry-root>/
+-- registry.toml
+-- images/
    +-- gnome-desktop/
    +-- gnome-extra/
    +-- ...
```

```toml
[registry]
name          = "ur-gnome"
description   = "GNOME 46 desktop set"
repo_snapshot = "release@2026-05-15"

[[image]]
name    = "gnome-desktop"
path    = "images/gnome-desktop"
version = "2026.05"

[[image]]
name    = "gnome-extra"
path    = "images/gnome-extra"
version = "2026.05"
```

### Federated registry

```toml
[registry]
name          = "ur-images"
description   = "Top-level image registry"
repo_snapshot = "release@2026-05-15"

[[image]]
name    = "gnome-desktop"
git_url = "https://example.com/ur-image-gnome-desktop.git"
ref     = "refs/tags/v2026.05"

[[image]]
name    = "minimal-cli"
git_url = "https://example.com/ur-image-minimal-cli.git"
ref     = "refs/tags/v2026.05"
```

### `repo_snapshot`

The repo (release or stage) the runner resolves images against, pinned
deterministically:

- `release@2026-05-15` -- release repo as of that date (resolves to the
  `timestamp.json` hash sealed that day).
- `release@<sha>` -- release repo at a specific TUF root snapshot.
- `stage:<name>@<run-id>` -- stage repo at a specific run record.

The runner refuses to compose if any package in any image's closure
isn't present in the snapshot. This is the deterministic-input
contract: same registry sha + same `repo_snapshot` -> same byte-
identical artifacts (modulo per-backend reproducibility, owned by
[`composition.md`](composition.md)).

## Resolution

Given an image registry, the runner produces a set of composition jobs:

1. **Parse** every `composition.toml`. Cross-check against `registry.toml`
   (name, version, presence on disk or at the federated ref). A
   descriptor directory has no manifest, so there is nothing to
   cross-check: the parse is the whole of this step.
2. **Resolve** `repo_snapshot` to a concrete TUF root via `pkg-tuf`.
   Refuse to start if the snapshot is unreadable or unsigned. A
   descriptor directory skips this: each `composition.toml` names its
   own `[[repos]]` and trust keys, and those are resolved per
   descriptor in step 3.
3. **Compute closure per image.** Invoke `pkg-resolve` with
   `[packages].needed` against the snapshot. Subtract
   `[packages].excluded`. Failures (missing package, unresolvable
   Requires, excluded-but-still-required) abort the registry run.
4. **Order by dependency.** Additive slices come after their base.
   Topo-sort; cycles are an error.
5. **Per layer:** invoke the appropriate `compose-*` backend with the
   closure and the typed config built from `[<kind>]`.
6. **Publish** outputs to the image store, per
   [`image-store.md`](image-store.md): the artifact, a manifest
   recording what it was built from, and a signature over that
   manifest. fhs has no publish step (the live system is the
   artifact).

Registry walking -- the local and federated shapes, with their
manifest cross-check, snapshot pin and additive-slice topo-sort -- is
implemented by
[`compose-registry`](../components/compose-registry.md), the
composition-side peer to
[`autobuilder-deps`](../components/autobuilder-deps.md). It loads the
registry, resolves each image's closure via pkg-resolve against the
pinned `repo_snapshot`, topo-sorts (only additive slice bases produce
edges), and emits typed `CompositionJob`s the runner dispatches to
the appropriate `compose-*` backend.

A descriptor directory needs none of that: with no manifest to
reconcile, no snapshot to pin and no additive slices to order, the
enumeration is a directory scan and the jobs are one per descriptor.
`dispatch` therefore scans directly and does not link
`compose-registry`. The seam below is identical either way, so a set
that outgrows the directory shape moves to a registry without its
descriptors changing.

## Seam into compose-*

The runner produces, per image:

```rust
struct CompositionJob {
    image:      ImageRef,        // name + version + registry sha
    kind:       ImageKind,       // slice | disk | oci | pkgtar | fhs
    closure:    Closure,         // resolved by pkg-resolve
    config:     BackendConfig,   // typed per kind
    output_dir: PathBuf,
}
```

Each `compose-*` backend's existing `Composer` trait (see
[`compose-core.md`](../components/compose-core.md)) consumes a
`Closure` plus a backend-specific config struct. The image-registry
runner is a thin translation layer: parse `image.toml` -> resolve
closure -> instantiate the right `Composer` -> drive its pipeline.

This is intentionally narrow: `compose-*` backends do not know about
image registries or `image.toml`. They consume the typed config they
already expect.

## Skeleton image

```
images/<name>/
+-- composition.toml           # kind + packages.needed populated
+-- STATUS.toml          # phase = "scaffolded"
+-- README.md            # one-paragraph description, intended audience
```

`image.toml` skeleton:

```toml
[image]
name        = "<name>"
description = "TODO"
kind        = "TODO"                 # slice | disk | oci | pkgtar | fhs
arch        = "x86_64"
version     = "TODO"

[packages]
needed   = []
excluded = []

# Required kind-specific table follows; populated by generator from
# `[image].kind`. Examples in this doc.
```

A generator (out of scope; fits in `pkg-cli`) populates the
kind-specific table with the right defaults.

## Anti-patterns

- **Versions in `[packages].needed`.** Resolution against the pinned
  `repo_snapshot` is the answer. Pinning at the image level fragments
  the dependency graph and prevents coherent recomposition when
  underlying packages bump.
- **Images depending on recipes directly.** An image names Ur Project
  package names, not recipe trees. The seam is the repo snapshot; the
  runner translates names -> manifests via pkg-resolve. An image must
  never need to know where a recipe's git tree lives.
- **`base = "..."` pointing across registries.** An additive slice
  references a base in the same registry. Cross-registry stacking is
  a future feature; v0 forbids it because it breaks the
  `repo_snapshot` contract.
- **Backend-specific config in `[image]` instead of `[<kind>]`.** Keep
  `[image]` to identity + kind + arch + version; everything else lives
  in the kind-specific table. Makes adding new kinds trivial.
- **A registry that lists images by glob.** A `registry.toml` that
  names its members by pattern can disagree with what is on disk, and
  which of the two wins is then a matter of expansion order. Explicit
  `[[image]]` entries with name + version (local) or name + git_url +
  ref (federated) keep the composition set deterministic. A descriptor
  directory is not this: it has no manifest, so there is nothing for
  the directory to disagree with.
- **Mixing local and federated entries in one registry.** Each
  `[[image]]` must be one shape; mixing makes validation harder for
  no real benefit. Mirrors the same rule for recipe registries.
- **An image with `kind = "fhs"` published into a registry that
  produces artifacts.** fhs targets a live system; it has no artifact
  to publish. Use fhs images for `pkg install` driven sets, not for
  registry-driven composition runs.

## Relationship to recipes

Two-layer pipeline:

```
recipe registry -> autobuilder-* -> stage repo
                                      |
                                      v  (promote)
                                    release repo
                                      |
                                      v  (repo_snapshot)
image registry  -> compose-*     -> artifacts
```

Recipes are upstream-facing: how to turn a tarball into a package.
Images are deployment-facing: how to turn a curated package set into
a system. The two registries are independent and have their own
cadence, maintainership, and bot-driven updates.

[`upstream-watcher`](../components/upstream-watcher.md) submits
bump candidates through the designer when upstream releases. An
analogous service proposes image-definition bumps when a pinned
`repo_snapshot` rolls forward (e.g., daily promotion to release).
Same human-gated automation pattern; different trigger.

## What's deliberately not here

- **Multi-arch images.** v0 is x86_64 only (see
  [`MEMORY` note: aarch64 deferred]). `arch = "..."` is single-valued;
  multi-arch entries are a future schema extension.
- **Image inheritance beyond slice base.** No general "image extends
  image" mechanism for disk/oci/pkgtar. A "developer cloud image"
  that's "cloud image plus dev-tools" composes as a stack of slices,
  not via image inheritance.
- **Per-package overrides in image.toml.** No `[overrides]` block. If
  a package needs different bytes for a different image, that's a
  recipe-level decision (different subpackage, different build flags),
  not an image-level one.
- **Cross-registry slice stacking.** Out of scope until promotion
  mechanics across registries are nailed down. See open questions in
  [`stage-repo.md`](stage-repo.md).
- **Versioning policy for images.** `[[image]] version = "..."` is
  opaque to the runner; convention is calendar-based (`2026.05`), but
  the schema doesn't enforce that.
- **Promotion semantics.** Where a composed artifact lands, how it is
  signed and how long it is kept are [`image-store.md`](image-store.md).
  *Promotion* proper -- moving an artifact between stores, mirroring it,
  the composition-side peer of stage-to-release -- is still spec'd in a
  future `promotion.md`, not here.
