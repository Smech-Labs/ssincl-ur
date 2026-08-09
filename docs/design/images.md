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

1. The per-image directory shape (`image.toml`, optional drop-in dirs,
   `STATUS.toml`).
2. Image-registry shape -- how the runner enumerates N images and pins
   them to a repo snapshot.
3. The seam into the `compose-*` backends.

Anything about a backend's internal pipeline lives in
[`composition.md`](composition.md) and the per-component docs in
`docs/components/compose-*.md`. Those are authoritative for backend
behavior; this doc only specifies the declarative input.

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
type        = "slice"                # slice | disk | oci | pkgtar | fhs
arch        = "x86_64"
version     = "2026.05"

# Where packages come from. Chain order is file order, LOWEST precedence
# first, matching the `consumes` edges a guest bakes into /etc/pkg/repos.d.
# Same shape as an /etc/pkg/repos.d drop-in, because a composition and a
# running system answer the same question. Omit entirely to fall back to the
# command line (--repo / --repos-dir / --repo-url).
#
# Trust is per repo because it is per repo in reality: Base and Common are
# signed by different keys.
[[repos]]
name           = "Base"
path           = "/data/repo/Base"
trust_key_file = "/data/keys/stage-dev.pub.hex"

[[repos]]
name      = "Common"
path      = "/data/repo/Common"
trust_key = "543df494..."          # hex, or trust_key_file = "..."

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
filesystem_root  = "ext4"            # ext4 | erofs
overlay_size_mib = 256
esp_label        = "URLINUXESP"
root_label       = "urlinux-root"
machine_id       = "0ec1a5d4b7f24c0e9a3b6d8f10245c37"
cmdline          = "root=PARTUUID=... rw console=ttyS0,115200"

[oci]
layer_strategy = "merged"            # merged | per-slice
labels         = { "org.opencontainers.image.source" = "..." }

[pkgtar]
# No extra config; the closure is the bundle.

[fhs]
# No extra config; the live system is the target.
```

#### `[packages]`

- `needed` is a flat list of urlinux package names. pkg-resolve walks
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

`filesystem_root` takes `ext4` or `erofs`. **`ext4` is what compose-disk
builds today**: a single writable root, the Milestone A shape that boots.
`erofs` is the spec layout (signed read-only `/usr` + writable `/etc`,`/var`)
and is still scaffold, so an image asking for it is refused by name rather
than silently given ext4. `overlay_size_mib` applies only to `erofs`.

`esp_mib` is sized independently of the disk because the ESP carries the
kernel -- 16 MiB of it -- alongside the bootloader and the BLS entries.

`cmdline` is not optional in practice for `ext4` + UEFI. These images carry no
initramfs, and a bare kernel cannot resolve a filesystem label (that needs
udev), so the root must be named by `PARTUUID`. `machine_id` is pinned because
it is boot-manager's default entry token: leaving it to chance renames every
BLS entry on each rebuild and breaks the reproducibility contract below.

#### `[oci]`

`merged` produces a single OCI layer from the flat closure.
`per-slice` is valid only when the image's input is itself a stack of
slices; that variant is deferred until cross-image slice composition
lands (see "What's deliberately not here").

#### `[pkgtar]`, `[fhs]`

No knobs. pkgtar wraps the closure with frozen TUF metadata per
[`format.md`](format.md). fhs installs onto the live `/` and has no
declarative knobs beyond the closure.

### Drop-in directories

`triggers.d/` and `firstboot.d/` are image-level augmentation that gets
copied into the staged tree before composition's prebake step.

- `triggers.d/*` -> `/usr/lib/triggers.d/` (rare; image-level trigger
  injection, not the package-level mechanism).
- `firstboot.d/*` -> `/usr/lib/firstboot.d/` (disk and oci kinds only).

Slice and pkgtar kinds ignore `firstboot.d/`. fhs ignores both. Empty
or absent directories are fine.

## Image registry

Two shapes, same trade-offs as [`recipes.md`](recipes.md):

| Shape | Layout | Use |
|---|---|---|
| **Local** | One git repo holds both `registry.toml` and `images/` | Tightly-curated bundles (GNOME desktop, cloud-base); single review surface. |
| **Federated** | `registry.toml` lists per-image polyrepo URLs + refs | Independent cadence across many shapes maintained by different teams. |

A single registry must not mix `path = "..."` (local) and
`git_url = "..."` (federated) entries -- choose one shape per
registry, the same rule that applies to recipe registries.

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
name          = "urlinux-gnome"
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
name          = "urlinux-images"
description   = "Top-level image registry"
repo_snapshot = "release@2026-05-15"

[[image]]
name    = "gnome-desktop"
git_url = "https://example.com/urlinux-image-gnome-desktop.git"
ref     = "refs/tags/v2026.05"

[[image]]
name    = "minimal-cli"
git_url = "https://example.com/urlinux-image-minimal-cli.git"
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
   (name, version, presence on disk or at the federated ref).
2. **Resolve** `repo_snapshot` to a concrete TUF root via `pkg-tuf`.
   Refuse to start if the snapshot is unreadable or unsigned.
3. **Compute closure per image.** Invoke `pkg-resolve` with
   `[packages].needed` against the snapshot. Subtract
   `[packages].excluded`. Failures (missing package, unresolvable
   Requires, excluded-but-still-required) abort the registry run.
4. **Order by dependency.** Additive slices come after their base.
   Topo-sort; cycles are an error.
5. **Per layer:** invoke the appropriate `compose-*` backend with the
   closure and the typed config built from `[<kind>]`.
6. **Publish** outputs. Backend-specific: slices go to a slice store,
   disk/oci images to artifact storage, pkgtar to file output. fhs
   has no publish step (the live system is the artifact).

Image-registry walking is implemented by
[`compose-registry`](../components/compose-registry.md), the
composition-side peer to
[`autobuilder-deps`](../components/autobuilder-deps.md). It loads the
registry, resolves each image's closure via pkg-resolve against the
pinned `repo_snapshot`, topo-sorts (only additive slice bases produce
edges), and emits typed `CompositionJob`s the runner dispatches to
the appropriate `compose-*` backend.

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
- **Images depending on recipes directly.** An image names urlinux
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
- **A registry that lists images by glob.** Explicit `[[image]]`
  entries with name + version (local) or name + git_url + ref
  (federated) keep the composition set deterministic.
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
- **Promotion semantics.** When a registry run produces artifacts,
  promotion of those artifacts (signing, mirroring, retention) is the
  same shape as recipe-side promotion -- spec'd in a future
  `promotion.md`, not here.
