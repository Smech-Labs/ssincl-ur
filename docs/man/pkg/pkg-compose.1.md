% PKG-COMPOSE(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-compose - compose a closure into a deployable artifact

# SYNOPSIS

`pkg compose` `--composition` *FILE* [`--output` *PATH* | `--target`
*DEVICE*] [`--trust-key` *HEX*]... [`--force`] [`--sbom` *FORMAT*]
[`--licenses`] [`--dry-run`]

`pkg compose root` `--output` *DIR* `--closure` *SPEC*... `--trust-key`
*HEX*... [`--state-dir` *DIR*] [`--sbom` *FORMAT*] [`--licenses`]
[`--dry-run`]

`pkg compose slice` `--output` *PATH* `--closure` *SPEC*... `--trust-key`
*HEX*... [`--sbom` *FORMAT*] [`--licenses`] [`--dry-run`]

`pkg compose oci` `--output` *PATH* `--closure` *SPEC*... `--trust-key`
*HEX*... [`--layout` *MODE*] [`--sbom` *FORMAT*] [`--licenses`] [`--dry-run`]

`pkg compose image` (`--output` *PATH* | `--target` *DEVICE*) `--closure`
*SPEC*... `--trust-key` *HEX*... [`--force`] [`--sbom` *FORMAT*]
[`--licenses`] [`--dry-run`]

`pkg compose squashfs` `--output` *PATH* `--closure` *SPEC*... `--trust-key`
*HEX*... [`--compression` *ALG*] [`--level` *N*] [`--block-size-kib` *N*]
[`--sbom` *FORMAT*] [`--licenses`] [`--dry-run`]

# DESCRIPTION

Packages are the raw material. What you actually run is something built out of
them: a container image, a VM disk, a live ISO, a plain directory tree you can
chroot into. That's a *composition*, and `pkg compose` is the tool that makes
one.

The recipe is always the same. Take a list of what you want, resolve it into a
closure (everything those packages need, transitively), verify every manifest's
signature against the keys you trust, and lay the result down in some shape.
All the backends share that front half. They only differ in what they write at
the end.

## Composing is not installing

Nothing on the running system changes. The local package database isn't
touched either. The one exception is **compose root**, which writes a fresh
database *inside* its output, because that tree is a system of its own.

## Two ways to say what you want

You can describe the artifact in a file, or you can spell it out on the
command line. Both build the same artifacts.

**A descriptor**
:   `pkg compose --composition` *FILE* reads a *composition.toml*. The file
    names its own backend, its own repositories, its own trust keys and its own
    selection, so there's no subcommand. This is the one you want for anything
    you'll build twice. The descriptor gets reviewed and kept in git, and the
    same file produces the same artifact. Nobody has to retype a long command
    line correctly. See COMPOSITION DESCRIPTORS, below.

**A backend subcommand**
:   `pkg compose root`, `slice`, `oci`, `image` and `squashfs` take the selection and the
    keys as arguments. Good for a one-off. It's also what the descriptor form
    turns into internally.

You pick one or the other. Give neither and you're told so:

    error: compose needs either --composition=<file.toml> or a backend
    subcommand (root | slice | oci | image | squashfs); see `pkg compose --help`

# BACKENDS

`root`
:   Lays the closure down in a directory as an ordinary FHS tree. That tree
    carries its own package database at *\<output>/var/lib/pkg* by default,
    the same path a live system uses. So the result stands on its own: chroot
    into it, tar it up, or boot it.

`slice`
:   Writes an immutable erofs slice. The file at `--output` is the image; the
    tree is staged next to it at the output path with its extension replaced
    by *.staging*, cleared first and left in place afterwards, as for `image`.
    The slice is not signed.

`oci`
:   Writes an OCI image layout. `--layout` picks the layer layout: `merged`
    (the default) or `per-slice`. The tree is staged next to the output, at the
    output path with its extension replaced by *.staging*.

`image`
:   Writes a bootable disk image: GPT with an ESP, systemd-boot, the default
    partition layout. The closure is staged in a tree beside the image, at the
    output path with its extension replaced by *.staging*. The image is built
    raw first, and that raw intermediate stays beside the staging tree. The
    file at `--output` is converted from it: qcow2 from the subcommand, or
    whatever a descriptor's `[disk].format` asks for (`qcow2`, `raw` or
    `iso`).

    The staging tree is left in place afterwards. The next compose into the
    same output removes it first, so a smaller closure never inherits the files
    and installed records of the previous one. If anything is still mounted
    under it, that compose refuses instead of deleting through the mount. The
    same goes for the *slice*, *oci* and *squashfs* staging trees.

    With `--target` instead of `--output`, the image is written straight onto
    a block device, and no image file is published at all. See `--target`,
    below.

`squashfs`
:   Writes one read-only squashfs image of the whole root filesystem, for a
    system that boots a squashfs root through its own initramfs and updates
    by swapping the image file. There's no bootloader, partition table or
    initramfs in it unless packages put them there, and nothing is signed:
    the consumer signs with its own release keys. The file at `--output` is
    the image; the tree is staged next to it at the output path with its
    extension replaced by *.staging*, cleared first and left in place
    afterwards, as for `image`.

    The image reproduces byte for byte: every timestamp is 1, no xattrs are
    stored, and owners and set-id bits are the manifests'. It needs
    `mksquashfs` from squashfs-tools 4.6 or newer on `PATH`.

# COMPOSITION DESCRIPTORS

A *composition.toml* carries everything the subcommands take as arguments,
plus the chain it resolves against. The full schema is in
*docs/design/images.md*. Here's the shape:

    [composition]
    name        = "generic-cloud"
    description = "Headless cloud disk image"
    type        = "disk"
    arch        = "x86_64"
    version     = "2026.11.3"
    product     = "Sandcastle"
    supplier    = "The Ur Project"

    [[repos]]
    name      = "Base"
    path      = "/data/repo/Base"
    trust_key = "9c8084eb...f704"

    [[repos]]
    name      = "Common"
    path      = "/data/repo/Common"
    trust_key = "543df494...9bb4"

    [packages]
    needed = ["+sys", "openssh/server"]

## What does type do?

`[composition].type` names the backend, which is why there's no subcommand. It
is one of `disk`, `oci`, `wsl`, `slice`, `squashfs`, `fhs`, `pins` or
`pkgtar`:

- `disk`: the `image` backend, shaped by the `[disk]`, `[guest]` and `[seed]`
  tables.
- `oci`: the `oci` backend, shaped by `[oci]`.
- `wsl`: a WSL distribution, which is the merged OCI layer as one gzip tar.
- `slice`: the `slice` backend.
- `squashfs`: the `squashfs` backend, shaped by an optional `[squashfs]`
  table with `compression`, `level` and `block_size_kib`, the same values as
  the subcommand's flags.
- `fhs`: the `root` backend, with the database inside the tree.
- `pins`: no artifact at all; see below.
- `pkgtar`: refused. A bundle is made by pkg-bundle(1), which needs a
  `--tuf-dir` a descriptor has no field for.

The backend table in the file has to match the type. A `type = "disk"` file
that only carries `[oci]` is refused. The alternative is composing it with
every disk default while the author's `[oci]` gets silently ignored, and
nobody wants that.

`product`, `supplier` and `version` name what the SBOMs written with `--sbom`
describe. The subject is *product* *name* (`Sandcastle generic-cloud`) at
release *version*, supplied and authored by *supplier*; the artifact's file
name is its SPDX `packageFileName`. Without `product` the subject is the file
name, and without `supplier` it has none. A `pkg` older than `product` and
`supplier` refuses a descriptor that sets them.

## Where do the packages come from?

`[[repos]]` replaces whatever the command line configured. The composition
resolves against the chain the file names, not against the invoking shell's
`--repo`. File order is chain order, lowest precedence first. An empty or
absent `[[repos]]` leaves the command line's configuration alone.

Relative `path` and `trust_key_file` values resolve against the descriptor's
own directory. A composition, its repositories and its keys move as one unit.

An entry takes the `canonical_url` and `supplier` keys of pkg-repos.d(5). A
descriptor that fetches from a mirror sets `canonical_url` to the public URL,
so the SBOMs written beside the artifact credit the publisher rather than the
mirror. With `--sbom`, a `url` entry without one is warned about.

You can also name a repository instead of describing it. `repos = ["Dev"]`
takes the repository called *Dev* from `--repos-dir`, plus every repository it
consumes, transitively. A name that isn't configured is refused. Strings and
tables can be mixed in one inline array. The dispatcher uses this: it composes
descriptors that name repositories, against a *repos.d* it writes from its own
topology.

## Which keys does it trust?

A `trust_key` is one hex key. A `trust_key_file` holds one hex key per line;
blank lines and anything after a `#` are skipped, and a file with no key in it
is refused. A repository whose signing key has rotated still carries packages
signed by every key that built something it still publishes. So its file lists
them all, and a rotation is one appended line.

A repository that names neither trusts every key its own verified root chain
enrolled for the targets role. For a `path` repository that walk starts at
*metadata/1.root.json*. For a `url` repository it starts at the `tuf_root`
anchor, or at the older roots `pkg repo add` saved beside it (see
pkg-repos.d(5)), and never fetches older roots. That way a clerk rotation needs no
edit, and packages a retired clerk signed stay composable as long as the
anchor predates that clerk. The catch: a key revoked for compromise is
trusted too, until the anchor moves past it. If that matters to you, name
the keys explicitly.

With no `[[repos]]` at all, the command line's chain is walked the same way.
`--trust-key` on the command line adds to all of this. If the whole lot comes
up empty, the compose is refused and told where a key could come from.

## What goes in?

`[packages].needed` takes the same grammar as `--closure`, `+`*set*
references included. It takes no version pins. An artifact is composed from
the repository's current set, so a pin could only repeat what's already current
or name something the current set doesn't carry.

`[packages].include_subpkgs` widens what a bare name or set member takes,
the way **[install] include_subpkgs** in pkg.toml(5) does for `pkg install`.
`include_subpkgs = ["lang"]` is how an image carries every translation its
packages ship. A selector a package doesn't ship is skipped. The setting
only shapes the compose: the composed system reads its own pkg.toml(5).

`[packages].excluded` is parsed, but not implemented. A descriptor that lists
exclusions is refused, rather than quietly composed without them.

## Seeding an account

`[seed]` points `path` (default *seed*, relative to the descriptor) at a
directory of NoCloud documents. `user-data` is required; `meta-data` and
`network-config` are optional. A disk provisions its first account from them.

`layout = "nocloud"`, the default, writes them onto a FAT partition labelled
`cidata`, and needs a nonzero `[disk].seed_mib`.

`layout = "baked"` partitions nothing. After the closure is installed, the
target's own `instance-setup --offline` writes the account into the installed
root. That needs `--target`, a `seed_mib` of 0 or absent, and no `label`. The
compose fails if the target has no `/usr/bin/instance-setup`, or if the run
exits nonzero. An image *file* with a baked account in it would be a shared
credential in a published artifact, which is why this only works onto a device.
See *docs/design/bootable-images.md*.

## Encrypting the installed root

`[disk].encrypt_root = "luks2"` puts a writable root inside a LUKS2 volume. It
needs `--target`, `[disk].initrd = "dracut"` and a `[guest]` table, and the
closure must carry `systemd-cryptsetup`. An image file is refused, since every
copy of it would share the key.

The passphrase is read from standard input, to end of file, before anything is
fetched or written. It is never prompted for: a terminal on standard input is
refused, and so is an empty one, more than 512 bytes, or a NUL, carriage return
or newline anywhere in it. Pipe it in without a trailing newline (`printf %s`).
No option or environment variable carries it, and it appears in no output. A
`--dry-run` reads nothing. The installed system asks for it at boot.

## Where does it write?

Without `--output`, the artifact lands beside the descriptor as
*\<name>.\<ext>*. The extension follows the type: *.iso* for a `disk` whose
`[disk].format` is `iso` and *.qcow2* for any other `disk`, then *.oci*,
*.wsl*, *.erofs*, *.squashfs*, *.root* and *.pins.toml*.

## A composition that builds nothing

`type = "pins"` materializes nothing. It resolves the closure, verifies every
manifest's signature against the trust keys, and writes the closure as a pins
file, in the format `pkg offline export-pins` writes (see pkg-offline(1)). A
host that updates in place can compare its own export against it.

# HELD MEMBERS ARE FATAL HERE

An interactive pkg-install(1) carries on when a set member is held: it reports
the member and installs the rest. A composition won't:

    error: compose: set member(s) no repo in the chain pins: bzip2, tar

An image built from a set that didn't fully resolve isn't the image anyone
asked for, and it isn't reproducible either. Fix the chain, or name the members
you want explicitly.

# OPTIONS

`--composition` *FILE*
:   Compose from a *composition.toml* instead of a backend subcommand. You
    can't use both.

`--output` *PATH*
:   Where to write. A directory for `root`, a file for everything else.
    Required with a backend subcommand, except that `image` takes `--target`
    in its place. Optional with `--composition`, which otherwise writes beside
    the descriptor.

`--target` *DEVICE*
:   (`--composition` with `type = "disk"`, or `image`.) Compose straight onto
    this block device, in place. The device's own size is used, nothing is
    created or truncated, and no image file is published. The device has to
    be an empty whole disk: unmounted, not held by anything, with no partition
    table and no filesystem signature on it. Can't be combined with
    `--output`, `--sbom` or `--licenses`.

    A writable root is mounted under */run* and installed onto directly. A
    read-only root is staged first, under */var/tmp*, not under */tmp*. That
    staging tree is the whole closure uncompressed, and */tmp* is usually
    tmpfs.

`--force`
:   (With `--target`.) Write the device even though it isn't an empty whole
    disk. Everything it overrides is named on stderr. It never implies
    `--yes`: under the default `confirm` setting, passing it is exactly what
    makes the command ask first.

`--closure` *SPEC*
:   Can be repeated. The specs the closure is built from: a bare name,
    *name*/*subpkg*, or `+`*set*, the same grammar as pkg-install(1), minus
    version pins. Required with a backend subcommand. With `--composition` the
    selection comes from `[packages].needed` instead.

`--include-subpkg` *SELECTOR*
:   Can be repeated. A subpackage selector added to every bare name and set
    member, as **[install] include_subpkgs** in pkg.toml(5) is on a machine:
    a class (`lang`) takes that class and all its variants, a class and
    variant (`lang/de`) only that one. With `--composition` the selectors come
    from `[packages].include_subpkgs` instead.

`--trust-key` *HEX*
:   Can be repeated. A hex-encoded Ed25519 public key to trust. Every manifest
    in the closure has to verify against one of them. Required with a backend
    subcommand. With `--composition` it *adds* to the keys the descriptor's
    repositories name or their root chains enrolled (see above), and it's
    never required.

`--state-dir` *DIR*
:   (`root` only.) Where to put the composed tree's package database. Defaults
    to *\<output>/var/lib/pkg*.

`--layout` *MODE*
:   (`oci` only.) `merged` or `per-slice`. Default `merged`.

`--compression` *ALG*
:   (`squashfs` only.) `gzip` (the default), `xz`, `zstd`, `lz4` or `lzo`.
    Every kernel that reads squashfs at all reads gzip; the others depend on
    its config.

`--level` *N*
:   (`squashfs` only.) The compression level: 1 to 9 for `gzip` and `lzo`,
    1 to 22 for `zstd`. Refused for `xz` and `lz4`, which take none. Absent,
    mksquashfs uses its own default.

`--block-size-kib` *N*
:   (`squashfs` only.) The data block size, a power of two from 4 to 1024.
    Default 128.

`--sbom` *FORMAT*
:   Also write a software bill of materials beside the artifact: `spdx`,
    `cyclonedx`, or both, comma-separated. The document lands at
    *\<artifact>*`.spdx.json` or *\<artifact>*`.cdx.json`: the artifact's whole
    name plus an extension, so the pair stays together under a glob.

    The component list is the closure that was just resolved, not a scan of
    the produced tree. The document is only written after the backend produced
    something. Its timestamp is pinned rather than read from the clock, so it
    reproduces along with the artifact. See pkg-sbom(1) for what the
    projection guarantees.

    An `oci` image also carries each document inside it, as an OCI 1.1
    referrer of the image manifest, which is where scanners and `oras
    discover` look. With `--sbom-sign-key`, the DSSE envelope of each is a
    referrer of its SBOM in turn.

    Refused with `--target`, like `--licenses`. A device publishes no file, so
    there's nowhere beside it for a sidecar to go. Compose to `--output` and
    write the device from that.

`--sbom-sign-key` *FILE*
:   Sign each SBOM with the Ed25519 key in *FILE*, the format pkg-keygen(1)
    writes, and write *\<document>*`.sig` beside it. Check it with `pkg sbom
    --verify`; pkg-sbom(1) says what's signed.

`--sbom-provenance`
:   Also read each component's signed provenance record into the SBOM: the
    builder that made it, and a pointer to the record. Fetched from the
    repositories the closure came from; see `--provenance` in pkg-sbom(1).

`--sbom-version` *N*
:   The SBOM's revision for this artifact, a number from 1 up. It is part
    of the signed document, so it must depend only on the inputs: a build
    number or the clock makes two composes of one closure differ. Left
    out, the document claims no revision; its id already changes whenever
    its content does.

`--sbom-date` *EPOCH*
:   The SBOMs' date, in seconds since the epoch, in place of
    `SOURCE_DATE_EPOCH`. Only the documents take it; nothing inside the
    artifact does. The dispatcher passes the time the composition's release
    label was first composed, so rebuilds within one release reproduce and
    the date is still a real one.

`--licenses`
:   Also write *\<artifact>*`.licenses.json` beside the artifact: each
    package's declared expression, the per-file evidence behind it, and how
    much of the closure couldn't be identified.

    Why not inside the SBOM? The SBOM already states every declared expression
    exactly, in a format an auditor's tooling reads. Bending it to also carry
    per-file scanner evidence means bending a standard to hold something it
    doesn't model.

    License *text* isn't carried. It's already inside the artifact, at the
    paths the report names.

`--dry-run`
:   Print the resolved closure and write nothing. No reports either, since
    there's no artifact for them to describe. With `--target`, the device
    isn't even looked at. That's what lets an installer size a disk before
    you've picked one.

All global options apply; see pkg(1).

# OUTPUT

    compose closure (94 package(s)) -> /srv/roots/console
      + bash       5.3-4  [/bin, /data]
      + coreutils  9.8-2  [/bin]
      ...
    composed target root: /srv/roots/console
      pkg-state: /srv/roots/console/var/lib/pkg

The header counts subpackages, because that's what the closure is and what gets
fetched. The rows below it are collapsed to one per package. Pass
`--collapse=`*none* for one row per subpackage; see pkg(1).

# JSON

The plan, printed before anything is fetched:

    {
      "ok": true,
      "kind": "compose-plan",
      "output": "/srv/roots/console",
      "install": [ { "name":..., "subpkg":..., "version":...,
                     "release":..., "digest":... } ]
    }

`--dry-run` stops there. Otherwise, once the artifact and its sidecars are
written, a second document follows. It has the same shape, with `kind`
`compose-result`, and it's the closure the artifact was composed from. A caller
can record what went in without resolving the descriptor again. *output* is
the artifact, or the device under `--target`. A failed compose emits the error
envelope instead, and no result.

The *release* and *digest* fields are there for a caller deciding whether
anything moved. A rebuild at the same version, which is what a release bump
produces, would otherwise look identical to no change at all.

# EXAMPLES

## From a descriptor

    pkg compose --composition generic-cloud/composition.toml

This writes *generic-cloud/generic-cloud.qcow2*, and says what it's building
first:

    composition generic-cloud (disk) -> .../generic-cloud.qcow2

## Somewhere else

    pkg compose --composition generic-cloud/composition.toml \
        --output /srv/images/cloud.qcow2

## Checking a descriptor before building it

    pkg compose --composition generic-cloud/composition.toml --dry-run

## A descriptor that names its repositories

The `repos` line has to come before any `[table]`, or TOML puts it inside that
table:

    printf 'repos = ["Sandcastle-Common"]\n' > min.toml
    printf '[composition]\nname = "min"\ntype = "fhs"\n' >> min.toml
    printf '[packages]\nneeded = ["+console"]\n' >> min.toml
    pkg compose --composition min.toml --dry-run

## A minimal filesystem tree

    PUBKEY=$(cat /etc/pkg/signing.pub)
    pkg compose root --output /srv/roots/console \
        --closure +console --trust-key "$PUBKEY"

## Looking before writing

    pkg compose root --output /srv/roots/console \
        --closure +console --trust-key "$PUBKEY" --dry-run

## Building a closure from explicit packages

    pkg compose root --output /srv/roots/tiny \
        --closure bash --closure coreutils --closure util-linux \
        --trust-key "$PUBKEY"

## Mixing sets and packages

    pkg compose root --output /srv/roots/dev \
        --closure +console --closure git --closure vim \
        --trust-key "$PUBKEY"

## Including development content on purpose

Compose doesn't read pkg.toml(5), so name what you want, or widen every
bare name with `--include-subpkg`:

    pkg compose root --output /srv/roots/build \
        --closure +console --closure gcc --closure glibc/dev \
        --trust-key "$PUBKEY"

## Looking at what came out

    pkg --state-root /srv/roots/console/var/lib/pkg list --collapse main
    pkg --state-root /srv/roots/console/var/lib/pkg \
        verify coreutils --root /srv/roots/console

## Going in

    chroot /srv/roots/console /bin/bash

## Keeping the database outside the tree

    pkg compose root --output /srv/roots/console \
        --state-dir /var/lib/composed/console \
        --closure +console --trust-key "$PUBKEY"

## An immutable slice

    pkg compose slice --output /srv/slices/base.erofs \
        --closure +console --trust-key "$PUBKEY"

## An OCI image

    pkg compose oci --output /srv/oci/console \
        --closure +console --trust-key "$PUBKEY"
    pkg compose oci --output /srv/oci/console \
        --layout per-slice \
        --closure +console --trust-key "$PUBKEY"

## A squashfs root image

    pkg compose squashfs --output /srv/appliance/root-26.2.2.squashfs \
        --compression xz --closure +sys --trust-key "$PUBKEY"

## A bootable disk image

    pkg compose image --output /srv/images/ur.qcow2 \
        --closure +console --trust-key "$PUBKEY"
    ls -d /srv/images/ur.staging

## Straight onto a disk

    pkg compose --composition server/composition.toml --target /dev/sdb

## Trusting more than one key

During a key rollover, accept both:

    pkg compose root --output /srv/roots/console \
        --closure +console \
        --trust-key "$OLD_PUBKEY" --trust-key "$NEW_PUBKEY"

## Composing from an unconfigured repository

    pkg --repo /srv/mirror/Common --repos-dir /nonexistent \
        compose root --output /srv/roots/mirror-test \
        --closure +console --trust-key "$PUBKEY"

## Pulling out the closure list for review

    pkg --json compose root --output /tmp/x \
        --closure +console --trust-key "$PUBKEY" --dry-run \
      | jq -r '.install[] | "\(.name)/\(.subpkg) \(.version)"'

## Watching it work

    pkg -v compose root --output /srv/roots/console \
        --closure +console --trust-key "$PUBKEY"

# NOTES

Every backend resolves against the configured chain, the same one
pkg-install(1) uses, and falls back to the single `--repo` directory only
when no chain is configured. A descriptor that declares `[[repos]]` brings its
own chain, for every backend.

Triggers are prebaked into composed artifacts, rather than run against the live
system; see pkg-triggers(1) and *docs/design/triggers.md*.

# ENVIRONMENT

`PKG_COMPOSE_SCRATCH`
:   Where a read-only root is staged before it's written onto a `--target`
    device. Defaults to */var/tmp*.

# EXIT STATUS

0 on success. 1 on any failure: a closure that doesn't resolve, a held set
member, a manifest that doesn't verify against the trusted keys, a refused
device, or a write error.

# SEE ALSO

pkg(1), pkg-bundle(1), pkg-install(1), pkg-offline(1), pkg-sbom(1),
pkg-set(1), pkg-sign(1), pkg-triggers(1), pkg-state(5), pkg-sets(7),
pkg-chain(7)

*docs/design/composition.md*, *docs/design/images.md*,
*docs/components/compose-core.md*, *docs/components/compose-fhs.md*,
*docs/components/compose-slice.md*, *docs/components/compose-oci.md*,
*docs/components/compose-disk.md*
