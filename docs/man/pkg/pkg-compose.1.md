% PKG-COMPOSE(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-compose - compose a closure into a deployable artifact

# SYNOPSIS

`pkg compose` `--composition` *FILE* [`--output` *PATH*] [`--trust-key` *HEX*]
[`--dry-run`]

`pkg compose root` `--output` *DIR* `--closure` *SPEC* `--trust-key` *HEX*
[`--state-dir` *DIR*] [`--dry-run`]

`pkg compose slice` `--output` *PATH* `--closure` *SPEC* `--trust-key` *HEX*
[`--dry-run`]

`pkg compose oci` `--output` *PATH* `--closure` *SPEC* `--trust-key` *HEX*
[`--layout` *MODE*] [`--dry-run`]

`pkg compose image` `--output` *PATH* `--closure` *SPEC* `--trust-key` *HEX*
[`--dry-run`]

# DESCRIPTION

Resolves a closure from the given specs and materializes it into a deployable
shape. All four backends share the same front half -- expand specs, resolve the
closure, verify signatures against the trusted keys -- and differ only in what
they write.

Composition is not installation. Nothing about the running system changes, and
the local state database is not touched (except that **compose root** writes a
fresh one *inside* its output).

# TWO FORMS

There are two ways to say what to compose, and they build the same artifacts.

**A descriptor**
:   `pkg compose --composition` *FILE* reads a *composition.toml* that names
    its own backend, its own repositories, its own trust keys and its own
    selection. No subcommand is needed -- the file is self-describing. This is
    the reproducible form: the descriptor is reviewed and kept in git, so the
    same file produces the same artifact rather than depending on a command
    line somebody has to retype correctly. See **COMPOSITION DESCRIPTORS**
    below.

**A backend subcommand**
:   `pkg compose root`, `slice`, `oci`, `image` take the selection and the keys
    on argv. This is the form for a one-off, and what the descriptor form
    dispatches to internally.

The two are mutually exclusive. Given neither:

    error: compose needs either --composition=<file.toml> or a backend
    subcommand (root | slice | oci | image); see `pkg compose --help`

# BACKENDS

`root`
:   Materializes the closure into a target directory as an ordinary FHS tree.
    The composed tree carries its own package database at
    *\<output>/var/lib/pkg* by default, so the result is self-contained: chroot
    it, tar it, or boot it.

`slice`
:   Composes an immutable signed erofs slice.

`oci`
:   Composes an OCI image. `--layout` selects the layer layout: `merged`
    (default) or `per-slice`.

`image`
:   Composes a bootable disk image: GPT with an ESP, systemd-boot, default
    partition layout. The closure is materialized into a staging tree beside
    the image, named *\<output>.staging*. The tree is left in place after the
    compose. A later compose into the same output removes it first, so a
    smaller closure never inherits the files and installed records of the
    previous one; it refuses instead while anything is mounted under it.

# OPTIONS

`--composition` *FILE*
:   Compose from a *composition.toml* descriptor instead of a backend
    subcommand. Mutually exclusive with one.

`--output` *PATH*
:   Where to write. A directory for `root`, a file for the others. Required
    with a backend subcommand; optional under `--composition`, which otherwise
    writes beside the descriptor.

`--closure` *SPEC*
:   Repeatable. The specs forming the closure. Accepts the same grammar as
    pkg-install(1), including `+`*set* references. Required with a backend
    subcommand; under `--composition` the selection comes from
    `[packages].needed` instead.

`--trust-key` *HEX*
:   Repeatable. A hex-encoded Ed25519 public key to trust. Every manifest in
    the closure must verify against one of them. Required with a backend
    subcommand; under `--composition` it *adds* to the keys the descriptor's
    repositories name or their root chains enroll (below), and is never
    required.

`--state-dir` *DIR*
:   (`root` only) Where to put the composed tree's package database. Defaults
    to *\<output>/var/lib/pkg*.

`--layout` *MODE*
:   (`oci` only) `merged` or `per-slice`. Default `merged`.

`--sbom` *FORMAT*
:   Also write a software bill of materials beside the artifact: `spdx`,
    `cyclonedx`, or both, comma-separated. The document lands at
    *\<artifact>*`.spdx.json` / *\<artifact>*`.cdx.json` -- the artifact's
    whole name plus an extension, so the pair stays together under a glob.

    The component list is the closure that was just resolved, not a scan of the
    produced tree, and the document is written only after the backend has
    produced something. Its timestamp is pinned rather than taken from the
    clock, so it reproduces alongside the artifact. See pkg-sbom(1) for what
    the projection guarantees.

    Refused with `--target`, as `--licenses` is: a device publishes no file, so
    there is nowhere beside it for a sidecar to go. Compose to `--output` and
    write the device from that.

`--licenses`
:   Also write *\<artifact>*`.licenses.json` beside the artifact: each
    package's declared expression, the per-file evidence behind it, and how
    much of the closure could not be identified.

    Beside the SBOM rather than inside it. The SBOM states every declared
    expression exactly, in a format an auditor's tooling already reads; bending
    it to also carry per-file scanner evidence would be bending a standard to
    hold something it does not model.

    Licence *text* is not carried. It is inside the artifact, at the paths the
    report names.

`--dry-run`
:   Print the resolved closure; write nothing. No reports either: there is no
    artifact for one to describe.

All global options apply; see pkg(1).

# COMPOSITION DESCRIPTORS

A *composition.toml* carries everything the backend subcommands take on argv,
plus the chain it resolves against. The schema is *docs/design/images.md*; the
shape is:

    [composition]
    name        = "generic-cloud"
    description = "Headless cloud disk image"
    type        = "disk"
    arch        = "x86_64"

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

`[composition].type` -- `slice`, `disk`, `oci`, `pkgtar`, `fhs` or `pins` --
names the backend, which is why no subcommand is given. The backend table
present in the file must match it: a `type = "disk"` descriptor carrying only
`[oci]` is refused rather than composed with every disk default and the
author's `[oci]` silently ignored.

`[[repos]]` replaces whatever the command line configured, so the composition
resolves against the chain the file names rather than the invoking shell's
`--repo`. File order is chain order, lowest precedence first. An empty or
absent `[[repos]]` leaves the command-line configuration alone. Relative `path`
and `trust_key_file` values resolve against the descriptor's own directory, so
a composition and its repositories and keys move as a unit. A `trust_key_file`
holds one hex key per line; blank lines and lines starting with `#` are
ignored. A repository whose signing key has rotated holds packages signed by
every key that built one still published, so its file lists them all, and a
rotation appends one line. A file with no key in it is refused.

A repository that names neither `trust_key` nor `trust_key_file` trusts every
key its verified root chain has enrolled for the targets role, in any version,
walked forward from its anchor: the `tuf_root` of a `url` repository, or
*metadata/1.root.json* of a `path` repository. A clerk rotation then needs no
edit, and packages a retired clerk signed stay composable. A key revoked for
compromise is trusted too; name the keys explicitly to refuse it. With no
`[[repos]]` at all, the command line's chain is walked the same way.

A string entry names a repository instead of describing it: `repos = ["Dev"]`
takes the repository of that name from `--repos-dir`, with every repository it
consumes, transitively, and walks their chains for trust. A name that is not
configured is refused. Strings and tables may be mixed in one inline array. The
dispatcher composes a descriptor that names a repository against a *repos.d* it
writes from its topology.

`[packages].needed` takes the same grammar as `--closure`, including `+`*set*
references, and takes no version pins: an artifact is composed from the
repository's current set, so a pin could only restate what is current or name
something the current set does not carry. `[packages].excluded` is parsed but
not implemented, and a descriptor that lists exclusions is refused rather than
composed without them.

`[seed]` names a directory of NoCloud documents (`user-data`, optionally
`meta-data`) a disk provisions its account from. `layout = "nocloud"` (the
default) writes them onto a FAT partition labelled `cidata`, and needs a
nonzero `[disk].seed_mib`. `layout = "baked"` partitions nothing: after the
closure is installed, the target's own `instance-setup --offline` writes the
account into the installed root. It needs `--target`, `seed_mib` 0 or absent
and no `label`, and fails the compose if the target has no
`/usr/bin/instance-setup` or the run exits nonzero. See
*docs/design/bootable-images.md*.

Without `--output`, the artifact is written beside the descriptor as
*\<name>.\<ext>*, where the extension follows the type: *.qcow2*, *.oci*,
*.erofs*, *.root*, *.pkgtar* or *.pins.toml*.

`type = "pins"` materializes nothing: it resolves the closure, verifies every
manifest's signature against the trust keys, and writes the closure as a pins
file in the format `pkg offline export-pins` writes. A host that updates in
place compares its own export against it.

# HELD MEMBERS ARE FATAL HERE

An interactive pkg-install(1) proceeds when a set member is held, reporting it
and installing the rest. A composition does not:

    error: compose: set member(s) no repo in the chain pins: bzip2, tar

An image assembled from a set that could not be fully resolved is not the image
anyone asked for, and is not reproducible. Fix the chain, or name the members
you want explicitly.

# OUTPUT

    compose closure (94 package(s)) -> /srv/roots/console
      + bash       5.3-4  [/bin, /data]
      + coreutils  9.8-2  [/bin]
      ...
    composed target root: /srv/roots/console
      pkg-state: /srv/roots/console/var/lib/pkg

The header counts subpackages -- what the closure is and what will be fetched
-- while the rows below it are collapsed to one per package. Pass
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
written, a second document follows with the same shape and `kind`
`compose-result`: the closure the artifact was composed from, so a caller
records what was installed without resolving the descriptor again. *output* is
the artifact, or the device under `--target`. A failed compose emits the error
envelope instead, and no result.

# EXAMPLES

## From a descriptor

    pkg compose --composition generic-cloud/composition.toml

Writes *generic-cloud/generic-cloud.qcow2* and announces what it is building:

    composition generic-cloud (disk) -> .../generic-cloud.qcow2

## Redirecting a descriptor's output

    pkg compose --composition generic-cloud/composition.toml \
        --output /srv/images/cloud.qcow2

## Checking a descriptor before building it

    pkg compose --composition generic-cloud/composition.toml --dry-run

## A descriptor that names its repositories

    printf 'repos = ["Sandcastle-Common"]\n' > min.toml    # before any [table]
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

## Including development content deliberately

Compose does not read **[install] include_subpkgs**, so name what you want:

    pkg compose root --output /srv/roots/build \
        --closure +console --closure gcc --closure glibc/dev \
        --trust-key "$PUBKEY"

## Inspecting what came out

    pkg --state-root /srv/roots/console/var/lib/pkg list --collapse main
    pkg --state-root /srv/roots/console/var/lib/pkg \
        verify coreutils --root /srv/roots/console

## Entering it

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

## A bootable disk image

    pkg compose image --output /srv/images/ur.raw \
        --closure +console --trust-key "$PUBKEY"
    ls -d /srv/images/ur.staging

## Trusting more than one key

During a key rollover both are accepted:

    pkg compose root --output /srv/roots/console \
        --closure +console \
        --trust-key "$OLD_PUBKEY" --trust-key "$NEW_PUBKEY"

## Composing from an unconfigured repository

    pkg --repo /srv/mirror/Common --repos-dir /nonexistent \
        compose root --output /srv/roots/mirror-test \
        --closure +console --trust-key "$PUBKEY"

## Extracting the closure list for review

    pkg --json compose root --output /tmp/x \
        --closure +console --trust-key "$PUBKEY" --dry-run \
      | jq -r '.install[] | "\(.name)/\(.subpkg) \(.version)"'

## Watching the materialize

    pkg -v compose root --output /srv/roots/console \
        --closure +console --trust-key "$PUBKEY"

# NOTES

**compose slice , compose oci and compose image** read the single `--repo`
directory rather than the configured chain. **compose root** uses the chain. A
descriptor that declares `[[repos]]` supplies the chain itself, for every
backend.

Triggers are prebaked into composed artifacts rather than run against the live
system; see pkg-triggers(1) and *docs/design/triggers.md*.

# EXIT STATUS

0 on success, 1 on any failure: an unresolvable closure, a held set member, a
manifest that does not verify against the trusted keys, or a write error.

# SEE ALSO

pkg(1), pkg-bundle(1), pkg-install(1), pkg-sbom(1), pkg-set(1), pkg-sign(1),
pkg-triggers(1), pkg-state(5), pkg-sets(7), pkg-chain(7)

*docs/design/composition.md*, *docs/design/images.md*,
*docs/components/compose-core.md*, *docs/components/compose-fhs.md*,
*docs/components/compose-slice.md*, *docs/components/compose-oci.md*,
*docs/components/compose-disk.md*
