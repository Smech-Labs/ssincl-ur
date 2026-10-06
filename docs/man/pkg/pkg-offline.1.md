% PKG-OFFLINE(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-offline - update an air-gapped system by hand-carried bundle

# SYNOPSIS

`pkg offline export-pins` [`--output` *PATH*] [`--hostname` *NAME*]

`pkg offline bundle-create` `--pins` *FILE* `--tuf-dir` *DIR* [`--output`
*PATH*] [`--output-dir` *DIR*] [`--provisional`]

`pkg offline upgrade` *bundle* [`--trust-key` *HEX*] [`--dry-run`]

# DESCRIPTION

A system with no route to a repository still has to be updatable. These three
commands are one round trip that makes that work, carried on removable media.

    A# pkg offline export-pins                  # air-gapped system
                                                #   -> airgap-1.pins.toml
    C# pkg offline bundle-create \              # connected system
           --pins airgap-1.pins.toml \
           --tuf-dir /var/lib/pkg/repo/metadata
                                                #   -> airgap-1.pkgtar
    A# pkg offline upgrade airgap-1.pkgtar

The hostname stamped into both file names is operator convenience. Nothing
parses it and nothing compares it: a bundle applies because its contents
verify, not because its name matches.

## Why not bundle create plus upgrade

pkg-bundle(1) already transfers a closure, but neither end of an air gap knows
what the other has. pkg-upgrade(1) holds any package no repository in the chain
pins; extract a partial bundle into the local repository and every *unchanged*
package becomes held, indistinguishable from one that genuinely lost its pin.
The pins file is what lets the connected side compute a delta, and knowing
which names the bundle speaks for is what lets the air-gapped side leave the
rest alone.

## export-pins

Writes one entry per installed subpackage -- name, subpackage, version, release
and payload digest -- plus the chain this system follows and the keys that
signed what it runs. Read-only, so it needs no privilege.

The digest is not decoration. Convergence is identity against the pinned
artifact's bytes, never a version comparison, so a rebuild at an unchanged
N-V-R is real work. A delta computed from versions alone would skip it.

## bundle-create

Converges each installed subpackage the pins file lists onto what this host's
chain pins for it, resolves the closure, and bundles the packages whose bytes
the air-gapped system does not already have.

"Does not already have" is decided on the payload digest alone -- the same rule
pkg-upgrade(1) converges by. A release bump that reproduced byte-identically is
not work, and shipping it would only be freight the receiving side declines to
install.

The delta is decided per package name, and every subpackage of a moving name
ships -- including ones that did not change. A pin names a name, and the
receiving side derives the bundle's pin map from the bundle's own contents, so
a half-shipped name would read as a build that sheds the missing subpackage.

A name no repository in this chain pins is reported held and left out:

    2 package(s) held -- no repo in this chain pins them: bzip2, tar

When nothing moved, no bundle is written:

    airgap-1 is already current against this chain; no bundle written

## upgrade

Reads the bundle, verifies every manifest, treats its contents as a one-repo
chain, and converges -- same planner, same confirmation gate, same triggers as
an ordinary pkg-upgrade(1). Nothing is extracted to disk: the payloads are
served from the bundle in memory, so the system accumulates no superseded
builds.

A name the bundle does not carry is left alone, not reported held: absence from
a delta means unchanged. A name it carries but this system has not installed is
pulled in only if something converging onto it requires it.

# OPTIONS

## export-pins

`--output` *PATH*
:   A directory (or a path ending in `/`) receives *\<hostname>.pins.toml*;
    anything else is used verbatim. Defaults to the current directory.

`--hostname` *NAME*
:   Override the stamped hostname.

## bundle-create

`--pins` *FILE*
:   Required. The pins file the air-gapped system exported.

`--tuf-dir` *DIR*
:   Required. Directory holding *targets.json*, *snapshot.json* and
    *timestamp.json* to embed, as for pkg-bundle(1).

`--output` *PATH*
:   The bundle to write. Defaults to *\<output-dir>/\<hostname>.pkgtar*.

`--output-dir` *DIR*
:   Where to write *\<hostname>.pkgtar*. Defaults to the current directory.
    Ignored when `--output` is given.

`--provisional`
:   Build against the staged provisional pins rather than the blessed ones.

## upgrade

`--trust-key` *HEX*
:   Repeatable. A hex-encoded Ed25519 public key a bundled manifest may be
    signed with, in addition to the keys that signed what this system already
    runs. See `TRUST` below.

`--trust-key-file` *PATH*
:   Repeatable. A file holding such keys, one per line; blank lines and lines
    starting with `#` are ignored.

`--no-verify`
:   Apply without checking manifest signatures at all, including against the
    keys the system already runs software from. Warns on stderr.

`--dry-run`
:   Print the plan and change nothing.

`--keep-staged`
:   Keep payloads staged by pkg-stage-update(1) after they have been installed.
    A bundle carries its own payloads, but applying one still installs
    artifacts an earlier online staging may have fetched, and those staged
    copies become the same bytes stored twice.

`--force`
:   Proceed even when the pre-flight GC scan flags a removal as unsafe.
    Bypassed blockers are reported, never silenced.

# TRUST

Online, every manifest arrives through a verified TUF chain. A bundle on
removable media has none of that, and *root.json* deliberately does not travel
inside a *.pkgtar* -- a bundle carrying its own trust anchor would verify
against itself. That leaves the per-manifest signature as the only trust left
on this path.

It does not follow that you have to supply the key. Every installed manifest
records the key that signed it -- one per repository in practice -- so the
system already holds the anchors for the software it is running, and
`pkg offline upgrade` reads them out of pkg-state(5). Each key is trusted for
the package names it already signs here, and no others: a key from the
repository that supplies firefox cannot replace glibc through a bundle, just as
it could not online. A name the system has never had is accepted from a key
that, in the same bundle, signs names it is trusted for -- a new dependency
from the same repository.

So the ordinary update needs no flag:

    pkg offline upgrade /mnt/usb/airgap-1.pkgtar

`--trust-key` is for the case that genuinely is a new decision -- a rotated
signing key, a repository this system has never installed from, a key crossing
into names another key owns here, or a first bundle onto a machine with nothing
installed. A key named this way is trusted for every name, for that run. A
manifest nothing vouches for is named, with the flag that would accept it:

    error: offline: openssl/lib 3.5.6-14 is signed by 5a31eaacac5c4b64, which signs
    nothing installed here; pass --trust-key 5a31...2384 to accept it

`bundle-create` predicts that refusal while it can still be fixed, from the key
set the pins file carries:

    warning: 3 of this bundle's manifests are signed by 1 key(s) airgap-1 has
    never installed from (543df49455f62f44). It will refuse them unless that
    host is given the key: pkg offline upgrade --trust-key <hex>.

The pins file's copy of that set is advisory only, and the receiving side does
not read it. The file crosses the same media as the bundle, so a key list that
conferred trust would be rewritten alongside the signatures it was meant to
check; the receiving side re-derives the set locally instead.

# EXIT STATUS

0 on success, 1 on any failure: an unreadable or malformed pins file, an
unresolvable closure, a missing payload, a bundle that fails verification, or a
write error.

# SEE ALSO

pkg(1), pkg-bundle(1), pkg-upgrade(1), pkg-stage-update(1), pkg-verify-sig(1),
pkg-chain(7), pkg-repository-layout(7)

*docs/design/offline-update.md*, *docs/components/pkg-tar.md*
