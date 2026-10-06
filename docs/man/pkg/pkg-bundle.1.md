% PKG-BUNDLE(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-bundle - produce or install an offline .pkgtar bundle

# SYNOPSIS

`pkg bundle create` `--output` *PATH* [`--from-repo-dir` *DIR*] [`--tuf-dir`
*DIR*] [`--closure` *SPEC*]... [`--sign-key` *FILE*] [`--full-closure`]

`pkg bundle install` *bundle* [`--spec` *SPEC*]... [`--full-closure`]
[`--trust-key` *HEX*]... [`--dry-run`]

# DESCRIPTION

A *.pkgtar* bundle is a self-contained transfer format: the manifests of a
resolved closure, their payload blobs, and the TUF metadata needed to verify
them, in one file.

This is how packages cross a boundary that a repository URL cannot: an air gap,
removable media, a machine on a network that cannot reach the repository
server.

## create

Collects the manifests and payloads of the packages it is told to bundle and
writes them into one archive, alongside TUF metadata signed as the bundle is
written, listing exactly the manifests it carries.

A bundle carries what it names and nothing else. `--full-closure` additionally
resolves those packages' runtime requirements through the chain and carries
whatever they reach, for the bundle that must install where none of its
dependencies exist -- an air-gapped machine being seeded, a customer drop. It
is off by default because the common case is handing over what you built:
expanding a 40 KB package's closure drags the distribution's libc in behind it,
and the machine receiving it usually has libc already. That metadata is what a
repository populated by **bundle install** reads as its current set, which is
why it is generated rather than copied from a repository: a repository's own
*targets.json* names that repository's current set, so a closure spanning a
chain would travel with its dependencies unlisted. It says what the bundle
carries, never whether to trust it -- *root.json* does not travel in a bundle.
The key is the pkg-keygen(1) build key unless `--sign-key` names another. The
chain is the configured one, from `/etc/pkg/repos.d`; when nothing is
configured, it is the single local repository at `--repo`. Payloads are fetched
the way pkg-install(1) fetches them: read from local repository directories,
downloaded from remote ones.

`--from-repo-dir` adds one local repository directory -- typically a
pkg-build(1) output -- on top of that chain for this command only, as if it had
a drop-in with the highest priority, and takes its *metadata/* as the
`--tuf-dir`.

The closure's roots come from `--closure` when it is given; see `SPECS`.
Without it, the roots are everything the repository behind `--tuf-dir`
currently ships: every package manifest its signed *targets.json* lists, every
subpackage. That is the form for a pkg-build(1) output repository: bundle the
directory, not a list of names. Each such root must resolve through the chain
to exactly the build *targets.json* lists: the pkg-meta whose digest
*targets.json* signs, not merely the same version, since two repositories
routinely carry one version built to different bytes. When the repository is
not in the chain, or a higher-priority repository carries the same name, the
bundle is refused naming those packages:

    error: bundle: the chain does not resolve the packages /home/u/work/out/metadata lists to those builds -- configure that repo in repos.d, above the repos it builds on, or pass --from-repo-dir: which/bin 2.25-9 (the chain resolves another build: 2.25-9)

Because a bundle must be complete to be useful, a held set member -- one no
repository in the chain pins -- is fatal, exactly as for pkg-compose(1):

    error: bundle: set member(s) no repo in the chain pins: bzip2, tar

## install

Installs the bundle onto this system. The transaction is recorded in the client
state like any other install, so pkg-remove(1) and pkg-autoremove(1) see those
packages afterwards.

The bundle is its own index and its own payload store, both held in memory:
nothing is written to a repository directory, and the machine needs no
repository configured to accept one. Every manifest states its package name and
its subpackage separately, so the names come out of the bundle itself; each is
installed as its runtime content, exactly as `pkg install <name>` would, plus
whatever **[install] include_subpkgs** adds. A bundle carrying *hello/bin*,
*hello/debug* and forty-six *hello/lang/\** installs *hello/bin* and leaves the
rest carried but uninstalled.

`--spec` narrows that to the specs named; `--full-closure` widens it to every
manifest the bundle carries.

Trust is the per-manifest signature, checked before anything is planned,
against the key that signs that package name on this system, or any
`--trust-key`. *root.json* never travels in a bundle, so that signature is the
only trust on this path -- the same rule, and the same code, as pkg-offline(1).

A bundle is not a repository. If a persistent one is wanted, the layout inside
a *.pkgtar* is the repository layout, so unpacking the tar into a directory
produces one.

# SPECS

Each `--closure` value uses the spec grammar of pkg(1), with one restriction:

*name*
:   The package's runtime content; see pkg-subpkgs(7).

*name*/*subpkg*
:   Exactly one subpackage. The name is split at the first `/`, so
    `coreutils/lang/af` is coreutils' subpackage `lang/af`.

`+`*set*
:   Every member of a set published across the chain. See pkg-sets(7).

*name*=*version* is refused. A bundle is built from the chain's current set, so
a pin could only restate what is already current or name something the current
set does not carry.

# OPTIONS

## create

`--output` *PATH*
:   Required. The *.pkgtar* file to write.

`--from-repo-dir` *DIR*
:   A local repository to bundle from, put on top of the configured chain for
    this command only. Its *metadata/* is the `--tuf-dir` unless one is given.
    Cannot be combined with `--repo-url`, which replaces the configured chain
    rather than adding to it.

`--tuf-dir` *DIR*
:   A repository's *metadata/* directory, whose *targets.json* supplies the
    roots when `--closure` is omitted. Required unless `--from-repo-dir` or
    `--closure` is given. Nothing from it is embedded: the bundle's metadata is
    signed at bundle time.

`--sign-key` *FILE*
:   Ed25519 private key, 32 raw bytes, to sign the bundle's TUF metadata with
    -- the format pkg-sign(1) reads. Defaults to the pkg-keygen(1) build key.

`--full-closure`
:   Also carry everything the named packages need at runtime, resolved through
    the chain. Without it the bundle is exactly what it names.

`--closure` *SPEC*
:   Repeatable. The roots of the closure. Omitted: every package the
    `--tuf-dir` repository currently ships.

## install

Takes the bundle path, plus:

`--spec` *SPEC*
:   Repeatable. Install only these, in the spec grammar of pkg(1) (*name*,
    *name*/*subpkg*), resolved against the bundle rather than the chain.
    Default: every name the bundle carries, as its runtime content.

`--full-closure`
:   Install every manifest in the bundle, debug symbols and translations
    included.

`--trust-key` *HEX*
:   Repeatable. A key a bundled manifest may be signed with, beyond the keys
    that signed what this system already runs. For a rotated key, a repository
    this system has never installed from, or a first bundle onto a bare
    machine.

`--trust-key-file` *FILE*
:   Repeatable. A file holding such keys, one per line; blank lines and lines
    starting with `#` are ignored.

`--no-verify`
:   Apply without checking manifest signatures. Discards the only trust on this
    path; lab use.

`--dry-run`
:   Print the plan and stop.

`--force`
:   Proceed past a dependency the bundle cannot satisfy, and past a pre-flight
    GC blocker. Reported, never silenced, and it makes the command confirm.

`--keep-staged`
:   Keep payloads an earlier `pkg stage-update` left staged.

All global options apply; see pkg(1). For `create`, a configured chain takes
precedence over `--repo`, so to bundle from a bare repository directory on a
machine that has repositories configured, pass `--repos-dir /nonexistent` as
well. `install` reads no repository at all: the bundle is the index and the
store.

# EXAMPLES

## Bundling a set from a bare repository directory

Everything `+console` names, and nothing else:

    pkg --repo /srv/repo/Common --repos-dir /nonexistent bundle create \
        --output /mnt/usb/console.pkgtar \
        --closure +console \
        --tuf-dir /srv/repo/Common/metadata

## Bundling explicit packages

    pkg --repo /srv/repo/Common --repos-dir /nonexistent bundle create \
        --output /mnt/usb/vim.pkgtar \
        --closure vim --closure vim/man \
        --tuf-dir /srv/repo/Common/metadata

## Bundling a local build

Everything a pkg-build(1) output repository ships, and nothing else:

    pkg bundle create --from-repo-dir ~/work/out --output mywork.pkgtar

For a machine that has none of the distribution installed, carry the
dependencies too:

    pkg bundle create --from-repo-dir ~/work/out \
        --output mywork-standalone.pkgtar --full-closure

## The full air-gap round trip

On the connected side. The isolated machine cannot fetch what the set depends
on, so this is a `--full-closure` bundle:

    pkg bundle create \
        --output /mnt/usb/console.pkgtar \
        --closure +console \
        --tuf-dir /srv/repo/Common/metadata \
        --full-closure

On the isolated side, one step -- the bundle installs itself:

    pkg bundle install /mnt/usb/console.pkgtar
    pkg list

## Checking a bundle before trusting it

The plan says what would land, and changes nothing:

    pkg bundle install /mnt/usb/console.pkgtar --dry-run

The bundle's layout is the repository layout, so its contents can also be read
without pkg at all, or unpacked and inspected as a repository:

    tar -tvf /mnt/usb/console.pkgtar | head
    mkdir /tmp/scratch-repo && tar -xf /mnt/usb/console.pkgtar -C /tmp/scratch-repo
    pkg verify-sig /tmp/scratch-repo/pkgs/bash/bin/5.3/4/x86_64/pkg-meta

## Seeing what would go in

    pkg -vvv bundle create --from-repo-dir ~/work/out \
        --output /tmp/probe.pkgtar 2>&1 | grep 'bundle +'

## Sizing a bundle before building it

    pkg --json compose root --output /tmp/x \
        --closure +console --trust-key "$PUBKEY" --dry-run \
      | jq '.install | length'

## Seeding a fresh machine from media

A bare machine has no installed package to learn a trust key from, so the first
bundle names one:

    pkg bundle install /mnt/usb/base.pkgtar --trust-key "$PUBKEY"
    pkg bundle install /mnt/usb/console.pkgtar

# EXIT STATUS

0 on success, 1 on any failure: no signing key, an unresolvable closure, a held
set member, a version-pinned spec, a root the chain resolves to another build,
a missing payload, a malformed bundle, or a write error.

# SEE ALSO

pkg(1), pkg-build(1), pkg-offline(1), pkg-compose(1), pkg-install(1),
pkg-repo(1), pkg-verify-sig(1), pkg-repository-layout(7), pkg-sets(7)

*docs/components/pkg-tar.md*, *docs/design/repo.md*
