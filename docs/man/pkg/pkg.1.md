% PKG(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg - Ur Project package and composition CLI

# SYNOPSIS

`pkg` [*global-options*] *command* [*command-options*] [*args*...]

# DESCRIPTION

`pkg` is the single client-facing binary of the Ur Project. It installs,
removes, upgrades, inspects and verifies packages on a running system, manages
the repositories those packages come from, and composes closures into
deployable artifacts (filesystem trees, immutable slices, OCI images, bootable
disk images).

The binary is a thin presentation layer. Resolution, transaction application,
state tracking, signature verification and composition all live in library
crates; every rule described in these pages is enforced there, not in the
argument parser.

Three ideas run through the whole tool and are worth reading before anything
else:

**The chain, not the version**
:   Repositories are stacked in a precedence order. The first repository in the
    chain that pins a name answers for that name, full stop. Nothing anywhere
    in `pkg` picks a package by comparing version numbers. See pkg-chain(7).

**Convergence, not comparison**
:   `pkg upgrade` asks whether the installed artifact *is* the artifact the pin
    names, comparing payload digests. A move between repositories at an
    identical version is real work; a rebuild that reproduced identical bytes
    is not; a downgrade needs no special case. See pkg-upgrade(1).

**Selection roots, not a manual flag**
:   What you explicitly asked for is recorded as a *selection root*. Everything
    installed that no root reaches is a dependency, and pkg-autoremove(1)
    sweeps it. Roots record intent (a bare name, a bare set name), never a
    frozen expansion. See pkg-sets(7).

# GLOBAL OPTIONS

These are accepted before or after the subcommand and apply to every command.

`--json`
:   Emit JSON on stdout instead of human text. Errors become
    "`{"ok": false, "error": "..."}`" on stderr. Schemas are documented per
    command and in *pkg-cli/JSON.md*. A `--json` run can never answer a
    confirmation prompt, so system-modifying commands also need `--yes`.

`-y`, `--yes`
:   Assume yes: skip the confirmation prompt for system-modifying operations.
    What is prompted for is governed by the top-level `confirm` key in
    pkg.toml(5) (`none` | `dangerous` | `destructive` | `all`; default
    `destructive`). `--yes` is also how a script or a `--json` run proceeds
    non-interactively, since a prompt cannot be answered without a terminal.
    `--yes` does *not* bypass the trust-on-first-use prompt in pkg-repo(1).

`--collapse=`*LEVEL*
:   How far a human listing folds the subpackages a package was split into.
    (`bin`, `lib`, `data`, `boot`, `mod` and the rest are content classes
    assigned by the classifier, not things an operator names --
    pkg-subpkgs(7).)

    - `main`: Each package's runtime subpackages collapse into one row carrying
      the classes in brackets, "**name V-R [/bin, /lib]**"; non-runtime ones
      (`dev`, `man`, `doc`, `lang`, `server`, `debug`, `debugsrc`, `source`) stay
      on their own *name/subpkg* row. The default everywhere but pkg-list(1).

    - `none`: One row per subpackage.

    - `sets`, `roots`: Collapse further, onto what the operator selected rather
      than onto the package name. pkg-list(1) alone can answer these -- the
      question is about an installed set and the selection roots that produced it
      -- and `roots` is its default. Asked of anything else, they are refused by
      name rather than quietly treated as `main`.

    It applies to the transaction plan (pkg-install(1), pkg-upgrade(1),
    pkg-remove(1), pkg-autoremove(1), pkg-offline(1)), the closure
    pkg-compose(1) prints, the name and capability hits of pkg-search(1), and
    the listing of pkg-list(1). Presentation only: it changes no behaviour, and
    `--json` is always the flat per-subpackage list.

`-v`, `-vv`, `-vvv`
:   Trace what `pkg` is doing, on stderr. stdout stays clean, so `--json | jq`
    works at any level. Cumulative:

    - `-v`: outcome. One line per phase with its duration and the counts it
      produced.

    - `-vv`: progress. The same phases announced as they start, plus per-repo and
      per-package step detail.

    - `-vvv`: per-item waterfall. Every manifest read, goal, closure member, blob
      and fetch URL. Deliberately voluminous.

    Levels past `-vvv` behave as `-vvv`. Verbosity never changes behaviour,
    exit codes or stdout bytes. The full contract and a per-command map live in
    *pkg-cli/VERBOSITY.md*.

    Byte counts are printed as magnitudes (**152.4 MiB**). From `-vv` up the
    exact count rides along with each one (**152.4 MiB (159771259 bytes)**),
    which is the tier for reconciling a number against something else.

`--no-progress`
:   Do not draw the download progress line. While `pkg` waits on the network --
    the per-manifest metadata walk, and each payload fetch -- a single line is
    repainted on stderr naming what is in flight, how far in it is and how
    fast:

        metadata Common [ 145/1674]
        fetch [ 2/9] gcc/lib               86.4 MiB / 92.8 MiB   93%  13.4 MiB/s

It is already off whenever stderr is not a terminal or `--json` was given, so a
redirected log, a timer and a pipeline all get nothing to filter; this flag is
for the interactive run that wants silence anyway. Progress is never drawn for
a local repository directory or for payloads already staged by
`pkg stage-update` -- those are file reads, not downloads.

`--state-root` *DIR*
:   Root directory holding the client state database. Default `/var/lib/pkg`.
    See pkg-state(5).

`--repo` *DIR*
:   Directory containing package manifests for a single local repository.
    Default `/var/lib/pkg/repo`. Used when no repositories are configured and
    no `--repo-url` is given. See pkg-repository-layout(7).

`--payload-dir` *DIR*
:   Directory holding payload blobs. Canonical layout is
    *\<dir>/data/\<sha[0:2]>/\<sha[2:4]>/\<sha>*; a flat development layout
    (*\<dir>/\<sha>.pkg-data*) is tried as a fallback. Defaults to `--repo`, so
    a single canonical-layout root works without passing both flags.

`--repos-dir` *DIR*
:   Directory of drop-in repository definitions. Default `/etc/pkg/repos.d`.
    This is the normal way to configure repositories. A missing directory
    simply means no configured repositories. See pkg-repos.d(5).

`--pins-dir` *DIR*
:   Directory of local pins. Default `/etc/pkg/pins.d`. A missing directory
    means no local pins. See pkg-pins.d(5).

`--repo-url` *URL*
:   Base URL of a remote repository. Repeatable. Combined with `--tuf-root`,
    builds a TUF client that fetches and verifies signed metadata from
    *\<url>/metadata/*. The Nth `--repo-url` is verified by the Nth
    `--tuf-root`, highest precedence first. Overrides `--repos-dir` entirely.

`--tuf-root` *FILE*
:   Path to a TUF *1.root.json* holding the trust anchor for the
    correspondingly-positioned `--repo-url`. The root must be obtained
    out-of-band, never over the same URL the metadata lives at.

`--config` *FILE*
:   System client configuration. Default `/etc/pkg.toml`. A missing file means
    the defaults. See pkg.toml(5).

`-h`, `--help`
:   Print help. Works per subcommand: `pkg install --help`.

`-V`, `--version`
:   Print the version. Derived from the git tag at build time.

# COMMANDS

## Managing the installed system

pkg-install(1)
:   Install one or more packages or sets. Alias: `add`.

pkg-remove(1)
:   Remove installed packages, or drop a set root. Aliases: `delete`,
    `uninstall`, `erase`.

pkg-autoremove(1)
:   Remove installed packages no selection root still reaches.

pkg-upgrade(1)
:   Converge the installed set onto what the repository chain pins, or with
    `--to` onto one published build's pins file or *image.json*.

pkg-check-update(1)
:   Report whether updates are available, changing nothing. Cheap enough for a
    timer; exits 100 when there are.

pkg-stage-update(1)
:   Pre-download the payloads an upgrade would install, so the upgrade itself
    is fast and needs no network.

pkg-repair(1)
:   Restore an installed package's drifted files from its payload.

pkg-triggers(1)
:   Run or list the system trigger ruleset (cache and preset regeneration).

pkg-rollback(1)
:   Undo the newest transaction, or return to the state after an earlier one,
    and pin what moved.

pkg-pin(1)
:   Hold packages at their installed build, list local pins, or release them
    (`pkg unpin`).

## Inspecting

pkg-history(1)
:   The transactions this machine committed, numbered as `/var/log/pkg.log`
    numbers them; one in detail, or exported as a pins file.

pkg-search(1)
:   Search the chain by name, capability, or shipped file.

pkg-list(1)
:   List installed packages, or every package the chain makes current. By
    default everything a selection root reaches collapses into that root's row;
    `--collapse` walks down from there to `sets`, `main` and `none`.

pkg-query(1)
:   Print details of an installed package: files, provides, requires,
    conflicts. Alias: `show`.

pkg-info(1)
:   Print details of a manifest, by name or by path.

pkg-license(1)
:   Report what the installed set, or one package, is licensed under, and print
    the license text it ships.

pkg-sbom(1)
:   Emit a software bill of materials for the installed set, in SPDX or
    CycloneDX.

pkg-verify(1)
:   Verify the on-disk state of an installed package against its manifest.
    Alias: `check`.

pkg-list-sets(1)
:   List installed sets, or every set in the chain.

pkg-set(1)
:   Inspect sets published across the chain: membership, contributors,
    resolution.

## Configuring repositories

pkg-repo(1)
:   Add, remove, enable, disable and list configured repositories.

## Provenance and signatures

pkg-provenance(1)
:   Verify a published package's buildroot-attestation record, reproduce it
    offline, or download the upstream sources it was built from.

pkg-sign(1)
:   Sign a manifest with an Ed25519 key.

pkg-verify-sig(1)
:   Verify the signature on a manifest.

## Producing artifacts

pkg-compose(1)
:   Compose a closure into a filesystem root, an immutable slice, an OCI image,
    or a bootable disk image.

pkg-bundle(1)
:   Produce or install an offline *.pkgtar* bundle.

pkg-offline(1)
:   Update an air-gapped system by hand-carried bundle: export its pins, build
    a delta bundle for it elsewhere, apply that bundle.

## Building packages

pkg-build(1)
:   Build a recipe directory on this machine into a signed local repository,
    with a buildroot resolved from the chain.

pkg-keygen(1)
:   Create the key `pkg build` signs with.

## Shell integration

pkg-completion(1)
:   Print a shell completion script.

# SPECS

Every command that names packages accepts the same grammar.

*name*
:   The package's runtime content: every subpackage the winning repository
    carries for that name, minus build-derived output, development content and
    server daemons. There is no *main* subpackage to default to. See
    pkg-subpkgs(7).

*name*/*subpkg*
:   One subpackage, validated against the repository. A subpackage the winning
    repository does not carry is refused by name, listing what is on offer.

*name*=*version*
:   An explicit version. This is the only form that folds in superseded builds,
    so it can name an artifact that is no longer current.

`+`*set*
:   A set: a named, unversioned member list resolved chain-wide. See
    pkg-sets(7). A set never takes an `@`*repo* qualifier.

No spec takes an `@`*repo* suffix: the chain decides which repository answers
for a name. Commands that produce an artifact -- pkg-compose(1) and
`pkg bundle create` -- refuse *name*=*version*, because an artifact is built
from the chain's current set. `pkg build --with` takes only *name* and
*name*/*subpkg*, and reads a bare name by the buildroot rules of pkg-build(1),
not as runtime content.

# FILES

`/etc/pkg.toml`
:   System client configuration: `confirm`, **[install] include_subpkgs**. See
    pkg.toml(5).

`/etc/pkg/repos.d/*.toml`
:   Repository drop-ins, one file per repository. See pkg-repos.d(5).

`/etc/pkg/pins.d/*.toml`
:   Local pins, above every repository. See pkg-pins.d(5).

`/etc/pkg/*.root.json`
:   TUF trust anchors, one per remote repository, named after the repository in
    lowercase. Written by `pkg repo add`.

`/var/lib/pkg/`
:   Client state root: *installed/*, *installed.staging/*, *index/*,
    *roots.toml*, *history/*, *.lock*. See pkg-state(5).

`/var/log/pkg.log`
:   One line per committed transaction, starting with its time and #*number*.
    See pkg-history(1).

`/var/lib/pkg/repo/`
:   Default single local repository, used when nothing is configured.

*~/.cache/pkg/rebuild/*
:   Scratch space for `pkg provenance rebuild`, honouring `$XDG_CACHE_HOME`.
    For root, every cache below lives under `/var/cache/pkg/` instead, whatever
    the environment says.

*~/.config/pkg/build.key*
:   The key `pkg build` signs with, honouring `$XDG_CONFIG_HOME`. Created by
    pkg-keygen(1).

*~/.cache/pkg/build/*
:   Scratch space for `pkg build`, one directory per N-V-R, honouring
    `$XDG_CACHE_HOME`.

*~/.cache/pkg/metadata/*
:   Verified TUF metadata, per user. Lets a repeated query cost one
    *timestamp.json* request per repository instead of a full refresh, and lets
    pkg-list(1) answer at all when a repository is unreachable. Honours
    `$XDG_CACHE_HOME`.

*~/.cache/pkg/targets/*
:   Fetched pkg-meta files, addressed by the sha256 the verified *targets*
    metadata names for them. A published pkg-meta never changes, so a cached
    copy is reused across snapshot rolls; it is re-hashed against the freshly
    verified metadata before it is parsed. Honours `$XDG_CACHE_HOME`.

*~/.cache/pkg/index/*
:   The parsed index of each repository, so the next command does not parse the
    same manifests again. One entry per repository, overwritten when the
    repository rolls. A local repository without *targets.json* is never
    cached. Honours `$XDG_CACHE_HOME`.

`/usr/share/bash-completion/completions/pkg`
:   Where a generated bash completion script belongs.

# ENVIRONMENT

`XDG_CACHE_HOME`
:   Base for the verified metadata cache and the `pkg provenance rebuild` and
    `pkg build` scratch directories. Ignored when running as root, which always
    uses `/var/cache/pkg`: a cache there is trusted without being verified
    again, so it has to be root's own. Otherwise falls back to *~/.cache*.

`XDG_CONFIG_HOME`
:   Where the `pkg build` key lives. Falls back to *~/.config*.

# EXIT STATUS

`pkg` exits 0 on success and 1 on any failure. The message on stderr is the
discriminator. A command line that does not parse exits 2; under `--json` its
message is the same error envelope as any other failure.

Some commands treat a non-empty result as failure by design: `pkg verify`,
which exits non-zero when any file fails verification; `pkg triggers run`,
which exits non-zero when any trigger failed; and `pkg provenance rebuild`,
which exits non-zero when the rebuild diverged.

One command carries its answer in the exit code rather than a failure.
pkg-check-update(1) exits `0` when nothing is available, `100` when updates
are, and `1` when it could not tell -- the `dnf` convention, so an existing
timer or monitoring check works unchanged. `100` is the only exit code outside
0 and 1 that `pkg` produces.

# EXAMPLES

## First contact with a machine

What is configured, what is installed, and what the chain offers:

    pkg repo list
    pkg list
    pkg list --all
    pkg list-sets --all

`pkg list` already reads through this machine's selection roots -- one row per
root, then only what no root explains. To credit a set with what it literally
names rather than with everything its closure pulled in, or to drop the overlay
entirely:

    pkg list --collapse=sets
    pkg list --collapse=main

## Adding a repository and installing from it

    pkg repo add http://repo.example:8082/Base \
        --fingerprint 4f3c...9a1b
    pkg repo add http://repo.example:8082/Common \
        --fingerprint 71de...02c4
    pkg install vim git

## The everyday loop

    pkg upgrade --dry-run
    pkg upgrade
    pkg autoremove --dry-run
    pkg autoremove

## The same loop, split for a metered or slow link

Ask cheaply, pull on your own schedule, apply in a window:

    pkg check-update
    pkg stage-update
    pkg upgrade

## Finding things

    pkg search compress
    pkg search --provides soname:libz.so.1
    pkg search --file /usr/bin/gzip
    pkg search --file '*.so.6'

## Asking what a package is and what it owns

    pkg info gzip
    pkg query gzip --files
    pkg query gzip --requires --provides

## Checking a machine has not drifted

    pkg verify coreutils --quiet
    pkg repair coreutils --dry-run
    pkg repair coreutils

## Installing more than the runtime content

Manual pages and headers are not part of a bare name:

    pkg install vim/man
    pkg install openssl/dev
    pkg install openssh/server

To opt a whole machine in, use **[install] include_subpkgs** in pkg.toml(5).

## Scripting

Every command takes `--json`, and system-modifying ones also need `--yes`:

    pkg --json list | jq -r '.packages[].name' | sort -u
    pkg --json --yes install vim | jq '.installed_count'
    pkg --json upgrade --dry-run | jq '.upgrade[] | .from.name'

## Working against a repository that is not configured

Explicit flags override *repos.d* entirely. Useful for testing a staging
repository without touching the machine's configuration:

    pkg --repo /srv/mirror/Common --repos-dir /nonexistent list --all
    pkg --repo-url http://staging:8082/Common \
        --tuf-root /tmp/common.root.json search vim

## Composing an artifact instead of installing

    pkg compose root --output /srv/roots/minimal \
        --closure +console --trust-key "$PUBKEY"
    pkg compose image --output /srv/images/ur.raw \
        --closure +console --trust-key "$PUBKEY"

## Building a package and handing it to someone

The key once per user, then a build per recipe. `--from-repo-dir` puts the
output repository on top of the configured chain for the bundle, so the bundle
carries the dependencies too:

    pkg keygen
    pkg build ./which --out ~/work/out
    pkg bundle create --from-repo-dir ~/work/out --output which.pkgtar

## Seeing where the time goes

    pkg -v upgrade --dry-run
    pkg -vv install vim
    pkg -vvv install vim 2> /tmp/pkg-trace.log

## Auditing what you are actually running

    pkg provenance verify openssl
    pkg provenance download-sources openssl --out /tmp/src
    pkg provenance rebuild openssl

# SEE ALSO

## Commands

pkg-install(1), pkg-remove(1), pkg-autoremove(1), pkg-upgrade(1),
pkg-check-update(1), pkg-stage-update(1), pkg-search(1), pkg-list(1),
pkg-list-sets(1), pkg-query(1), pkg-verify(1), pkg-repair(1), pkg-info(1),
pkg-license(1), pkg-sbom(1), pkg-set(1), pkg-repo(1), pkg-compose(1),
pkg-bundle(1), pkg-offline(1), pkg-build(1), pkg-keygen(1), pkg-sign(1),
pkg-verify-sig(1), pkg-provenance(1), pkg-triggers(1), pkg-history(1),
pkg-rollback(1), pkg-pin(1), pkg-completion(1)

## File formats

pkg.toml(5), pkg-repos.d(5), pkg-pins.d(5), pkg-state(5)

## Concepts

pkg-chain(7), pkg-sets(7), pkg-subpkgs(7), pkg-repository-layout(7)

## Project documentation

*docs/ARCHITECTURE.md*, *docs/design/repo.md*, *docs/design/trust.md*,
*docs/design/package-sets.md*, *docs/design/naming.md*,
*docs/design/install.md*, *docs/design/history.md*, *docs/design/triggers.md*,
*docs/design/composition.md*, *docs/design/buildroot-attestation.md*,
*docs/components/pkg-cli.md*, *pkg-cli/JSON.md*, *pkg-cli/VERBOSITY.md*

# AUTHOR

Auke Kok \<sofar@foo-projects.org>
