% PKG-INSTALL(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-install - install packages and sets

# SYNOPSIS

`pkg install` [*options*] *spec* [*spec*...]

`pkg add` [*options*] *spec* [*spec*...]

# DESCRIPTION

Resolves the named specs against the repository chain, computes a plan, prints
it, and applies it.

Each spec is one of:

*name*
:   The package's runtime content -- every subpackage the winning repository
    carries, minus build-derived output, development content and server
    daemons. See pkg-subpkgs(7).

*name*/*subpkg*
:   One subpackage, validated against the repository. A subpackage the winning
    repository does not carry is refused by name, listing what is on offer.

*name*=*version*
:   An explicit version. This is the only form that folds in superseded builds,
    so it can name an artifact that is no longer current. Without it,
    resolution stays on the bounded current set, which is the fast path.

`+`*set*
:   A set, expanded chain-wide to its members before the ordinary spec pipeline
    runs. See pkg-sets(7). A member no repository pins is held and reported;
    the install proceeds with the rest.

# SELECTION ROOTS

Everything named on the command line is recorded as a selection root: set
references as set roots, package names (with any `=`*version* stripped) as
package roots.

This is also the "mark manual" valve. Running `pkg install` on a package that
is already installed as a dependency is not a no-op -- it promotes that package
to an explicit root, so a later pkg-autoremove(1) will not sweep it.

# OPTIONS

`--dry-run`
:   Compute and print the plan; do not apply. No confirmation is asked, since
    nothing changes.

`--force`
:   Proceed even when the pre-flight scan flags a removal as unsafe: a running
    process maps an outgoing file, an installed binary still needs a soname, a
    kernel module is loaded. Bypassed blockers are reported afterwards, never
    silenced.

All global options apply; see pkg(1).

# OUTPUT

The plan is printed first, collapsed to one row per package the way pkg-list(1)
collapses a listing -- the runtime subpackages in brackets, everything else on
its own row:

    Plan:
      install:
        + vim      9.1.1-2  [/bin, /data]
        + vim/man  9.1.1-2
      upgrade:
        ~ libc  2.41-3 -> 2.41-4  [/lib]
      remove:
        - oldthing  1.0-1  [/bin]
      fetch: 4 package(s), 7.7 MiB to download

`--collapse=`*none* gives one row per subpackage instead (pkg(1)). The
`fetch` count is subpackages either way: it is what will be downloaded, not
what is being shown.

Sizes are magnitudes; pass `-vv` to have the exact byte count printed alongside
each one (**7.7 MiB (8123456 bytes)**).

While the payloads are pulled, a progress line is drawn on stderr naming the
package in flight, its position in the plan, and the transfer rate:

    fetch [ 2/9] gcc/lib               86.4 MiB / 92.8 MiB   93%  13.4 MiB/s

It is drawn only when stderr is a terminal, never under `--json`, and
`--no-progress` turns it off outright. See pkg(1).

An upgrade line between two identical version-releases is a move between
repositories or a rebuild, and shows the payload digests that actually differ:

        ~ expect  5.45.4-6 -> 5.45.4-6  [/bin]  (rebuild a1b2c3d4e5f6 -> 0f9e8d7c6b5a)

Each subpackage has its own payload, so the digests appear only when the row
stands for exactly one of them. A row covering several says `(rebuild)` and no
more; `--collapse=`*none* is how to see every pair.

Then, after applying:

    Transaction complete: 4 installed, 1 removed

Two things can follow that line. Processes still running the replaced files are
named, because a process on the old inode keeps running the old code:

    needs restart (still running the replaced files):
      pid 1421 /usr/sbin/sshd

If the running processes could not be scanned (not run as root, or a process
whose memory map cannot be read), a warning says so instead: which processes
still run the old files is then unknown, not none.

And, under `--force`, whatever was bypassed:

    --force bypassed 1 blocker(s):
      libc RunningProcess

Any triggers the transaction fired are reported after that; see
pkg-triggers(1).

# CONFIRMATION

The prompt is governed by the `confirm` key in pkg.toml(5). At the default
`destructive`, a plain install does not prompt but `--force` does. The gate
runs after the plan is printed and after the `--dry-run` early return, so you
have already seen exactly what would apply. A plan that changes nothing never
prompts.

# JSON

`--json` replaces the human plan with:

    {
      "ok": true,
      "kind": "plan",
      "install": [ { "name":..., "subpkg":..., "version":..., "release":...,
                     "digest":... } ],
      "remove":  [ ... ],
      "upgrade": [ { "from": {...}, "to": {...} } ],
      "fetches": [ { "sha256":..., "size":... } ],
      "estimated_disk_bytes": 8123456
    }

and the completion line with:

    {
      "ok": true,
      "kind": "tx-result",
      "installed_count": 4,
      "removed_count": 1,
      "needs_restart": [ { "pid":..., "command":..., "stale":... } ],
      "restart_scan_unavailable": null,
      "overridden_blockers": 0
    }

A `--json` run cannot answer a prompt, so add `--yes` whenever the confirm
level would ask.

# EXAMPLES

## The common case

    pkg install vim
    pkg install vim git htop

## Look before you leap

    pkg install vim --dry-run

## Development content

A bare name never brings headers or static archives:

    pkg install openssl/dev zlib/dev

To make that the default for the machine, use **[install] include_subpkgs** in
pkg.toml(5).

## Manual pages

    pkg install vim/man coreutils/man

## A daemon

    pkg install openssh          # client tools only
    pkg install openssh/server   # sshd as well

## A specific version

    pkg install openssl=3.5.4

This is the only spec form that searches superseded builds. Note that a later
`pkg upgrade` will converge it back onto the pin; an explicit version is a
point-in-time selection, not a hold.

## A set

    pkg set show +console
    pkg install +console

## Marking an existing dependency as wanted

    pkg install libxml2

If it is already installed as a dependency, nothing is installed but *libxml2*
becomes a selection root and survives pkg-autoremove(1).

## Installing over a blocker

    pkg install libc --dry-run
    pkg install libc --force

Read the reported blockers afterwards. Under the default confirm level,
`--force` prompts.

## Non-interactive

    pkg --yes install vim
    pkg --json --yes install vim | jq .installed_count

## Seeing which subpackages a bare name expanded to

    pkg -vvv install vim --dry-run 2>&1 | grep 'goal:'

## Seeing where the time went

    pkg -v install vim

## Installing against a repository that is not configured

    pkg --repo-url http://staging:8082/Common \
        --tuf-root /etc/pkg/common.root.json \
        install vim --dry-run

## Installing into a fixture state root

    pkg --state-root /tmp/fixture --repo /srv/local install vim

# EXIT STATUS

0 on success, 1 on any failure, including a declined confirmation.

# SEE ALSO

pkg(1), pkg-remove(1), pkg-upgrade(1), pkg-autoremove(1), pkg-search(1),
pkg-info(1), pkg-triggers(1), pkg.toml(5), pkg-state(5), pkg-chain(7),
pkg-sets(7), pkg-subpkgs(7)
