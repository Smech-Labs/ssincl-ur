% PKG-LIST-SETS(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-list-sets - list installed package sets, or every set in the chain

# SYNOPSIS

`pkg list-sets` [`--all`]

# DESCRIPTION

With no options, lists the sets this machine is rooted on: the set selection
roots recorded in `/var/lib/pkg/roots.toml`.

With `--all`, lists every set published across the repository chain as well,
annotated with whether it is installed.

An installed root the chain no longer defines is listed either way. A set that
vanished upstream is exactly what an operator needs to see, so it is never
silently dropped; it shows a `-` member count and a note explaining why it did
not resolve.

`pkg set list` is an older spelling of `pkg list-sets --all`.

This command asks how much of each set is installed. `pkg list --collapse sets`
asks the same roots the other way round -- how much of what is installed each
set explains -- and collapses the listing accordingly. See pkg-list(1).

# OPTIONS

`--all`
:   List every set published in the chain, not just the installed ones.

All global options apply; see pkg(1).

# STATE HANDLING

Listing the installed sets *is* a state query, so an unreadable state database
is fatal there. Under `--all` the chain is the answer and the installed state
only annotates it, so an unreadable state (the common non-root case) degrades
to a warning and a `?` in the state column.

# OUTPUT

Installed only:

    set        members  description
    +console   22/22    Standard console tools

With `--all`, a state column appears:

    set          state      members  description
    +archive     available  0/13     Archive and compression format tools
    +console     installed  22/22    Standard console tools
    +xfce        available  0/36     XFCE desktop environment

The member count is *installed*/*total*, or just *total* when the installed
state is unknown, or `-` for a set that does not expand.

With nothing to show:

    (no sets installed)
    (no sets published in the chain)

# JSON

    {
      "ok": true,
      "source": "installed" | "chain",
      "sets": [ { "name":..., "description":..., "installed": true|false|null,
                  "member_count":..., "members_total":...,
                  "members_installed":..., "unresolved": null } ]
    }

`member_count` is the direct member count; `members_total` is after nested set
references are expanded. `unresolved` carries the reason string when a set
could not be expanded.

# EXAMPLES

## What is this machine rooted on

    pkg list-sets

## What could it be rooted on

    pkg list-sets --all
    pkg set list

## Before installing a set

    pkg list-sets --all
    pkg set show +xfce
    pkg install +xfce

## Sets that are partially installed

    pkg --json list-sets --all \
      | jq -r '.sets[] | select(.members_installed > 0 and
                                .members_installed < .members_total)
               | "\(.name) \(.members_installed)/\(.members_total)"'

A partially installed set that is not a root is just a coincidence of
dependencies. A partially installed set that *is* a root means members are
held; see pkg-upgrade(1).

## Sets that no longer resolve

    pkg --json list-sets | jq -r '.sets[] | select(.unresolved) | .name'

A root in this state holds the orphan sweep; see pkg-autoremove(1). Either fix
the chain or drop the root:

    pkg repo list --all
    pkg remove +stale-set

## Just the names

    pkg --json list-sets --all | jq -r '.sets[].name'

## On a mounted image

    pkg --state-root /mnt/image/var/lib/pkg list-sets

# EXIT STATUS

0 on success, including an empty list. 1 when the installed state cannot be
read and `--all` was not given.

# SEE ALSO

pkg(1), pkg-list(1), pkg-set(1), pkg-install(1), pkg-remove(1),
pkg-autoremove(1), pkg-state(5), pkg-sets(7), pkg-chain(7)

*docs/design/package-sets.md*
