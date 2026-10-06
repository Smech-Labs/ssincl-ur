% PKG-SET(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-set - list or inspect package sets published across the chain

# SYNOPSIS

`pkg set list`

`pkg set show` *name*

# DESCRIPTION

Inspects sets as the repository chain publishes them. This is a repository
view; for what this machine is rooted on, see pkg-list-sets(1).

See pkg-sets(7) for what a set is and how membership is unioned across the
chain.

# SUBCOMMANDS

## pkg set list

Lists every set name published across the chain. Identical to
`pkg list-sets --all`, and documented there.

## pkg set show name

Shows one set's union membership: which repository contributed each member, and
what each member resolves to through the pins chain.

*name* may be given with or without the leading `+`. A `@`*repo* qualifier is a
grammar error -- a set is inherently chain-wide.

An unknown set is a hard error. A member that no repository in the chain pins
is *held* and listed separately; that is information, not failure.

# OPTIONS

No command-specific options. All global options apply; see pkg(1).

# OUTPUT

    +archive
      Archive and compression/decompression format tools
    defined in: Base, Common

    member  from    resolves to
    brotli  Common  1.2.0-2 @Common
    bzip2   Base    held (no pin in chain)
    p7zip   Common  26.02-4 @Common
    tar     Base    1.35-9 @Base

    held (no repo in the chain answers these):
      bzip2

**defined in** lists every repository that contributes to the union, highest
precedence first; the description comes from the first of them. `from` is which
repository listed that member. The resolution (`@Common`) is which repository
won the member's *name* through the ordinary chain rules, which is not
necessarily the same repository -- set union and package shadowing are
orthogonal.

A nested set reference appears as a member in its own right and is expanded
(cycle-checked) into the flattened list.

# JSON

    {
      "ok": true,
      "set": "archive",
      "description": "...",
      "defined_in": ["Common", "Base"],
      "members": [
        { "member": "brotli", "kind": "package", "from": ["Common"],
          "package": "brotli", "subpkg": null, "resolves_to": {...} },
        { "member": "+base-tools", "kind": "set", "from": ["Base"] }
      ],
      "expanded": ["brotli", "bzip2", ...],
      "unresolved": null
    }

`expanded` is the flattened member list after nested sets are resolved;
`unresolved` carries the reason when it could not be produced (a cycle, for
instance).

# EXAMPLES

## What sets exist

    pkg set list

## What is in one

    pkg set show +console
    pkg set show console

## Deciding whether to install a set

    pkg set show +xfce
    pkg install +xfce --dry-run
    pkg install +xfce

## Which members are held

    pkg set show +archive | sed -n '/^held/,$p'

Or in JSON:

    pkg --json set show +archive \
      | jq -r '.members[] | select(.resolves_to == null) | .member'

## The flat member list, for scripting

    pkg --json set show +console | jq -r '.expanded[]'

## Installing a set's members individually

Useful when you want the packages but not the set root:

    pkg install $(pkg --json set show +console | jq -r '.expanded[]')

Note the difference: this records each member as its own package root, so a
producer-side edit to the set will not reach this machine. Installing
`+console` records the set instead and re-derives membership on every converge.

## Which repository contributed each member

    pkg --json set show +console \
      | jq -r '.members[] | "\(.member)\t\(.from | join(","))"'

## Sets that overlap

    comm -12 \
      <(pkg --json set show +console | jq -r '.expanded[]' | sort) \
      <(pkg --json set show +storage | jq -r '.expanded[]' | sort)

## Members that narrow to one subpackage

    pkg --json set show +console \
      | jq -r '.members[] | select(.subpkg) | "\(.package)/\(.subpkg)"'

## Inspecting a set in an unconfigured repository

    pkg --repo /srv/mirror/Common --repos-dir /nonexistent set show +console

## Composing from a set after checking it resolves

Compose refuses held members, so check first:

    pkg set show +console
    pkg compose root --output /srv/roots/console \
        --closure +console --trust-key "$PUBKEY"

# EXIT STATUS

0 on success. 1 for an unknown set, a set reference carrying an `@`*repo*
qualifier, or a chain that cannot be built. Held members are not a failure.

# SEE ALSO

pkg(1), pkg-list-sets(1), pkg-install(1), pkg-remove(1), pkg-autoremove(1),
pkg-compose(1), pkg-state(5), pkg-sets(7), pkg-chain(7)

*docs/design/package-sets.md*, *docs/design/naming.md*
