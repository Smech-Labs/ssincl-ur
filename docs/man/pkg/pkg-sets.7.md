% PKG-SETS(7)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-sets - package sets and selection roots

# DESCRIPTION

A *set* is a named, unversioned member list published by a repository and
resolved against the chain. It is referenced with a leading plus: `+console`,
`+xfce`.

A *selection root* is what the operator explicitly asked for. Everything
installed that no root reaches is a dependency, eligible for the orphan sweep.
Roots are stored locally, in `/var/lib/pkg/roots.toml`; sets are published
remotely, in each repository's *metadata/sets.json*. The two are different
things that meet in pkg-autoremove(1).

# SETS

## Union across the chain, not shadowed

Every repository whose *sets.json* defines `+name` contributes members; `pkg`
unions them, then resolves each *member* through the ordinary position-decides
pins chain. Set union and package shadowing are orthogonal: two repositories
defining `+dev-tools` are contributors, not alternatives.

Scalar metadata (the description) comes from the highest-precedence repository
that defines the set.

## Version-blind until the last step

Reading *sets.json*, unioning, expanding nested `+set` references
(cycle-checked) and flattening to a member list involve no version knowledge at
all. Only then does each member go through the pins chain.

A set with no definition in any repository is a hard error: unknown set. A
*member* with no pin is *held* and reported, the same treatment any unpinned
name gets. Held is fatal only where a deterministic result is required, which
means pkg-compose(1) and pkg-bundle(1).

## A member may narrow to one subpackage

`vim` as a member means the package's whole runtime content; `vim/minimal`
means that subpackage alone. Both are the same *name*/*subpkg* grammar `pkg`
already accepts as a spec, and the two are different selections that never
deduplicate each other. The package name still resolves through the chain; the
coordinate only picks a subpackage out of the winner. A coordinate whose
winning repository ships no such subpackage is held, not a hard error.

## No repository qualifier

A set is inherently a chain-wide union, so `+dev-tools@Common` is a grammar
error, not "Common's slice of it".

# SELECTION ROOTS

## Intent, never a frozen expansion

Installing `+console` records the intent `console`, not the eleven package
names it expanded to today. Every converge re-derives membership from the
current *sets.json*, so a producer-side edit reaches the machine with no
per-machine action.

A package root is likewise a bare name with no version: converge follows the
pin, up or down.

## Mark manual

`pkg install <name>` on a package that is already installed as a dependency is
not a no-op: it records the root. That is the escape valve for keeping
something after it leaves a set.

## Never act on absence of information

Two safeguards, both of which decline rather than delete:

- A machine with *no* recorded roots does not get swept. An empty roots file
  means "we do not know what was wanted", not "nothing was wanted".
  pkg-autoremove(1) removes nothing and says so.

- A set root the chain cannot resolve -- its *sets.json* is unreachable, or the
  set was removed -- *holds* the whole converge. Letting the set contribute
  nothing would wrongly orphan everything it wanted.

## Where roots live

`/var/lib/pkg/roots.toml`, written by the same transaction that installs or
removes what the roots name, so a crash leaves both or neither, and
pkg-rollback(1) restores the roots with the packages. See pkg-state(5).

# EXAMPLES

## Discovering what sets exist

    pkg set list
    pkg list-sets --all

## Inspecting one before installing it

    pkg set show +console
    pkg set show console

The plus is optional at the command line. Output names each member, the
repository that contributed it, and the version-release it resolves to -- or
"**held (no pin in chain)**".

## Installing a set

    pkg install +console

This records `console` as a set root. Members no other root reaches become
removable when the set root goes away.

## Which sets is this machine rooted on

    pkg list-sets

## What the roots do not explain

    pkg list

Collapses every package row an installed root reaches into that root's row, by
declared membership or through its dependency closure. What survives is what no
root asked for -- installed by hand, and left behind. To credit a set only with
what it literally names, leaving the libraries it pulled in on their own rows:

    pkg list --collapse=sets

See pkg-list(1).

## Keeping one member after leaving the set

    pkg install htop        # promote htop to an explicit package root
    pkg remove +monitoring  # drop the set root; htop survives the sweep

## Removing a set

    pkg remove +xfce --dry-run
    pkg remove +xfce

Dropping a set root runs the orphan sweep on the same command, so members no
other root reaches go with it. A plain package removal deliberately does not
prune.

## Composing from a set

    pkg compose root --output /srv/roots/console \
        --closure +console --trust-key "$PUBKEY"

Compose refuses held members: an image assembled from a set that could not be
fully resolved would not be reproducible.

## Inspecting the roots file directly

    cat /var/lib/pkg/roots.toml

    packages = ["vim", "htop"]
    sets = ["console"]

# SEE ALSO

pkg(1), pkg-install(1), pkg-remove(1), pkg-autoremove(1), pkg-set(1),
pkg-list(1), pkg-list-sets(1), pkg-state(5), pkg-chain(7), pkg-subpkgs(7)

*docs/design/package-sets.md*, *docs/design/naming.md*
