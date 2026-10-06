% PKG-REMOVE(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-remove - remove installed packages, or drop a set root

# SYNOPSIS

`pkg remove` [*options*] *name* [*name*...]

`pkg delete  |  pkg uninstall  |  pkg erase`

# DESCRIPTION

Removes installed packages, or drops set roots, or both. Each argument is
either a package name (optionally *name*/*subpkg*) or a set reference `+`*set*.

The two kinds behave differently, deliberately.

**A package name**
:   is expanded to its installed subpackages and removed. Every package root
    the removal leaves naming nothing installed is then dropped: the root for
    the name, a coordinate root such as *vim/enhanced* whose subpackage went,
    and the roots of dependents `--cascade` took with it. A bare root stays
    while any of its subpackages is still installed, and pkg-upgrade(1)
    reinstalls what that root still wants. No orphan sweep runs -- pruning what
    the removal orphaned is a separate decision, made with pkg-autoremove(1).

**A set reference**
:   drops the set root only. Nothing is removed directly; instead the orphan
    sweep runs on the same command against the post-drop root set, so members
    that no other root reaches go with it. That is the whole point of a set
    root: its members are held alive by the root, not by having been named.

A set never takes a repository qualifier; `+dev-tools@Common` is a grammar
error.

Dropped package roots are listed on stderr as "**dropped selection root(s): ...**",
or "**would drop selection root(s): ...**" under `--dry-run`. Naming a package
root that is not installed drops the root instead of refusing; that is how a
root left dangling is cleared. A name that is neither installed nor a root is
still an error.

Removing a package that was never a selection root is fine. Dropping a set that
was never a root prints "**+name was not a selection root**" on stderr and
continues.

# SAFETY

Removal is refused when an installed package still needs a soname the outgoing
package provides. The refusal names the dependent.

Two ways past it: `--cascade` removes the dependents too, listing the full set
in the plan first; or `--force` bypasses the pre-flight scan and reports what
it bypassed.

# OPTIONS

`--dry-run`
:   Compute and print the plan, including the orphan sweep a set drop would
    trigger; change nothing. The root drop is simulated in memory, so the
    preview is accurate without persisting anything. A dry run never refuses:
    what would block the real removal is listed under `blocked` (and
    `blocked_by` in JSON). Run unprivileged, the running-process scan cannot
    read other users' processes, so it reports itself unavailable there.

`--cascade`
:   Also remove every installed package that depends on the named ones -- their
    reverse-dependency closure -- instead of refusing when a dependent still
    needs a removed soname. The full set is listed in the plan before anything
    is applied.

`--force`
:   Proceed even when the pre-flight scan flags a removal as unsafe: a running
    process maps an outgoing file, an installed binary still needs a soname, a
    kernel module is loaded. Bypassed blockers are reported, never silenced.

All global options apply; see pkg(1).

# CONFIRMATION

`remove` is an explicit deletion, so it prompts at the default `confirm` level
of `destructive`. Pass `--yes` or set a looser level in pkg.toml(5).

# EXAMPLES

## Removing a package

    pkg remove htop
    pkg remove htop --dry-run

## Removing one subpackage

    pkg remove vim/man

## Removing something with dependents

    pkg remove libfoo

Refused, naming what still needs it. Then either:

    pkg remove libfoo --cascade --dry-run
    pkg remove libfoo --cascade

or, if you know better than the scan:

    pkg remove libfoo --force

## Dropping a set

    pkg remove +xfce --dry-run
    pkg remove +xfce

The dry run shows both halves: the root that would be dropped, and the sweep
that would follow.

## Keeping one member of a set you are dropping

    pkg install thunar     # promote it to an explicit root
    pkg remove +xfce       # the rest goes; thunar stays

## Removing a package and pruning what it orphaned

    pkg remove build-toolchain
    pkg autoremove --dry-run
    pkg autoremove

## Mixed arguments

    pkg remove +monitoring htop

The package is removed directly; the set root is dropped and swept.

## Non-interactive

    pkg --yes remove htop
    pkg --json --yes remove htop | jq .removed_count

## Seeing what a cascade would take

    pkg -vvv remove libfoo --cascade --dry-run 2>&1 | grep 'closure'

# JSON

The plan and the completion line use the same shapes as pkg-install(1): **kind:
plan** then **kind: tx-result**.

# EXIT STATUS

0 on success, 1 on any failure, including a refused removal and a declined
confirmation.

# SEE ALSO

pkg(1), pkg-install(1), pkg-autoremove(1), pkg-upgrade(1), pkg-list-sets(1),
pkg.toml(5), pkg-state(5), pkg-sets(7), pkg-subpkgs(7)
