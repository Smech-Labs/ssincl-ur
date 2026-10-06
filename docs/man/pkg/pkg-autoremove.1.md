% PKG-AUTOREMOVE(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-autoremove - remove installed packages no selection root still reaches

# SYNOPSIS

`pkg autoremove` [*options*]

# DESCRIPTION

Computes the closure of the recorded selection roots and removes everything
installed that the closure does not reach.

The rule is *remove = installed - closure(roots)*. Roots are what you
explicitly asked for; see pkg-sets(7) for what records them and where they
live.

# DECLINING RATHER THAN GUESSING

Two cases where `autoremove` does nothing at all, on purpose.

**No roots recorded**
:   An empty roots file means "we do not know what was wanted", not "nothing
    was wanted". Applying the rule literally would remove everything installed.
    Instead nothing is removed and the command says:

        no selection roots recorded -- nothing to converge against (0 removed).
        Mark what you want kept with `pkg install <name>`.

    This is the safe posture for a machine that predates root tracking, or one
    whose last root was just dropped.

**An unresolvable set root**
:   If a set root cannot be resolved against the current chain -- its
    *sets.json* is unreachable, or the set was removed upstream -- the whole
    converge is held, and nothing is removed. Letting the set contribute no
    members would wrongly orphan everything it wanted.

    Fix the chain (re-enable a repository, restore connectivity) and run again,
    or drop the stale root with `pkg remove +name`.

# OPTIONS

`--dry-run`
:   Compute and print the sweep; remove nothing.

`--force`
:   Proceed even when the pre-flight scan flags a removal as unsafe: a running
    process maps an outgoing file, an installed binary still needs a soname, a
    kernel module is loaded.

All global options apply; see pkg(1).

# CONFIRMATION

`autoremove` is an explicit deletion, so it prompts at the default `confirm`
level of `destructive`.

# JSON

When nothing is swept:

    { "ok": true, "kind": "autoremove", "removed": [] }

Otherwise the plan and completion shapes of pkg-install(1).

# EXAMPLES

## The safe loop

    pkg autoremove --dry-run
    pkg autoremove

## After removing something big

    pkg remove build-toolchain
    pkg autoremove --dry-run

## Checking what is keeping something alive

There is no direct query for this; the two halves are:

    cat /var/lib/pkg/roots.toml
    pkg set show +console

A package reachable from a package root, or from any member of any set root, is
kept.

## Bootstrapping roots on a machine that has none

    pkg autoremove --dry-run

If it reports no roots, mark what the machine is for before sweeping:

    pkg install +console
    pkg install vim htop
    pkg autoremove --dry-run

## Non-interactive

    pkg --yes autoremove
    pkg --json --yes autoremove | jq '.removed_count // 0'

## Seeing the keep set size

    pkg -v autoremove --dry-run

The `-v` line reports how many names the roots expanded to.

## Sweeping a mounted image rather than the live system

    pkg --state-root /mnt/image/var/lib/pkg autoremove --dry-run

# EXIT STATUS

0 on success, including the two declining cases above. 1 on failure or a
declined confirmation.

# SEE ALSO

pkg(1), pkg-remove(1), pkg-install(1), pkg-list-sets(1), pkg-set(1),
pkg-state(5), pkg-sets(7)

*docs/design/package-sets.md*
