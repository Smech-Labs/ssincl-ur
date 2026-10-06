% PKG.TOML(5)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg.toml - system-wide client configuration for pkg

# SYNOPSIS

`/etc/pkg.toml`

# DESCRIPTION

`/etc/pkg.toml` is the system-wide client configuration for pkg(1). It is TOML.
A missing file means the defaults, which is a supported and common state --
nothing has to be configured for `pkg` to work.

The path is overridable per invocation with `pkg --config`.

Unknown keys are an *error*, not a warning. A typo in this file makes every
`pkg` command fail with the parse error rather than silently doing something
other than what was meant.

This file configures the client's *behaviour* only. Repositories are configured
in pkg-repos.d(5), not here.

# TOP-LEVEL KEYS

`confirm` *=* `"LEVEL"`
:   How much confirmation system-modifying operations need. The levels form a
    monotone dial: each notch confirms a superset of what the looser one does.
    Default `destructive`.

    - `none`: Never prompt.

    - `dangerous`: Prompt only when `--force` is in play.

    - `destructive`: Prompt for `--force` and for explicit deletions
      (`pkg remove`, `pkg autoremove`). Removals incidental to an install or an
      upgrade -- a shed subpackage, a replaced provider -- do not prompt.

    - `all`: Prompt for every system-modifying command.

    The gate runs *after* the plan is printed and after the `--dry-run` early
    return, so you have already seen exactly what would apply. A plan that
    mutates nothing never prompts, whatever the level.

    `--yes` skips the prompt for one invocation.

# THE \[install] TABLE

`include_subpkgs` *=* [...]
:   Subpackage selectors added to every bare-name expansion, on top of the
    runtime content a bare name already means. Default: empty.

    Each entry is either a bare class (`man`, which matches that class and
    every one of its *class*`/`*variant* forms) or a class/variant pair
    (`lang/zh_CN`, which matches only that variant).

    Applied at every expansion, not only at install time. A bare `pkg upgrade`
    re-expands every selection root, so a selector added here reaches packages
    already installed on the next upgrade. Removing a selector uninstalls
    nothing; pkg-autoremove(1) does not prune subpackages of a rooted name.

    This is the machine-wide counterpart to typing *name*`/`*subpkg* by hand.
    See pkg-subpkgs(7) for what a bare name drops and why.

# THE \[license] TABLE

Which licenses this machine accepts. pkg-license(1) `--check` evaluates the
installed set against it.

An absent table permits everything, which is what this machine did before the
table existed.

`deny` *=* [...]
:   License terms this machine refuses. Default: empty.

`allow` *=* [...]
:   License terms this machine accepts. Default: empty, which permits anything
    not denied. A *non-empty* allow list switches to allowlist mode: a term
    must be named to be accepted. `deny` always wins over `allow`.

`unknown` *=* `"allow"` | `"deny"`
:   What to do about a package whose license cannot be identified -- an
    expression using the SPDX `LicenseRef-` escape hatch, or one that does not
    parse. Default: `allow`.

    Shipping no license *text* is deliberately not an axis here. That is a
    packaging gap on the producer side -- 76 of 500 rows on a live install
    today -- not a statement about what an operator is willing to accept, and a
    policy nobody could switch on is not a policy. pkg-license(1) `--unknown`
    reports it.

## What a term is

Both lists hold SPDX license ids and `WITH` exceptions, matched
case-insensitively, with \* `and` ? globbing: `LicenseRef-*` covers every use
of the escape hatch. Case-insensitively because SPDX ids are, and reproducing
their canonical spelling is not a thing to require of a configuration file.

## How a decision is made

Over the parsed expression, never over its list of ids. **Apache-2.0 OR MIT**
with `Apache-2.0` denied is still available under MIT; **GPL-2.0-only AND MIT**
with `MIT` denied is not available at all. A package is accepted when some
choice through its expression avoids everything the policy refuses.

## What is not here yet

Prompting before accepting a license, the record of what has already been
accepted, and applying the policy at install time rather than after the fact.
Today the table is read by `pkg license --check` alone, which reports and
changes nothing.

# THE \[history] TABLE

How far back pkg-rollback(1) can reach on this machine. Pruned after each
transaction; the newest record and its snapshot are always kept.

`keep_records` *=* `N`
:   Transaction records kept. Default 1000, at least 1.

`keep_snapshots` *=* `N`
:   Snapshots of the installed set kept. Default 50, at least 1, at most
    `keep_records`. A rollback to a transaction whose snapshot was pruned is
    derived from a later one, as long as every record in between is kept. A
    snapshot is about 100 KB per 700 installed subpackages.

# EXAMPLES

## A workstation that wants manual pages and headers

    confirm = "destructive"

    [install]
    include_subpkgs = ["man", "doc", "dev"]

## A build machine that wants development content but no documentation

    [install]
    include_subpkgs = ["dev", "staticdev"]

## A machine with one locale

    [install]
    include_subpkgs = ["man", "lang/en_US"]

## A server that deliberately opts into daemons

    [install]
    include_subpkgs = ["server"]

This makes `pkg install openssh` land *sshd* as well. Consider carefully: the
reason `server` is excluded by default is that a listening daemon changes what
the machine is.

## An unattended machine

    confirm = "none"

Equivalent to passing `--yes` to everything. Prefer `--yes` in the automation
itself, so an interactive operator on the same machine still gets the prompt.

## A cautious machine

    confirm = "all"

Every install, upgrade, remove, autoremove and repair that would change
anything asks first.

## The default, spelled out

The following file is exactly equivalent to no file at all:

    confirm = "destructive"

    [install]
    include_subpkgs = []

## Testing a configuration without installing it

    pkg --config /tmp/candidate-pkg.toml install vim --dry-run

## Confirming a typo is caught

    printf 'confrim = "none"\n' > /tmp/bad.toml
    pkg --config /tmp/bad.toml list

Fails with a parse error naming the file and the unknown key.

# SEE ALSO

pkg(1), pkg-install(1), pkg-license(1), pkg-remove(1), pkg-repos.d(5),
pkg-state(5), pkg-subpkgs(7)

*docs/design/install.md*, *docs/design/naming.md*
