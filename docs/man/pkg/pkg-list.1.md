% PKG-LIST(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-list - list installed packages, or everything the chain makes current

# SYNOPSIS

`pkg list` [`--all`] [`--collapse`=*LEVEL*]

# DESCRIPTION

With no options, lists the installed set, collapsed as far as it goes: every
row a selection root reaches becomes one row for that root, and what is left is
one row per package name, with its version-release and the repository it came
from.

A root reaches a row when it *names* it -- declared set membership -- or when
its dependency closure *pulls* it in. The second half is what makes the default
useful: `libX11` is on a desktop machine because `xorg-server` links it, and no
curated set will ever name it. Collapsing by declared membership alone leaves
it in the residue, reading as unaccounted-for beside a hundred other libraries
in the same position. `--collapse=`*sets* is that stricter question, kept
because it is sometimes the one being asked.

The listing is denominated in what an operator chose rather than in what the
build produced. A bare name is something someone typed; the split into `bin`,
`lib` and `data` is something `autobuilder-classify` decided. A set root is
more of the same, one level up. So the default shows the chosen level and
`--collapse` walks down from it. Nothing is lost by name: every installed
package name still appears on a row unless a root accounts for it.

With `--all`, lists every package the configured repositories make current
instead -- the chain's answer, after position-decides and name-level shadowing
have been applied. See pkg-chain(7).

# OPTIONS

`--all`
:   List every package the chain makes current, not just the installed set.

`--collapse=`*LEVEL*
:   How far the human listing collapses. A global option -- pkg(1) -- so the
    same flag folds a transaction plan, a compose closure and a search result;
    the two levels below are the ones only this command can answer, and they
    are refused elsewhere. The levels are ordered, each subsuming the one below
    it:

    - `roots`: Every row any selection root reaches -- set or package, by
      declared membership or through the dependency closure -- collapses into
      that root's row, and the rest is collapsed as `main` would. This is what
      you chose, and it is the default for the installed listing. Refused under
      `--all`; see below.

    - `sets`: As `roots`, but a set covers only what it literally names: the
      libraries it pulled in stay on their own rows. Package roots still get
      their own row. On a machine installed from `+sys`, this is what says how
      much of the list the set itself declares.

    - `main`: Each package's runtime subpackages collapse into one row, with the
      classes it carries in brackets. Non-runtime subpackages (`dev`, `man`,
      `doc`, `lang`, `server`, `debug`, `debugsrc`, `source`) stay on their own
      *name*/*subpkg* row. The default under `--all`.

    - `none`: One row per subpackage, collapsing nothing and showing no set
      overlay.

    Presentation only; JSON is always the flat per-subpackage list, at every
    level.

    `--all` defaults to `main` rather than `roots`: your selection roots
    explain your machine, not the chain's catalogue, and collapsing the
    catalogue by them would make `--all` depend on a state read it does not
    otherwise need. `--collapse=`*roots* under `--all` is refused outright
    rather than quietly degraded, since there is no honest answer for it over a
    catalogue nothing was installed from:

        error: --collapse=roots explains the installed set from this machine's
        selection roots; --all lists the chain's catalogue. Use --collapse=sets
        or --collapse=main.

    A set member's bare name covers that package's runtime subpackages -- the
    same expansion pkg-install(1) used to put them there, including anything
    **[install] include_subpkgs** widens it by -- so a `dev`, `man` or `debug`
    subpackage the set never asked for stays on its own row. A *name*/*subpkg*
    member covers exactly that subpackage.

    A row covered by several sets is credited to each of them and leaves the
    listing once. The bracket therefore answers "how much of this set is here",
    not "how many lines did this root remove" -- and as a consequence the
    fractions do not sum to the rows the collapse hid. Crediting exclusively
    instead, by giving each row to whichever root sorted first, made a set that
    fully explains its 30 installed members report **0 packages**, which is
    false in the way that matters.

    Every recorded set root gets a row even when it accounts for nothing --
    including one the chain no longer defines, which is reported rather than
    dropped. The version column reads `-` because a set is unversioned by
    construction: it names members, and the pins chain decides what each
    currently is. The repository column names every repo contributing members,
    since sets union across the chain rather than shadowing (see pkg-sets(7)).

    Presentation only in human output; in JSON no row is ever removed. See JSON
    below.

All global options apply; see pkg(1).

# OUTPUT

The default, on a machine built from three sets and one package someone asked
for by name:

    +lightdm-login  -           Common  [40/40 members, +12 dependencies]
    +xfce           -           Common  [66/66 members, +204 dependencies]
    +xorg           -           Common  [30/30 members, +58 dependencies]
    htop            3.4.1-2     Common  [/bin]  [root, +3 dependencies]
    alsa-lib        1.2.16.1-2  Common  [/bin, /data, /lib]
    alsa-lib/dev    1.2.16.1-2  Common

The fraction on a *+*`set` row is how much of that set is present, out of its
flattened membership -- the same fraction pkg-list-sets(1) prints for it, so
the two commands cannot disagree about the same set. It is denominated in
members, not rows, and so does not move with `--collapse`.

The **+N dependencies** suffix is the other half: what that root's closure
pulled in beside its members, and what `roots` collapsed that `sets` would have
left on their own rows. It is absent under `--collapse=`*sets*, which does not
walk the closure.

A package root keeps its own row, marked `[root]`: a package root has no row
but its own, so hiding it would delete the intent rather than summarise it. One
that is not installed is still reported:

    htop            -           -       (not installed)

A set that explains nothing carries the reason instead:

    +ghost          -           -       (not defined by any repo in the current chain)

`--collapse=`*sets* asks the stricter question -- the same rows, credited only
where a set names the member:

    +lightdm-login  -           Common  [40/40 members]
    +xfce           -           Common  [66/66 members]
    +xorg           -           Common  [30/30 members]
    htop            3.4.1-2     Common  [/bin]  [root]
    libX11          1.8.12-3    Common  [/lib]
    libXau          1.0.12-2    Common  [/lib]
     ...

`--collapse=`*main* drops the overlay and lists every name:

    alsa-lib            1.2.16.1-2   Common  [/bin, /data, /lib]
    alsa-lib/dev        1.2.16.1-2   Common

`--collapse=`*none* is one row per subpackage:

    alsa-lib/bin        1.2.16.1-2   Common
    alsa-lib/data       1.2.16.1-2   Common
    alsa-lib/dev        1.2.16.1-2   Common
    alsa-lib/lib        1.2.16.1-2   Common

With nothing to show:

    (no packages)

The third column is the repository in the chain that answers for the name. It
reads `local` when the invocation used a bare `--repo` directory rather than
configured repositories, and `-` when no configured repository answers for that
name at all -- which for an installed package means it is held; see
pkg-upgrade(1).

# NETWORK

Listing what is installed is a question about `/var/lib/pkg`, and it is
answered whether or not any repository can be reached. The third column and the
set overlay are labels on that answer, read from each repository's signed
metadata, and they are read cache-first: when the repository has not rolled,
the whole read is one small *timestamp.json* request per repository rather than
a full metadata refresh.

When a repository cannot be reached at all, previously-verified metadata stands
in and a warning naming the repository goes to stderr. The listing is
unchanged; only its currency is. This is deliberate and narrow: it applies to
reads that decorate output, never to pkg-install(1), pkg-upgrade(1) or anything
else deciding what to put on the system, which continue to refuse rather than
act on stale metadata.

Only an unreachable repository qualifies -- a refused connection, a timeout, a
name that does not resolve, a 5xx. A repository that answers with a bad
signature, a hash mismatch or a rolled-back timestamp is a trust failure and is
reported as one; serving older bytes in its place would defeat the cache's
reason for existing. With nothing cached the listing still comes out, the
column reads `-`, and stderr says why -- distinguishable from a repository that
genuinely publishes nothing.

The cache lives under *$XDG_CACHE_HOME/pkg/metadata* (else
*~/.cache/pkg/metadata*) and is per-user, so an unprivileged listing needs no
write access to system directories.

# JSON

    {
      "ok": true,
      "source": "installed" | "repo",
      "packages": [ { "name":..., "subpkg":..., "variant":..., "version":...,
                      "release":..., "arch":..., "repo":... } ]
    }

`repo` is null when no configured repository answers. `variant` is null except
for multi-installable packages. JSON is always the flat per-subpackage list, at
every `--collapse` level.

Set attribution rides along at every level too, because it attributes rather
than removes -- no row ever leaves the JSON, so its presence must not depend on
a human-presentation flag. Every subpackage keeps its entry and gains the roots
that cover it:

    {
      "ok": true,
      "source": "installed",
      "packages": [ { ..., "covered_by": ["xfce", ...],
                           "pulled_by":  ["+xfce", "htop", ...] } ],
      "sets": [ { "name":..., "repos": [...], "members_present":...,
                  "members_total":..., "deps_pulled":..., "unresolved": null } ],
      "package_roots": [ { "name":..., "installed": true, "deps_pulled":... } ]
    }

`covered_by` is every set root whose declared membership names that subpackage,
in root order, and empty when none does -- the `--collapse=`*sets* question.
`pulled_by` is every root whose dependency closure reaches it, set or package,
and is sigil-qualified (`+xfce` for a set, `htop` for a package) because set
and package names share one namespace and an unqualified label could mean
either. That is the `--collapse=`*roots* question.

`package_roots` is one entry per recorded package root, whether or not it is
installed; `deps_pulled` on it and on each set counts what that root's closure
brought in beside its own row or members. `members_present` counts the set's
members held by the listing (installed, or offered by the chain under `--all`)
out of `members_total`, its flattened membership. A member two sets both name
is counted by both, so these do not sum to the rows a collapsed human listing
hides. `unresolved` is a sentence when the set does not expand, else null.

The closure keys (`pulled_by`, `deps_pulled`) are populated whenever the graph
was walked, which JSON always does; the human listing walks it only at
`--collapse=`*roots*.

The set keys are absent only when the chain's set metadata could not be read at
all, which also prints a warning to stderr. A listing must list: an unreachable
chain costs the overlay, never the packages. pkg-list-sets(1) is the command
that answers for sets authoritatively, and it fails loudly.

# EXAMPLES

## What is installed

    pkg list
    pkg list --collapse=main

## What is on offer

    pkg list --all
    pkg list --all --collapse=none

## What the roots do not explain

    pkg list

`pkg list-sets` answers the complementary question -- how much of each set is
installed, rather than how much of the installed list each root accounts for.

## Everything installed that no root pulled in

    pkg --json list \
      | jq -r '.packages[] | select(.pulled_by == []) | "\(.name)/\(.subpkg)"'

## Everything no set literally names

The stricter question, which is what `covered_by` answers:

    pkg --json list \
      | jq -r '.packages[] | select(.covered_by == []) | "\(.name)/\(.subpkg)"'

## Counting

    pkg list | wc -l
    pkg list --collapse=none | wc -l
    pkg --json list | jq '.packages | length'

## Distinct package names, ignoring subpackages

    pkg --json list | jq -r '.packages[].name' | sort -u

## Which repository each installed package came from

    pkg --json list | jq -r '.packages[] | "\(.repo)\t\(.name)"' \
      | sort | uniq -c | sort -rn

## What is installed that the chain no longer offers

    pkg --json list --all | jq -r '.packages[] | "\(.name)/\(.subpkg)"' \
      | sort -u > /tmp/offered
    pkg --json list | jq -r '.packages[] | "\(.name)/\(.subpkg)"' \
      | sort -u > /tmp/installed
    comm -23 /tmp/installed /tmp/offered

`pkg upgrade --dry-run` reports the same thing as held names, with the
reasoning attached.

## Which debug symbols are installed

    pkg list --collapse=none | grep '/debug'

## Which locales are installed

    pkg list --collapse=none | grep '/lang/' | sed 's|.*/lang/||' | awk '{print $1}' | sort -u

## Everything at a given version

    pkg --json list | jq -r '.packages[] | select(.version == "1.13")'

## Listing a mounted image instead of the live system

    pkg --state-root /mnt/image/var/lib/pkg list

## Listing what one unconfigured repository carries

    pkg --repo /srv/mirror/Common --repos-dir /nonexistent list --all

## Diffing two machines

    ssh hostA 'pkg --json list' | jq -r '.packages[] | "\(.name)/\(.subpkg) \(.version)-\(.release)"' | sort > /tmp/a
    ssh hostB 'pkg --json list' | jq -r '.packages[] | "\(.name)/\(.subpkg) \(.version)-\(.release)"' | sort > /tmp/b
    diff -u /tmp/a /tmp/b

# EXIT STATUS

0 on success, including an empty list.

# SEE ALSO

pkg(1), pkg-search(1), pkg-query(1), pkg-info(1), pkg-list-sets(1),
pkg-install(1), pkg-state(5), pkg-chain(7), pkg-sets(7), pkg-subpkgs(7)
