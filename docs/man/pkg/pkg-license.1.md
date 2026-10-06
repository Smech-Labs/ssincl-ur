% PKG-LICENSE(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-license - report what is installed under which license, and print the
license text

# SYNOPSIS

`pkg license` [*options*]

`pkg license` [*options*] *name*

# DESCRIPTION

Answers two questions that a package manager is the only thing on the system
able to answer honestly: what every installed package is licensed under, and
what the license actually says.

Both answers are local. Each installed manifest carries a `[license]` table
holding *spdx*, the license expression the recipe declared, and *files*, the
license files the build found, installed under
`/usr/share/pkg-licenses/<pkg>/`. Nothing is fetched and nothing is rescanned.

With no *name*, reports the whole installed set, one row per package, collapsed
per `--collapse`. With a *name*, reports that one package in detail.

## Declared and detected

The two are reported side by side and never reconciled. *declared* is the
package-level expression, carried verbatim from the recipe's `license_hint` and
authoritative. *text* is per-file evidence: each file the license scan matched,
with the SPDX id it matched for *that file* alone.

They can disagree, and the disagreement is usually not a defect -- a vendored
source file under a compatible license the package-level expression does not
name is ordinary. The command's job is to put it in front of a human, not to
rule on it.

## What cannot be identified

Two states are called out rather than passed over, because an unknown that
looks like an answer is worse than an unknown that says so:

`unidentified`
:   The expression uses the SPDX `LicenseRef-` (or `DocumentRef-`) escape
    hatch, which is part of the SPDX standard but names a license no id
    resolves.

**no text**
:   **[license] files** is empty: the license scan matched nothing in the
    source tree, so no license text was installed and the declared expression
    stands on the recipe's hint alone.

The two are independent -- a package can be either, both or neither.
`--unknown` is the standing report of everything in either state.

## Which set answers

A *name* is resolved against the installed set first and the repository chain
second, and the report says which answered: `(installed)` or `(repo)`. "What am
I running" and "what would I be agreeing to" are both questions about one name,
and `--all` forces the second.

# OPTIONS

`--text`
:   Print the license text, each file under a `==>` *path* `<==` header, in the
    order **[license] files** lists them. Requires a *name*.

    Exits non-zero when there is nothing to print, rather than succeeding
    silently: a caller that asked for the license text must not be able to read
    an empty answer as a permissive license. A file that cannot be read warns
    on standard error and the others still print.

`--files`
:   List the license files as *spdx path*, one per line -- the per-file
    evidence without the surrounding block. Requires a *name*.

`--unknown`
:   Report only the packages that are `unidentified` or ship no text, each with
    the reason, followed by a count of how many of the listed rows that is.
    Exits zero: it is a report, not a check.

`--summary`
:   Count packages per license id instead of listing them, commonest first,
    with totals underneath.

    A count is followed by (*N* optional) when *N* of those packages name the
    id only on a branch of an `OR`: a license they are offered, not one they
    are bound by. Without that split a dual-licensed corpus reads as far more
    encumbered than it is, which is the misreading this report exists to
    prevent.

`--match=`*GLOB*
:   Report only packages whose expression names a matching license id or `WITH`
    exception. Case-insensitive -- SPDX ids are, and their canonical spelling
    is not something to have to reproduce -- with `*` and `?` globbing (`GPL-*`).
    Each row then says which term matched, and whether the package is actually
    bound by it.

    A filter rather than a report, applied before every other one, so it
    narrows the listing, the summary and the policy check alike.

`--mismatch`
:   Report packages shipping a license file whose detected id the declared
    expression does not name, with the file each came from.

    A review aid, not a defect list. A vendored source file under a compatible
    license the package-level expression does not mention is ordinary. The
    grant suffix is not a mismatch either: declaring `GPL-2.0-or-later` while
    shipping the text of `GPL-2.0-only` is how a GPL package is normally
    packaged, and comparing those verbatim reported two thirds of a real
    installed set as disagreeing with itself.

`--check`
:   Check the reported set against `[license]` in pkg.toml(5) and exit 1 if
    anything violates it, naming the refused term on each row.

    This is the report for what is *already* installed, which the install-time
    gate never saw: a policy written on Tuesday has nothing to say about what
    arrived on Monday until something asks. It never prompts and never changes
    anything.

    With no `[license]` table configured it says so and exits 0. That is not a
    clean bill of health, and it does not claim to be one.

`--all`
:   Report the repository chain instead of the installed set. With a *name*,
    answer from the chain rather than preferring the installed copy.

All global options apply; see pkg(1). `--collapse` accepts `main` (the default)
and `none`; `sets` and `roots` explain an installed set from its selection
roots, which only pkg-list(1) can do.

# OUTPUT

## The listing

    acl             GPL-2.0-or-later AND LGPL-2.1-or-later  [/bin, /lib]
    acl/doc         GPL-2.0-or-later AND LGPL-2.1-or-later
    fontconfig      MIT  [/lib]  (no text)
    tzdata          LicenseRef-public-domain  [/data]  (unidentified, no text)

The bracket is the runtime subpackages the row collapsed, as in pkg-list(1).
The parenthesised trailing flag is never a second license: silence means the
expression is an SPDX id and the text is on disk.

## One package

    acl 2.4.0-6  (installed)
    subpkgs:   /bin, /doc, /lib, /man
    declared:  GPL-2.0-or-later AND LGPL-2.1-or-later
    text:      /usr/share/pkg-licenses/acl/doc/COPYING       GPL-2.0-only
               /usr/share/pkg-licenses/acl/doc/COPYING.LGPL  LGPL-2.1-only

One block per distinct license fact rather than per subpackage: `[license]` is
the same table across a source build, so printing it once per subpackage would
repeat itself. Two blocks under one name therefore mean something real -- a
half-upgraded package, or subpackages that genuinely differ. `--collapse=none`
asks for a block per subpackage anyway.

## A summary

    GPL-2.0-or-later   118  (11 optional)
    GPL-3.0-or-later    97  (2 optional)
    LGPL-2.1-or-later   91  (2 optional)
    X11                  32
    --
    500 packages, 45 distinct ids, 13 unidentified, 76 without text

## A policy check

    nmap     LicenseRef-NPSL-0.95  [/bin, /data]  (unidentified, and unknown = "deny")
    p7zip    LGPL-2.1-or-later AND LicenseRef-unRAR  [/bin]  (denied: LicenseRef-unRAR)
    --
    2 of 500 packages violate [license]

# EXAMPLES

## What is this machine licensed under

    pkg license

## What cannot be identified

    pkg license --unknown

## What is this machine mostly licensed under

    pkg license --summary

## Is there any AGPL here, and am I bound by it

    pkg license --match 'AGPL-*'

## Does anything installed violate the configured policy

    pkg license --check

## Where a shipped license file says something the package does not

    pkg license --mismatch

## What one package says, and what it says in full

    pkg license openssl
    pkg license openssl --text
    pkg license openssl --text | less

## What a package you have not installed would commit you to

    pkg license nmap --all

## Every distinct license expression on the machine, by frequency

    pkg --json license \
      | jq -r '.packages[].declared' | sort | uniq -c | sort -rn

## Anything mentioning the AGPL

    pkg --json license \
      | jq -r '.packages[] | select(.declared | test("AGPL")) | "\(.name)/\(.subpkg)"'

## Everything shipping no license text

    pkg --json license \
      | jq -r '.packages[] | select(.text == []) | .name' | sort -u

## Every license file on the system, with the id matched for it

    pkg --json license \
      | jq -r '.packages[].text[] | "\(.spdx)\t\(.path)"' | sort -u

# EXIT STATUS

`0`
:   The question was answered -- including an answer of "six packages cannot be
    identified".

`1`
:   `--check` found a violation; `--text` had no license text to print; an
    unusable argument; a name in neither the installed set nor the chain, which
    reports both failures.

    A `--check` violation is a successful report, not a failed command: under
    `--json` the document still carries **ok: true**, and the verdict rides on
    this exit code alone. Same split as pkg-check-update(1).

# FILES

`/usr/share/pkg-licenses/<pkg>/`
:   License text as installed by the build, at the paths **[license] files**
    records.

`/var/lib/pkg/installed/`
:   The manifests every answer is read from.

`/etc/pkg.toml`
:   The `[license]` policy `--check` evaluates. See pkg.toml(5).

# NOTES

Every judgement about an expression goes through the parse in `pkg-format`,
never a test over the raw string. The difference between **Apache-2.0 OR MIT**
and **GPL-2.0-only AND MIT** is the whole question: denying Apache-2.0 leaves
the first installable under MIT and makes no difference to the second, and a
denial over the id list gets both wrong in opposite directions.

Not here yet: prompting before accepting a license, the cache of what has
already been accepted, and the gate that applies `[license]` at install time
rather than after the fact. Those need a terminal and a decision record; this
command reports, and reporting needs neither.

# SEE ALSO

pkg(1), pkg-info(1), pkg-list(1), pkg-query(1), pkg.toml(5), pkg-state(5),
pkg-subpkgs(7)

*docs/design/format.md*, *docs/design/sbom.md*
