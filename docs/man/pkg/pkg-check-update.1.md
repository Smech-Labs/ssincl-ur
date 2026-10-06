% PKG-CHECK-UPDATE(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-check-update - report whether updates are available, changing nothing

# SYNOPSIS

`pkg check-update` [*options*] [*name*...]

`pkg check-updates` [*options*] [*name*...]

# DESCRIPTION

Answers one question -- is there anything to upgrade -- and changes nothing. No
manifest is installed, no payload is fetched, no state is written.

The point of this command is what it does *not* do. `pkg upgrade --dry-run`
already reports what would change, but it pays a full index build to get there:
every repository's manifests, one request per manifest, tens of megabytes
against a chain the size of Base plus Common. That is affordable when an
operator is about to upgrade, and unaffordable for a question asked on a timer
whose answer is usually "no".

So the default tier diffs pin maps -- a few kilobytes per repository -- against
the installed set, and short-circuits entirely when a repository's
*timestamp.json* still names the snapshot the metadata cache last saw. On the
common no-change path, one small signed request per repository is the entire
cost.

It reads state read-only and needs no privilege, which is the whole point of a
command a desktop applet or an operator's timer can run.

Without *name*s every installed package is considered. Naming packages limits
the check to them; a name that is not installed is an error rather than an
empty answer.

# THREE OUTCOMES, NOT A COUNT

`available`
:   The chain pins a different N-V-R than the one installed.

`held`
:   No repository in the chain pins the name at all. Reported, never dropped
    and never guessed at: a package that merely moved out of the chain must not
    look the same as one that is current.

**held by pin**
:   A local pin (pkg-pins.d(5)) holds the name at a build the chain has moved
    past. Listed with both builds and the pins file, and not counted as
    available: applying it takes releasing the pin, not an upgrade.

`current`
:   The installed N-V-R equals the pin. Not printed.

# THE DEFAULT TIER IS ADVISORY

Convergence is payload-digest identity, not an N-V-R comparison; see
pkg-upgrade(1). A pin diff cannot see a same-N-V-R rebuild whose bytes changed,
nor a subpackage the new build sheds, nor a dependency a package gained.

`--exact` resolves the plan pkg-upgrade(1) would apply and is the authoritative
answer. The two tiers differ in kind, not in accuracy of the same measurement,
which is why the output names the tier that produced it.

A repository that published no pin file cannot be answered for cheaply. Rather
than report its names as held -- which reads as "orphaned" rather than "not
asked" -- it is named on stderr:

    warning: Common published no pin file; names only it answers for are
    reported as held. Use --exact for an authoritative answer.

# OPTIONS

`--exact`
:   Resolve the full plan instead of diffing pins. Authoritative -- it sees
    dependency closures, shed subpackages and payload digests -- but costs a
    complete index build, which is what the default exists to avoid.

`--provisional`
:   Compare against the staged provisional pins
    (*metadata/provisional_pins.json*) instead of the blessed ones
    (*metadata/pins.json*). Takes effect under `--exact` only. See
    pkg-chain(7).

`--no-cache`
:   Ignore the cached metadata and re-fetch every repository's chain. A cache
    hit is already signature-verified, so this is for diagnosing the cache
    itself, not for trusting the answer more.

All global options apply; see pkg(1).

# OUTPUT

One line per available update, oldest state on the left:

    openssl 3.5.6-13 -> 3.5.6-14 [Common]
    vim 9.1.1848-2 -> 9.1.1902-1 [Common]

The repository is named on the pin tier, which knows which repository answered.
`--exact` resolves through the whole chain and does not attribute a single one,
so it prints the arrow alone:

    openssl 3.5.6-13 -> 3.5.6-14

Held packages follow, after a blank line:

    2 package(s) held -- no repo in the chain pins them:
      oldpkg 1.2-3
      gonepkg 4.5-6

Nothing to do:

    no updates available

# JSON

    {
      "ok": true,
      "tier": "pins",
      "updates_available": true,
      "available": [
        { "name": "openssl", "installed": "3.5.6-13",
          "available": "3.5.6-14", "repo": "Common" }
      ],
      "held": [
        { "name": "oldpkg", "installed": "1.2-3",
          "available": null, "repo": null }
      ],
      "held_by_pin": [
        { "name": "curl", "pinned": "8.16.0-1", "chain": "8.17.0-1",
          "repo": "Base", "file": "/etc/pkg/pins.d/local.toml" }
      ]
    }

`tier` is `pins` or `exact`. `repo` is null on the exact tier, and `available`
is null for a held row. `held_by_pin` lists pinned names the chain has moved
past; `chain` and `repo` are null when no repository pins the name any more.

# EXAMPLES

## Is there anything to do

    pkg check-update

## Asking about one package

    pkg check-update openssl
    pkg check-update openssl kernel vim

## The authoritative answer

    pkg check-update --exact

## A timer that only reports when there is something to say

    pkg check-update >/tmp/updates || cat /tmp/updates

The command exits 100 when updates exist, so the shell's || fires exactly then.

## A monitoring check

    pkg check-update >/dev/null
    case $? in
      0)   echo "OK: up to date" ;;
      100) echo "WARNING: updates available" ;;
      *)   echo "UNKNOWN: could not tell" ;;
    esac

## Scripting

    pkg --json check-update | jq -r '.available[].name'
    pkg --json check-update | jq -e '.updates_available' >/dev/null
    pkg --json check-update | jq -r '.held[] | "\(.name) \(.installed)"'

## The everyday loop

    pkg check-update && exit 0
    pkg stage-update
    pkg upgrade

## Testing a staged promotion

    pkg check-update --exact --provisional

## Diagnosing the metadata cache

    pkg check-update --no-cache
    pkg -v check-update --no-cache

## Watching where the time goes

    pkg -v check-update
    pkg -v check-update --exact

The `-v` line names the tier and the counts:

    check-update [pins]: 2 available, 0 held

# EXIT STATUS

Unlike every other `pkg` command, this one uses its exit code to carry the
answer, following the `dnf` convention so an existing timer or monitoring check
works unchanged:

`0`
:   No updates available.

`100`
:   Updates are available.

`1`
:   Could not tell: unreadable state, an unreachable repository, a named
    package that is not installed.

Held packages alone do not make it 100. A held package is not an update.

# SEE ALSO

pkg(1), pkg-stage-update(1), pkg-upgrade(1), pkg-list(1), pkg-state(5),
pkg-chain(7), pkg-repository-layout(7)

*docs/design/repo.md*, *docs/design/staged-promotion.md*, *pkg-cli/JSON.md*,
*pkg-cli/VERBOSITY.md*
