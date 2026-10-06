% PKG-UPGRADE(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-upgrade - converge the installed set onto what the chain pins

# SYNOPSIS

`pkg upgrade` [*options*] [*name*...]

`pkg upgrade` [*options*] `--to` *file*

# DESCRIPTION

Converges the installed set onto the artifacts the repository chain pins.

With no names, every installed package is converged, and every selection root
is re-expanded so that what the roots want and is not installed gets installed;
see **SELECTION ROOTS**. With names, only those are converged -- and they must
already be installed: a scoped `upgrade` never installs a fresh name. A bare
name means the package, not one guessed subpackage of it.

With `--to`, the target is one published build rather than the chain's pins;
see **CONVERGING ONTO A BUILD**.

`update` is an undocumented alias with identical behaviour.

# SELECTION ROOTS

The roots recorded by pkg-install(1) are intent, not a frozen expansion. A bare
`pkg upgrade` expands them again against the current chain, exactly as
`pkg install` would:

- A set root expands to its current members, so a member the producer added to
  the set is installed.

- A bare name -- a package root, or a bare set member -- expands to its runtime
  subpackages at the winning pin, plus whatever **[install] include_subpkgs** in
  pkg.toml(5) selects. A runtime subpackage the package gained since it was
  installed is installed, and so is one a newly added selector covers.

- A *name*`/`*subpkg* coordinate expands to that subpackage alone.

Anything that expansion names that is not installed is installed at its pin.
This side only adds: nothing is removed because a root no longer wants it.
Removal is pkg-autoremove(1).

A root the chain cannot answer -- a set no repository defines, a name no
repository pins, a coordinate whose pinned build no longer carries that
subpackage -- is held and reported, and the rest of the upgrade proceeds:

    held (selection roots the chain cannot answer): +ghostset, foo/bin

A subpackage removed by hand under a bare root comes back on the next upgrade,
because the root still asks for it. Record the coordinates you want instead, or
remove the selector from pkg.toml(5). A system with no roots recorded installs
nothing new.

# CONVERGENCE IS NOT COMPARISON

The pin is a named pointer, not a version floor. Convergence asks whether the
installed artifact *is* the one the pin names, comparing payload digests. It
never asks whether something is newer.

Three consequences that a version comparison cannot express:

- Moving a package between repositories in the chain is real work even at an
  identical version-release, because the payloads differ. Two repositories can
  publish the same version-release built against different buildroots.

- A release bump that reproduced identical bytes is not work at all, and is left
  alone.

- A downgrade needs no special case. The pin points where it points.

Every installed target is converged, including one already at its pin digest.
That emits no work for the package itself, but it still walks its requirements
-- which is the only thing that pulls in a dependency the package gained, or
one an earlier install left behind, or a replacement provider for a subpackage
that was split out upstream.

# SHED SUBPACKAGES AND HELD NAMES

The two failure modes are handled differently, and the difference matters.

**A subpackage the pin no longer carries is removed.**
:   Its files belong to a version-release that is no longer current. This
    happens only when the winning repository demonstrably carries the pinned
    build without it.

**A name no repository in the chain pins is held.**
:   No pin means no answer, and guessing one is how a system silently loses a
    package that merely moved between repositories. Held names are reported and
    left alone:

        held (no repo in the chain pins these): foo/bin, foo/lib

    A repository that cannot answer for the name *at all* is a reason to hold,
    never to remove.

**A name a local pin holds stays at its pin.**
:   Pins in pkg-pins.d(5) sit above every repository, so the upgrade leaves the
    name where it is and says so, with both builds and the pins file:

        openssl held by pin at 3.5.1-2 (Base has 3.5.2-1) -- /etc/pkg/pins.d/rollback-50.toml

    `--to` refuses a file that would move a pinned name; release it with
    `pkg unpin` first. See pkg-pin(1).

# CONVERGING ONTO A BUILD

`pkg upgrade --to` *file* converges onto the entries of one build instead of
onto whatever the chain pins when it runs. This is how a host that updates in
place lands on the build it was told to test. *file* is either a pins file
(*name*.pins.toml, as a `pins` composition publishes it and
`pkg offline export-pins` writes it) or a published build's *image.json*, whose
`closure` lists the same entries. Which one it is is decided by content, not by
name.

In one transaction, every *name*/*subpkg* the file names ends up installed at
exactly the payload digest it names: upgraded, downgraded, moved to another
build at the same version-release, or installed fresh. An entry installed fresh
is recorded as a *name*/*subpkg* selection root, so pkg-autoremove(1) does not
take back what the build put there.

Installed packages the file does not name are left alone:

- A plan that would upgrade or remove one is refused, naming it, with or without
  `--force`. A build that needs it changed has to name it.

- A plan that would leave one with a requirement nothing satisfies is refused,
  naming it and the requirement. With `--force` the plan proceeds and reports the
  requirement with the rest of what force overrode. A requirement that was
  already unsatisfied before the plan is not counted against it.

The digests only select. Every manifest the transaction uses comes from the
configured repository chain and verifies exactly as it would for a plain
upgrade; the file's `repos` and `trust_keys` are not consulted. Entries are
looked up in the chain's current sets first, and only the ones those do not
serve are looked up in the superseded history of their names. An entry no
configured repository serves at all is refused, naming each one:

    error: resolve: 1 entr(ies) name a digest no configured repo serves, current or superseded; refusing rather than converging onto another build:
      NetworkManager/bin 1.51.4-1 ffff...ffff

After the transaction commits, the installed state is checked against every
entry, so a successful run means `pkg offline export-pins` carries the file's
digest for each entry the file names.

# OPTIONS

`--dry-run`
:   Compute and print the plan; do not apply.

`--provisional`
:   Converge onto the staged pins (*metadata/provisional_pins.json*) instead of
    the blessed ones (*metadata/pins.json*). This is how a staged promotion is
    tested before it is blessed. See pkg-chain(7).

`--to` *file*
:   Converge onto the build *file* describes; see **CONVERGING ONTO A BUILD**.
    Cannot be combined with package names or `--provisional`.

`--keep-staged`
:   Keep payloads staged by pkg-stage-update(1) after they have been installed.
    By default a successful upgrade drops the ones it consumed: once a payload
    is unpacked into the system, its staged copy is the same bytes stored
    twice. Keep them to re-apply the same upgrade offline, or when the cache is
    deliberately shared.

`--force`
:   Proceed even when the pre-flight scan flags a removal as unsafe: a running
    process maps an outgoing file, an installed binary still needs a soname, a
    kernel module is loaded. Bypassed blockers are reported, never silenced.

All global options apply; see pkg(1).

# CONFIRMATION

At the default `confirm` level of `destructive`, an upgrade does *not* prompt:
removals incidental to an upgrade -- a shed subpackage, a replaced provider --
are not treated as destructive. `--force` does prompt. Set `confirm = all` in
pkg.toml(5) to be asked every time.

# OUTPUT

The plan uses the shape described in pkg-install(1). With `--to`, a line before
it names the file, its format, how many entries came from superseded history,
and how many installed packages the file leaves alone, and a line after a
committed transaction confirms every entry is at its digest. Under `--json`,
the plan document gains `target` (`file`, `format`, `entries`, `composition`,
`build_id`), `from_history` and `untouched`; the result document gains
`target`, `converged` and `roots_added`. See *pkg-cli/JSON.md*.
Rebuild-in-place and repository moves are shown with their digests:

    Plan:
      upgrade:
        ~ openssl  3.5.4-2 -> 3.5.5-1    [/bin, /data, /lib]
        ~ expect   5.45.4-6 -> 5.45.4-6  [/bin]  (rebuild a1b2c3d4e5f6 -> 0f9e8d7c6b5a)
      remove:
        - util-linux  2.42.2-7  [/lib]

A bare upgrade converges every installed subpackage, so the uncollapsed plan
repeats each name once per class it was split into. That is what
`--collapse=`*none* prints; the default folds it the way pkg-list(1) folds a
listing. See pkg(1) and pkg-subpkgs(7).

Watch for the **needs restart** block after the transaction: a process still
mapping the replaced files keeps running the old code, and this is the only
notice you get.

# EXAMPLES

## The everyday loop

    pkg upgrade --dry-run
    pkg upgrade

## Upgrading one package

    pkg upgrade openssl
    pkg upgrade openssl curl

## Upgrading one subpackage

    pkg upgrade openssl/lib

## Testing a staged promotion before it is blessed

    pkg upgrade --provisional --dry-run
    pkg upgrade --provisional

## Converging onto a published build

    curl -O "$build/baremetal.pins.toml"
    pkg upgrade --to baremetal.pins.toml --dry-run
    pkg --yes upgrade --to baremetal.pins.toml
    pkg offline export-pins

The build's *image.json* works the same way, and its `build_id` is echoed in
the plan:

    pkg --json upgrade --to image.json --dry-run | jq .target

## Understanding a held report

    pkg upgrade --dry-run
    pkg repo list --all
    pkg set show +console

A held name usually means a repository is disabled that should not be. If the
package genuinely left the distribution, remove it deliberately:

    pkg remove foo

## Understanding a same-version upgrade

    pkg upgrade --dry-run | grep rebuild
    pkg info expect/bin

The two digests differ, so the artifacts differ, so it is real work. This is
normal after a package moves from one repository to another in the chain.

## Non-interactive

    pkg --yes upgrade
    pkg --json upgrade --dry-run | jq '.upgrade | length'

## Finding out what will be fetched, and how much

    pkg --json upgrade --dry-run | jq '.estimated_disk_bytes'
    pkg --json upgrade --dry-run | jq '.fetches | length'

## Watching the resolve

    pkg -v upgrade --dry-run
    pkg -vvv upgrade --dry-run 2>&1 | grep 'closure ~'

## Converging against a repository that is not configured

    pkg --repo-url http://staging:8082/Common \
        --tuf-root /etc/pkg/common.root.json \
        upgrade --dry-run

## Finding processes that need restarting afterwards

    pkg --json --yes upgrade | jq -r '.needs_restart[] | "\(.pid) \(.command)"'

Every pid listed is a real process. When the scan itself could not run,
`needs_restart` is empty and `restart_scan_unavailable` carries the reason;
check it before trusting an empty list.

# EXIT STATUS

0 on success, including a plan with nothing to do, and 1 on any failure or a
declined confirmation. Held names are not a failure. With `--to`, every refusal
(an entry no repository serves, a package the file does not name that the plan
would change or break, a file that is neither format) is a failure, and nothing
is applied.

# SEE ALSO

pkg(1), pkg-install(1), pkg-remove(1), pkg-autoremove(1), pkg-check-update(1),
pkg-stage-update(1), pkg-repo(1), pkg-triggers(1), pkg.toml(5), pkg-repos.d(5),
pkg-chain(7), pkg-subpkgs(7)

*docs/design/repo.md*, *docs/design/downgrades.md*,
*docs/design/staged-promotion.md*, *docs/design/abi-rebuild.md*
