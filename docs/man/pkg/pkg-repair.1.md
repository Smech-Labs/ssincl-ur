% PKG-REPAIR(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-repair - restore an installed package's drifted files from its payload

# SYNOPSIS

`pkg repair` [*options*] *name*

# DESCRIPTION

Runs the same per-file check as pkg-verify(1), then re-lays the files that
failed from the package's payload.

*name* may be a bare name, which repairs every installed subpackage of it, or
*name*/*subpkg*.

Only drifted files are rewritten. A package that verifies clean is reported as
such and nothing is touched:

    gzip verifies clean; nothing to repair

Repair needs the payload, so the repository the package came from must be
reachable -- locally, or over the network for a remote repository.

Repair restores what the manifest says. It does not resolve, upgrade, or change
the installed version. It is the answer to "something modified these files"; it
is not the answer to "this package is broken", which is pkg-upgrade(1) or a
remove-and-install.

# OPTIONS

`--root` *DIR*
:   Filesystem root the package's files are restored under. Matches
    `pkg verify --root`. Defaults to `/`.

`--dry-run`
:   Report which files would be restored; write nothing.

All global options apply; see pkg(1).

# OUTPUT

    gzip/bin: restored 2 file(s)
      /usr/bin/zcat
      /usr/share/man/man1/gzip.1
    repaired 2 file(s)

Under `--dry-run`:

    gzip/bin: would restore 2 file(s)
      /usr/bin/zcat
    would repair 2 file(s) (dry run; nothing written)

# EXAMPLES

## The normal sequence

    pkg verify gzip --quiet
    pkg repair gzip --dry-run
    pkg repair gzip
    pkg verify gzip --quiet

## Repairing one subpackage

    pkg repair gzip/bin

## Repairing after an accidental delete

    rm /usr/bin/gunzip
    pkg verify gzip --quiet
    pkg repair gzip

## Repairing a mounted image

    pkg --state-root /mnt/image/var/lib/pkg \
        repair coreutils --root /mnt/image

## Repairing everything that drifted

    pkg --json list | jq -r '.packages[].name' | sort -u \
      | while read -r p; do
          pkg --json verify "$p" | jq -e '.failed > 0' >/dev/null \
            && pkg --yes repair "$p"
        done

## Auditing before repairing

Repair overwrites, so look first when the drift might be deliberate:

    pkg verify openssh --quiet
    pkg repair openssh --dry-run

Configuration you meant to change will be listed as drift. Repair will put it
back.

## Scripting

    pkg --json repair gzip --dry-run | jq '.repaired'
    pkg --json --yes repair gzip | jq '.repaired[].package'

## Watching what it found

    pkg -v repair coreutils --dry-run
    pkg -vvv repair coreutils --dry-run 2>&1 | grep drifted

# CONFIRMATION

Repair is a system-modifying operation. At the default `confirm` level of
`destructive` it does not prompt; at `all` it does. See pkg.toml(5).

# EXIT STATUS

0 on success, including the nothing-to-do case. 1 when the name is not
installed or the payload cannot be fetched.

# SEE ALSO

pkg(1), pkg-verify(1), pkg-query(1), pkg-upgrade(1), pkg-install(1),
pkg.toml(5), pkg-state(5), pkg-repository-layout(7)
