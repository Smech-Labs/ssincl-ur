% PKG-VERIFY(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-verify - verify the on-disk state of an installed package

# SYNOPSIS

`pkg verify` [*options*] *name*

`pkg check` [*options*] *name*

# DESCRIPTION

Checks every file an installed package's manifest claims against what is
actually on disk.

*name* may be a bare name, which verifies every installed subpackage of it, or
*name*/*subpkg*.

Each file gets one verdict. For a regular file: existence, that it is a regular
file, size, permission bits, then sha256. For a symlink: existence, that it is
a symlink, and its target. For a directory: existence and that it is a
directory.

This detects drift, whether accidental (a hand-edit, a failed write) or not (a
tampered binary). It is not a substitute for signature verification of the
repository -- the manifest itself is what is being trusted here. See
pkg-verify-sig(1).

# OPTIONS

`--root` *DIR*
:   Filesystem root the package's absolute paths are checked against. Defaults
    to `/`, the live system. Point it at a staged tree or a mounted image to
    verify offline.

`--quiet`
:   Report only files that fail; omit the `ok` lines.

All global options apply; see pkg(1).

# OUTPUT

One block per subpackage, one line per file:

    gzip/bin
      ok    f /usr/bin/gzip
      ok    l /usr/bin/gunzip
      FAIL  sha256 /usr/bin/zcat
      FAIL  missing /usr/share/man/man1/gzip.1

The token after `ok` is the file type (`f`, `l`, `d`). The token after `FAIL`
is why:

`missing`
:   Not present at all.

`type`
:   Present, but not the expected kind.

`mode`
:   Permission bits differ.

`size`
:   Size differs.

`sha256`
:   Content differs.

`target`
:   Symlink points somewhere else.

`io`
:   Unreadable.

When anything failed, the command exits non-zero with:

    error: verify: 2 of 47 files failed verification;
    run 'pkg repair gzip' to restore them from the package

# JSON

    {
      "ok": false,
      "checked": 47,
      "failed": 2,
      "packages": [ { "package": "gzip/bin",
                      "problems": [ "FAIL  sha256 /usr/bin/zcat", ... ] } ]
    }

Note that `ok` here reflects the verification result, not command success. Only
failing lines appear in `problems`.

# EXAMPLES

## Verify one package

    pkg verify gzip
    pkg verify gzip --quiet

## Verify one subpackage

    pkg verify gzip/bin

## Verify everything installed

    pkg --json list | jq -r '.packages[].name' | sort -u \
      | while read -r p; do pkg verify "$p" --quiet || true; done

Or, keeping only the failures:

    pkg --json list | jq -r '.packages[].name' | sort -u \
      | while read -r p; do
          pkg verify "$p" --quiet 2>/dev/null | grep FAIL
        done

## Verify a mounted image

Both flags are needed: `--state-root` picks the database, `--root` picks the
filesystem.

    pkg --state-root /mnt/image/var/lib/pkg \
        verify coreutils --root /mnt/image

## Verify a composed root

    pkg --state-root /srv/roots/minimal/var/lib/pkg \
        verify coreutils --root /srv/roots/minimal

## Just the count

    pkg --json verify coreutils | jq '{checked, failed}'

## Just the drifted paths

    pkg --json verify coreutils \
      | jq -r '.packages[].problems[]' | awk '{print $3}'

## Distinguishing config drift from tampering

Permission and content changes on a binary are worth investigating; content
changes on a configuration file usually are not, since that is what
configuration is for:

    pkg verify openssh --quiet | grep -v ' /etc/'

## Fixing what verify found

    pkg repair gzip --dry-run
    pkg repair gzip
    pkg verify gzip --quiet

## Watching the scan

    pkg -v verify coreutils
    pkg -vvv verify coreutils 2>&1 | grep FAIL

# EXIT STATUS

0 when every file verified. 1 when any file failed, or when the name is not
installed.

# SEE ALSO

pkg(1), pkg-repair(1), pkg-query(1), pkg-verify-sig(1), pkg-provenance(1),
pkg-state(5), pkg-subpkgs(7)
