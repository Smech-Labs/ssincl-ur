% PKG-INFO(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-info - print details of a manifest, by name or by path

# SYNOPSIS

`pkg info` *target*

# DESCRIPTION

Prints the header of a package manifest: identity, payload, license, file
count.

*target* is resolved in one of two ways:

**A path**
:   If the argument names an existing file, it is parsed as a manifest
    directly. This works on any manifest anywhere, including one not published
    in a repository.

**A spec**
:   Otherwise it is treated as *name* or *name*/*subpkg* and looked up in the
    repository chain, at the build the named pointer makes current -- never a
    maximum over whatever is on disk.

Because `info` renders exactly one manifest, a bare name must land on exactly
one runtime subpackage. When several qualify, they are named and you are asked
to pick:

    error: invalid argument: alsa-lib is 3 runtime subpackages;
    name one (alsa-lib/bin, alsa-lib/data, alsa-lib/lib)

This is a repository query, not a state query. For what is actually installed,
use pkg-query(1).

# OPTIONS

No command-specific options. All global options apply; see pkg(1).

# OUTPUT

    alsa-lib/lib 1.2.16.1-2 x86_64
    payload:  ed6c685fda519eaa113fb9f265786b3916d608cc53e7cfd9d5c8bbe5cc22cc77 (596984 bytes, tar.zst)
    license:  LGPL-2.1-or-later
    files:    4

# JSON

    {
      "ok": true,
      "name": "alsa-lib",
      "subpkg": "lib",
      "version": "1.2.16.1",
      "release": 2,
      "arch": "x86_64",
      "payload": { "algorithm": "tar.zst", "sha256": "...", "size": 596984 },
      "license": "LGPL-2.1-or-later",
      "file_count": 4
    }

# EXAMPLES

## By name

    pkg info gzip/bin
    pkg info alsa-lib/lib

## By path

    pkg info /data/repo/Common/pkgs/gzip/bin/1.13/4/x86_64/pkg-meta

## Against an unconfigured repository

    pkg --repo /srv/mirror/Common --repos-dir /nonexistent info gzip/bin

## Against a signed remote

    pkg --repo-url http://repo.example:8082/Common \
        --tuf-root /etc/pkg/common.root.json info gzip/bin

## Getting the payload digest for a manual fetch

    sha=$(pkg --json info gzip/bin | jq -r .payload.sha256)
    echo "data/${sha:0:2}/${sha:2:2}/$sha"

## Comparing what is offered with what is installed

    pkg info openssl/lib
    pkg query openssl/lib

Differing versions mean an upgrade is pending; identical versions with
differing payload digests mean a rebuild or a repository move. See
pkg-upgrade(1).

## Licenses across a set

    for m in $(pkg --json set show +console | jq -r '.expanded[]'); do
      pkg --json info "$m" 2>/dev/null | jq -r '"\(.name)\t\(.license)"'
    done

## Sizes, largest first

    pkg --json list --all | jq -r '.packages[] | "\(.name)/\(.subpkg)"' \
      | while read -r p; do
          pkg --json info "$p" | jq -r '"\(.payload.size)\t\(.name)/\(.subpkg)"'
        done | sort -rn | head -20

## Verifying the signature of the same manifest

    pkg verify-sig /data/repo/Common/pkgs/gzip/bin/1.13/4/x86_64/pkg-meta

## Following it to its provenance

    pkg provenance verify /data/repo/Common/pkgs/gzip/bin/1.13/4/x86_64/pkg-meta

# EXIT STATUS

0 on success; 1 when the target is neither an existing file nor a resolvable
spec, when a bare name is ambiguous across runtime subpackages, or when a
pointerless repository holds the name at several builds.

# SEE ALSO

pkg(1), pkg-query(1), pkg-search(1), pkg-list(1), pkg-verify-sig(1),
pkg-provenance(1), pkg-chain(7), pkg-repository-layout(7), pkg-subpkgs(7)

*docs/design/format.md*
