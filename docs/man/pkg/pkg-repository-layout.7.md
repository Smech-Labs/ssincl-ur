% PKG-REPOSITORY-LAYOUT(7)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-repository-layout - on-disk and URL layout of an Ur Project repository

# DESCRIPTION

A repository is a directory tree. The same tree is what a local `path`
repository points at and what an HTTP server exposes as a `url` repository, so
a mirror is a file copy and nothing more. Every path below is relative to the
repository root.

Content-addressed stores shard by the first two bytes of the hex digest:
*\<store>/\<sha[0:2]>/\<sha[2:4]>/\<sha>*. A digest is always 64 lowercase hex
characters; anything else is refused rather than turned into a malformed path.

# TREES

*metadata/*
:   Signed repository metadata. See `METADATA` below.

*pkgs/*
:   Package manifests, addressed by identity:

    *pkgs/\<name>/\<subpkg>/\<version>/\<release>/\<arch>/pkg-meta*

    Every published build has a directory here, superseded ones included, which
    is why *name*`=`*version* can still resolve an artifact that is no longer
    current.

    A subpackage's logical name may contain characters a path cannot carry; the
    directory component is the escaped form, for example *lang/en@boldquot* as
    *lang/en\\x40boldquot*. Note that the subpackage component can itself be
    several path segments deep (*lang/de*).

*pkgs/.../provenance.toml*
:   A small unsigned pointer sitting beside each *pkg-meta*, naming the content
    address of that build's signed buildroot-attestation record. It shares the
    manifest's directory so it inherits the package's lifetime and needs no
    index. pkg-provenance(1) starts here.

*data/*
:   Payload blobs, content-addressed:

    *data/\<sha[0:2]>/\<sha[2:4]>/\<sha>*

    No suffix. This is the canonical layout. `pkg` also accepts a flat
    development layout, *\<dir>/\<sha>.pkg-data*, as a fallback when reading a
    local directory; the error message when a blob is missing names the
    canonical path, because that is the layout to be pointing at.

*provenance/*
:   Signed buildroot-attestation records, content-addressed. Not TUF targets:
    trust flows through each record's own signature, and its digest is both its
    address and its integrity check.

*sources/*
:   Upstream source archives, content-addressed. This is what
    `pkg provenance download-sources` fetches from, and what makes an offline
    reproduction possible.

*recipes/*
:   Recipe bundles, content-addressed. A schema-5 provenance record pins the
    recipe by content address, so `pkg provenance rebuild` can read the exact
    recipe tree out of the repository instead of being handed one.

*license-refs/*
:   SPDX reference texts, content-addressed. A record carries the license texts
    it used, so a rebuild assembles the corpus from the repository rather than
    depending on an operator-supplied one.

# METADATA

*metadata/1.root.json*
:   The TUF root: the trust anchor. This is the file `pkg repo add` fetches
    and, with `--fingerprint`, checks. It must be obtained out-of-band to
    actually authenticate anything -- fetching it over the URL it would
    authenticate proves nothing. See pkg-repos.d(5).

*metadata/timestamp.json*
*metadata/snapshot.json*
*metadata/targets.json*
:   The rest of the TUF chain. A client refresh walks timestamp, then snapshot,
    then targets. *targets.json* names one build per identifier and doubles as
    the current-version pointer of last resort.

    Target keys mirror the tree exactly, with forward slashes and no leading
    slash: for instance
    *pkgs/\<name>/\<subpkg>/\<version>/\<release>/\<arch>/pkg-meta*,
    *data/\<sha[0:2]>/\<sha[2:4]>/\<sha>*.

    A *pkgs* target may carry `payload_size` and `uncompressed_size` in its
    `custom` object, denormalized at publish so a catalog view can render sizes
    without parsing every manifest.

*metadata/pins.json*
:   The blessed pins: for each package name, the version and release that is
    current. This is the named pointer the chain reads first.

*metadata/provisional_pins.json*
:   The staged pins, plus the repository's attested `consumes` edge. Read when
    no blessed *pins.json* has been published, and read deliberately by
    `pkg upgrade --provisional`. The attested edge here is what outranks the
    local `consumes` configuration when the chain is ordered.

*metadata/sets.json*
:   Published set definitions: name, description, members. Ungated, and unioned
    across the chain rather than shadowed. See pkg-sets(7).

*metadata/archive.json*
:   Full publication history. When a build is superseded, *targets.json* keeps
    only the current key and the superseded ones move here, so *targets.json*
    stays a bounded current set while nothing is lost. `pkg` reads it only when
    a command needs history -- which in practice means an explicit
    *name*`=`*version* spec.

# READING ORDER

Given a package name, `pkg` resolves it like this:

1. Order the configured repositories into a chain (pkg-chain(7)).

2. For each repository, load pins from *pins.json*, else
   *provisional_pins.json*, else *targets.json*.

3. Take the first repository in the chain that pins the name. That repository
   answers for every subpackage of the name.

4. Read the manifest at the pinned *pkgs/...* path.

5. Fetch the payload from *data/...* by the digest the manifest carries.

# EXAMPLES

## Anatomy of a local repository

    ls /data/repo/Common
    ls /data/repo/Common/metadata

## Finding one build's manifest by hand

    find /data/repo/Common/pkgs/gzip -name pkg-meta

The supported way:

    pkg --repo /data/repo/Common info gzip/bin

## Reading a manifest that is not in any repository

`pkg info` takes a path when the argument names an existing file:

    pkg info /data/repo/Common/pkgs/gzip/bin/1.13/4/x86_64/pkg-meta

## Locating a payload blob from a manifest

    sha=$(pkg --repo /data/repo/Common --json info gzip/bin \
          | jq -r .payload.sha256)
    ls -l /data/repo/Common/data/${sha:0:2}/${sha:2:2}/$sha

## Serving a repository over HTTP

Any static file server rooted at the repository directory is a complete
repository. Clients then use:

    pkg --repo-url http://host:8082/Common \
        --tuf-root /etc/pkg/common.root.json list --all

## Mirroring

    rsync -a --delete host::repo/Common/ /srv/mirror/Common/

Then configure it as a `path` repository; see pkg-repos.d(5).

## Following a build back to its sources

    pkg provenance verify gzip
    pkg provenance download-sources gzip --out /tmp/gzip-src

# SEE ALSO

pkg(1), pkg-info(1), pkg-repo(1), pkg-provenance(1), pkg-bundle(1),
pkg-repos.d(5), pkg-state(5), pkg-chain(7), pkg-sets(7), pkg-subpkgs(7)

*docs/design/repo.md*, *docs/design/format.md*, *docs/design/trust.md*,
*docs/design/buildroot-attestation.md*, *docs/components/repo-layout.md*
