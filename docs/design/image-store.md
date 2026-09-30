# Image store

Where composed artifacts land, what is recorded about them, how they are
signed, and how long they are kept.

This is the composition-side peer of [`repo.md`](repo.md). That document
specifies the published *package* tree -- TUF metadata, `pkgs/`, `data/`,
`sources/`. This one specifies the published *image* tree. They sit beside
each other and share nothing.

[`images.md`](images.md) specifies the declarative input (a
`composition.toml`, and the shapes a set of them can take). This document
picks up at step 6 of that document's resolution, where an artifact exists
and has to go somewhere.

## Why not inside the repo

A composed image is not a package and does not belong in `/repos/`.

- **It is terminal.** Nothing resolves against it, nothing depends on it,
  no closure walk reaches it. The repo's whole structure -- content-addressed
  payloads shared between manifests, a name/version/release/arch index --
  exists to answer questions about a dependency graph an image is not part of.
- **Its trust story is different.** A package is authenticated by TUF: a
  signed `timestamp.json` roll-forward attests to a whole consistent
  snapshot. An image is authenticated one artifact at a time, by a
  signature over its own manifest. Putting images under a TUF root would
  claim a consistency property that composition does not have and does not
  need.
- **Its consumers are different.** A package is fetched by `pkg` against a
  repo chain. An image is fetched by a human, an installer, or a container
  runtime, by URL.

So the store is a sibling:

```
/var/lib/dispatcher/
  repos/          published packages, TUF-signed          (repo.md)
  images/         published images, per-artifact signed   (this document)
  compositions/   the descriptors images are built from   (images.md)
```

## Layout

```
/var/lib/dispatcher/images/                 0755 dispatch:dispatch
  <composition>/
    builds/
      <build-id>/
        <artifact>          the composed output; a file, or a directory for oci
        <artifact>.spdx.json      SBOM, SPDX 2.3
        <artifact>.cdx.json       SBOM, CycloneDX 1.6
        <artifact>.licenses.json  per-package licence report
        image.json          the manifest
        image.json.sig      detached Ed25519 over image.json, hex
    latest -> builds/<build-id>
    index.json              every build, newest first
```

`0755` for the same reason `repos/` is: a web server runs as its own user
and must traverse it. The parent `/var/lib/dispatcher` stays `0750`, which is
what keeps the rest of the state directory private.

### `<build-id>`

The dispatcher job id that produced the build. It is already unique, already
in the audit trail, and already names the build's log under
`/var/log/dispatcher/jobs/`. A separate timestamp or sequence id would be a
second identity for one thing, and the first time the two disagreed the log
would become unfindable.

### `<artifact>`

Whatever the backend produced, under its own name:

| type | artifact |
|---|---|
| `disk` | `<composition>.qcow2` or `.img` |
| `oci` | `<composition>/` -- an OCI image-layout directory (`oci-layout`, `index.json`, `blobs/sha256/`) |
| `wsl` | `<composition>.wsl` -- a gzip tar of the root tree |
| `slice` | `<composition>.erofs` |
| `pkgtar` | `<composition>.pkgtar` |
| `pins` | `<composition>.pins.toml` -- the closure as a pins file, not a system |

`fhs` never appears here. Its target is a live `/`; there is no artifact to
publish, and a `fhs` composition in the store is a configuration error
rather than an empty directory.

### `latest`

A symlink to the newest successfully published build. It is swapped by
atomic rename, after that build's signature is in place, and is never the
target of retention. A consumer that always wants the current image reads
`latest/`; a consumer that wants a specific one names its build id.

### `index.json`

Every build of one composition, newest first: build id, timestamps, the
artifact's name and size, the closure fingerprint, and whether it is
`latest`. It exists so a reader can enumerate builds with one fetch instead
of a directory listing the web server may not offer, and so the SPA's list
view does not have to read N manifests.

## `image.json`

The manifest. One object, sorted keys, trailing newline. It answers "what is
this file, and what was it built from" without reference to any state the
daemon holds:

- **Identity.** The composition's name, description, type, arch and version,
  copied from `[composition]`.
- **Provenance.** Build id, run id, started and finished timestamps, the
  sha256 of the descriptor directory it was built from, and the version
  string of the `pkg` binary that composed it.

  The whole directory, not just `composition.toml`. A disk composition
  carries a `seed/` beside its descriptor, and `seed/user-data` decides which
  account the image creates and which repositories it updates from -- inputs
  every bit as load-bearing as the package list. The digest covers each
  regular file's path, length and content in sorted path order; dot-entries
  are skipped, so an editor swap file is not an input.
- **Inputs.** Each `[[repos]]` entry the descriptor named -- name, path or
  URL, and trust key -- and the resolved closure as
  `[{name, subpkg, version, release, digest}]`.
- **Outputs.** Each file published in the build directory with its sha256 and
  size: the artifact -- every blob for an `oci` layout, one entry for a disk
  image -- and the reports beside it. Not `image.json` or its signature; a
  manifest cannot list its own hash.

The closure is recorded in full rather than as a fingerprint because the
manifest has to outlive the repo state it was resolved against. A year later
the question asked of an image is "did this ship the glibc with that CVE",
and a hash cannot answer it.

## Reports beside the artifact

An image publishes with a bill of materials and a licence report:
`<artifact>.spdx.json` (SPDX 2.3), `<artifact>.cdx.json` (CycloneDX 1.6) and
`<artifact>.licenses.json`. Which of them, if any, is
`[compose] sbom` / `[compose] licenses` in `dispatch.toml` -- policy about
what this machine publishes, not about one image, so it is not in a
descriptor.

They are written by `pkg compose --sbom --licenses` into the staging
directory and moved into the build directory *before* the tree is hashed, so
they land in `files` and are covered by the signature over `image.json`. No
second key, no second signing step, and no unsigned file in a published
build.

The component list in them is the closure that was composed, not a scan of
the produced tree. See [`sbom.md`](sbom.md) and `pkg-sbom(1)`.

The licence report deliberately carries no licence *text*. The text is in the
image, at the paths the report names; the SBOM states every declared
expression exactly, and a copy of the same bytes beside the image would be a
third place for them to drift.

The daemon does not link the compose backends, so the `pkg` on disk can be
older than the flags. It is probed rather than assumed: an old composer costs
the reports, says so in the job log, and still publishes the image. Losing an
image over a report would be the wrong trade.

## Signing

`image.json.sig` is a detached Ed25519 signature over the exact bytes of
`image.json`, hex-encoded.

The key is the dispatcher's image-signing key, held under the same gated
trust-key directory as the per-repo stage seeds
(`docs/design/topology-store.md`, "Trust material -- gated"). Installing or
revoking it is a filesystem act under whatever review the deployment
imposes, never an API call.

It is a distinct key from any repo's signing key. A repo key attests "this
package is what the build produced"; the image key attests "this artifact is
what the composition produced". Reusing one key for both would mean a
compromise of either surface forged the other, and would leave a verifier
with no way to express "I trust this host's images but fetch my packages
from elsewhere".

Signing is over the manifest, not over the artifact, and the manifest
carries the artifact's hashes. One signature therefore covers an arbitrary
number of output files -- which an OCI layout needs -- and verification is
two steps: check the signature over `image.json`, then check each file
against the hash it records.

## Write order

A publish is only complete when a reader following `latest` cannot see a
partial one. The order mirrors the TUF timestamp swap in `repo-server`,
where the last rename is the commit point:

1. Compose into a staging directory outside `builds/`.
2. Rename it into place as `builds/<build-id>/`.
3. Write `image.json`, then `image.json.sig`, each by write-and-rename.
4. Swap `latest` by rename onto the new build.
5. Rewrite `index.json` by write-and-rename.

A crash before step 4 leaves an unreferenced build directory, which
retention reaps. A crash between 4 and 5 leaves `index.json` one build
stale, which the next publish corrects. Neither is visible to a reader of
`latest` as a broken image.

## Serving

The store is plain files under a `0755` directory, so any static web
server reaches it. It is a *sibling* of the repo root, not a subtree, so
serving it means a second location rather than a wider root:

```nginx
root /var/lib/dispatcher/repos;          # /Sandcastle/Base/... as today

location /images/ {
    alias /var/lib/dispatcher/images/;
    autoindex on;                        # `latest` and index.json are the
                                         # real entry points; this is for
                                         # a human poking around
}
```

Moving the root up one more level to `/var/lib/dispatcher` would serve
both trees from one line and is the wrong trade: that directory also holds
`keys/`, `state/` and the topology, and one mistaken `autoindex` or a
future subdirectory would expose them. The `0750` on the parent is what
keeps them private, and the two `0755` children are the deliberate
exceptions.

There is no server-side code here. `repo-server` signs and lays out a
package repo; an image store needs neither, and a static server is the
whole delivery mechanism.

## Retention

The store keeps the last N builds per composition and reaps the rest,
oldest first, in the same sweep that reclaims builder work directories
(`docs/components/dispatcher.md`, the `gc` module). `latest` is never
reaped, even if it is older than N newer failures would suggest -- a
composition whose recent builds all failed keeps serving its last good
image.

Reaping a build also deletes the test results recorded against it, and any
result artifact no remaining run references; see
[`image-testing.md`](image-testing.md). Results live exactly as long as the
image they describe.

Retention is per composition, not global. Compositions differ by two orders
of magnitude in artifact size -- an OCI base layer against a 4 GiB disk
image -- and a global count would silently let one composition's cadence
evict another's history.

## What is deliberately not here

- **An OCI distribution endpoint.** The store holds OCI image-layout
  directories, which is the shape a registry client pushes *from*, not a
  registry. `podman pull` does not work against it; reaching an image means
  `skopeo copy oci:...` or reading the layout directly. A read-only `/v2/`
  surface over this store is a natural next step and does not change the
  layout.
- **Mirroring and promotion.** Moving an artifact from one store to
  another, the composition-side peer of stage-to-release, is `promotion.md`
  when it is written.
- **Deduplication between builds.** Two builds of one composition that
  differ in one package store two whole artifacts. Content-addressed
  sharing is what `repos/data/` does for packages; images are large, few,
  and short-lived enough that the bookkeeping would cost more than the
  disk.
- **Multi-host stores.** One host, one store. Fan-out is a mirror's job.
