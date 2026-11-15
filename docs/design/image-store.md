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
  string of the `pkg` binary that composed it. With a `version`, also
  `released_at`: when that release label was first composed, copied from any
  retained build at the same label, else this build's `started_at`. It is the
  SBOMs' date (see [`sbom.md`](sbom.md) "Subject identity and date").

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
they land in `files` and are covered by the signature over `image.json`, so
no published build holds an unsigned file.

An SBOM is copied away from its image, though, and then `image.json` no
longer vouches for it. So the image key also signs each SBOM itself
(`pkg compose --sbom-sign-key`), and the detached `<doc>.sig` is published
beside it and listed in `files`. That signature names the image key as the
document's author. An OCI image also carries each SBOM, and its DSSE
envelope, as OCI 1.1 referrers inside the layout. The dispatcher passes no
SBOM version: the SBOMs of two builds of one closure at one release must be
byte-identical, like the image, and the document id already changes with the
closure and the release label (see [`sbom.md`](sbom.md)). It passes
`released_at` as `--sbom-date`. `[compose] sbom_provenance` (on by default) names each
component's builder and links its provenance record.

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

## Closure images

A designer closure's builds are not in any repo until they are promoted and
republished; they sit in the closure's store
(`/var/lib/dispatcher/designer/closures/<name>/store/`, see
[`closure-resolution.md`](closure-resolution.md)). Booting what a closure
*would* ship, before anyone accepts it, means composing against that store.
A closure image is that compose: a stock composition, with the closure's
store overlaid on the repos the descriptor names.

```
/var/lib/dispatcher/designer/closures/<name>/
  store/                    the closure's builds (closure-resolution.md)
  images/
    <composition>/
      builds/<build-id>/    exactly the layout above
      latest -> builds/<build-id>
      index.json
```

- **Requested through designer.** The closure view's "compose image" asks
  designer-api (`POST /designer/v1/closures/{name}/compose
  {"composition": ..., "patch"?: ...}`; a Submitter for a closure it created, a Curator
  for any), which refuses a closure it does not
  know or has reaped, and passes the dispatcher the store and the stage repo
  the closure's builds are signed for. The dispatcher knows only that
  `images/` is the store's sibling, never designer's wider layout.
- **Same layout, same publisher.** Below `images/` the tree is an image
  store in every respect -- write order, `image.json`, signature, `latest`,
  `index.json` -- so every reader of the main store (dispatch-web, ur-test)
  reads a closure's images by being pointed at a different root.
- **The overlay.** The worker composes a copy of the descriptor directory
  whose `repos` list gains one last, highest-precedence entry: the closure
  store as a `path` repo. Its `trust_key` is the public half of the stage
  repo seed the closure's builds were signed with; the store carries no TUF
  metadata to walk. A descriptor that names no `repos` is refused: adding the
  first entry would replace the composer's whole repo chain instead of
  overlaying it. `image.json` records the overlay entry in `repos` like any
  other, so the manifest says what the image was built from without
  reference to the closure.
- **A package patch.** A closure compose may carry a patch to the
  descriptor's `[packages]`, so an image can try a closure's new app that
  the composition does not name -- the booted image cannot `pkg install`
  it, since the closure store is not one of its repos. The patch is TOML:

  ```toml
  [packages.remove]
  needed   = ["gnome-software"]

  [packages.append]
  needed   = ["gnome-weather", "+gnome-games"]
  excluded = ["gnome-tour"]
  ```

  `[packages.append]` and `[packages.remove]` each take `needed` and
  `excluded`, arrays of names; any other key, anywhere, is refused, so a
  patch can never touch `repos`, `[seed]` or a trust key. The removals
  apply first, then the appends, to the overlaid copy only. A removed name
  must appear literally in the descriptor's list -- removing a `+set`
  member or a transitive dependency is a refusal, not a silent no-op
  (keeping a dependency out is what `append.excluded` is for) -- and an
  appended name must not already be there. The dispatcher checks the patch
  against the current descriptor when it accepts the request, so a bad one
  fails before a job exists, and the worker applies it again to what it
  composes. A stock compose takes no patch: those builds are the
  composition's own. `image.json` carries the patch text verbatim as
  `patch`, under the same signature, beside the unpatched descriptor's
  `composition_sha256`; the build's `index.json` row says `patched =
  true`. A patched image is never mistaken for the composition as written.
- **Stale.** designer's closure image list marks a build `stale` when a
  package the image's `closure` names is no longer the current build of
  its recipe, or the closure store holds the same N-V-R at another payload
  digest. The current build is the one closure resolution names: the
  closure store's `pins.toml` entry, else the pin of the closure
  registry's stage repo, else of any other registry's stage repo. A pin
  newer or older than the image's build both count -- a promoted member
  that moved on, a base that advanced, a reverted member -- so the flag
  says a compose today would resolve a different set. A recipe no pin
  names falls back to the newest N-V-R in the closure store. The stage
  pins can run ahead of the stream a composition names until the next
  roll; an image is stale against what the closure builds on, not against
  what is downloadable. A package the image never took does not count.
- **Same image key.** A closure image is signed exactly as a store build is.
  It is no less "what this composition produced"; what keeps it off a
  download site is that it is never in `images/`, the only tree a promotion
  reads.
- **Outside the drift sweep.** A closure compose is requested, never
  scheduled, and its build is not recorded as the composition's latest
  build: the sweep that rebuilds a composition when its closure moves must
  not mistake an unpromoted closure for the repo state.
- **Served like the main store.** A static server aliases
  `/closure-images/<closure>/` to `closures/<closure>/images/` only --
  never `store/` -- and 404s the `.staging-`, `.descriptor-` and `.repo-`
  dirs (the last links into the store mid-compose), so
  each closure is an image store at its own base URL (what ur-test's
  `base_url` takes). With designer's `closure_images_url` set to that
  prefix, the closure-image tools answer each build's URL and every
  file's URL beside its sha256: an agent downloads over HTTP and checks
  the bytes against `image.json`, never through the tool channel.
- **Retention.** The same per-composition count as the main store, applied
  under the closure's `images/` after each closure compose. Beyond that a
  closure's images are removed on request -- one build, all but N, or all
  of them -- through the dispatcher, which wrote them and so keeps
  `latest` and `index.json` consistent; designer refuses the request for a
  closure it does not know. Reaping the closure deletes `images/` with
  `store/`; accepting a member does not, since an image is a snapshot of the
  store as it was, not a view of it.
- **Tested like the main store.** A test host finds a closure's images
  through the dispatcher (`GET /api/v1/image-tests/closure-images`) and
  reports on one by its build id; the dispatcher locates the build through
  its compose job and records which closure it is under. Every removal
  above deletes the removed builds' test results with them, and the
  dispatcher's GC sweep prunes the results of builds a closure reap took
  away. See [`image-testing.md`](image-testing.md), "Closure images".

## Registry view

The download tree -- the promoted builds, laid out as
`<stream>/<composition>/<arch>/<version>/` and shipped to the download
server as plain files -- carries a read-only view of its OCI layouts in the
shape of the OCI distribution spec's pull API. `podman pull` and
`docker pull` work against it, and the server still runs no code: every
response is a static file, and promotion writes them.

```console
$ podman pull download.ur.foo-projects.org/sandcastle/container-base:2026.11.1
$ podman pull download.ur.foo-projects.org/sandcastle/container-base@sha256:<digest>
```

- **Names.** The repository is `<stream>/<composition>` with the stream
  lowercased, since a registry name cannot hold capitals. The arch is not
  in the name.
- **Tags.** Every promoted version is a tag, and `latest` is the highest
  version, compared as three integers as everywhere else. A version
  promoted for one arch tags that arch's image manifest itself, so the
  tag resolves to the digest the Download page lists. A version promoted
  for more than one arch tags a generated image index with one entry per
  arch, and a client picks its own.
- **Referrers.** Every manifest has a referrers response, empty or not,
  listing the artifact manifests (SBOM, signature) whose `subject` it is,
  as the layout's `index.json` records them. Filtering by `artifactType` is
  left to the client, which the spec allows when the response does not say
  it filtered.
- **Nothing new to trust.** Each blob and manifest served is a file a signed
  `image.json` lists at that digest; promotion links only those. The
  generated files -- tags, the multi-arch index, referrers -- are derived
  from them and carry no claim of their own. What a reader checks is
  unchanged: the manifest digest, against `image.json` or the Download page.

The view lives in the download tree under `v2/`:

```
v2 -> v2.<hash>/                          swapped by rename
v2.<hash>/<stream>/<composition>/
  manifests/<tag>.oim | .oii              image manifest | image index
  manifests/sha256:<hex>.oim | .oii       the same, by digest
  blobs/sha256:<hex>                      link into a version's layout
  referrers/sha256:<hex>.oii              image index of referrers
  tags/list                               {"name", "tags"}
```

The extension carries the media type, which a client reads from
`Content-Type` and not from the body; a static server can only know it from
the path. Links are relative and stay inside the tree, so the tree ships as
it is.

Promotion rebuilds the whole view from the tree on every run, never by
adding to it, so a version removed from the tree leaves the view with the
next promotion or reindex. The new view is written beside the old under its
content hash, and the `v2` link is swapped onto it by rename: a reader
mid-pull keeps the old one until the next request, and a mirror that holds
deletions for a grace period keeps it longer.

Served with one block beside the existing ones, where `<image-root>` is the
directory served as `/image/`:

```nginx
location = /v2/ {
    default_type application/json;
    return 200 '{}';
}
location ~ ^/v2/(?<repo>[a-z0-9._/-]+)/manifests/(?<ref>[A-Za-z0-9_.:-]+)$ {
    root <image-root>;
    types { application/vnd.oci.image.manifest.v1+json oim;
            application/vnd.oci.image.index.v1+json    oii; }
    try_files /v2/$repo/manifests/$ref.oim /v2/$repo/manifests/$ref.oii =404;
}
location ~ "^/v2/(?<repo>[a-z0-9._/-]+)/referrers/(?<ref>sha256:[0-9a-f]{64})$" {
    root <image-root>;
    types { application/vnd.oci.image.index.v1+json oii; }
    try_files /v2/$repo/referrers/$ref.oii =404;
}
location ~ ^/v2/[a-z0-9._/-]+/tags/list$ {
    root <image-root>;
    default_type application/json;
}
location /v2/ {
    root <image-root>;
    default_type application/octet-stream;
}
```

The API has to sit at the root of a host: a registry name cannot carry a
path prefix, so the view is `/v2/` and not `/image/v2/`.

## What is deliberately not here

- **A writable registry.** The registry view above is pull-only. There is
  no push, no `_catalog`, no authentication and no upload session; an
  image reaches the download tree by promotion and no other way.
- **Mirroring and promotion.** Moving an artifact from one store to
  another, the composition-side peer of stage-to-release, is `promotion.md`
  when it is written.
- **Deduplication between builds.** Two builds of one composition that
  differ in one package store two whole artifacts. Content-addressed
  sharing is what `repos/data/` does for packages; images are large, few,
  and short-lived enough that the bookkeeping would cost more than the
  disk.
- **Multi-host stores.** One host, one store. Fan-out is a mirror's job.
