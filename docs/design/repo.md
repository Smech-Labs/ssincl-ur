# Repository layout

Static files only. No dynamic API. CDN-natural. Mirrors are `rsync`.

This document covers the **release** repository -- the long-retention, release-key-signed, CDN-fronted source that `pkg install` resolves against. The **staging** counterpart, where the autobuilder pipeline publishes in-flight artifacts before promotion to release, lives in [`stage-repo.md`](stage-repo.md). Both share this on-disk shape; they differ in trust root, retention, and exposure.

## Layout

```
repo.example.com/
  metadata/                                    # TUF -- short TTL
    1.root.json
    2.root.json                                # if rotated
    targets.json
    snapshot.json
    timestamp.json
  pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/
    pkg-meta                                   # immutable; long-cache
  data/<sha[:2]>/<sha[2:4]>/<sha>             # content-addressed; immutable
```

## Path-safe encoding of `<subpkg>`

The `<subpkg>` segment is the *logical* name of the subpackage (e.g. `main`, `libs`, `lang/en@boldquot`). The on-disk path component is the encoded form: each `/`-separated piece is rewritten so every byte outside `[A-Za-z0-9._-]` becomes `\xNN` (lowercase hex of the byte). `/` is preserved as the path separator so namespace nesting (`lang/<locale>`) shows up as nested directories.

Examples:
- `main`                       -> `main`                              (identity)
- `lang/en`                    -> `lang/en`                           (identity)
- `lang/en@boldquot`           -> `lang/en\x40boldquot`               (encodes `@`)
- `lang/en_US.UTF-8@boldquot`  -> `lang/en_US.UTF-8\x40boldquot`      (encodes `@`)
- `a\b`                        -> `a\x5cb`                            (encodes backslash)

Round-trip: `decode(encode(s)) == s` for every logical name; `encode(decode(s)) == s` for every well-formed encoded path. `.` and `..` are rejected as path components on both encode and decode for traversal hygiene.

The encoding is implemented in `repo-layout::{encode_subpkg_path, decode_subpkg_path}` and applied automatically by `repo_layout::pkgs_path` / `pkgs_target_key`. Writers MUST go through those helpers; readers that reconstruct a logical subpkg name by walking the directory tree (rather than reading it from a `pkg-meta` manifest) MUST `decode_subpkg_path` each path component before comparison or re-use.

This decouples the manifest's `subpkg` field (logical, POSIX-locale-friendly) from filesystem-path safety (traversal-free, no characters that confuse globs / shells / older `pkg-meta` validators). Validation of the manifest field policies only the logical shape: non-empty, no NUL / control bytes, no `..`/`.` components, max 256 bytes; any other character is accepted because the encoder makes it path-safe.

## Why split metadata from payload

- **`pkgs/`** is name-addressed (browseable: `ls pkgs/gcc/libs/` returns all versions of that subpkg).
- **`data/`** is content-addressed and referenced by hash from `pkg-meta`.
- A package whose payload bytes are unchanged across releases (recompose, rebuild without changes, repackage) shares one `data/` blob.
- Metadata fetches (search, dep resolution) never touch payload bytes.

## Why two-level shard prefix on `data/`

`data/<first-2-hex>/<next-2-hex>/<full-sha>` gives 65,536 directories at the leaf level. Prevents flat-dir blowup (filesystem and CDN perform poorly with millions of entries in one directory).

## CDN configuration

- `metadata/*` -- short TTL (30s-5min). Updated regularly when targets/snapshot/timestamp roll forward.
- `pkgs/**/pkg-meta` -- `Cache-Control: public, immutable, max-age=31536000`. Once published, never changes.
- `data/**` -- same as `pkgs/`. Content-addressed -> cannot mutate.

CDN origin is any S3-compatible object store (Garage as the Rust-native open-source option, SeaweedFS, R2, Backblaze B2, plain S3, ...) OR any plain static-files HTTP server. The repo is just files; the deployment chooses the serving layer. urlinux does not depend on any specific implementation. HTTPS, no other protocol assumed.

## Mirroring

Mirrors are `rsync` of the tree. Run nightly or on push-trigger. CDN can pull-through-cache from a mirror network.

For air-gapped sites: produce a `.pkgtar` containing the closure of interest, copy it physically. See [`format.md`](format.md).

## Future: `latest/` symlinks

Optional `pkgs/<name>/<subpkg>/latest/` symlink to the most recent version. Useful for human convenience and CI references that don't pin versions. Defer until catalog has enough entries to make searches painful otherwise.

## Future: per-package version index

Optional `pkgs/<name>/<subpkg>/versions.json` (signed) listing all versions of that subpkg. Enables clients to check "is there a newer version?" without walking directories. Defer.

## What's deliberately not in the layout

- No per-arch index pages or HTML. The repo is data; humans use the browse tools.
- No download stats endpoint. Stats live in CDN/origin logs.
- No "latest stable / latest dev" stream concepts. Just versions; "stable" is a curation decision at the slice composition layer, not a repo concept.

## Promotion from stage to release

The on-disk shape is identical between [`stage-repo.md`](stage-repo.md) and this document; promotion is therefore not a translation step. It is:

1. Pick a set of artifacts in a stage repo (operator-driven in v0; gated by an automated promoter once tests + reproducibility + license signals stabilise).
2. For each artifact:
   - Copy `data/<sha[:2]>/<sha[2:4]>/<sha>` byte-for-byte into the release repo's `data/` tree. Content-addressed -- already-present blobs are no-ops (idempotent).
   - Read the stage `pkg-meta`, **re-sign the contained signature block** with the release key (per [`trust.md`](trust.md)), and write to the release repo's `pkgs/<...>/pkg-meta` path. The path is identical; only the signature changes.
3. Roll release-side `targets.json` to add the new pkg-meta hashes, then re-sign `snapshot.json` and `timestamp.json`. The `timestamp.json` rename is the visibility commit point.

Promotion does NOT carry forward TUF metadata from the stage. The release repo has its own offline-rooted TUF; the stage's hot-key signatures are out of band by the time bytes land here.

The repo-server `Repo::promote_from` API takes a stage-shaped source directory and a list of artifacts; it does all three steps under a single advisory lock.

## Refcount and garbage collection on `data/`

Removing a `pkg-meta` (retraction or supersedence by a newer release) keeps the `data/<sha>` blob in place if any other `pkg-meta` still references it. The release repo enforces:

- **No persistent refcount file.** Reference counts are derived by walking `pkgs/**/pkg-meta` on demand and aggregating `payload.sha256`. Drift is impossible because the source of truth is the manifest tree itself.
- **GC is a separate pass.** A `Repo::gc(min_age)` operation walks `data/` and removes blobs older than `min_age` that have no references in the current `pkgs/` walk. The min-age window protects clients mid-download.
- **GC never runs concurrently with publish.** It takes the same advisory lock as publish; an in-progress publish blocks GC and vice-versa.
- **GC is idempotent.** Running it twice in a row is a no-op on the second pass.

The stage repo has a different retention story (bounded by last-N runs / M weeks); see [`stage-repo.md`](stage-repo.md). The release repo's only retention rule is "until manually retracted".

## Push model

The release repo is a static file tree. Reaching users is:

1. **Originating host:** repo-server writes the tree onto a local filesystem (or directly to an object store; see future work below).
2. **Mirror push:** `rsync -a` (or any `rsync`-compatible incremental transport) from the originating host to wherever clients will read from -- a plain static-files HTTP server, an S3-compatible object store (Garage / SeaweedFS / R2 / B2 / plain S3 / ...), a mirror tree on another host. The push is incremental; only changed files cross the wire (essentially `timestamp.json`, `snapshot.json`, `targets.json`, and the deltas under `pkgs/` and `data/`). urlinux does not depend on any specific serving layer -- the canonical layout is the contract; everything else is a deployment choice.
3. **CDN serves the bucket.** HTTPS, cache rules per the "CDN configuration" section above. Clients fetch via [`pkg-fetch-blob`](../components/pkg-fetch-blob.md).

This deliberately avoids:

- **Object-store SDKs in repo-server.** The crate writes static files; vendor-specific upload mechanics belong in the surrounding ops scripting. Keeps repo-server's audit surface small and provider-agnostic.
- **A "push API" exposed by the originating host.** No daemon; no auth. The trust boundary stays at `timestamp.json` (TUF) + `pkg-meta` (pkg-sign). The transport is dumb file transfer.

Future: direct S3-Multipart-PutObject from repo-server, gated behind a feature flag, for sites that don't want a staging filesystem in the loop. Not in v0.

## Read model

Clients are dumb -- they fetch static files over HTTPS and verify locally:

1. Fetch `metadata/timestamp.json`, verify signature against the local trust root.
2. Follow snapshot -> targets -> per-pkg-meta entries.
3. Fetch the `pkg-meta` for the resolved version; verify hash from `targets.json` + signature inside the manifest.
4. For each `payload.sha256` referenced, fetch `data/<sha[:2]>/<sha[2:4]>/<sha>` via `pkg-fetch-blob`; the streaming verifier ensures the body hashes to the URL's sha before pkg-payload extracts.

No "list packages" endpoint, no "search" endpoint. Catalog metadata (search index, dependency closure precomputation) lives in a separate compose-time artifact, signed and distributed alongside; see [`catalog.md`](../components/catalog.md).

## What's still open

- **Per-pkg `versions.json` index.** Listed in the "Future" section above; concrete acceptance criteria TBD.
- **Mirror selection by clients.** Today clients use one base URL; future may add `mirrors.json` listing pull-through-cache mirrors with priority. Defer until the mirror network is wider than one CDN.
- **Air-gap export shape.** `.pkgtar` exists (`format.md`); the release repo does not currently emit one. Likely a `Repo::export_bundle(closure)` API on repo-server.
- **Atomic multi-pkg promotion.** Today's `publish_layer` is per-call atomic; a promotion that wants "this entire snapshot or nothing" across many calls needs a higher-level transaction shape. Defer until the promoter is automated.
