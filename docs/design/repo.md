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

CDN origin is any S3-shaped backend (MinIO, R2, Backblaze B2, plain S3). HTTPS, no other protocol assumed.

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
