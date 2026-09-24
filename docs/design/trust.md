# Trust model

Every published artifact is signed; every installed file is hashed. Trust is cryptographic, not procedural.

## Layers

### Per-package signatures

Each `.pkg-meta` is signed with Ed25519 (`ed25519-dalek`) over the canonical-form bytes of the manifest. The signature is part of the file. The payload is bound by SHA-256 inside the manifest, so the signature transitively covers payload integrity through per-file hashes.

Per-file hashes also enable streaming verification: as the payload is extracted, each file is hashed and compared to the manifest before being committed to the install destination.

### TUF for repo metadata

The repository as a whole is governed by [The Update Framework](https://theupdateframework.io/) metadata (`pkg-tuf`):

- **`N.root.json`** -- the trust anchor, one file per version. Lists the keys authorized for each role. A new root is trusted only when the previous root's root keys sign it and it is exactly one version newer, so clients walk the chain one hop at a time from the root they pinned.
- **`targets.json`** -- a handful of hash-pinned metadata targets: `current.json` (every current `.pkg-meta` hash), `archive.json` (history), the pin files, `sets.json`, `resolve-index`. See [`repo.md`](repo.md).
- **`snapshot.json`** -- pins the `targets.json` version and hash.
- **`timestamp.json`** -- pins the snapshot; the short-lived freshness statement.

What the client (`pkg-fetch-blob`, `pkg-cli`) enforces:

- **Mix-and-match:** every role is signature-checked against the newest root, and each parent's meta entry binds the child's version and hash.
- **Rollback:** a persisted per-repo version floor; a set whose versions went backwards is refused.
- **Freeze:** all four roles are checked against the wall clock. This bites only as far as the producer's TTLs do, and today the producer still stamps every role to expire in 2099. Real TTLs, plus a job that re-signs `timestamp.json` on that cadence, are still to land.
- **Key compromise:** keys rotate by publishing a new root that the old root key signs. When a rotation replaces a role's keys, the client drops its version floor for that role (TUF 5.3.11 fast-forward recovery), so metadata a stolen key signed at a huge version cannot wedge it.
- **Ambiguous input:** duplicate JSON keys, non-canonical key encodings and small-order Ed25519 keys are refused; signatures are verified with `verify_strict`.

## Threshold

BDFL phase: threshold = 1 (the BDFL signs everything). Designed to scale to multi-signer without redesign -- when there are N maintainers, increase the threshold to require M-of-N.

## Key custody

- **Root key** lives offline: generated and used on a machine with no network, kept on two encrypted USB sticks in separate physical locations, with a paper backup. Brought out only to sign a new `N.root.json`, which rotates root or clerk keys. `pkg-sign` reads a plain seed file; there is no hardware-token support.
- **Clerk key** is online and signs targets, snapshot and timestamp routinely. Rotating it is a root ceremony: the offline root signs a new root that enrolls the replacement and revokes the old key.
- **Per-stage hot keys** sign stage repos (see [`stage-repo.md`](stage-repo.md)). Short-lived, automatically rotated build-farm keys are the `signing-farm-controller` design and are not built.

**Current state (2026-09-24):** the published repos still use one key for all four roles, held on the build host, at root version 1. Splitting root from clerk, emitting `N.root.json` from the offline machine, and the ceremony itself have not happened yet. Until then a build-host compromise is a root compromise.

## Reproducibility as recovery

Reproducible builds are the trust *recovery* path. Anyone with the source can rebuild and byte-compare against published artifacts. If the build farm is compromised, divergence is detected by independent rebuilders. This weakens the dependency on "trust the build farm" -- the farm is a convenience, not the trust root.

## Verification flow on install

```
client holds a pinned root ->
  walks N+1.root.json, N+2.root.json ... to the newest root ->
    verifies timestamp.json against that root (expiry, version floor) ->
      verifies snapshot.json against root, and against timestamp's pin ->
        verifies targets.json against root, and against snapshot's pin ->
          fetches current.json, checks it against its targets.json hash ->
            looks up the requested .pkg-meta's hash in current.json ->
              fetches .pkg-meta, checks that hash and the manifest signature ->
                fetches the payload referenced by the manifest, verifies SHA ->
                  extracts files, verifies each per-file hash ->
                    commits to install destination
```

Every step is cryptographic; no step trusts a server's claim about anything.
