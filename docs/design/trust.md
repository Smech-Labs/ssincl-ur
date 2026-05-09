# Trust model

Every published artifact is signed; every installed file is hashed. Trust is cryptographic, not procedural.

## Layers

### Per-package signatures

Each `.pkg-meta` is signed with Ed25519 (`ed25519-dalek`) over the canonical-form bytes of the manifest. The signature is part of the file. The payload is bound by SHA-256 inside the manifest, so the signature transitively covers payload integrity through per-file hashes.

Per-file hashes also enable streaming verification: as the payload is extracted, each file is hashed and compared to the manifest before being committed to the install destination.

### TUF for repo metadata

The repository as a whole is governed by [The Update Framework](https://theupdateframework.io/) metadata:

- **`root.json`** -- the trust anchor. Lists the keys authorized to sign other roles.
- **`targets.json`** -- signed list of available targets (the published `.pkg-meta` files).
- **`snapshot.json`** -- freshness metadata; pins target versions at a point in time.
- **`timestamp.json`** -- short-lived freshness statement; clients reject stale snapshots.

TUF protects against rollback attacks, freeze attacks, mix-and-match attacks, and key compromises -- well beyond what a flat per-package signing scheme can. It also formalizes key rotation (root keys rotate independently of role keys; role keys rotate by being signed-out of the new root).

## Threshold

BDFL phase: threshold = 1 (the BDFL signs everything). Designed to scale to multi-signer without redesign -- when there are N maintainers, increase the threshold to require M-of-N.

## Key custody

- **Root key** lives offline. Hardware token (YubiKey or equivalent) + paper backup in a separate physical location. Brought out only when delegating new role keys or rotating root.
- **Day-job (target) key** is online, used for routine signing. Rotated every N months as a matter of hygiene; rotation does not require root key intervention if delegated correctly.
- **Per-machine signing keys** for the build farm are short-lived; expire weekly. Rotated automatically.

## Reproducibility as recovery

Reproducible builds are the trust *recovery* path. Anyone with the source can rebuild and byte-compare against published artifacts. If the build farm is compromised, divergence is detected by independent rebuilders. This weakens the dependency on "trust the build farm" -- the farm is a convenience, not the trust root.

## Verification flow on install

```
client fetches root.json (already trusted) ->
  verifies timestamp.json against root ->
    verifies snapshot.json against root ->
      fetches targets.json, verifies against snapshot ->
        looks up target hash for requested .pkg-meta ->
          fetches .pkg-meta, verifies signature via target key ->
            verifies hash matches what targets.json claimed ->
              fetches .pkg-data referenced by manifest, verifies SHA ->
                extracts files, verifies each per-file hash ->
                  commits to install destination
```

Every step is cryptographic; no step trusts a server's claim about anything.
