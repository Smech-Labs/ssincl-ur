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
- **Rollback:** a persisted per-repo version floor, with the digest of the root it was recorded under; a set whose versions went backwards is refused, and so is a different root at a version already trusted (a fork only a retired root key could sign). The federation sync keeps the same floor per peer in `.federation-meta`.
- **Freeze:** all four roles are checked against the wall clock, so a mirror or network that replays old metadata is caught once it expires. The producer's TTLs and the re-signing heartbeat are under "Freshness" below.
- **Key compromise:** keys rotate by publishing a new root that the old root key signs. When a rotation revokes a role key, the client drops its version floor for that role (TUF 5.3.11 fast-forward recovery), so metadata a stolen key signed at a huge version cannot wedge it. A rotation that only adds a key or moves a threshold keeps the floors: every old version still verifies, so dropping them would only reopen a replay window.
- **Ambiguous input:** duplicate JSON keys, non-canonical key encodings and small-order Ed25519 keys are refused; signatures are verified with `verify_strict`.

## Threshold

BDFL phase: threshold = 1 (the BDFL signs everything). Designed to scale to multi-signer without redesign -- when there are N maintainers, increase the threshold to require M-of-N.

## Key custody

Three kinds of repo, three custody shapes. The split is by who can reach the repo and whether it still changes.

| Repo | Root role | Targets, snapshot, timestamp | Expiry |
| --- | --- | --- | --- |
| **Public** (Sandcastle Base, Common, any repo served off the build host) | that repo's offline root key | that repo's online clerk key | real; see "Freshness" |
| **Internal** (stage and buildroot repos still being built, LAN only) | that repo's online key | the same key | far future |
| **Frozen** (a finished buildroot published for federation) | a throwaway key, destroyed at freeze | the same key | far future |

- **Root key** -- one Ed25519 key per public repo, filling the root role of that repo's `N.root.json` chain. Up to version 2 one key served both Sandcastle repos; at version 3 Common moved to its own, so a lost or exposed key costs one repo, not both. One ceremony still signs every repo's next root. Each key is generated and used only on a machine with no network, and kept in two physical locations, each holding one USB stick and one paper share (see "Root key backup"). It signs `N.root.json` and nothing else. `pkg-sign` reads a plain seed file; there is no hardware-token support and none is planned.
- **Clerk key** -- one per public repo, online under the gated trust-key directory (`<trust_key_dir>/<repo>.seed`, see [`topology-store.md`](topology-store.md)). It signs targets, snapshot, timestamp and the `.pkg-meta` manifests published into its repo. It is what older docs call the release target key. A stolen clerk can sign packages until it is revoked, but it cannot name another key, so recovery never needs a visit to a machine.
- **Image key** -- the dispatcher's `images.seed`, online, signs `image.json` ([`image-store.md`](image-store.md)). It sits outside the TUF chain. Its public key and keyid (`a7febba87f2fc095`, the first 8 bytes of the key's sha256) are published in [`verify-signatures-howto.md`](../verify-signatures-howto.md).

### Rotation

A clerk is replaced only by a root ceremony: the offline root signs `N+1.root.json`, which enrolls the new clerk's public key and revokes the old one (`pkg_tuf::enroll_key`, then `revoke`; at threshold 1 the order matters). The clerk's private half never travels to the offline machine; only its public key does.

Cadence: every 6 months, and at once on any suspicion of build-host compromise. Six months bounds how long an unnoticed stolen clerk keeps signing, keeps the procedure, the laptop and the stick in practice, and unlocks a backup often enough to notice one going bad. After a few uneventful rotations it may stretch to 12 months. The first after the 2026-10-03 cutover is due around 2027-04-03. The ceremony also re-signs the root with a fresh expiry when no key changes, because a root that expires stops every client (see "Freshness").

There is no automatic clerk rotation. Rotating without a human would need an online key allowed to name clerks, which puts the root's power back on the build host.

What a rotation costs:

- **Online clients** follow it on their own: they walk to the new root, and fast-forward recovery drops the floors of a role whose key was revoked.
- **Published manifests** stay installable. An online install trusts a `.pkg-meta` through its hash in `current.json` and a signature by a key its repo's root chain enrolled for targets, walked forward from the client's pinned anchor (Compositions, below), so manifests signed by a retired clerk remain valid for every client anchored at or before the root that enrolled it. **The anchors do not move at a clerk rotation.** `pkg-repo-sandcastle` and the images keep shipping the same anchor, and clients walk forward to each new root and trust each new clerk. Advancing an anchor drops every clerk enrolled before it, on every system that installs the new anchor, so it is done only to cut old trust on purpose (a clerk compromise) and only once nothing published that a client still installs is signed by a dropped clerk. An archived build signed by a dropped key (a rollback past the cutover, an older version by name) is refused unless the operator names that key with `--trust-key` on `pkg install`, `pkg upgrade --to` or `pkg rollback`, which trusts it for that run only and writes nothing.
- **Air-gapped machines** are asked once: `pkg offline upgrade` trusts the keys that signed what is installed ([`offline-update.md`](offline-update.md), "Trust"), so the first bundle signed by the new clerk needs `--trust-key`.
- **Compositions** trust, per repo, every key its verified root chain enrolled for the targets role ([`images.md`](images.md)). A `url` repo's chain is walked forward from its pinned anchor, and from the older roots saved beside it (`<stem>.roots/` beside `<stem>.root.json`, which `pkg repo add --fingerprint` writes for the roots it authenticated: from the one the fingerprint matched up to the anchor; on first use nothing, since the operator checks only the newest root and a mirror can put a forged prefix that verifies into it beneath it) when they verify forward into it. It never takes an older root from the mirror: a root's signature list is covered by no signature, so a mirror can append a rogue key's signature to a genuine older root and put a rogue predecessor in front of it, and nothing pinned can vouch for either. The anchor's own signature list is not trusted either (a `pkg repo add` pins the newest root as the mirror served it); only its body is, as the start of the forward walk. A repo holds packages from every clerk that built one still published, so a rotation needs no descriptor edit. The walk does not distinguish a clerk retired on schedule from one revoked for compromise: a revoked key stays trusted until the anchor advances past the root that enrolled it. For a `url` repo TUF still pins every manifest hash under the current clerk; a `path` repo has only the signature, and its chain is read from the same directory as its packages. A descriptor that must refuse a key names its keys explicitly, which replaces the walk for that repo.

`metadata/*.root.json` is append-only on the build host and on every mirror. A client pinned to version 3 reaches version 10 only by walking every hop; deleting one strands it.

### Rotating the root key itself

Rare: once a decade, or when a USB stick or the paper copy may have been exposed. The new root is signed by both the old root key and the new one (`verify_root` requires both: the previous root's root keys and its own). Rewrite the sticks and both paper shares with the new secret, keep the old key until the new chain is published and backed up, then destroy it. A retired root key that still exists can sign a competing version for any client that has not yet walked past it.

### The ceremony

On a laptop booted from a live USB, wifi off, no persistent disk written:

1. **First time only:** generate the root key and write its backups (below).
2. Bring in, on a separate transfer stick: each public repo's newest `N.root.json` and the public key of any new clerk.
3. Build `N+1.root.json` for each repo (enroll, revoke, fresh expiry) and sign it with the root key.
4. Carry the signed roots back. Only public files cross; the root key exists only in the laptop's RAM and in its backups.
5. Power off.

The build host publishes each `N+1.root.json` before any metadata the new clerk signs. A new install image bakes only the newest root, and its release notes carry that root's fingerprint.

A clerk change leaves a short window on the mirror: the push uploads `N+1.root.json` with the write-once files, then flips `timestamp.json`. A client that refreshes in between walks to the new root and refuses the timestamp the old clerk signed. It fails closed and succeeds on its next refresh; the 2026-10-03 cutover measured about nine seconds on Common. Closing it would need the outgoing clerk to co-sign the first timestamp under the new root.

### Root key backup

Two locations, each holding one encrypted USB stick and one paper share. Robbing one location yields nothing usable; losing one loses nothing.

- **USB stick:** the seed encrypted under a passphrase, by the ceremony tool itself: Argon2id derives the key, XChaCha20-Poly1305 encrypts. The kernel has no dm-crypt, and a file the tool decrypts restores on any machine with no kernel support. The file also records the root's public keyid, so a restore proves it produced the right key.
- **Paper shares:** sheet A is 32 random bytes, sheet B is the seed XOR sheet A. Either sheet alone is uniformly random and says nothing about the seed; the two together restore it, passphrase-free. Each sheet is 64 hex characters in 8 lines of 8, each line followed by a checksum over its line number and contents, so a misread or swapped line fails on that line rather than producing a different key. The tool also prints the root's keyid on both sheets.
- **Written by hand,** copied from the laptop's screen. A printer holds jobs in spool, memory or a disk, and printing both shares through one printer puts the whole key in it. There is no QR code: restoring would need a working camera and decoder on the offline machine, for a fallback that hand-typed hex already covers.

Recovery: either stick plus the passphrase; or, with the passphrase lost or both sticks dead, both sheets. Every two years, restore from each stick and from the sheets on the offline machine and check the keyid, so a dead stick or an unreadable sheet is found while the other copies still work.

### Cutover from the v1 roots

The v1 roots of Base and Common enroll one online key for all four roles. The cutover is a single hop per repo:

1. On the build host, mint the new clerk for each repo.
2. At the ceremony, generate the root key and build `2.root.json`: root role -> the offline root, other roles -> the new clerk. Sign it with the root key.
3. Back on the build host, add the v1 key's signature (`root-ceremony cosign --seed-file`; the old root must sign its successor), then shred the v1 seed. It has no use left, and while it exists it can sign a competing `2.root.json` for any client or image still at v1.
4. Install the new clerk's seed, then install the root (below).
5. Rebuild the install images so they bake `2.root.json`.

### Installing a root

A signed `N.root.json` goes into a repo through `POST /api/v1/layout/repos/{name}/install-root` (Admin). The endpoint is not a trust boundary: it accepts only a root that verifies against the repo's newest one, so only the offline key can make one it takes, and it never accepts key material. It re-signs the chain under the new root with the repo's current seed, so a clerk change installs the new seed first: `install -m 600` it into the trust-key directory, `POST /api/v1/layout/reload-trust`, then install the root. Publishes in between are refused, never wrongly signed.

### Frozen repos

A buildroot is published once and never changes, which removes both reasons for an offline root: there is no newer state to withhold (no freeze, no rollback) and nothing will ever be signed for it again (no rotation). So it skips the ceremony entirely:

1. Build it with its own online seed, as every internal repo is. That seed adds no exposure while the build runs: whoever owns the build host could change the builds anyway.
2. **Freeze:** sign the final metadata with a far-future expiry, publish, and shred the seed (`dispatch-tui seal`, once the repo realizes nothing; a repo other repos floor on seals all the same, since a floor is only read). Nobody can sign for that repo again.
3. **Vouch:** append the repo's name and the sha256 of its `1.root.json` to `buildroots.json`, a hash-pinned target in Common. Common's clerk signs it under the offline root, so a frozen repo is anchored by the paper key without a ceremony of its own.

A federating dispatcher pins a frozen repo by that sha256, read from a fresh, verified `buildroots.json`, instead of trusting whatever root the first fetch returns. Withdrawing a frozen repo is removing its line: the index carries Common's 4-day timestamp, so the removal reaches every peer within that window.

## Freshness

Public repos only; internal and frozen repos keep a far-future expiry.

| Role | Expires | Re-signed |
| --- | --- | --- |
| `timestamp.json` | 4 days | every 6 hours by the heartbeat, and on every roll |
| `snapshot.json`, `targets.json` | 1 year | on every roll, and by the heartbeat once under half their TTL remains |
| `N.root.json` | 2 years | at each ceremony |

The timestamp bounds a freeze attack: a client cannot be held on metadata more than 4 days old. 4 days instead of [`stage-repo.md`](stage-repo.md)'s original 1 hour leaves a one-person project room to notice a dead heartbeat before every client stops updating. Snapshot and targets share the clerk's key, so a shorter TTL on them would add work without adding protection.

**The heartbeat** is a dispatcher job that re-signs `timestamp.json` with the clerk (a version bump over an unchanged snapshot); the mirror timer pushes it like any other roll. It covers every repo whose newest root names a root key other than its clerk: that split is what makes a repo public, so there is no separate flag to drift from it. The TTLs and the interval are `dispatch.toml` settings with these defaults (the `[trust]` section, [`dispatcher.md`](../components/dispatcher.md)), not repo metadata. The same job warns when the newest root expires within 90 days, which is the reminder to hold the next ceremony.

**The alarm.** If the heartbeat stops, every client correctly concludes the repo is stale after 4 days, so silence has to be noticed, and a job cannot report its own death. Alerts go to the maintainer's ntfy server, topic `ur`, from two places:

- The dispatcher sends what it sees go wrong: a refresh that fails, the root-expiry warning, and an hourly probe of each public repo's published `timestamp.json` over its public URL, which catches a dead mirror host or a stuck push. The probe checks the served file's signature against the local roots before its clock, so a mirror serving a fresh-dated timestamp no client accepts is caught too.
- `repo-freshness-check` (in `repo-server/contrib/vps`) is the dead-man. A timer runs it on the mirror host against the files it serves; it alerts when a published `timestamp.json` has under half its TTL left, or cannot be read, which catches a dead build host, a dead daemon or a dead heartbeat, and when it expires further out than the TTL, which a public repo never does. The script cannot read `dispatch.toml`, so its `TTL_SECS` (default 4 days) has to be kept equal to the `[trust]` timestamp TTL by hand; the half is `MIN_LEFT_SECS`, which defaults to `TTL_SECS / 2`. It is a shell script needing only `curl` and GNU `date`, so the mirror host stays a dumb file server with no Ur binaries and no keys.

Both alert on a change into trouble, repeat while it lasts, and say so when it clears.

**Current state (2026-10-03):** live. Sandcastle Base and Common cut over to root version 2 on 2026-10-03: one offline root key (keyid `bf94c2341aafa084...`) holds the root role of both, each repo signs with its own clerk, and their timestamps carry the 4-day TTL the heartbeat keeps fresh. The v1 keys were destroyed after co-signing their successors. On 2026-10-12 both moved to root version 3, which gives Common its own root key (keyid `6a5eed5448fc9fe1...`, co-signed by `bf94c2341aafa084...`); Base keeps `bf94c2341aafa084...`. `pkg-repo-sandcastle` 2026.10.12-1 ships the v3 anchors. Still open: frozen buildroots and `buildroots.json` are not built. Internal repos (stage, buildroot) remain single-key with a far-future expiry, as designed.

## Relation to TUF

The repo metadata is TUF 1.0 and the client follows its update workflow: the
root chain walked one version at a time, each root signed by a threshold of
the previous root's root keys and of its own, rollback floors, expiry,
fast-forward recovery when a role's keys change. Two things are not TUF:

- **Additions.** `current.json` and `archive.json` are TUF targets that index
  the `.pkg-meta` files, so a manifest is pinned one step removed rather than
  listed in `targets.json` directly. And every manifest carries its own
  Ed25519 signature, which TUF has no notion of. Image composes check it in
  addition to TUF, against the keys the composition names; air-gapped
  upgrades rely on it alone, since a bundle carries no live TUF metadata.
- **One departure.** TUF recommends keeping the targets key offline with the
  root key, leaving only snapshot and timestamp online, so that stealing the
  online keys can freeze or mix metadata but never ship a package. Here the
  clerk signs targets as well, online, because the build farm publishes
  continuously and a human cannot sign each publish. A build-host compromise
  therefore can sign packages until the clerk is revoked by a root ceremony.
  That is what the six-month rotation, the emergency procedure, and
  reproducible builds as a recovery path answer. PyPI's TUF design (PEP 458)
  makes a comparable trade for the same reason. Moving targets offline, or
  behind delegations a human signs, is the way back to the recommendation if
  continuous publishing ever stops being the requirement.
- **Bootstrap.** TUF leaves delivering the first root out of scope. The
  published root fingerprints and `pkg repo add --fingerprint` fill it (see
  [`../verify-signatures-howto.md`](../verify-signatures-howto.md)).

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
