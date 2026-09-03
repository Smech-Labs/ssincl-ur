# Stage0 signing keys

The ed25519 keypair used to sign converted stage0 packages lives in this directory but is **not committed**. The repo's `.gitignore` allows only this `README.md` through.

## Why not committed

The stage0 key is convenience, not a trust root. The canonical trust chain is:

1. Fedora release key (upstream) signs the RPM.
2. The maintainer running the conversion verifies that signature against the fingerprint pinned in `CLAUDE.md` and each recipe.
3. The maintainer's stage0 ed25519 key signs the resulting Ur Project manifest.

Re-running the conversion later with a freshly generated keypair produces a different signature on the same content. That is fine. The recipes are the canonical artifact; signatures are operational.

## Generating a fresh keypair

```
openssl genpkey -algorithm ed25519 -out keys/id_ed25519
openssl pkey -in keys/id_ed25519 -pubout -out keys/id_ed25519.pub
chmod 0600 keys/id_ed25519
```

The keys must be in PKCS#8 PEM form (`-----BEGIN PRIVATE KEY-----` /
`-----BEGIN PUBLIC KEY-----`). `scripts/convert-rpm.sh` signs the
manifest with `openssl pkeyutl -sign -rawin`, which does not accept
the OpenSSH key format. Do not generate the key with `ssh-keygen`
unless you also convert the result -- ssh-keygen's `-m PEM` flag is
a no-op for ed25519 (OpenSSH never emits PKCS#8 for that algorithm).

`scripts/build.sh` expects `keys/id_ed25519` (private) and
`keys/id_ed25519.pub` (public) and refuses to run if either is
missing.

## Pinned upstream keys

`keys/fedora-43.asc` is the armored Fedora 43 primary release key
(public). It IS committed -- it is the trust root for the upstream
RPM signature check. The fingerprint is also pinned in
`scripts/build.sh` (`FEDORA_43_FINGERPRINT`); the script verifies
that whichever key is in `.rpmdb` produced a signature whose
fingerprint matches that constant, so swapping in a different key
under the same filename does not silently shift trust.

## Trust scope

Exactly "stage0 sysroots used during bootstrap." Never reused for project root signing, Ur Project-native package signing, or anything else. Once self-hosting is achieved and stage0 imports are retired, this key is rotated out and its signatures stop being trusted.
