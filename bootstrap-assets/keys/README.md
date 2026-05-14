# Stage0 signing keys

The ed25519 keypair used to sign converted stage0 packages lives in this directory but is **not committed**. The repo's `.gitignore` allows only this `README.md` through.

## Why not committed

The stage0 key is convenience, not a trust root. The canonical trust chain is:

1. Fedora release key (upstream) signs the RPM.
2. The maintainer running the conversion verifies that signature against the fingerprint pinned in `CLAUDE.md` and each recipe.
3. The maintainer's stage0 ed25519 key signs the resulting urlinux manifest.

Re-running the conversion later with a freshly generated keypair produces a different signature on the same content. That is fine. The recipes are the canonical artifact; signatures are operational.

## Generating a fresh keypair

```
openssl genpkey -algorithm ed25519 -out keys/id_ed25519
openssl pkey -in keys/id_ed25519 -pubout -out keys/id_ed25519.pub
chmod 0600 keys/id_ed25519
```

Or with `ssh-keygen`:

```
ssh-keygen -t ed25519 -N "" -f keys/id_ed25519 -C "urlinux-stage0"
```

`scripts/build.sh` expects `keys/id_ed25519` (private) and `keys/id_ed25519.pub` (public) and refuses to run if either is missing.

## Trust scope

Exactly "stage0 sysroots used during bootstrap." Never reused for project root signing, urlinux-native package signing, or anything else. Once self-hosting is achieved and stage0 imports are retired, this key is rotated out and its signatures stop being trusted.
