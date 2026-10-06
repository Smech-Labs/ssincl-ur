% PKG-SIGN(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-sign - sign a package manifest

# SYNOPSIS

`pkg sign` *manifest* `--key` *FILE*

# DESCRIPTION

Signs a package manifest in place with an Ed25519 key.

The manifest is read, its signature block is set to the signing key's public
half, the canonical byte form is signed, and the result is written back
atomically (temporary file, then rename). The file on disk after a successful
sign is the canonical serialization, which is what pkg-verify-sig(1) and every
consumer verifies against.

This is a producer-side tool. An ordinary client machine never needs it.

# OPTIONS

`--key` *FILE*
:   Required. Ed25519 private key: exactly 32 raw bytes. Not PEM, not hex, not
    OpenSSH format. A file of any other length is refused with its actual
    length.

All global options apply; see pkg(1).

# OUTPUT

    signed /srv/build/pkg-meta with 3a7f...c2e1

# JSON

    {
      "ok": true,
      "manifest": "/srv/build/pkg-meta",
      "public_key": "3a7f...c2e1",
      "signature": "9d41...80ab"
    }

# KEY HANDLING

The private key is 32 raw bytes on disk. Treat it accordingly: restrictive
permissions, never in a repository, never in a shell history, never passed on a
command line as a value.

The public half is derived from the private key, so nothing needs to be
supplied for it. It is emitted after signing, which is where the hex string
that `pkg compose --trust-key` wants comes from.

# EXAMPLES

## Signing one manifest

    pkg sign /srv/build/gzip/bin/pkg-meta --key /etc/pkg/keys/release.key

## Checking the result

    pkg verify-sig /srv/build/gzip/bin/pkg-meta

## Capturing the public key for a compose

    PUBKEY=$(pkg --json sign /srv/build/gzip/bin/pkg-meta \
             --key /etc/pkg/keys/release.key | jq -r .public_key)
    pkg compose root --output /srv/roots/x \
        --closure gzip --trust-key "$PUBKEY"

## Signing a tree of manifests

    find /srv/build -name pkg-meta -print0 \
      | xargs -0 -n1 -I{} pkg sign {} --key /etc/pkg/keys/release.key

## Verifying the whole tree afterwards

    find /srv/build -name pkg-meta -print0 \
      | xargs -0 -n1 pkg verify-sig

## Confirming a key file is the right shape

    stat -c %s /etc/pkg/keys/release.key

Must be exactly 32. Anything else is refused:

    error: sign: key file must be 32 raw bytes (got 64)

## Re-signing after a key rotation

    pkg verify-sig /srv/build/gzip/bin/pkg-meta   # old key
    pkg sign /srv/build/gzip/bin/pkg-meta --key /etc/pkg/keys/release-2027.key
    pkg verify-sig /srv/build/gzip/bin/pkg-meta   # new key

Composed artifacts can trust both during the overlap:

    pkg compose root --output /srv/roots/x --closure gzip \
        --trust-key "$OLD_PUBKEY" --trust-key "$NEW_PUBKEY"

# EXIT STATUS

0 on success. 1 when the key file is not 32 bytes, the manifest cannot be
parsed, or the write fails.

# SEE ALSO

pkg(1), pkg-verify-sig(1), pkg-compose(1), pkg-info(1), pkg-provenance(1),
pkg-repository-layout(7)

*docs/design/trust.md*, *docs/components/pkg-sign.md*
