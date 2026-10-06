% PKG-VERIFY-SIG(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-verify-sig - verify the signature on a package manifest

# SYNOPSIS

`pkg verify-sig` *manifest*

# DESCRIPTION

Reads a manifest, decodes the public key and signature from its signature
block, and verifies the signature over the manifest's canonical byte form.

**This checks internal consistency, not identity.** The manifest names the key
that signed it, and that key is what is verified against. A manifest signed by
an attacker's key verifies perfectly.

Establishing that the key is *the right key* is a separate question, answered
elsewhere:

- For a remote repository, by the TUF trust anchor; see pkg-repo(1) and
  pkg-repos.d(5).

- For a composition, by `pkg compose --trust-key`, which fails a manifest that is
  not signed by a key you named.

- For a published build, by pkg-provenance(1), which verifies the signed record
  binding the outputs to their inputs.

Use this command to answer "is this file intact and internally consistent, and
which key claims it".

# OPTIONS

No command-specific options. All global options apply; see pkg(1).

# OUTPUT

    signature valid: /srv/build/pkg-meta (pubkey 3a7f...c2e1)

On failure, exit 1 with a message on stderr naming what went wrong: an
undecodable public key, an undecodable signature, or a signature that does not
verify.

# JSON

    {
      "ok": true,
      "manifest": "/srv/build/pkg-meta",
      "public_key": "3a7f...c2e1",
      "valid": true
    }

# EXAMPLES

## Verifying one manifest

    pkg verify-sig /data/repo/Common/pkgs/gzip/bin/1.13/4/x86_64/pkg-meta

## Which key signed it

    pkg --json verify-sig \
        /data/repo/Common/pkgs/gzip/bin/1.13/4/x86_64/pkg-meta \
      | jq -r .public_key

## Verifying a whole repository

    find /data/repo/Common/pkgs -name pkg-meta -print0 \
      | xargs -0 -n1 pkg verify-sig > /dev/null

Or, keeping only the failures:

    find /data/repo/Common/pkgs -name pkg-meta -print0 \
      | while IFS= read -r -d '' m; do
          pkg verify-sig "$m" > /dev/null 2>&1 || echo "FAIL $m"
        done

## Checking that a repository is signed by one key only

    find /data/repo/Common/pkgs -name pkg-meta -print0 \
      | xargs -0 -n1 pkg --json verify-sig \
      | jq -r .public_key | sort -u

More than one line during a rotation is expected; more than one line otherwise
is worth investigating.

## After signing

    pkg sign /srv/build/gzip/bin/pkg-meta --key /etc/pkg/keys/release.key
    pkg verify-sig /srv/build/gzip/bin/pkg-meta

## Auditing a bundle you were handed

    mkdir /tmp/scratch && tar -xf /mnt/usb/console.pkgtar -C /tmp/scratch
    find /tmp/scratch/pkgs -name pkg-meta -print0 \
      | xargs -0 -n1 pkg --json verify-sig | jq -r .public_key | sort -u

Compare that key against the one you expect. This is the step that turns "the
file is intact" into "the file is ours".

## Detecting tampering

    printf '\n# tampered\n' >> /tmp/scratch/pkgs/bash/bin/5.3/4/x86_64/pkg-meta
    pkg verify-sig /tmp/scratch/pkgs/bash/bin/5.3/4/x86_64/pkg-meta

Any byte change outside the signature block invalidates the signature.

## The complete trust chain for one package

    pkg verify-sig /data/repo/Common/pkgs/gzip/bin/1.13/4/x86_64/pkg-meta
    pkg provenance verify gzip
    pkg verify gzip

In order: the manifest is intact and names a key; the build is bound to signed,
hash-intact inputs; and the files on disk match the manifest.

# EXIT STATUS

0 when the signature verifies, 1 otherwise.

# SEE ALSO

pkg(1), pkg-sign(1), pkg-verify(1), pkg-provenance(1), pkg-info(1),
pkg-repo(1), pkg-repos.d(5), pkg-repository-layout(7)

*docs/design/trust.md*, *docs/components/pkg-sign.md*
