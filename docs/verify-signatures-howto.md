# Verifying the Sandcastle signatures

How to check, for yourself, that the packages and repository metadata you
install were signed by the Ur Project and not by someone in between. The
design behind this is [`design/trust.md`](design/trust.md).

## What is signed, and by what

Each Sandcastle repo (Base and Common) has a chain of TUF root files,
`metadata/1.root.json`, `2.root.json`, and so on. Each root names the keys
allowed to sign that repo:

- **The root key** signs only the root files. It is kept offline and used
  only at a key ceremony. Each repo has its own.
- **The clerk key** signs the repo metadata (`targets.json`, `snapshot.json`,
  `timestamp.json`) and every package manifest (`.pkg-meta`) published since
  the clerk took over. Each repo has its own clerk.

A new root is valid only if it is signed by the previous root's root key and
by its own, and is exactly one version newer. So a client that trusts any
one root can follow the chain to the newest on its own; `pkg` does this on
every refresh. This part is plain [TUF](https://theupdateframework.io/).

The one thing `pkg` cannot check for you is the first root it trusts. That
is what the fingerprints below are for.

## The published fingerprints

A fingerprint is the SHA-256 of a root file exactly as the repo serves it.
Compare them against this page, not against anything the repo itself sends
you.

| Repo | Root | Fingerprint (sha256) |
| --- | --- | --- |
| Sandcastle Base | version 2, since 2026-10-03 | `5bc141cbfa3b8a9115ebfc4efa81e2e9e8d7bb34894db7b44592b0b6fe532959` |
| Sandcastle Common | version 2, since 2026-10-03 | `dc28d9d45e9581837264b33ddf36d8899800c95af796cc3585c287560abeed42` |
| Sandcastle Base | version 3, since 2026-10-12 | `8932a96c368bb5bef9c3ebd8045f88d3bbc29284b0fbea69fb4e1998e2516474` |
| Sandcastle Common | version 3, since 2026-10-12 | `065a1092f2df4c0a6bd8c585d97ba6369856bf02309011bedbfb1c6e7e31a93f` |

Up to version 2 one offline root key, keyid `bf94c2341aafa084...`, covered
both repos. Since version 3 each repo has its own: Base keeps
`bf94c2341aafa084...`, Common moved to `6a5eed5448fc9fe1...`. When the
clerks rotate (every six months), a new root version and its fingerprint are
added here; older rows stay.

## Adding a repo with its fingerprint

On a system that does not have the repo yet:

```sh
pkg repo add https://download.ur.foo-projects.org/repo/Sandcastle/Base \
    --fingerprint 8932a96c368bb5bef9c3ebd8045f88d3bbc29284b0fbea69fb4e1998e2516474
```

`pkg` walks the repo's root chain from `1.root.json` to the newest root,
checks that each version is signed by the one before, and pins the newest.
The fingerprint may be that of any root in the chain: the plan says which
version it matched, and every later version is authenticated through the
signatures. A fingerprint that matches no root is refused and nothing is
written.

The roots from the matched one up are saved beside the anchor, and packages
are trusted when a key one of them (or a newer root) enrolled signed them. So
use the fingerprint shown above, the root the Sandcastle images and
`pkg-repo-sandcastle` ship, even after a later root appears: it keeps
packages signed before a key rotation installable. If the root you matched
dropped the signing key of the root before it, `pkg repo add` warns that
those packages will be refused.

Without `--fingerprint`, `pkg repo add` warns that it is trusting the
anchor on first use and asks before writing. `--dry-run` shows the
fingerprint it would pin without writing anything.

Requires `pkg` 0.0.61 or later.

## Checking a system you already have

```sh
pkg repo list --trust
```

For each repo it prints three lines:

```text
Sandcastle-Base      10  yes      https://download.ur.foo-projects.org/repo/Sandcastle/Base
                                  anchor   root v3 sha256 8932a96c...
                                  seen     root v3
                                  current  root v3 sha256 8932a96c...
```

- **anchor**: the root file this system was installed or added with.
- **seen**: the newest root version this system has accepted so far.
- **current**: the repo's newest root, walked from the anchor over the
  network with every signature checked.

The `current` sha256 should match the fingerprint table above.

Without `pkg`, the same check by hand:

```sh
curl -s https://download.ur.foo-projects.org/repo/Sandcastle/Base/metadata/3.root.json | sha256sum
sha256sum /etc/pkg/sandcastle-base.root.json
```

The first must match the table. The second is the installed anchor.

## Checking one package

On top of TUF, the Ur Project signs every package manifest itself: each
`.pkg-meta` carries an Ed25519 signature over its contents, by the key that
built it. This is not part of TUF, and an online install does not depend on
it (see the end of this section).

```sh
curl -sO https://download.ur.foo-projects.org/repo/Sandcastle/Common/pkgs/passt/bin/2026_10_02.cba3570/1/x86_64/pkg-meta
pkg verify-sig pkg-meta
```

```text
signature valid: pkg-meta (pubkey 6ba4ca26d3aec2e6265ca592764c93c54ac1f34932cac9da257c986d53ab3c91)
```

`verify-sig` proves the manifest was signed by the key it names. Whether
that key is a Sandcastle key is the second half of the check: compare it
with this list.

| Repo | Manifest signing key | Signs |
| --- | --- | --- |
| Base | `9c8084eb4024ab2dc503a3d5b2098095a76fd2093df045dc20ca3073b16ef704` | packages built before 2026-10-03 |
| Base | `36558dbbdc9ca7cf7b98b0a25cf96fa97725460cead87ac91b0672c24e5a7c85` | packages built since (clerk) |
| Common | `543df49455f62f44255d46c11c33a07f2ee5e61bdb5217bd66b9b21c74b79bb4` | packages built before 2026-10-03 |
| Common | `6ba4ca26d3aec2e6265ca592764c93c54ac1f34932cac9da257c986d53ab3c91` | packages built since (clerk) |

A normal `pkg install` needs none of this. Through TUF it accepts a manifest
only if its hash appears in `current.json`, the repo's index of current
packages, and `current.json` is in turn a TUF target whose hash the
clerk-signed `targets.json` pins under the root you trust. Image composes
check the manifest signatures as well, against the keys a composition names
or, when it names none, every key the repo's root chain has enrolled to sign
packages; air-gapped upgrades rely on them alone, since a bundle carries no live
TUF metadata.

## Checking an image

Published images are signed with the image key. It sits outside TUF: it
attests that an image is what the composer produced, and has nothing to do
with the repos ([`design/image-store.md`](design/image-store.md)).

| Key | keyid | Ed25519 public key |
| --- | --- | --- |
| Image key | `a7febba87f2fc095` | `d9b4efe6e849e6226cec019fd4f69292e62c1a2fe414b82d62e22cfcdc882044` |

The keyid is the first 8 bytes of the SHA-256 of the public key, and the
middle field of every `image.json.sig`.

The signature covers `image.json`, which records the SHA-256 of every file
in the build. Check the signature, then the files. OpenSSL 3 does the
first:

```sh
B=https://download.ur.foo-projects.org/image/Sandcastle/generic-cloud/x86_64/2026.10
curl -sO $B/image.json -sO $B/image.json.sig
{ printf 302a300506032b6570032100
  echo d9b4efe6e849e6226cec019fd4f69292e62c1a2fe414b82d62e22cfcdc882044
} | xxd -r -p > image-key.der
cut -d' ' -f3 image.json.sig | xxd -r -p > image.json.sig.bin
openssl pkeyutl -verify -pubin -keyform DER -inkey image-key.der \
    -rawin -in image.json -sigfile image.json.sig.bin
```

```text
Signature Verified Successfully
```

The `302a...2100` prefix is the fixed DER header that wraps a raw Ed25519
public key for OpenSSL. Then, in the directory holding the downloads:

```sh
jq -r '.files[] | "\(.sha256)  \(.path)"' image.json | sha256sum -c --ignore-missing
```

## Air-gapped systems

`pkg offline upgrade` trusts the keys that signed what is already installed.
After a clerk rotation, the first bundle signed by the new clerk is refused
until you name the key. Keep the list above in a file, one key per line
(`#` comments are allowed), and pass it:

```sh
pkg offline upgrade bundle.pkgtar --trust-key-file sandcastle.keys
```

Multi-key files need `pkg` 0.0.62 or later.

## If something does not match

Stop, and do not add or upgrade from that repo. A mismatch means one of:

- the URL points at a different repo than you meant;
- something between you and the server altered the files;
- this page is out of date. Check the project's release notes for a newer
  root version.

Report it with the output of `pkg repo list --trust`.
