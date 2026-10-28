# root-ceremony

**Layer:** Ops tooling (trust)
**Sizing:** S (~1 week)
**Status:** MVP (2026-10-02); bolero harnesses in test-fuzz since 2026-10-09

## Purpose

The offline half of [`design/trust.md`](../design/trust.md): generate the one
root key, write its backups, restore it, and sign the `N.root.json` that
rotates a public repo's clerk or the root key itself. It also adds the second
signature a cutover or a root-key rotation needs, on whichever machine holds
that key.

It runs on a laptop booted from a live USB with no network, roughly once a
year. Nothing in it talks to a network, a daemon or a repo directory; its
inputs and outputs are files on a transfer stick and lines typed at a
terminal.

## Position in architecture

- **Depends on:** `pkg-sign` (seed, keypair, signing), `pkg-tuf` (`Root`,
  `Signed`, `enroll_key`, `revoke`, `Signer::cosign`, `verify_root`,
  `keyid_for`), `version-stamp`; `argon2`, `chacha20poly1305`.
- **Depended on by:** nothing. Its outputs are published by hand onto the
  build host, where `repo-server` and every client treat them as any other
  `N.root.json`.

Keeping the signing and verification code in `pkg-tuf` is the point: a root
the tool writes is checked by the same `verify_root` a client runs before the
operator leaves the ceremony.

## Command surface

```text
root-ceremony init   --usb DIR [--usb DIR]
root-ceremony check  (--key FILE | --paper | --seed-file FILE)
root-ceremony sign   (--key FILE | --paper) --root FILE [--out DIR]
                     [--clerk PUBKEY|FILE] [--root-key PUBKEY|FILE|self] [--expires-days N]
root-ceremony cosign (--key FILE | --paper | --seed-file FILE) --root FILE --previous FILE
root-ceremony verify --root FILE [--previous FILE]
root-ceremony clerk-new --out FILE
root-ceremony --version
```

- **`init`** generates the root key and writes every backup:
  - `<DIR>/root-key.enc` on each stick, under a passphrase asked twice
    (12 characters at least). Each file is first written as
    `root-key.enc.partial`, read back and decrypted, and renamed into place
    only after both sheets have been typed back, so an interrupted run never
    leaves a key with no paper backup. init never removes a key file: a
    rerun that finds a partial file refuses. The operator renames it to
    `root-key.enc` if both sheets were read back (another stick then holds
    the same key, or init named it as left), and removes it otherwise.
    The read-back is served from the page cache, so it proves the write
    call, not the stick: a dead stick is found by the `check` drill.
  - The two paper shares, shown one at a time. Each is typed back in from
    the hand-written copy before the next is shown, so a sheet that does
    not read is found at the table, not in a disaster.
  - Prints the public key and keyid.
  - Runs only at a terminal: in script mode every prompt and line goes to
    stdout, and here those lines are the shares.
- **`check`** restores the key from a stick or from both sheets and prints its
  keyid. It is the two-yearly backup drill. With `--seed-file` it names the key
  a dispatcher seed holds, before that seed co-signs or is shredded.
- **`sign`** reads the repo's current root, builds version N+1, shows what
  changes and asks for `yes`, signs, and writes `<DIR>/<N+1>.root.json`
  (refusing to overwrite). `--out` defaults to the directory holding `--root`,
  so a transfer stick laid out one directory per repo needs no `--out`.
  - `--clerk` makes that key the only key for targets, snapshot and timestamp.
    A root that changes the online key prints a reminder that a clerk
    rotation does not advance the anchors ([`trust.md`](../design/trust.md),
    Published manifests).
  - `--root-key` makes that key, or this one (`self`), the only root key.
  - A key is given as 64 hex characters or as a file holding them, such as
    the `.pub` that `clerk-new` writes; nobody retypes a key at the table.
  - With neither flag, the root is re-signed with a fresh expiry and no key
    change.
  - Expiry defaults to 730 days.
  - Refuses a key that is neither a root key of the current root nor being
    made one, which catches the wrong stick.
  - The current root comes off the build host, which may be the reason for
    the ceremony. When the signing key is already a root key of it, the file
    must carry that key's own valid signature (every version since the
    cutover does), and a root role naming any other key is refused unless
    `--root-key` names the new one. The file's SHA-256 is printed to compare
    with the published fingerprint.
  - Refuses a result in which an online role shares a key with the root
    role, in either direction.
  - Prints the laptop's clock, to compare with a watch: the laptop has no
    network and no NTP. A new expiry earlier than the current root's asks
    for a typed `earlier` before the usual `yes`.
  - Refuses a role whose threshold is not 1. Multi-signer is not built.
- **`cosign`** adds this key's signature to an existing root, rewritten in
  place by tmp + rename. `--seed-file` reads a 64-hex seed as the dispatcher
  stores it: the cutover's v1 key on the build host, where that key lives
  and must not travel. `--previous` is required: the root must be that
  version's successor, since a root-key signature on a second, different N+1
  is a fork, and without it nothing checks what the signature vouches for.
  The root must be exactly what `sign` builds from `--previous` for the same
  root key, online key and expiry: any other key in the key list, role,
  threshold or header field is refused before a key is unlocked, since the
  root came off the build host. It shows the same change table as `sign`.
  An expired root is refused.
- **`clerk-new`** mints a clerk on the build host: a fresh seed written to
  `--out` as 64 hex characters and a newline, the dispatcher's `<repo>.seed`
  format, mode 0600, never over an existing file. It also writes the public
  key to `<FILE>.pub` (0644), the file `sign --clerk` takes, and prints the
  keyid and the public key. The seed is never printed.
- **`verify`** checks a root on its own (`verify_root_self`), and against the
  previous version when one is given (`verify_root`: both root-key sets, and
  N+1 succession). It names the keyids whose signature is still missing.
  `sign` and `cosign` print the same report after writing. A root that
  verifies on its own and lacks only the previous version's root signature
  is reported as waiting for that signature, not as a failure: it is the
  expected state after `sign` in a ceremony whose old root key co-signs
  elsewhere. `verify` still exits non-zero for it. A root whose `expires`
  is not after the clock is reported EXPIRED and does not verify; every
  report says how many days it has left.

Prompts, passphrases and share lines go through `/dev/tty`, with echo off for
the passphrase. When stdin is not a terminal, every prompt reads a line from
stdin instead, which is what tests use; `init` refuses that mode.

## Formats

**Key file** (`root-key.enc`), TOML:

```toml
format = 1
keyid = "<64 hex>"
kdf = "argon2id"
m_kib = 1048576
t = 3
p = 4
salt = "<32 hex>"
nonce = "<48 hex>"
ciphertext = "<96 hex>"
```

Argon2id (v0x13) derives a 32-byte key from the passphrase and salt;
XChaCha20-Poly1305 seals the 32-byte seed. The associated data binds every
header field, so editing the keyid or the cost parameters fails decryption.
After decrypting, the tool derives the keyid from the seed and refuses a
mismatch with the header. `init` always writes the default cost; `check`,
`sign` and `cosign` accept whatever cost the file declares.

**Paper share**: 32 bytes as 8 lines of 8 lowercase hex characters in two
groups of 4, each followed by a 2-hex checksum over the sheet, the line number and
the line's 8 digits. Its first digit is a Luhn mod 16 check, which catches
every single misread digit, and so also a line typed under the wrong number or
the wrong sheet; its second digit comes from SHA-256 and catches most of what
Luhn does not, such as some adjacent swaps. A mistake fails on the line where
it is typed. The header carries the keyid prefix (16 hex), to compare by eye
after a restore.

```text
ROOT KEY -- SHEET A OF 2 -- keyid 98e3fedb932a1c4f
1: 3f9a 01bc e7
...
8: 0c41 99de 2a
```

Sheet A is 32 random bytes; sheet B is the seed XOR sheet A.

## Key invariants

- The seed is never written in plaintext: not to a file, and not to stdout
  outside the terminal session that displays a share.
- Seed, shares, passphrase and derived key live in `Zeroizing` buffers.
- Every file written goes down by tmp + fsync + rename, never over an
  existing file unless it is `cosign`'s own target (`renameat2`
  `RENAME_NOREPLACE`), and the tmp is removed on every error path.
- Every root `sign` or `cosign` writes is re-read and reported through
  `pkg_tuf::verify_root`. The report is printed, not a gate: `sign` in a
  root-key rotation legitimately ends short of the old key's signature.
  Only `verify` turns the verdict into an exit status.

## Test requirements

Crypto class ([`design/testing.md`](../design/testing.md)):

- Key file: round-trip, a wrong passphrase, and a flipped bit in each header
  field and in the ciphertext all refuse; a keyid that does not match the seed
  refuses; RFC 9106 Argon2id and XChaCha20-Poly1305 vectors pin the
  primitives.
- Shares: split/join round-trip (proptest), every single-character
  substitution and every line swap is caught, a line typed under the wrong
  sheet is caught.
- `sign`/`cosign`/`verify`: clerk rotation verifies against the previous root
  with one signature; the v1 cutover verifies only after the old key
  cosigns; a root-key rotation needs both; the wrong key is refused before
  anything is written; an existing output is never overwritten.
- Hostile inputs, as a compromised build host would hand them over: a
  predecessor signed only by an extra root key it lists, one naming two
  root keys, a clerk equal to the root key, a laptop clock in 2000, an
  expired root, a `cosign` of a root that does not succeed `--previous`,
  and a `cosign` of a successor carrying anything `sign` would not have put
  there are each refused before anything is written. Every published
  Base and Common root transition passes that last check.
- `bolero` harnesses on the key-file and share-line parsers
  (`test-fuzz/harnesses/root-ceremony-keyfile`, `root-ceremony-share-line`).

## Out of scope

- Holding clerk keys: `clerk-new` runs on the build host, and only its public
  key reaches the ceremony.
- Publishing: copying roots into `metadata/` and rebuilding images happen on
  the build host.
- Hardware tokens, QR codes, Shamir splits beyond the fixed two-of-two XOR.
