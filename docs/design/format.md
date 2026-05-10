# Package format

A package is a tuple of two files:

- **`<...>/pkg-meta`** -- TOML manifest + Ed25519 signature.
- **`<...>/pkg-data`** -- payload, tar.zst.

The manifest references the payload by SHA-256. The signature covers the canonical-form bytes of the manifest. Per-file hashes inside the manifest cover individual files within the payload. Stripping the payload at install time leaves the manifest signature still valid because the signature never covered payload bytes directly -- it covered hashes.

## Manifest schema (sketch)

TOML, machine-emitted by the autobuilder. Canonicalization for signing is handled by emitting a fixed-form serialization (see `pkg-format` component).

```toml
[package]
name        = "gcc"
subpkg      = "libs"
version     = "13.2.0"
release     = 1
arch        = "x86_64"

[payload]
sha256      = "..."
size        = 12345678
algorithm   = "tar.zst"

[deps.requires]
"glibc/main"    = ">=2.38"
"libzstd/libs"  = ">=1.5"

[deps.provides]
"libgcc_s.so.1"   = {}
"libstdc++.so.6"  = {}

[deps.conflicts]
# rare

[multi-installable]
enabled = false   # opt-in, kernel-style; default false

[drops.sysusers]
# any /usr/lib/sysusers.d/*.conf shipped by this package

[drops.tmpfiles]
# any /usr/lib/tmpfiles.d/*.conf shipped by this package

[drops.preset]
# any /usr/lib/systemd/system-preset/*.preset shipped

[license]
spdx        = "GPL-3.0-or-later WITH GCC-exception-3.1"
files       = [...]   # per-file license map from askalono

[[files]]
path        = "/usr/lib64/libgcc_s.so.1"
type        = "regular"
mode        = "0755"
sha256      = "..."
size        = 123456

[[files]]
path        = "/usr/lib64/libgcc_s.so"
type        = "symlink"
target      = "libgcc_s.so.1"

[signature]
algorithm   = "ed25519"
public_key  = "..."
value       = "..."   # over canonical-form bytes of the rest of the document
```

## Signature field shapes

The `[signature]` table is shape-checked at parse time, not deferred to
verification:

- `algorithm` -- allowlist. Only `"ed25519"` is currently accepted; new
  algorithms require a written RFC and an entry added to `pkg-format`.
- `public_key` -- lowercase hex with an algorithm-fixed length:
  - `ed25519`: exactly 64 hex characters (32 raw bytes).
- `value` -- lowercase hex with an algorithm-fixed length:
  - `ed25519`: exactly 128 hex characters (64 raw bytes).

Hex casing is restricted to lowercase to match the per-file `sha256` and
`payload.sha256` rules and to give canonical bytes a single representation
of every hash-shaped value. A manifest that accidentally smuggles
uppercase or non-hex characters into the signature fields is rejected at
parse time -- a wire-format error that would otherwise be caught only
when `pkg-sign` decoded the bytes for a verification attempt.

Length checks here are not the cryptographic check. `pkg-sign` still
verifies the signature against the canonical bytes; this layer just
ensures malformed shapes never reach that code.

## Why TOML

- Human-readable when needed (debugging, autobuilder PR review).
- Stable parser ecosystem.
- Canonicalization-for-signing is a known footgun, but mitigated structurally: the autobuilder emits canonical form, no humans hand-edit. The autobuilder is the canonical form's only producer.

## Why two files (not one tarball)

- **Strip = `unlink(.pkg-data)`.** Hard to get wrong.
- **Installed-state record is byte-identical to what the repo served.** Same parser, same verify code, no transformation step.
- **Metadata fetch separate from payload fetch.** `pkg search` / `pkg info` / dependency resolution operates on `.pkg-meta` only, never touching payload bytes.
- **Hash binding** between manifest and payload via `[payload].sha256` makes the two-file split cryptographically equivalent to a single signed unit.

Precedent: OCI does this (manifest as separate addressable resource, blobs separate). sigstore bundles do this. apk does this internally.

## Offline bundles: `.pkgtar`

A `.pkgtar` is a tarball wrapping a closure:

```
foo.pkgtar
+-- pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta    # one or more
+-- data/<sha[:2]>/<sha[2:4]>/<sha>                     # all referenced blobs
+-- metadata/                                           # TUF subset, frozen at bundle time
    +-- targets.json
    +-- snapshot.json
    +-- timestamp.json
```

Self-contained verification unit: TUF inside verifies the manifests; manifests verify the data blobs. Use cases: air-gapped sites, archival, customer drops, bandwidth-limited deployments. Compression: zstd inside the tar (or `.pkgtar.zst`).

Closure-bundling falls out: "give me a bundle containing gcc and its full transitive closure" emits a single `.pkgtar` that installs cleanly on a system that has never seen the network.
