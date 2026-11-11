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
subpkg      = "lib"
version     = "13.2.0"
release     = 1
arch        = "x86_64"

[payload]
sha256      = "..."
size        = 12345678
algorithm   = "tar.zst"

[deps.requires.package]
"glibc/lib"     = ">=2.38"

[deps.requires.soname]
"libzstd.so.1"      = ""
"libgpg-error.so.0" = ">=42.1"   # interface floor; matched vs provider abi

[deps.provides.soname]
"libgcc_s.so.1"   = {}
"libstdc++.so.6"  = { abi = "6.0.33" }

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

[meta]
description = "GNU Compiler Collection"        # one-liner from the recipe
homepage    = "https://gcc.gnu.org/"           # project landing page
summary     = """
The GNU Compiler Collection includes front ends for C, C++, ...
"""

[[files]]
path        = "/usr/lib64/libgcc_s.so.1"
type        = "regular"
mode        = "0755"
sha256      = "..."
size        = 123456
uid         = 0     # optional, defaults to 0; capture from staging-tree inode
gid         = 0
build_id    = "abcdef0123...456"   # optional; emitted only for ELF carrying a build-id

[[files]]
path        = "/usr/lib64/libgcc_s.so"
type        = "symlink"
target      = "libgcc_s.so.1"
uid         = 0     # symlinks carry ownership too (tar/cpio wire-format parity)
gid         = 0

[signature]
algorithm   = "ed25519"
public_key  = "..."
value       = "..."   # over canonical-form bytes of the rest of the document
```

## File paths

A `[[files]]` `path` and a `[license].files` path are absolute and
canonical: they start with `/`, and no component is empty, `.` or `..`
(so no `//` and no trailing `/`). A directory entry may be the bare `/`,
the install root a filesystem package owns; nothing else may. Paths and
symlink `target`s may not contain a control character. `target` is
otherwise free: a relative target with `..` is an ordinary symlink.
The parser rejects anything else, so a manifest fails at parse rather
than at install, and every consumer compares paths as they land on disk.

## Dependency capabilities

`requires`, `provides`, and `conflicts` are keyed on namespaced
*capabilities*, written as one sub-table per namespace
(`[deps.<rel>.<ns>]`), never on a bare package name:

- **`package`** -- a `name/subpkg` coordinate edge (operator-declared
  requires/conflicts, and the implicit self-provide). A package always
  provides its own coordinate, so coordinate provides are only listed
  for virtual/legacy names.
- **`soname`** -- an ELF soname. A shared object's `DT_SONAME` becomes a
  `soname` provide; a consumer's `DT_NEEDED` becomes a `soname` require.
  The soname suffix carries the ABI *major* (`current - age`), but a
  libtool library keeps that major stable across backward-compatible
  interface additions -- the finer generation lives in the on-disk
  realname suffix (`libgpg-error.so.0.42.1` provides soname
  `libgpg-error.so.0` at interface `42.1`). So a provide may carry an
  `abi` attribute (the realname suffix beyond the soname) and a require
  may carry a `>=<abi>` floor: the interface the consumer linked. The
  floor is matched against the provider's token, not the package version.
  The provider's token is read from its `abi` attribute, falling back to
  the realname in its own file manifest (so a manifest emitted before the
  attribute existed still resolves). A **bare**-soname provider whose
  realname equals the soname (e.g. OpenSSL's `libssl.so.3`, ABI managed
  by the soname major plus symbol versioning, not a libtool minor) has no
  token: the soname is its whole ABI contract, so it **satisfies any
  floor**. This degradation is deliberate -- it keeps a floor derived
  from a foreign lineage's realname (a binary seed that encodes the
  package version into the realname, `libssl.so.3.5.4`) from making a
  require permanently unsatisfiable against a bare from-source build.
  `pkg_format::provided_abi_token` is the shared reader. A shared object
  built with **no `DT_SONAME`** (Tcl/expect's `libexpect5.45.4.so`,
  autosetup `sqlite`) is DT_NEEDED by its on-disk *filename* -- the linker
  records the path basename when there is no soname -- so autodep emits a
  bare `soname` provide keyed on that basename, and the consumer's
  filename require resolves. The provide is gated on a `.so` name so a PIE
  executable (also `ET_DYN`, also sonameless) never self-provides.
- **`rustlib`** -- a compiled Rust crate library. A crate package provides
  `rustlib:<crate>` with its version constraint for legibility and an `abi`
  attribute carrying rustc's metadata hash (the strict-version-hash over
  rustc version + crate source + flags + feature set + transitive
  dependency hashes). A consumer requires `rustlib:<crate>` at that exact
  hash. Unlike the soname `>=<abi>` floor, `rustlib` matches by **exact
  hash equality** -- Rust has no partial-ABI compatibility. `rustlib`
  requires are build-provenance only: the build closure honors them (to
  stage the linked `.rlib`), the install/runtime resolver skips them (a
  statically-linked binary needs no crate at run time). See
  [`rustlib-capability.md`](rustlib-capability.md) and
  [`rust-packaging.md`](rust-packaging.md).
- Reserved future namespaces: `python`, `lua`, `perl`, `pkgconfig`, ...
  The set is **open** -- a namespace is a validated lowercase identifier
  `[a-z][a-z0-9_]*`; an unknown-but-well-formed namespace parses, a
  malformed one is a hard parse error. New ecosystems add a namespace
  without a format change.

Values: `requires`/`conflicts` are version-constraint strings (empty
allowed; a `soname` require's constraint is the optional `>=<abi>`
floor described above). `provides` are inline tables: `{}` when no
attribute applies, `{ abi = "42.1" }` for a versioned soname. The
attribute bag stays out of the key (so multilib never re-encodes
sonames in the key string) and is reserved for further qualifiers
(`elf_class`, ...); an abi-less provide emits the bare `{}`, keeping
existing manifests byte-identical.

Resolution matches capability to capability -- a `soname` require
binds to whichever package provides that `soname`, regardless of its
package name. This is what keeps a stage-0 seed and its from-source
replacement interchangeable (both provide the same soname); see
[`autobuilder.md`](autobuilder.md) "Directory co-ownership and runtime
requires" for the generator side.

Canonical form: an **empty** relation emits the bare `[deps.<rel>]`
anchor (and nothing under it), so a deps-free manifest's canonical
bytes are identical to the pre-namespace format; a non-empty relation
emits only its `[deps.<rel>.<ns>]` sub-tables.

## License (`[license]`)

`spdx` is an SPDX license expression: a single id (`MIT`), a compound
expression (`Apache-2.0 OR MIT`, `GPL-2.0-only AND MIT`), an exception
(`... WITH GCC-exception-3.1`), or the SPDX `LicenseRef-<id>` escape
hatch (and cross-document `DocumentRef-<id>:LicenseRef-<id>`) for a
custom license the SPDX list cannot name. The escape hatch is part of
the SPDX standard, not a workaround. `files` is the per-file map from
askalono; the package-level `spdx` is the recipe's authoritative
`license_hint` carried verbatim.

The manifest parser validates `spdx` **syntactically** -- balanced
expression structure, valid token shapes, the escape-hatch forms --
but is deliberately lenient on id spelling: it does **not** check
membership against the SPDX license list, so an unknown or
not-yet-listed id parses. License-list validation is a publisher
concern (the recipe lint and the autobuilder's build-time cross-check
run the strict `spdx`-crate check); the consumer must never reject a
manifest over an id the autobuilder already accepted. The parser must
accept every expression the strict validator does -- a syntactically
well-formed expression is never an install-time hard failure. The one
limit is length: an expression over 4096 bytes is refused (the longest
published one is under 300).

## Human-facing metadata (`[meta]`)

The optional `[meta]` table carries the recipe's human-facing text:
`description` (single-line), `homepage` (absolute `http://` or
`https://` URL), and `summary` (multi-line prose). All three are
ASCII, all three default to empty.

Canonical form: the table is omitted entirely when all three fields
are empty, and only nonempty keys are emitted otherwise, in the fixed
order `description`, `homepage`, `summary`. Absent fields parse as
empty strings, so pkg-meta files written before `[meta]` existed
continue to parse, and a manifest with no metadata stays
byte-identical to the pre-`[meta]` canonical form (same back-compat
shape as the empty-deps anchor; unlike `uid`/`gid`, empty values are
never materialized on re-canonicalization).

`[meta]` is identical verbatim across **all** subpackages of a source
build -- there is no "main" subpackage to hang it on. Class-specific
wording ("development files for ...") is a display-time concern for
pkg-cli, derivable from the subpkg coordinate, never baked into
manifests.

## File-entry ownership (uid/gid)

Each `[[files]]` entry carries numeric `uid` and `gid` (u32 each).
Both fields are optional in input -- absent fields default to 0 --
so pkg-meta files written before these fields existed continue to
parse and round-trip. The canonical writer always emits them, so
re-canonicalizing an older manifest adds the explicit `0` values.

Numeric (not named) because the registry of names lives in a
recipe (typically `sysusers`, see `data/recipes/DESIGN.md`).
Resolution from a name like `"mail"` to the numeric `8` happens
at staging time against the sysroot's `sysusers.d` declarations;
the manifest records the resolved number. This keeps pkg-meta
self-contained: a consumer can materialize the file with the
right ownership without consulting any external registry.

Symlinks carry uid/gid too, even though Linux ignores symlink
ownership for access decisions (the target's ownership governs).
The wire format records it for round-trip parity with tar/cpio
archives.

Today, pkg-sandbox's install phase maps the operator to namespace-
root only (single-range userns), so every file in a freshly built
package is `0:0`. The fields exist now so that when pkg-sandbox
grows multi-range maps (driven by recipes that declare system
users), staging captures real uid/gid from inode and they land
in pkg-meta without any further schema work.

## File-entry build-id

A `Regular` file entry may carry an optional `build_id`: the
lowercase-hex GNU build-id read from the ELF `.note.gnu.build-id`
note. Unlike `uid`/`gid`, it is **not** defaulted -- the canonical
writer emits the key only when the field is present, and a missing
key parses back to absent. A non-ELF file, or an ELF with no
build-id note, has no `build_id` line at all; an empty-string
`build_id` is a wire-format error.

The id is recorded on the **stripped runtime binary** (the file
that ships in `bin`/`lib`), not on the separated `.debug` file --
the debug file's build-id is already encoded in its
`/usr/lib/debug/.build-id/...` path. Recording it on the runtime
binary is what lets a consumer map a build-id (from a core dump or
a running process) back to the package that produced it, and is
the foundation for a later build-id index and debuginfod endpoint.

The strip pass that separates debug data and the `debug`
subpackage policy are specified in
[`debuginfo.md`](debuginfo.md).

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

## Schema version

A manifest's first line declares its schema, `schema = N`, for N >= 2; a
manifest without that line is schema 1, which is every manifest published so
far. The schema is derived from the content, never stamped, and each `pkg`
hardcodes the range it reads. The contract -- line 1, derivation, the
too-new / retired errors, installed-state and retirement rules -- is
[`manifest-schema.md`](manifest-schema.md).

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
+-- metadata/                                           # TUF subset, signed at bundle time
    +-- targets.json
    +-- snapshot.json
    +-- timestamp.json
```

Self-contained verification unit: TUF inside verifies the manifests; manifests verify the data blobs. Use cases: air-gapped sites, archival, customer drops, bandwidth-limited deployments. Compression: zstd inside the tar (or `.pkgtar.zst`).

**The metadata is written when the bundle is, signed by whoever bundles, and lists exactly the manifests inside.** It is not a repository's `targets.json` copied in: that file names one repository's current set, so a closure spanning a chain -- a locally built package plus its libc from the distribution -- would travel with its dependencies unlisted, and a consumer reading that list would not see them: neither the index `pkg bundle install` builds from the bundle, nor a repository someone unpacks the tar into. A bundle states its own contents; `root.json` still never travels (see [`offline-update.md`](offline-update.md)), so that statement is a contents list, never a trust anchor.

Closure-bundling falls out: "give me a bundle containing gcc and its full transitive closure" emits a single `.pkgtar` that installs cleanly on a system that has never seen the network.
