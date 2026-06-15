# Cargo dependency sourcing (transient vendoring)

Rust packages build under the `cargo` probe with `cargo build/install
--locked --frozen` (`data/config/probes.toml`, the `[probe.cargo]`
section). `--frozen` forbids both network access and `Cargo.lock`
regeneration, and the build sandbox has no crates.io reachability. A
Rust recipe pointed straight at an upstream source therefore
FailCompiles the instant cargo tries to resolve a dependency: the
lockfile is present but the crate bodies it names are not.

The reflex fix -- `cargo vendor` the tree, repackage, host the result --
is rejected here. It stores a fat per-package artifact (`cargo-audit`
0.21.2 vendors to 364 MB / 28 MB compressed), re-hosts it on every
version bump, and introduces a vendored blob as a distinct thing to
trust and keep. We do not store a vendored artifact at all.

This document is authoritative for the **mechanism**: a recipe pins each
dependency `.crate` as an ordinary source, the existing fetch path
pulls and sha256-verifies each one, and prep arranges them into a
throwaway cargo offline source **transiently** at build time. The
arrangement is derived from the pinned bytes and discarded with the
build sandbox. Nothing is vendored ahead of time, nothing is hosted.

## Proven feasible

This is not a proposal in the abstract -- it was demonstrated end to
end before this doc was written. cargo-audit 0.21.2's 341 dependency
`.crate` files were arranged by hand (extract each, write a one-line
`.cargo-checksum.json`, write a `config.toml`) into a directory source,
and `cargo build --release --offline --frozen` built the 20 MB binary
in 48 s with a **fresh, empty `CARGO_HOME`** -- no network, no host
registry, no `cargo vendor` anywhere in the path. The transient
arrangement is the entire trick.

## The pinned list is `Cargo.lock`

A `Cargo.lock` is an exhaustive, content-addressed manifest of every
transitive dependency:

```toml
[[package]]
name = "foo"
version = "1.2.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "<sha256-hex>"
```

Each registry entry maps 1:1 to an immutable crates.io artifact at a
deterministic path (`crates/foo/1.2.3/download` -> `foo-1.2.3.crate`),
and `checksum` is the sha256 of that exact `.crate`. The lockfile rides
inside the `[[source]]` upstream tarball whose `sha256` the recipe
already pins -- so pinning the source tarball transitively pins every
crate sha256, with no new trust root and nothing to curate by hand.

Non-registry lock entries (`git+`, `path`) carry no `checksum` and have
no `.crate` to fetch. v0 handles **registry sources only** and
hard-errors on a `git+`/`path` dependency, naming the offending crate.
Those are rare in leaf tools and are a deliberate later extension, not
a silent gap.

## Recipe surface

Each dependency is a pinned source; nothing is stored. The crate URLs
and sha256s come straight out of `Cargo.lock`, so they are generated,
never hand-written. Two shapes, and choosing between them is the one
open decision below:

**A. `Cargo.lock`-driven source kind (recommended).** One block; the
fetch layer reads the lockfile and expands it into N pinned crate
fetches:

```toml
[[source]]
name = "main"
url = "https://.../cargo-audit-0.21.2.crate"
sha256 = "..."
unpack_to = "."

[[source]]
name = "crates"
kind = "cargo-lock"
lock = "Cargo.lock"     # relative to the unpacked primary source
```

The recipe stays small and a version bump only changes the upstream
pin; the dependency set follows the new lockfile automatically. The
pin is still sound -- it derives from a `Cargo.lock` that itself sits
inside the sha256-pinned upstream tarball.

**B. Explicit per-crate sources.** 341 generated `[[source]]`
`url`+`sha256` blocks, one per crate. Maximally explicit -- every crate
is independently visible and pinned in `recipe.toml` -- at the cost of
an enormous file regenerated on every bump. Needs zero new fetch logic
(each block is an ordinary remote source), which is its sole advantage.

Either way the dependency bytes flow through the same `pkg-fetch`
`KnownSha256` path used for every other source: hashed during the
stream, never landed on a mismatch.

## Prep-layer mechanism (transient)

After sources are fetched and unpacked, before the `cargo` probe runs,
prep materializes a vendor directory in the build tree and deletes it
with the sandbox:

1. **Resolve** the dependency `.crate` set: for shape A, parse the
   named `Cargo.lock` and collect every registry
   `(name, version, checksum)`, erroring on any `git+`/`path` entry;
   for shape B, it is just the fetched crate sources.
2. **Extract** each `.crate` into `vendor/<name>-<version>/`.
3. **Write** each crate's `.cargo-checksum.json` as
   `{"files":{},"package":"<checksum>"}`. The `files` map is
   deliberately empty: for a directory source cargo verifies only the
   `package` field against `Cargo.lock`, so no per-file hashing is
   needed. `package` is the lockfile sha256 verbatim. (Verified: an
   empty `files` map builds clean.)
4. **Generate** `.cargo/config.toml` redirecting the registry to the
   vendor directory:

   ```toml
   [source.crates-io]
   replace-with = "vendored-sources"
   [source.vendored-sources]
   directory = "vendor"
   ```

The existing `--frozen` cargo probe then builds against the tree
unchanged. It cannot tell the tree was assembled rather than shipped.

The whole of the new logic is steps 1-4: a lockfile parse, an untar
loop, a one-line JSON per crate, and a fixed `config.toml`. There is no
`.crate` storage, no index, no mirror, no synthesis of per-file
checksums.

## Reproducibility

crates.io artifacts are immutable and content-addressed: the bytes
behind `foo-1.2.3.crate` never change, and the lockfile pins their
sha256. A fixed `Cargo.lock` therefore reconstructs a byte-identical
vendor tree on every build, which is what the reproducibility gate
requires.

## CVE and license: why transient beats a vendored blob

The choice between 341 individually-pinned crate sources and one
pre-vendored 28 MB tarball is not a wash from a security or compliance
view -- transient wins both, decisively on CVE.

The framing that matters: **the exposure is identical either way.** Same
341 crates, same versions, same bytes -> the same actual
vulnerabilities and the same actual license obligations whichever shape
they arrive in. What differs is *legibility* -- whether the system can
enumerate, query, and respond at per-crate granularity. The blob's
"one hash, one license_hint" simplicity is precisely the opacity that
works against you when an advisory lands or an auditor asks.

### CVE -- the lopsided win

- The pinned-source list **is an SBOM** at `(name, version, sha256)`
  granularity. When RustSec/OSV/GHSA publishes "crate X.Y.Z is
  vulnerable", one query across every recipe's pinned crate set names
  every affected package -- content-addressed, no ambiguity -- and only
  those rebuild.
- A vendored blob seals the 341 versions behind a single sha256. The
  packaging layer cannot answer "which packages vendor the vulnerable
  crate?" without unpacking every vendored tarball in the distro and
  parsing each inner `Cargo.lock`. Incident response degrades to
  O(unpack-everything).
- cargo-audit itself reads `Cargo.lock` and matches RustSec advisories.
  The transient model keeps that lockfile first-class at the recipe
  layer, so the distro can run the same correlation across its whole
  corpus. The blob buries the very manifest the tooling needs.

### License -- the real tree is heterogeneous

cargo-audit's 341 crates span **26 distinct license expressions**, not
the one its `license_hint` advertises. Beyond the expected
`MIT OR Apache-2.0` majority the tree carries `MPL-2.0` (weak copyleft,
file-level disclosure), `Unicode-3.0` and
`(MIT OR Apache-2.0) AND Unicode-DFS-2016` (19+ crates, attribution
terms), `CC0-1.0`, `BSL-1.0`, `Apache-2.0 WITH LLVM-exception`, and BSD
variants -- plus one crate exposing only a `license-file` (no SPDX
string) and several non-SPDX spellings (`MIT/Apache-2.0`,
`Apache-2.0 / MIT`) that need normalization before they can be trusted.

- A single `license_hint` on a blob (`Apache-2.0 OR MIT`, the binary's
  own) is a lie of omission: the shipped binary statically links
  MPL-2.0 and Unicode-licensed code and the metadata never says so.
- Transient extraction puts every crate on disk at scan time, so the
  scanner produces a true per-crate roll-up, flags the `license-file`
  and slash-spelled crates for a curator instead of averaging them
  away, and -- being content-addressed -- caches each verdict by sha256
  for reuse across every package that pins that crate.

### Integrity, both axes

Transient verifies each crate's sha256 against crates.io's published
checksum independently, before that crate is ever scanned or compiled.
A blob is trusted as a hand-assembled unit whose 341-crate contents are
taken on faith. The vendored tarball's only genuine advantages are
operational (one fetch, no fetch-layer expansion logic); it buys
nothing for CVE or license.

## The license gate

The transiently-assembled vendor tree is present on disk at scan time,
so the license scan ingests it directly -- and gets a **better** result
than a fat-tarball scan would: a true per-crate SPDX picture of all 341
dependencies instead of one opaque aggregate. Provisions:

- The scan runs over the materialized vendor directory, not just the
  thin upstream source. The runner already fetches and scans before
  building; vendor materialization happens in that same pre-build step.
- A recipe's `license_hint` stays the *binary's* effective license
  (cargo-audit is `Apache-2.0 OR MIT`); the vendor-tree scan supplies
  the dependency licenses for the curator's aggregate.
- Because every crate is content-addressed by sha256, a per-`.crate`
  SPDX verdict can be cached by that sha and reused across packages --
  the same `serde-1.0.x` is scanned once, not once per dependent.

## Supply-chain stance

- Every dependency is sha256-pinned via a `Cargo.lock` that itself
  rides inside the sha256-pinned upstream tarball: no new trust root,
  no curated pin list.
- crates.io is a fetch origin only through the normal verified source
  path, exactly as any other remote source `url` is -- not a privileged
  channel, not a stored mirror.
- A package's blast radius is legible: "this tool pulls 341 crates" is
  a reviewable fact in its `Cargo.lock`, surfaced as N pinned sources,
  not buried in an opaque 28 MB blob.

This does not shrink the crate count a Rust tool drags in (workspace
anti-pattern: "each crate added is signature surface"). It makes that
count **pinned and legible** rather than hidden inside a hand-rolled
tarball -- the most a packaging layer can do about an upstream's
dependency appetite.

## Relationship to existing components

- [`pkg-fetch`](../components/pkg-fetch.md) -- the `KnownSha256` stream
  is the per-crate fetch primitive; for shape A the fetch layer gains a
  lockfile-expansion front end, for shape B it is unchanged.
- [`recipes.md`](recipes.md) -- owns the `[[source]]` schema; shape A
  adds the `cargo-lock` source kind and its F-rule lint (a `cargo-lock`
  source requires a sibling source to find `lock` in, and forbids
  `url`/`path`/`sha256` on itself).
- `data/config/probes.toml` -- the `[probe.cargo]` `--frozen` build is
  the consumer; it needs no change, the vendor tree just appears before
  it runs.
- [`ca-trust.md`](ca-trust.md) -- the first Rust package; it currently
  ships a hand-vendored release asset and converts to this mechanism
  once it lands.

## Interim

Until this mechanism ships, a new Rust package can still be unblocked
the `ca-trust` way -- a maintainer-hosted pre-vendored tarball pinned
by `url` + `sha256` -- but that is the thing this design exists to make
unnecessary, and is not the intended path for cargo-audit.

## Open question (for the maintainer)

**Recipe shape A vs B.** The `cargo-lock` source kind (A) keeps recipes
small and bump-friendly at the cost of new lockfile-expansion logic in
the fetch layer; explicit per-crate sources (B) need no new fetch code
but produce a 300+ line generated `recipe.toml` per Rust package. Both
pin identically. Recommendation: A -- the expansion logic is small
(parse lock, map to URLs, hand each to the existing `KnownSha256`
fetch), and keeping 300+ generated source blocks out of the recipe tree
is worth it. Decide before implementation.
