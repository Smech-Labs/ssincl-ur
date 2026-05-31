# pkg-fetch

**Layer:** Network + verification utility (Tier 2)
**Sizing:** S (~2 weeks)
**Status:** Scaffolded -- sha256 paths work end-to-end; GPG
deferred until the Rust GPG ecosystem story is settled.

## Purpose

A focused crate for "fetch a source tarball and verify it." Given
a URL and a verification spec, fetch the bytes, verify, and report
the resulting sha256 + size + verification outcome. Bytes are
streamed through sha256 into a tmp file; the atomic rename onto
the caller's destination path happens only after verification
passes, so a half-fetched or hash-mismatched download never lands
on disk where a downstream caller could accidentally trust it.

Designed to be the **one** place in the workspace that talks to
the public internet for source code. Keeping that responsibility
in a small, well-tested crate makes the trust boundary easy to
audit and easy to reason about.

## Position in architecture

Tier 2. Used by:

- **`designer`** -- `designer add-seed --from-url` writes a stub
  recipe and needs the fetched bytes' sha256 + size to fill into
  the recipe's `[[source]]` block.
- **`upstream-watcher`** (future) -- verify a freshly-discovered
  tarball before opening a PR.
- **`pkg-build`** (future) -- replace the bespoke fetch step in
  the autobuilder with a shared one.

No reverse dependencies: `pkg-fetch` knows nothing about
recipes, manifests, sandboxes, or stage repos. It only knows
URLs, bytes, hashes, and (eventually) GPG signatures.

## Authoritative references

- Designer's consumer side: [`designer.md`](designer.md), the
  "Seed sources" section.
- Trust model: [`../design/trust.md`](../design/trust.md).
- Component status protocol: [`../design/status.md`](../design/status.md).
- Workspace conventions: [`../../CLAUDE.md`](../../CLAUDE.md).

## Public API

```rust
pub fn fetch(req: &FetchRequest<'_>) -> Result<FetchResult, Error>;

pub struct FetchRequest<'a> {
    pub url: &'a str,
    pub verification: Verification<'a>,
    pub destination: &'a Path,
    pub max_bytes: Option<u64>,         // defaults to 4 GiB
}

pub enum Verification<'a> {
    KnownSha256 { sha256: &'a str },
    Auto,
    GpgSig { sig_url: &'a str, keyring: &'a Path },  // NotImplemented in v0
    None,
}

pub struct FetchResult {
    pub bytes_path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub verification: VerificationOutcome,
}

pub enum VerificationOutcome {
    Verified { method: &'static str, source: String },  // "operator" | "sibling_sha256" | "sha256sums"
    NotVerified,
}

pub fn host_allowed(url: &str, allowed: &[String]) -> Result<bool, Error>;
```

### Verification modes

| Mode | What it does | Use case |
|------|--------------|----------|
| `KnownSha256` | Bytes must hash to the operator-supplied sha256. | Operator pastes a release-page hash; upstream-watcher passes a checksum learned from upstream metadata. |
| `Auto` | Probes `<url>.sha256` and a sibling `SHA256SUMS` for the file's hash, uses whichever yields a usable hex; fails loudly if no source is found. | Bootstrap mode for hosts that publish checksums alongside artifacts. |
| `GpgSig` | Verify an `.sig` / `.asc` against a caller-supplied keyring. | The ftp.gnu.org canonical path; not implemented yet. |
| `None` | Fetch + hash, return `NotVerified`. | Operator explicitly trusts the URL (typically combined with an allowed-hosts policy on the caller side). |

`Auto` mode is **strict by design**: a missing checksum source is
an error, not a silent downgrade to `None`. The operator's choice
between "verify properly" and "trust me, run it anyway" stays
explicit.

## Key invariants

- **Verify-before-commit.** Bytes are streamed through sha256
  into `<destination>.tmp`. The rename onto `destination` happens
  only after verification passes. On any failure, the tmp file
  is removed and `destination` is untouched.
- **Streaming.** The whole body is never buffered before
  hashing. `max_bytes` caps every response.
- **No silent verification downgrades.** Every code path that
  returns `Ok` carries a `VerificationOutcome` that the caller
  inspects.
- **Network-using surface is small.** One public function;
  schemes restricted to `http`, `https`, `file`; no redirects to
  non-allowed hosts (when an allowed-hosts policy is enforced at
  the call site via `host_allowed`).

## Trust model

`pkg-fetch` is a tool, not a policy. It:

- *Performs* sha256/sig verification when asked.
- *Reports* outcomes precisely (`Verified { method, source }` or
  `NotVerified`).
- *Refuses* to fetch over unsupported schemes.

It does **not**:

- Decide which hosts are trusted (caller's allowed-hosts list).
- Decide what to do with a `NotVerified` outcome (caller's
  responsibility -- designer refuses to dispatch a seed whose
  fetch was `NotVerified` unless the operator passed `--verify
  none` AND the host is on the allowed-hosts list).

`host_allowed(url, &[String])` is provided as a pure helper so
callers can express their policy uniformly without duplicating
URL-parsing logic.

## Data flow (designer side)

```
operator: designer add-seed _scratchpad foo \
              --from-url https://ftp.gnu.org/.../foo-1.0.tar.xz \
              --sha256 <hex>

designer:
  - looks up host in data/designer/upstream/policy.toml
  - calls pkg_fetch::fetch with KnownSha256 { sha256 }
  - on Ok: writes data/designer/candidates/foo/<ulid>/recipe.toml
            with the returned sha256+size in the `[[source]]` block
            inserts target row with recipe_path = that directory
  - on Err: surfaces a typed error; no target row, no candidate dir
```

## Test requirements

Per the "trust-boundary" class in
[`../design/testing.md`](../design/testing.md), the gate is >=90%
effective coverage:

- **Unit:** every verification mode + every error path.
- **Tampering:** bit-flipped bytes mid-stream must surface as
  `Sha256Mismatch`; covered today by `--sha256 <wrong-hex>`.
- **Integration:** Auto-mode against a stub HTTP server that
  serves a tarball + SHA256SUMS. file:// is the v0 stand-in;
  a stub HTTP server lands when more coverage on the ureq path
  is warranted.
- **Fuzz:** the SHA256SUMS line parser is a worthwhile target.

## Acceptance for MVP

- [ ] All five verification modes either work or return a clearly
      named `NotImplemented` (currently: GpgSig).
- [ ] Stream-and-hash invariants hold under fuzz.
- [ ] Auto-mode covers ftp.gnu.org (sibling .sha256 today; GPG
      later) and GitHub release assets (sibling SHA256SUMS).
- [ ] Designer consumes pkg-fetch from its add-seed path.
- [ ] Coverage >=90%.

## Out of scope (v0)

- **GPG signature verification.** Deferred until the Rust GPG
  ecosystem decision (gpgme vs rpgp vs sequoia) lands. The
  `GpgSig` variant exists in the API surface and returns
  `NotImplemented`; callers know to feature-gate any flow that
  relies on it.
- **Mirroring / caching.** pkg-fetch fetches once per call; if
  the autobuilder grows a content-addressed cache it'll wrap
  pkg-fetch rather than live inside it.
- **TUF-style metadata.** Stage repos use TUF via `pkg-tuf`;
  upstream tarballs are out of scope for that layer.

## Phase exits (mirror STATUS.toml)

- **design -> scaffolded** (this commit): doc + crate skeleton +
  fetch() + sha256 paths + Auto mode + tests; GpgSig is the
  documented gap.
- **scaffolded -> implementing**: real HTTP integration tests
  against a stub server; GitHub release-asset Auto probe;
  designer's `add-seed --from-url` flow consumes pkg-fetch.
- **implementing -> mvp**: GPG verification; coverage gate
  green; fuzz target on the SHA256SUMS parser.
