# pkg-fetch

**Layer:** Network + verification utility (Tier 2)
**Sizing:** S (~2 weeks)
**Status:** Implementing (~65%). The sha256 paths and detached-GPG
verification (via rpgp) both work end-to-end.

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
    pub allowed_hosts: Option<&'a [String]>,
}

pub enum Verification<'a> {
    KnownSha256 { sha256: &'a str },
    Auto,
    GpgSig { sig_url: &'a str, keyring: &'a Path, validity: KeyValidity },
    None,
}

/// When GpgSig judges key, subkey and signature expiry. A revocation
/// refuses at any time.
pub enum KeyValidity {
    /// The current clock. Pinning a release.
    Now,
    /// The signature's creation time (`sig_created`), as
    /// upstream-signature-attestation.md asks of a re-verifier: bytes
    /// already pinned by sha256, checked against a key snapshot that may
    /// have expired since. The signer chooses that time, so a holder of an
    /// expired key can backdate; a signature dated more than a day ahead
    /// of the clock is refused in both modes.
    AtSignature,
}

pub struct FetchResult {
    pub bytes_path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub verification: VerificationOutcome,
}

pub enum VerificationOutcome {
    Verified {
        /// "operator" | "sibling_sha256" | "sha256sums" | "gpg_sig"
        method: &'static str,
        /// Human-readable provenance. For `gpg_sig`, "gpg:<fingerprint>".
        source: String,
        /// RFC3339 signature creation time. Present only for `gpg_sig`,
        /// and only when the signature packet carried a creation-time
        /// subpacket. This is the timestamp a re-verifier checks key
        /// validity against, so it is carried forward as a provenance
        /// fact -- see `docs/design/upstream-signature-attestation.md`.
        sig_created: Option<String>,
    },
    NotVerified,
}

pub fn host_allowed(url: &str, allowed: &[String]) -> Result<bool, Error>;
```

### Verification modes

| Mode | What it does | Use case |
|------|--------------|----------|
| `KnownSha256` | Bytes must hash to the operator-supplied sha256. | Operator pastes a release-page hash; upstream-watcher passes a checksum learned from upstream metadata. |
| `Auto` | Probes `<url>.sha256` and a sibling `SHA256SUMS` for the file's hash, uses whichever yields a usable hex; fails loudly if no source is found. | Bootstrap mode for hosts that publish checksums alongside artifacts. |
| `GpgSig` | Verify a detached `.sig` / `.asc` against a caller-supplied keyring via rpgp; rejects revoked or expired signing keys. | The ftp.gnu.org canonical path. |
| `None` | Fetch + hash, return `NotVerified`. | Operator explicitly trusts the URL (typically combined with an allowed-hosts policy on the caller side). |

`Auto` mode is **strict by design**: a missing checksum source is
an error, not a silent downgrade to `None`. The operator's choice
between "verify properly" and "trust me, run it anyway" stays
explicit.

## Key invariants

- **Verify-before-commit.** Bytes are streamed through sha256
  into a pid-suffixed tmp sibling of `destination` (via
  `repo_layout::atomic_write_streamed`). The rename onto `destination` happens
  only after verification passes. On any failure, the tmp file
  is removed and `destination` is untouched.
- **Retry on transport faults only.** A transport error or an HTTP
  408, 429 or 5xx gets up to `DEFAULT_FETCH_ATTEMPTS` (4) attempts with
  2s/4s/8s backoff between them. Verification, size, policy and other
  status errors fail at once: they answer the same way every time, and
  retrying a wrong body would mask a substitution. Budget up to 14s of
  backoff on top of the per-read timeout (`DEFAULT_READ_TIMEOUT_SECS`,
  60s) when timing a call.
- **Streaming.** The whole body is never buffered before
  hashing. `max_bytes` caps every response.
- **No silent verification downgrades.** Every code path that
  returns `Ok` carries a `VerificationOutcome` that the caller
  inspects.
- **Network-using surface is small.** One public function; schemes
  restricted to `http`, `https`, `file`.
- **The allowed-hosts policy is enforced here, not at the call site.**
  `FetchRequest.allowed_hosts` is `Option<&[String]>`. `None` means no
  policy -- every URL is fetched and redirects go wherever the server
  points, which is only safe when the verification mode itself pins the
  bytes. `Some(list)` makes pkg-fetch check both the request URL *and*
  the URL each response actually ended up at after redirects, because a
  pre-checked URL says nothing about where a 302 leads. The check covers
  the sibling `.sha256` / `SHA256SUMS` probes and the detached-signature
  fetch as well as the payload itself.
- **The policy gates bytes, not the request.** A redirect is detected
  after the response arrives, so an off-policy host is refused before its
  body is read and written -- not before the connection is made. See
  STATUS.toml for why that boundary was chosen.

## Trust model

`pkg-fetch` is a tool, not a policy. It:

- *Performs* sha256/sig verification when asked.
- *Reports* outcomes precisely (`Verified { method, source }` or
  `NotVerified`).
- *Refuses* to fetch over unsupported schemes.

It does **not**:

- Decide *which* hosts are trusted. The caller supplies the list; pkg-fetch
  enforces it.
- Decide what to do with a `NotVerified` outcome (caller's
  responsibility -- designer refuses to dispatch a seed whose
  fetch was `NotVerified` unless the operator passed `--verify
  none` AND the host is on the allowed-hosts list).

`host_allowed(url, &[String])` remains a pure helper for callers that want
to test a URL against a policy without fetching. It is no longer the
enforcement point: pass the list as `FetchRequest.allowed_hosts` and
pkg-fetch applies it to every URL the request touches, including the ones
only the redirect chain knows about.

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

- [x] All four verification modes work (GpgSig verifies a detached
      signature against a caller keyring via rpgp, rejecting revoked
      and expired keys).
- [ ] Stream-and-hash invariants hold under fuzz.
- [ ] Auto-mode covers ftp.gnu.org (sibling .sha256 today; GPG
      later) and GitHub release assets (sibling SHA256SUMS).
- [x] Designer consumes pkg-fetch from its add-seed path.
- [ ] Coverage >=90%.

## Out of scope (v0)

- **Mirroring / caching.** pkg-fetch fetches once per call; if
  the autobuilder grows a content-addressed cache it'll wrap
  pkg-fetch rather than live inside it.
- **TUF-style metadata.** Stage repos use TUF via `pkg-tuf`;
  upstream tarballs are out of scope for that layer.

## Phase exits (mirror STATUS.toml)

- **design -> scaffolded** (this commit): doc + crate skeleton +
  fetch() + sha256 paths + Auto mode + tests.
- **scaffolded -> implementing**: real HTTP integration tests
  against a stub server; GitHub release-asset Auto probe;
  designer's `add-seed --from-url` flow consumes pkg-fetch.
- **implementing -> mvp**: GPG verification; coverage gate
  green; fuzz target on the SHA256SUMS parser.
