# pkg-fetch

**Layer:** Network + verification utility (Tier 2)
**Sizing:** S (~2 weeks)
**Status:** Implementing. KnownSha256, Auto and GpgSig (via rpgp) work
end to end against a loopback HTTP stub; 97.71% line coverage and a
24h fuzz run over the untrusted-input parsers (2026-09-28).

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

#[non_exhaustive]
pub enum Error {
    Io(io::Error),                         // local write or rename
    PathIo { what, path, source },         // keyring, file:// source, sidecar file
    Http(String),                          // transport fault (retried)
    HttpStatus { url, status },            // 408/429/5xx retried, others not
    TooLarge { max_bytes },                // payload over max_bytes
    SidecarTooLarge { url, max_bytes },    // sidecar or .sig over 1 MiB
    UnsupportedScheme(String),
    InvalidUrl(String, &'static str),      // includes userinfo in a URL
    Sha256Mismatch { expected, actual },
    VerificationFailed { reason },         // Auto found no checksum source
    GpgSignatureInvalid { reason },        // unparseable, missing, type, hash, time
    GpgKeyringEmpty { path },
    GpgKeyMissing,                         // no key in the ring made a signature
    GpgKeyRevoked { fingerprint },
    GpgKeyNotSigning { fingerprint },      // subkey binding lacks the sign flag
    GpgKeyExpired { fingerprint, expired_at },
    HostNotAllowed { host },
    InsecureRedirect { url },              // https -> http under a policy
    FileUrlNotAllowed { url },             // file:// under a policy
    BadSha256Hex(String),
    Proxy(net_proxy::Error),               // unusable proxy setting; never retried
}
```

### Verification modes

| Mode | What it does | Use case |
|------|--------------|----------|
| `KnownSha256` | Bytes must hash to the operator-supplied sha256. | Operator pastes a release-page hash; upstream-watcher passes a checksum learned from upstream metadata. |
| `Auto` | Probes `<url>.sha256`, then a sibling `SHA256SUMS` / `sha256sums`, for the file's hash; fails loudly if no source lists it. Sidecar URLs are built without the URL's query. A `.sha256` may be a bare digest or a GNU or BSD `--tag` line for this file. A 4xx, a non-UTF-8 body, or a body that lists no digest for this file is absent (keep probing); a 5xx or transport fault that outlasts the retries, or a body over the 1 MiB sidecar cap, is an error with no fall-through. | Bootstrap mode for hosts that publish checksums alongside artifacts. |
| `GpgSig` | Verify a detached `.sig` / `.asc` (armored or binary, up to 8 signatures; the first a usable key made wins) against a caller-supplied keyring via rpgp. Each signature must be Binary type and hashed with SHA-1, SHA-2 or SHA-3 (MD5 and RIPEMD-160 refused; SHA-1 still admitted because current upstreams use it). Refuses a signature that has expired, predates its signing key, or is dated more than a day ahead. The primary must be unrevoked and unexpired by its verified self-signatures; a subkey signs only through a verified binding with the sign flag, unrevoked and unexpired. Expiry is judged at `validity` (`Now`, or `AtSignature` for re-verifying pinned bytes). | The ftp.gnu.org canonical path. |
| `None` | Fetch + hash, return `NotVerified`. | Operator explicitly trusts the URL (typically combined with an allowed-hosts policy on the caller side). |

`Auto` mode is **strict by design**: a missing checksum source is
an error, not a silent downgrade to `None`. The operator's choice
between "verify properly" and "trust me, run it anyway" stays
explicit.

## Key invariants

- **Every http(s) request honours the proxy settings** of
  [`net-proxy`](net-proxy.md): the curl-style environment, else whatever
  the process passed to `configure_proxy`. A transport error through a
  proxy names it. `allowed_hosts` checks the URL being fetched, never the
  proxy, so a policy means the same thing behind one.

- **Verify-before-commit.** Bytes are streamed through sha256
  into a pid-suffixed tmp sibling of `destination` (via
  `repo_layout::atomic_write_streamed`). The rename onto `destination` happens
  only after verification passes. On any failure, the tmp file
  is removed and `destination` is untouched.
- **Retry on transport faults only.** A transport error or an HTTP
  408, 429 or 5xx gets up to `DEFAULT_FETCH_ATTEMPTS` (4) attempts with
  2s/4s/8s backoff between them. Sidecars and the signature retry where
  they are fetched, so their faults never re-download the payload. Verification, size, policy and other
  status errors fail at once: they answer the same way every time, and
  retrying a wrong body would mask a substitution. Budget up to 14s of
  backoff on top of the per-read timeout (`DEFAULT_READ_TIMEOUT_SECS`,
  60s) when timing a call.
- **Streaming.** Hashing and the write to the tmp file stream; the
  body is never buffered before hashing. Exception: GpgSig keeps an
  in-memory copy of the whole payload for rpgp, because
  `atomic_write_streamed` opens the tmp write-only (blocked on
  repo-layout). `max_bytes` caps the payload; sidecars and signatures
  are capped at 1 MiB.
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
- **Integration:** a loopback HTTP stub serves the payload, sidecars
  and signatures: Auto, GpgSig, redirects under a host policy, the
  retry taxonomy (requests counted per path, sleep injected).
- **Fuzz:** the `fuzz` feature exposes the sidecar, URL, signature and
  keyring parsers over bytes; test-fuzz carries five harnesses.

## Acceptance for MVP

- [x] All four verification modes work (GpgSig verifies a detached
      signature against a caller keyring via rpgp, rejecting revoked
      and expired keys).
- [x] The untrusted-input parsers hold under fuzz (five harnesses,
      24h, 0 crashes, 2026-09-28).
- [ ] Auto-mode covers ftp.gnu.org (sibling .sha256 today; GPG
      later) and GitHub release assets (sibling SHA256SUMS).
- [x] Designer consumes pkg-fetch from its add-seed path.
- [x] Coverage >=90% (97.71% lines, 2026-09-28).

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
