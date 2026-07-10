# Upstream signature attestation (pin-time verify, carried forward)

Status: design note. Implements "Option A" from the build-time
signature discussion. Cross-references [`trust.md`](trust.md),
[`recipes.md`](recipes.md), and [`buildroot-attestation.md`](buildroot-attestation.md).

## Problem

The build pipeline verifies upstream sources by sha256 only.
`autobuilder-core/src/fetch.rs::verify()` hashes the fetched tarball
and compares it to `[[source]].sha256`; that is the entire integrity
gate. `autobuilder-core` has no dependency on `pkg-fetch`, so the GPG
verifier that lives there is not even linked into a build. At build
time the `upstream-key.asc` sidecar is inert -- lint only checks it is
armored (L7) and non-orphan (L8); no signature check runs.

GPG verification does run, but earlier and once: in `designer` at
recipe-generation time. `designer/src/recipe_gen.rs` routes a
`VerifyMode::Gpg` fetch through `pkg_fetch::Verification::GpgSig`,
which fetches the detached `.sig`, verifies it against the supplied
pubkey, and rejects revoked or expired keys. On success it derives the
`sha256`, writes `upstream-key.asc` into the candidate dir, and writes
the hash into `[[source]]`.

The defect: **the verification result is discarded.** Nothing records
that this specific `sha256` was covered by a good signature from a
specific key at a specific time. The tree cannot answer "was this pin
ever signature-verified, and by whom?" -- the pin is trusted downstream
as a bare hash, indistinguishable from one minted with
`Verification::None`.

## Non-goals (and why)

- **Build-time gating verification is out of scope.** Re-running a GPG
  check inside `autobuilder-core::fetch` reads wall-clock time to test
  key expiry/revocation, so a build that passed at pin time could fail
  months later on identical bytes -- a regression in the exact
  reproducible-offline-rebuild path `buildroot-attestation.md` depends
  on. The sha256 stays the sole hard integrity gate in the build path.
- **A central keyring is out of scope.** Per the project's per-recipe
  trust model, upstream pubkeys and signatures live in the recipe dir,
  never in a shared keyring. This note does not change that.

## Key idea: verify once, anchor to the manifest signature

An `upstream-key.asc` sitting in the recipe dir alongside the `sha256`
is a weak anchor on its own: an attacker who can rewrite the pin can
rewrite the co-located key, so re-verifying against that key buys
little. What gives the check teeth is binding its *result* to a trust
root the recipe dir does not have.

`trust.md` already provides one: every `.pkg-meta` is Ed25519-signed
over its canonical bytes. If the pin-time verification result is
recorded as a provenance fact that propagates into the signed
manifest, then "this sha256 was signature-verified by key FPR at time
T" becomes a claim the BDFL/target key vouches for. A later tamper of
the recipe's `sha256` or `upstream-key.asc` cannot retroactively forge
that claim, because forging it means forging the manifest signature.

So the flow is: **verify at pin time -> record the result as a
provenance fact -> the fact rides into the signed manifest.** The
build path is untouched and stays sha256-only.

## The provenance fact

Recorded next to the source it attests, as a `[[source]]` sub-table:

```toml
[[source]]
name = "main"
url = "https://ftp.gnu.org/gnu/hello/hello-1.0.0.tar.gz"
sha256 = "3be4a26d825ffdfda52a56fc43246456989a3630093cced3fbddf4771ee58a70"
unpack_to = "."

[source.attestation]
verified_by = "gpg"
key_fpr = "8A1F9A6C..."          # full OpenPGP fingerprint of the signing key
sig_created = "2026-01-04T00:00:00Z"   # signature creation time from the sig packet
verified_at = "2026-07-10T00:00:00Z"   # when designer ran the check
```

The fact binds by position to the `[[source]]` it follows, so it is
bound to that source's `sha256`. Fields:

- `verified_by` -- the method. `"gpg"` today; the field exists so a
  future method (minisign, sigstore) does not need a schema change.
- `key_fpr` -- full fingerprint of the key that actually made the good
  signature (not merely a key present in `upstream-key.asc`).
- `sig_created` -- signature creation time, read from the signature
  packet. This, not the current clock, is what a re-verifier would
  check validity against, keeping the fact re-checkable offline.
- `verified_at` -- when designer performed the verification. Audit
  trail only; not load-bearing.

Recording the fact in the recipe (author-visible, diffable, travels
with the recipe) *and* propagating it to the manifest (signed anchor)
is the recommendation. Recipe-only leaves it unanchored; manifest-only
hides it from the human reviewing the recipe diff.

## Fail-closed at pin time

Today a remote source with an `upstream-key.asc` present silently
falls back to hash-only if the signature is missing or the key does
not match -- the same silent-skip hazard the pin-ahead-of-artifact and
host_only cases have bitten before. Under this design:

- **`upstream-key.asc` present + remote source:** GPG verification is
  **required** to write the recipe. A missing `.sig`, a wrong key, or
  a revoked/expired key at pin time is a hard error, not a fallback.
  The whole point of the key is to gate; a key that silently verifies
  nothing is worse than no key.
- **No `upstream-key.asc`:** unchanged. Hash-only pinning, no
  attestation fact. Many upstreams publish no usable signature; this
  design does not force one.

## Lint

The inert-key lints gain a real signal:

- **L7 / L8 unchanged** (armor, orphan).
- **New: attestation-missing (warning).** A remote source with an
  `upstream-key.asc` present but no `[source.attestation]` fact. The
  key claims to verify something, but no verification is recorded --
  either the recipe predates this design (backfill) or the check was
  skipped. Warning, not error, so the back-catalogue converges rather
  than breaking overnight, mirroring the L9/L10 transition parking.

## Integration surface: re-pin on bump

`upstream-watcher` / `bump-watcher` re-fetch new tarballs on a version
bump and rewrite `[[source]]`. They must **re-run the verify and
re-record the fact**; a bumped pin that carries the old attestation
(or drops it) is a stale claim. The attestation fact is a projection
of the `(sha256, key)` pair, so it is regenerated whenever either
changes -- never hand-edited, never copied forward across a bump.

## Work breakdown (rough)

1. `designer`: capture the `pkg_fetch` verification result (fpr,
   sig_created) instead of discarding it; write `[source.attestation]`
   into the candidate recipe. Make the `upstream-key.asc`-present path
   fail-closed.
2. `pkg-fetch`: `VerificationOutcome::Verified` already returns the
   signing-key fingerprint (as `source = "gpg:<fpr>"`). It does not
   surface the signature creation time; add `sig_created` (read from
   the signature packet) so `sig_created` can be recorded and
   re-checked offline.
3. recipe schema + `pkg-format`: parse and round-trip
   `[source.attestation]`; propagate into the emitted `.pkg-meta`.
4. lint: add attestation-missing.
5. `upstream-watcher` / `bump-watcher`: re-run verify + re-record on
   bump.

Steps 1-2 are the core; 3-5 are the carry-forward and hygiene that
make the fact trustworthy and self-maintaining.

## Open forks

- **Manifest field shape.** Whether the manifest carries the
  attestation as a first-class typed field or an opaque provenance
  blob. Recommendation: typed, so `pkg-cli provenance` can render it
  and a verifier can re-check `sig_created` against the key without
  parsing free text. Deferred to the `pkg-format` step.
- **Backfill.** The existing tree has recipes with `upstream-key.asc`
  and no fact. Backfill is a re-verify-and-record sweep (same code as
  the bump path), gated behind the attestation-missing lint reaching
  zero. Not blocking for new recipes.
