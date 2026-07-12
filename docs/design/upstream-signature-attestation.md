# Upstream signature attestation (pin-time verify, stamped on outputs)

Status: design note. Cross-references [`trust.md`](trust.md),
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
- **The attestation is NOT written into `recipe.toml`.** The recipe is
  a reviewable *input* -- fetch URL, expected sha256, `upstream-key.asc`
  to verify against. "We verified those bytes at time T" is an *output*
  fact, not an authoring input; putting it in the recipe conflates the
  two and makes designer mutate the artifact under the maintainer. The
  fact lives in designer's journal and is stamped onto build outputs.

## Key idea: verify once, keep it in the journal, stamp the manifest

An `upstream-key.asc` sitting in the recipe dir alongside the `sha256`
is a weak anchor on its own: an attacker who can rewrite the pin can
rewrite the co-located key, so re-verifying against that key buys
little. What gives the check teeth is binding its *result* to a trust
root the recipe dir does not have.

`trust.md` already provides one: every `.pkg-meta` is Ed25519-signed
over its canonical bytes. If the pin-time verification result is
stamped into the manifest before signing, then "this source sha256 was
signature-verified by key FPR at time T" becomes a claim the
BDFL/target key vouches for. A later tamper of the recipe's `sha256` or
`upstream-key.asc` cannot retroactively forge that claim, because
forging it means forging the manifest signature.

Two homes, each doing one job:

- **designer's journal** is the durable record. designer verifies at
  pin time (already does) and records the fact keyed by the source
  `sha256` in the `source_attestations` table. This is queryable state
  the recipe never carries, and it survives designer restarts.
- **the signed `.pkg-meta` manifest** is the trust anchor. At emit,
  `autobuilder-core` stamps the fact into the manifest before signing,
  so the build-farm signature covers it.

The flow, and the wrinkle that shapes it:

```
designer verify (pin time) --> journal (source_attestations, keyed by sha256)
                                   |
                          build job carries the fact
                                   v
dispatcher --(RunConfig)--> autobuilder-core emit --> manifest field --> SIGNED
```

The wrinkle: the manifest is emitted **and signed inside
`autobuilder-core`, in the dispatcher worker**, which has no access to
designer's journal. For the stamp to be covered by the signature it
must be written *before* signing, i.e. inside emit -- so the fact has
to travel to emit as a build input. designer, holding the journal,
puts it on the build job; the dispatcher threads it into `RunConfig`;
`autobuilder-core` stamps it into the manifest. This is the only path
that keeps the attestation under the farm signature (a post-emit
sidecar or a promote-time stamp would either sit outside the signature
or force a re-sign; both are rejected).

## The attestation fact

The same fields in both homes (journal row and manifest field):

- `verified_by` -- the method. `"gpg"` today; the field exists so a
  future method (minisign, sigstore) does not need a schema change.
- `key_fpr` -- full fingerprint of the key that actually made the good
  signature (not merely a key present in `upstream-key.asc`).
- `sig_created` -- signature creation time, read from the signature
  packet (optional; absent when the packet omitted it). This, not the
  current clock, is what a re-verifier checks validity against, keeping
  the fact re-checkable offline.
- `verified_at` -- when designer performed the verification (journal
  only; audit trail, not load-bearing, and deliberately kept out of the
  manifest so it does not perturb reproducible manifest bytes).

The fact is bound to a source by its `sha256`: the journal row is keyed
by it, and the manifest field names the source it attests. A version
bump changes the sha256, so the fact re-associates only when the new
bytes are re-verified -- never copied forward.

## Fail-closed at pin time

Today a remote source with an `upstream-key.asc` present silently
falls back to hash-only if the signature is missing or the key does
not match -- the same silent-skip hazard the pin-ahead-of-artifact and
host_only cases have bitten before. Under this design:

- **`upstream-key.asc` present + remote source:** GPG verification is
  **required** at pin time. A missing `.sig`, a wrong key, or a
  revoked/expired key is a hard error, not a fallback. (Landed:
  designer now runs GPG ahead of a supplied sha256 and cross-checks a
  co-supplied sha256 against the signed bytes.)
- **No `upstream-key.asc`:** unchanged. Hash-only pinning, no
  attestation. Many upstreams publish no usable signature; this design
  does not force one.

## Reproducibility

The manifest is byte-reproducible, so the stamped field must be too.
`verified_by`, `key_fpr`, and `sig_created` are all functions of the
source bytes and the recipe's key -- stable across rebuilds. `verified_at`
(a wall-clock read) is deliberately **not** stamped into the manifest;
it stays in the journal. A rebuild months later, fed the same fact from
the journal via the job, produces the same manifest bytes.

## Integration surface: re-pin on bump

`upstream-watcher` / `bump-watcher` re-fetch new tarballs on a version
bump and rewrite `[[source]].sha256`. They must **re-run the verify and
re-record** the journal fact for the new sha256; a bump that leaves the
old fact in place (keyed by the old, now-absent sha256) simply yields
no attestation for the new pin -- correct-by-omission, but the point of
the bump path is to re-verify and record, not to lose the signal.

## Work breakdown

Landed (journal-only, pin-time):

1. `pkg-fetch`: `VerificationOutcome::Verified` surfaces `sig_created`
   (read from the signature packet); fingerprint already in
   `source = "gpg:<fpr>"`.
2. `designer`: capture the verification result into a
   `source_attestations` journal row (migration 0019) instead of
   discarding it; fail-closed precedence over a supplied sha256.

Landed (the output stamp):

3. `pkg-format`: the `buildroot-attestation` Record's `SourceEntry`
   (which already lists each upstream source by sha256) gained the
   signature fields (`verified_by`, `key_fpr`, `sig_created`), schema
   3 -> 4, skip-serialized when empty so unattested/old records keep
   byte-identical canonical bytes. Chosen over a per-subpackage manifest
   field (which would ripple ~145 sites and duplicate a per-build fact)
   and over a sidecar (rejected) -- it rides the existing per-build
   signed output. Distinct from the Record's repro provenance by field
   naming, same signed blob.
4. `dispatcher`: `JobSubmitRequest`/`DispatchRequest` carry the fact;
   at dispatch it upserts into a **content-addressed store keyed by
   source sha256** (`source_attestations`, migration v11); the worker
   reads that store by sha256 in `build_provenance_record` and stamps
   each source before the attestation key signs. autobuilder-core is NOT
   touched (the record is assembled in the dispatcher worker, not the
   emit path). (A superseded v10 stored a per-run blob, which could not
   reach a production build; the column is left dead.)
5. `designer`: journal `attestation_by_sha256`; the autonomous runner
   (`submit_build`) collects a recipe's remote-source attestations from
   the journal and puts them on the job.

### Why this covers production builds

Published artifacts come from the round-driver/convergence path, which
has no journal and carries no attestation on its jobs. It does not need
to: the store is content-addressed, and **an attestation exists only
because designer verified that source at pin time -- and designer
scratch-builds every recipe it creates**, which seeds the store by
sha256. So by the time the same source is production-built, the store
already holds its fact, and the shared worker path stamps it. A source
designer never verified has no fact to lose (correct-by-omission). The
store lives on the same local dispatcher as both build kinds.

Hygiene (landed as one sweep):

6. `designer attestation-gaps [--registry PATH] [--backfill]` walks the
   canonical registry's keyed recipes (those carrying `upstream-key.asc`)
   and, per remote source, checks the journal for an attestation at the
   current sha256. Dry-run **is the lint** -- a keyed source with no
   attestation is the silent-skip signal, and it doubles as the
   **bump-staleness** detector (a version bump clones the recipe via
   `redo_from_recipe` without re-fetching, so the new sha drops its
   attestation). `--backfill` closes each gap via
   `recipe_gen::reverify_source` (fetch `<url>.sig`, GpgSig-verify against
   the key, cross-check the pinned sha, fail closed) and records the fact.
   Keyless recipes are skipped. Exits non-zero while gaps remain / a
   backfill fails, so a sweep loop or CI gate terminates cleanly. The
   `recipe_lint` machinery is pure file-only (no journal handle), so this
   lives as a journal-aware sweep rather than an L-rule.

   Auto-triggering after a bump is an ops choice -- schedule the sweep
   (`--backfill`) rather than wiring a network fetch into the pure-clone
   bump path.

7. `pkg provenance verify` surfaces the stamped `SourceEntry`
   attestations: a text `sources` section (each source as
   `<method> <key_fpr> (created <t>)` or `unsigned`, with a
   `(N signature-verified)` count) and `--json` `sources[]` +
   `sources_total` / `sources_signature_verified`. The signed provenance
   is now human-inspectable.

## Open forks

- **Manifest field shape.** Typed (recommended) so `pkg-cli` can render
  it and a verifier can re-check `sig_created` against the key without
  parsing free text. Settled in the `pkg-format` step.
- **Backfill.** The existing tree has recipes with `upstream-key.asc`
  and no journal fact. Backfill is a re-verify-and-record sweep (same
  code as the bump path). Not blocking for new recipes.
