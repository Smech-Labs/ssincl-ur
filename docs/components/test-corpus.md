# test-corpus

**Layer:** Test infrastructure
**Status:** Implementing (~80%); `api_stable = false`. See [`STATUS.toml`](../../test-corpus/STATUS.toml).

## Purpose

Conformance test vectors shared across format/sign/tuf/payload. Vectors anchor cross-implementation correctness -- if the Ur Project ever has a second package-format implementation, these are what proves they agree.

Not a Rust crate: a directory of committed fixtures plus a `README.md`. There is no Cargo package and no code of its own.

## Position in architecture

- **Depends on:** nothing.
- **Depended on by (actual readers):**
  - `pkg-format` -- `tests/corpus.rs` walks `manifests/{happy,malformed,canonical}/index.toml`; `tests/head.rs` and `tests/units.rs` load individual manifests.
  - `pkg-tuf` -- `tests/corpus.rs` walks every `tuf/` category; `examples/regen_tuf_corpus.rs` regenerates the signed vectors byte-identically from fixed seeds.
  - `pkg-payload` -- `tests/corpus.rs` checks the declared sha256 of every `payloads/` vector and that happy payloads decompress.
  - `test-fuzz` -- seed corpora are symlinks into `manifests/`, `payloads/`, `pubkeys/`, `signature-hex/` and `tuf/`.
  - `dispatcher` -- one unit test `include_str!`s `manifests/happy/04-directory-entry.toml`.
- **Not yet consumers:** `pkg-sign` has no test reading `signatures/`; `pkg-tar` does not read the corpus.

## Layout

```
test-corpus/
+-- manifests/
|   +-- happy/                    # 14 -- well-formed, expected to parse and round-trip
|   +-- malformed/                # 27 -- expected to fail with a named error_kind
|   +-- canonical/                # 7  -- canonical-bytes serialization, sha256-pinned
+-- signatures/
|   +-- valid/                    # 4  -- RFC 8032 (.msg/.sig/.txt per vector)
|   +-- tampered/                 # 10
|   +-- wrong-key/                # 6
+-- pubkeys/
|   +-- happy/                    # 5
|   +-- malformed/                # 8
+-- signature-hex/
|   +-- happy/                    # 5
|   +-- malformed/                # 8
+-- tuf/
|   +-- valid-chains/             # 6
|   +-- attack-rollback/          # 3
|   +-- attack-freeze/            # 2
|   +-- attack-mix-and-match/     # 5 entries (3 scenarios, multi-file)
+-- payloads/
|   +-- happy/                    # 3 tar.zst
|   +-- tampered/                 # 3
|   +-- truncated/                # 3
+-- README.md                      # index.toml schema, how to add a vector
```

Counts are `[[vector]]` entries in each leaf's `index.toml`.

## Key invariants

- Every leaf directory has an `index.toml`; each vector entry states `expect` (`ok | error | reject | accept`) and, for `error`, an `error_kind`. Harnesses read expectations from the index, not hardcoded assertions. `pkg-format`'s `corpus_index_covers_every_fixture` fails on a manifest fixture with no index entry.
- Canonical vectors pin `canonical_sha256` and name a `canonical_check` property; `pkg-format` asserts byte identity.
- TUF vectors are regenerated deterministically by `pkg-tuf/examples/regen_tuf_corpus.rs` (sha256 keyids, Ed25519 from fixed seeds).
- Vector paths are stable API: never rename or delete; deprecate via `notes` and add a sibling.
- New parser bugs add a regression vector (README rule; not mechanically enforced).
- Vectors are committed; tests are deterministic given the corpus.

## Acceptance criteria for MVP

- [x] >=30 manifest vectors covering happy / malformed paths (14 happy + 27 malformed + 7 canonical).
- [x] >=20 signature vectors for verify (4 valid + 10 tampered + 6 wrong-key) -- present, but no `pkg-sign` test consumes them yet.
- [x] >=10 TUF attack vectors (3 rollback + 2 freeze + 5 mix-and-match entries), all asserted by `pkg-tuf/tests/corpus.rs`. `valid-chains/03-delegated-targets.json` is listed and skipped until pkg-tuf models delegations.
- [x] Documentation for adding new vectors (`test-corpus/README.md`).

Open: signed-manifest + payload pairing (blocked on `pkg-payload`), a `pkg-sign` corpus harness over `signatures/`, and the undecided home (pkg-format vs pkg-sign) of signature public-key/value shape validation.
