# test-corpus

Conformance test vectors for the Ur Project package format, signature, TUF, and
payload code paths. Vectors are committed artifacts; tests are deterministic
given the corpus.

This is not a Rust crate. It is consumed by other crates' test suites:

- `pkg-format`  -- `manifests/`
- `pkg-sign`    -- `signatures/`, `pubkeys/`, `signature-hex/`
- `pkg-tuf`     -- `tuf/` (and `pubkeys/` once root-key encoding lands)
- `pkg-payload` -- `payloads/`
- `pkg-tar`     -- payload + manifest combinations

## Layout

```
test-corpus/
+-- manifests/
|   +-- happy/        well-formed; expected to parse and round-trip
|   +-- malformed/    expected to fail with a specific error class
|   +-- canonical/    canonical-bytes serialization vectors
+-- signatures/
|   +-- valid/        verify must succeed
|   +-- tampered/     bit-flipped sigs / messages; verify must reject
|   +-- wrong-key/    sig + key + message disagree; verify must reject
+-- pubkeys/
|   +-- happy/        decode_pubkey must return Ok
|   +-- malformed/    decode_pubkey must return the named Error variant
+-- signature-hex/
|   +-- happy/        Signature::from_hex must return Ok
|   +-- malformed/    Signature::from_hex must return the named Error variant
+-- tuf/
|   +-- valid-chains/         end-to-end chain accepted
|   +-- attack-rollback/      old metadata replayed; client must reject
|   +-- attack-freeze/        timestamp not refreshed; client must reject
|   +-- attack-mix-and-match/ snapshot/targets disagree; client must reject
+-- payloads/
|   +-- happy/        tar.zst that extracts cleanly with matching hashes
|   +-- tampered/     payload bytes mutated; per-file hash check must fail
|   +-- truncated/    payload truncated; extractor must error before commit
+-- README.md (this file)
```

Each leaf directory contains an `index.toml` enumerating its vectors and the
expected outcome of each. Test harnesses read expectations from `index.toml`,
not from hardcoded assertions. This keeps the corpus authoritative: adding a
vector requires also stating what the parser/verifier is expected to do.

## `index.toml` schema

```toml
# vectors common to every category
[[vector]]
file        = "01-minimal.toml"   # path relative to this directory
description = "minimal package with no deps and one regular file"
expect      = "ok"                # one of: ok | error | reject | accept
                                  #   ok       -- parse / verify succeeds
                                  #   error    -- parse fails (with `error_kind`)
                                  #   reject   -- verify fails / chain rejected
                                  #   accept   -- chain accepted (TUF only)
error_kind  = "duplicate-key"     # required iff expect == "error"
notes       = "optional free-form context"
```

Category-specific extensions (see each `index.toml` for the active set):

- `manifests/canonical/index.toml` -- adds `canonical_sha256` for the canonical
  serialization output, so the test compares byte-for-byte.
- `signatures/*/index.toml`        -- adds `pubkey`, `message`, `signature`
  hex-encoded; harness loads these and feeds them to `pkg-sign::verify`.
- `tuf/*/index.toml`               -- adds `attack` describing the TUF attack
  class (`rollback`, `freeze`, `mix-and-match`, or `none`).
- `payloads/*/index.toml`          -- adds `manifest` pointing to a
  `manifests/happy/` vector that the payload is meant to satisfy.

## Adding a new vector

1. Decide the category. If a vector spans multiple (e.g. a manifest plus a
   payload), put each piece in its own category and link them via `manifest`
   in the payload's `index.toml` entry.
2. Add the file. Use a name that describes the behavior, not a serial number
   alone; `02-bad-mode-string.toml` beats `02.toml`.
3. Append an entry to that directory's `index.toml`. The harness will pick it
   up on the next run; no code change needed.
4. If the vector documents a regression, reference the bug or the fuzz seed
   (commit hash, fuzz target name) in `notes`.

## Vector authoring rules

- **Every vector has a documented expected outcome.** No vectors without an
  `index.toml` entry; harnesses skip / fail loudly on missing entries.
- **One behavior per vector.** A "duplicate key plus bad mode plus negative
  size" fixture proves nothing about which error path is exercised. Split.
- **Vectors are stable.** Once a vector is in the corpus, do not rename or
  delete it; tests reference it by path. To replace, deprecate via `notes`
  and add a new sibling.
- **Bug-triggers become permanent.** When a fuzz target finds a parser bug
  or a sign/verify edge case, the input becomes a regression vector here.
  Removing it after the fix would let the regression return undetected.
- **No auto-generated bulk vectors.** A vector tests a named behavior. Random
  output dumped in to pad coverage adds noise without value.

## Conventions

- ASCII only. No em-dash, no Unicode arrows, no smart quotes -- in vectors,
  filenames, or `index.toml` text. Workspace rule.
- Binary vectors (`signatures/`, `payloads/`, some `tuf/`) live next to a
  `.txt` companion describing what they encode, in addition to the
  `index.toml` entry.
- Hex strings in `index.toml` are lowercase, no `0x` prefix.

## Running against the corpus

The corpus is consumed by each crate's `<name>/tests/corpus.rs`. From the
workspace root:

```
cargo test -p pkg-format  --test corpus
cargo test -p pkg-tuf     --test corpus
cargo test -p pkg-payload --test corpus
```

`pkg-sign` has no corpus harness yet: `signatures/` is not exercised by any
test. `pubkeys/` and `signature-hex/` are exercised only as fuzz seeds.

Continuous fuzzing seeds itself from `manifests/{happy,malformed}/`,
`pubkeys/{happy,malformed}/`, and `signature-hex/{happy,malformed}/` via
`test-fuzz`'s corpus management.
