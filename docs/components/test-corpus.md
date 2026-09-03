# test-corpus

**Layer:** Test infrastructure
**Sizing:** continuous (grows over time)
**Status:** Not started

## Purpose

Conformance test vectors shared across format/sign/tuf/payload. Vectors anchor cross-implementation correctness -- if the Ur Project ever has a second package-format implementation, these are what proves they agree.

## Position in architecture

- **Depends on:** nothing.
- **Depended on by:** pkg-format, pkg-sign, pkg-tuf, pkg-payload, pkg-tar test suites.

## Layout

```
test-corpus/
+-- manifests/
|   +-- happy/                    # well-formed, expected to parse
|   +-- malformed/                # expected to fail with specific errors
|   +-- canonical/                # used to verify canonical-bytes serialization
+-- signatures/
|   +-- valid/
|   +-- tampered/
|   +-- wrong-key/
+-- pubkeys/
|   +-- happy/
|   +-- malformed/
+-- signature-hex/
|   +-- happy/
|   +-- malformed/
+-- tuf/
|   +-- valid-chains/
|   +-- attack-rollback/
|   +-- attack-freeze/
|   +-- attack-mix-and-match/
+-- payloads/
|   +-- happy/
|   +-- tampered/
|   +-- truncated/
+-- README.md                      # how to add a new vector
```

## Key invariants

- Each vector has a documented expected outcome (parse success, parse failure with specific error, signature verify success, etc.).
- Vectors are committed; tests are deterministic given the corpus.
- New parser bugs add a regression vector.

## Acceptance criteria for MVP

- [ ] >=30 manifest vectors covering happy / malformed paths.
- [ ] >=20 signature vectors for verify.
- [ ] >=10 TUF attack vectors.
- [ ] Documentation for adding new vectors.
