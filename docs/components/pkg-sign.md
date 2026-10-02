# pkg-sign

**Layer:** Format & primitives
**Status:** MVP (~90%); `api_stable = false`. See [`STATUS.toml`](../../pkg-sign/STATUS.toml).

## Purpose

Ed25519 signing and verification of `pkg-format` canonical bytes. Thin wrapper over `ed25519-dalek` exposing the project's signature conventions.

The signing input for a manifest is `pkg_format::canonical_bytes` of the manifest with `[signature].value` cleared. `[signature].algorithm` and `[signature].public_key` stay in the signed bytes, so a signature is bound to one algorithm/key pair. `sign_bytes` / `verify_bytes` expose the same key types over arbitrary bytes for callers that sign something other than a manifest (TUF metadata, repo indexes).

## Position in architecture

- **Depends on:** pkg-format (canonical-bytes serialization). Externals: `ed25519-dalek`, `rand_core` (OsRng for `generate`), `zeroize`, `hex`, `thiserror`.
- **Depended on by:** pkg-tuf, pkg-cli, repo-server, catalog, compose-core, compose-slice, autobuilder-core, dispatcher, dispatch-web, dispatch-tui.

## Public API surface

```rust
pub const ALGORITHM: &str = "ed25519";

pub struct PublicKey([u8; 32]);           // Debug renders hex
impl PublicKey {
    pub fn as_bytes(&self) -> &[u8; 32];
    pub fn from_bytes(bytes: [u8; 32]) -> Result<PublicKey, Error>;   // rejects non-points
}

pub struct PrivateKey(Zeroizing<[u8; 32]>); // Debug is "PrivateKey(<redacted>)"
impl PrivateKey {
    pub fn from_bytes(bytes: [u8; 32]) -> PrivateKey;
    pub fn from_seed_hex(seed_hex: &str) -> Result<PrivateKey, Error>;
    pub fn from_seed_slice(seed: &[u8]) -> Result<PrivateKey, Error>; // InvalidSeedLength unless 32 bytes
    pub fn to_bytes(self) -> Zeroizing<[u8; 32]>;
    pub fn as_bytes(&self) -> &[u8; 32];
    pub fn public_key(&self) -> PublicKey;
}

pub struct Signature([u8; 64]);
impl Signature {
    pub fn as_bytes(&self) -> &[u8; 64];
    pub fn from_bytes(bytes: [u8; 64]) -> Signature;
    pub fn to_hex(&self) -> String;
    pub fn from_hex(s: &str) -> Result<Signature, Error>;
}

pub fn sign(privkey: &PrivateKey, manifest: &Manifest) -> Signature;
pub fn verify(pubkey: &PublicKey, manifest: &Manifest, sig: &Signature) -> Result<(), Error>;
pub fn sign_bytes(privkey: &PrivateKey, bytes: &[u8]) -> Signature;
pub fn verify_bytes(pubkey: &PublicKey, bytes: &[u8], sig: &Signature) -> Result<(), Error>;

pub fn generate() -> (PublicKey, PrivateKey);
pub fn encode_pubkey(k: &PublicKey) -> String;              // lowercase hex
pub fn decode_pubkey(s: &str) -> Result<PublicKey, Error>;

pub enum Error {
    InvalidPublicKeyEncoding, InvalidPublicKeyLength, InvalidPublicKey,
    InvalidSeedEncoding, InvalidSeedLength,
    InvalidSignatureEncoding, InvalidSignatureLength,
    UnsupportedAlgorithm, VerificationFailed, SignerKeyMismatch,
}
```

The crate also ships an example, `examples/verify_dir.rs`, that verifies every manifest + payload pair in a directory against a PEM public key.

## Key invariants

- Verification is always over the canonical bytes pkg-format produces; `verify` re-canonicalizes the manifest itself rather than trusting input bytes.
- `verify` rejects a manifest whose `[signature].algorithm` is not `ed25519` (`UnsupportedAlgorithm`) before touching the signature.
- `verify` also requires `[signature].public_key` to decode to the verifying key (`SignerKeyMismatch`); callers take `pubkey` from a trust anchor, never from the manifest being verified.
- `verify_bytes` uses `verify_strict`: small-order public keys and non-canonical signature encodings are refused, closing the cofactorless-verify forgery (an identity key with R = identity, s = 0).
- Private key material never appears in `Debug` or error output: `PrivateKey`'s `Debug` is redacted, and every `Error` message is static and never echoes input bytes. The crate does no logging of its own.
- Private key bytes live only inside `Zeroizing` wrappers: `generate`, `from_seed_hex` and `from_seed_slice` move the seed wrapper straight into the key (no unprotected `[u8; 32]` temporary), and `to_bytes` returns `Zeroizing`, so dropping out of protection requires an explicit deref at the call site.
- Constant-time comparison via the underlying primitive.

## Test requirements

- **Unit:** sign/verify happy path; every tampering path (bit-flip in sig, in manifest, wrong key).
- **Test vectors:** stored signatures over stored manifests, byte-compared.
- **Negative:** verify rejects every form of corruption.
- **No-leak:** assertions that error paths never include private-key bytes.

## Acceptance criteria for MVP

- [x] Sign/verify round-trip works for >=10 fixtures (12 manifest variants in `tests/common`).
- [x] >=20 negative cases all reject correctly (39 `neg_*` tests plus two small-order-key forgery tests: signature bit-flips, non-canonical S, bad encodings and lengths, off-curve key, wrong key, signer key mismatch, tampering of every manifest section).
- [x] Coverage >=95% (cargo llvm-cov, 2026-09-24: 100% line, 100% function, 98.8% region).
- [x] Key material never appears in any tracing/log output (no logging in the crate; redacted `Debug` and no-echo errors are asserted by tests).
- [x] Stored test vectors: `tests/corpus.rs` runs `test-corpus/signatures` (4 RFC 8032 valid, 10 tampered, 6 wrong-key) through `verify_bytes`; `rfc8032_seeds_derive_and_sign_byte_exact` byte-compares seed derivation and signing against the RFC 8032 TEST 1/2 corpus files.
