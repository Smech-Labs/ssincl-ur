# pkg-sign

**Layer:** Format & primitives
**Sizing:** S (~1 week)
**Status:** Not started

## Purpose

Ed25519 signing and verification of `pkg-format` canonical bytes. Thin wrapper over `ed25519-dalek` exposing the project's signature conventions.

## Position in architecture

- **Depends on:** pkg-format (for canonical-bytes serialization).
- **Depended on by:** pkg-tuf, signing-farm-controller, pkg-install, pkg-cli.

## Public API surface (planned)

```rust
pub struct PublicKey([u8; 32]);
pub struct PrivateKey([u8; 32]);
pub struct Signature([u8; 64]);

pub fn sign(privkey: &PrivateKey, manifest: &Manifest) -> Signature;
pub fn verify(pubkey: &PublicKey, manifest: &Manifest, sig: &Signature) -> Result<(), Error>;

pub fn generate() -> (PublicKey, PrivateKey);
pub fn encode_pubkey(k: &PublicKey) -> String;
pub fn decode_pubkey(s: &str) -> Result<PublicKey, Error>;
```

## Key invariants

- Verification rejects signatures over non-canonical bytes (canonicalization handled by pkg-format).
- Private key material never logged, never appears in error messages or panic output.
- Constant-time comparison via the underlying primitive.

## Test requirements

- **Unit:** sign/verify happy path; every tampering path (bit-flip in sig, in manifest, wrong key).
- **Test vectors:** stored signatures over stored manifests, byte-compared.
- **Negative:** verify rejects every form of corruption.
- **No-leak:** assertions that error paths never include private-key bytes.

## Acceptance criteria for MVP

- [ ] Sign/verify round-trip works for >=10 fixtures.
- [ ] >=20 negative cases all reject correctly.
- [ ] Coverage >=95%.
- [ ] Key material never appears in any tracing/log output.
