# pkg-tuf

**Layer:** Format & primitives
**Sizing:** L (~8 weeks)
**Status:** Not started

## Purpose

[The Update Framework](https://theupdateframework.io/) metadata: root, targets, snapshot, timestamp. Rust implementation supporting threshold-N signing from day one (initially used at threshold=1 in BDFL phase).

## Position in architecture

- **Depends on:** pkg-sign, pkg-format.
- **Depended on by:** pkg-tar, repo-server, signing-farm-controller, pkg-install (verification on the client side).

## Public API surface (planned)

```rust
pub struct Root { /* ... */ }
pub struct Targets { /* ... */ }
pub struct Snapshot { /* ... */ }
pub struct Timestamp { /* ... */ }

pub fn verify_root(bytes: &[u8], previous: Option<&Root>) -> Result<Root, Error>;
pub fn verify_chain(root: &Root, targets: &[u8], snapshot: &[u8], timestamp: &[u8]) -> Result<Verified, Error>;

pub struct Signer {
    pub fn sign_targets(&self, targets: Targets) -> SignedTargets;
    pub fn rotate_root(&self, new_keys: &[PublicKey]) -> Root;
    // ...
}
```

## Key invariants

- Root key trust-anchor: clients must always start from a known-good root. Updates to root require signature from prior root keys.
- Threshold N-of-M: configurable, initially 1; rotating to multi-sig is "add more keys, raise threshold."
- Freshness: timestamp is short-lived; clients reject stale snapshots.
- Rollback resistance: snapshot version monotonically increases; older snapshots are rejected even if signed.

## Test requirements

- **Unit:** every TUF role's parse, verify, and sign paths.
- **Negative:** every TUF attack class -- rollback, freeze, mix-and-match, key-compromise.
- **Threshold:** N-of-M signing edge cases (M=1, M=N, M<N, M>N).
- **Rotation:** root key rotation paths; verify clients accept new root after legitimate rotation, reject after illegitimate.

## Acceptance criteria for MVP

- [ ] Conforms to TUF spec for the four core roles (root, targets, snapshot, timestamp).
- [ ] Threshold = 1 path works end-to-end; threshold > 1 path has working tests.
- [ ] All known TUF attack vectors covered by negative tests.
- [ ] Coverage >=90%; threshold-edge cases especially well-covered.

## References

- TUF spec: https://theupdateframework.github.io/specification/latest/
- Existing Rust impls (study, don't necessarily depend on): `tough` (AWS).
