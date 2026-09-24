# pkg-tuf

**Layer:** Format & primitives
**Status:** MVP (~96%); `api_stable = false`. See [`STATUS.toml`](../../pkg-tuf/STATUS.toml).

## Purpose

[The Update Framework](https://theupdateframework.io/) metadata: root, targets, snapshot, timestamp. Pure Rust, no file or network IO: callers fetch bytes, this crate decides whether to trust them. Threshold-N signing from day one, used at threshold 1 in the BDFL phase.

## Position in architecture

- **Depends on:** pkg-sign (Ed25519), serde/serde_json, sha2, hex.
- **Depended on by:** pkg-fetch-blob (the network client), pkg-cli, repo-server (producer and mirror), dispatcher, dispatch-tui (verify, retract, key ceremonies), catalog (trust roots), compose-disk, pkg-tar.

## Public API surface

```rust
// Role bodies and envelope
pub struct Root; pub struct Targets; pub struct Snapshot; pub struct Timestamp;
pub struct Signed<T> { pub signed: T, pub signatures: Vec<Sig> }
pub struct Key; pub struct TargetFile; pub struct MetaFile;
pub enum RoleName { Root, Targets, Snapshot, Timestamp }

// Verification
pub fn verify_root(bytes: &[u8], previous: Option<&Root>) -> Result<Root, Error>;
pub fn verify_root_self(env: &Signed<Root>) -> Result<u32, Error>;
pub fn verify_root_rotation(previous: &Root, env: &Signed<Root>) -> Result<u32, Error>;
pub fn verify_role<T: Role>(root: &Root, env: &Signed<T>) -> Result<u32, Error>;
pub fn verify_chain(root: &Root, timestamp: &[u8], snapshot: &[u8], targets: &[u8])
    -> Result<Verified, Error>;
pub fn verify_target(target: &TargetFile, blob: &[u8]) -> Result<(), Error>;
pub fn validate_snapshot(targets: &[u8], snapshot: &[u8], timestamp: &[u8]) -> Result<(), Error>;

// Freshness and rollback (caller-driven, see invariants)
pub fn check_not_expired<T: Role>(role: &T, now: SystemTime) -> Result<(), Error>;
pub fn parse_expires(s: &str) -> Result<SystemTime, Error>;
pub fn check_no_rollback<T: Role>(trusted: &T, candidate: &T) -> Result<(), Error>;
pub fn role_keys_changed(old: &Root, new: &Root, role: RoleName) -> bool;

// The current package set (current.json / archive.json)
pub const CURRENT_TARGET_KEY: &str = "metadata/current.json";
pub fn current_set(targets: &Targets, current_json: Option<&[u8]>)
    -> Result<BTreeMap<String, TargetFile>, Error>;
pub fn parse_target_map(bytes: &[u8]) -> Result<BTreeMap<String, TargetFile>, Error>;
pub fn is_pkg_meta_key(key: &str) -> bool;

// Signing and root authoring
pub struct Signer;   // new, keyid, key, sign_role, cosign
pub fn enroll(root: &mut Root, role: RoleName, signer: &Signer) -> Result<(), Error>;
pub fn enroll_key(root: &mut Root, role: RoleName, key: &Key) -> Result<(), Error>;
pub fn revoke(root: &mut Root, role: RoleName, keyid: &str) -> Result<bool, Error>;
pub fn keyid_for(key: &Key) -> Result<String, Error>;
pub mod canonical_json;  // to_bytes: what gets signed
```

Delegated targets are not implemented.

## Key invariants

- **Root is the anchor.** A client starts from a pinned root. `verify_root` with a previous root requires the new root to be signed at threshold by the previous root's root keys, self-signed at its own threshold, and exactly one version newer. Clients walk `N+1.root.json` one hop at a time; a root key rotation cannot be skipped.
- **A keyid is the digest of its key** (TUF 5.7). Every declared keyid is re-derived. Public keys must be canonical lowercase hex, and small-order or off-curve Ed25519 keys are refused at enrollment and at verification. Signatures are counted per physical key, so one key cannot satisfy a threshold twice.
- **A role that declares a malformed key fails verification.** A signature that does not verify is skipped, not fatal, and `ThresholdNotMet` lists why each one did not count.
- **Chain bindings defeat mix-and-match.** `verify_chain` checks timestamp -> snapshot -> targets: each parent's meta entry must match the child's version, and its length and hashes when given.
- **Ambiguous parses are refused.** Duplicate JSON keys are rejected in every attacker-keyed map, and target maps must be exactly `{"schema": 1, "targets": ...}`. `TargetFile.custom` is opaque and not duplicate-checked.
- **Freshness and rollback are the caller's composition.** This crate supplies `check_not_expired`, `check_no_rollback` and `role_keys_changed`. `pkg-fetch-blob` enforces expiry on all four roles, keeps a persisted version floor, and resets a role's floor when a followed rotation replaces its keys (TUF 5.3.11 fast-forward recovery).
- **Threshold N-of-M:** configurable; moving to multi-sig is "enroll more keys, raise the threshold".

## Test requirements

- **Unit:** every role's parse, verify and sign paths; canonical JSON encoding.
- **Negative:** every TUF attack class -- rollback, freeze, mix-and-match, key compromise, keyid aliasing, duplicate-key parses, weak keys.
- **Threshold:** N-of-M edge cases (M=1, M=N, M<N, M>N).
- **Rotation:** legitimate rotations accepted, illegitimate and replayed ones refused, root key rotations not skippable.
- **Fuzz:** `test-fuzz/harnesses/pkg-tuf-parse-root`; `parse_expires` has proptests.

## Acceptance criteria for MVP

- [x] Conforms to the TUF spec for the four core roles.
- [x] Threshold = 1 works end to end; threshold > 1 has working tests.
- [x] Known TUF attack vectors covered by negative tests.
- [x] Coverage >= 90% (98.4% lines, 2026-09-24).
- [ ] Fuzz harnesses for the Timestamp, Snapshot and Targets parsers and `parse_target_map` (test-fuzz lane).

## References

- TUF spec: https://theupdateframework.github.io/specification/latest/
- [`docs/design/trust.md`](../design/trust.md), [`docs/design/repo.md`](../design/repo.md)
