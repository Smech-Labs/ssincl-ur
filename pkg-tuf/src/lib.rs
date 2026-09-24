#![forbid(unsafe_code)]

//! TUF metadata for the Ur Project.
//!
//! Implements [The Update Framework](https://theupdateframework.io/) metadata
//! roles -- root, targets, snapshot, timestamp -- with threshold-N Ed25519
//! signing on top of the primitives in `pkg-sign`. The on-disk format is JSON;
//! signatures cover canonical-JSON encoding of the `signed` body.
//!
//! Public surface:
//!
//! ```text
//! Root, Targets, Snapshot, Timestamp -- typed role bodies
//! Signed<T>                          -- envelope = body + signatures
//! Signer                             -- one private key, signs role bodies
//! enroll_key / revoke                -- authorize or withdraw a key for a role
//! verify_role::<T>(&Root, &Signed<T>) -> Result<u32, Error>
//! verify_root(&[u8], previous: Option<&Root>) -> Result<Root, Error>
//! verify_chain(&Root, ts: &[u8], ss: &[u8], tg: &[u8]) -> Result<Verified, Error>
//! validate_snapshot(tg: &[u8], ss: &[u8], ts: &[u8]) -> Result<(), Error>
//! ```
//!
//! Freshness (expiry against wall-clock) and rollback resistance against a
//! previously-trusted state are exposed as separate, narrower primitives in
//! `expiry` and `rollback` rather than baked into `verify_chain`. The chain
//! check answers "are these four bytes a self-consistent signed set?"; the
//! freshness and rollback checks answer "given trusted state plus a clock,
//! is this set the right one to act on?". Composition is the caller's job.

pub mod canonical_json;
mod chain;
mod current;
mod de;
mod envelope;
mod error;
mod expiry;
mod hashes;
mod keyid;
mod role;
mod rollback;
mod sign;
mod snapshot;
mod target;

pub use chain::{Verified, verify_chain};
pub use current::{CURRENT_TARGET_KEY, current_set, is_pkg_meta_key, parse_target_map};
pub use envelope::{Sig, Signed};
pub use error::Error;
pub use expiry::{check_not_expired, parse_expires};
pub use keyid::keyid_for;
pub use role::{
    KEYTYPE_ED25519, Key, KeyVal, MetaFile, Role, RoleEntry, RoleName, Root, SCHEME_ED25519,
    SPEC_VERSION, Snapshot, TargetFile, Targets, Timestamp,
};
pub use rollback::{check_no_rollback, role_keys_changed};
pub use sign::{
    Signer, enroll, enroll_key, revoke, verify_role, verify_root_rotation, verify_root_self,
};
pub use snapshot::validate_snapshot;
pub use target::verify_target;

/// Parse a Root envelope, validate its self-signature, and -- if a previous
/// Root is provided -- also validate that the new Root is signed by the prior
/// Root's `root` role keys at threshold and is exactly the next version.
/// Expiry is still the caller's job.
pub fn verify_root(bytes: &[u8], previous: Option<&Root>) -> Result<Root, Error> {
    let envelope: Signed<Root> = Signed::parse(bytes)?;
    if envelope.signed.version < 1 {
        return Err(Error::InvalidVersion(envelope.signed.version));
    }
    verify_root_self(&envelope)?;
    if let Some(prev) = previous {
        verify_root_rotation(prev, &envelope)?;
        // A replayed older root still carries valid signatures from a root
        // key that never rotated, and would bring back revoked keys.
        if prev.version.checked_add(1) != Some(envelope.signed.version) {
            return Err(Error::RootVersionNotSuccessor {
                previous: prev.version,
                got: envelope.signed.version,
            });
        }
    }
    Ok(envelope.signed)
}
