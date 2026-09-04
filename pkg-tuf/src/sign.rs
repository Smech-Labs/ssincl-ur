//! Signing and threshold verification for TUF roles.
//!
//! `Signer` wraps a single private key and emits per-key `Sig` entries.
//! `verify_role` walks an envelope's signatures against a role's keyids and
//! threshold from a Root, counting only valid distinct-keyid signatures and
//! requiring at least `threshold` to pass.

use std::collections::BTreeSet;

use pkg_sign::{PrivateKey, PublicKey, Signature};

use crate::Error;
use crate::envelope::{Sig, Signed};
use crate::keyid::keyid_for;
use crate::role::{Key, Role, RoleEntry, RoleName, Root};

pub struct Signer {
    privkey: PrivateKey,
    keyid: String,
    public_hex: String,
}

impl Signer {
    pub fn new(privkey: PrivateKey) -> Result<Signer, Error> {
        let pubkey = privkey.public_key();
        let public_hex = pkg_sign::encode_pubkey(&pubkey);
        let key = Key::ed25519(public_hex.clone());
        let keyid = keyid_for(&key)?;
        Ok(Signer {
            privkey,
            keyid,
            public_hex,
        })
    }

    pub fn keyid(&self) -> &str {
        &self.keyid
    }

    pub fn key(&self) -> Key {
        Key::ed25519(self.public_hex.clone())
    }

    pub fn sign_role<T: Role>(&self, body: T) -> Result<Signed<T>, Error> {
        let signed = Signed {
            signed: body,
            signatures: Vec::new(),
        };
        self.cosign(signed)
    }

    pub fn cosign<T: Role>(&self, mut envelope: Signed<T>) -> Result<Signed<T>, Error> {
        let bytes = envelope.signing_bytes()?;
        let sig = pkg_sign::sign_bytes(&self.privkey, &bytes);
        envelope.signatures.push(Sig {
            keyid: self.keyid.clone(),
            sig: sig.to_hex(),
        });
        Ok(envelope)
    }
}

/// Verify an envelope of role `T` against the threshold and keyids declared by
/// `root` for that role. Returns the number of valid signatures counted (which
/// will be >= threshold on success).
pub fn verify_role<T: Role>(root: &Root, envelope: &Signed<T>) -> Result<u32, Error> {
    let role_name = T::NAME;
    let entry = root.role(role_name)?;
    if entry.threshold == 0 {
        return Err(Error::ZeroThreshold(role_name.as_str()));
    }
    let mut allowed: BTreeSet<&str> = BTreeSet::new();
    let mut keyid_seen: BTreeSet<&str> = BTreeSet::new();
    for kid in &entry.keyids {
        if !keyid_seen.insert(kid.as_str()) {
            return Err(Error::DuplicateKeyid {
                role: role_name.as_str(),
                keyid: kid.clone(),
            });
        }
        let Some(key) = root.keys.get(kid) else {
            return Err(Error::UnknownKeyid {
                role: role_name.as_str(),
                keyid: kid.clone(),
            });
        };
        // TUF spec 5.7: a keyid *is* the digest of the key it names. Without
        // re-deriving it here, two labels can alias one physical key and a
        // single private key satisfies a threshold meant for N signers.
        let derived = keyid_for(key)?;
        if derived != *kid {
            return Err(Error::KeyidMismatch {
                role: role_name.as_str(),
                keyid: kid.clone(),
                derived,
            });
        }
        allowed.insert(kid.as_str());
    }
    if entry.threshold as usize > allowed.len() {
        return Err(Error::ThresholdExceedsKeyids {
            role: role_name.as_str(),
            threshold: entry.threshold,
            keyids: allowed.len() as u32,
        });
    }

    let bytes = envelope.signing_bytes()?;
    let mut counted: BTreeSet<String> = BTreeSet::new();

    for sig in &envelope.signatures {
        if !allowed.contains(sig.keyid.as_str()) {
            continue;
        }
        if counted.contains(&sig.keyid) {
            continue;
        }
        // `allowed` is only populated with keyids that passed
        // root.keys.contains_key above, so this lookup holds today. Skip
        // (a non-counting signature) rather than expect(): a future
        // invariant break must degrade to a verification failure, not a
        // panic -- a panic in a verifier is a denial-of-service shape.
        let Some(key) = root.keys.get(&sig.keyid) else {
            continue;
        };
        if key.check_ed25519().is_err() {
            continue;
        }
        let pubkey_bytes = match hex::decode(&key.keyval.public) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if pubkey_bytes.len() != 32 {
            continue;
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&pubkey_bytes);
        let pubkey = match PublicKey::from_bytes(arr) {
            Ok(k) => k,
            Err(_) => continue,
        };
        let sig_bytes = match Signature::from_hex(&sig.sig) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if pkg_sign::verify_bytes(&pubkey, &bytes, &sig_bytes).is_ok() {
            counted.insert(sig.keyid.clone());
        }
    }

    let got = counted.len() as u32;
    if got < entry.threshold {
        return Err(Error::ThresholdNotMet {
            role: role_name.as_str(),
            got,
            threshold: entry.threshold,
        });
    }
    Ok(got)
}

/// Self-verify a Root envelope: roots are special because their trust anchor
/// is themselves -- a fresh Root must be signed by `threshold` of the keys it
/// itself declares for the `root` role.
pub fn verify_root_self(envelope: &Signed<Root>) -> Result<u32, Error> {
    verify_role::<Root>(&envelope.signed, envelope)
}

/// Verify a new Root against the previous Root's `root` role (rotation).
pub fn verify_root_rotation(
    previous: &Root,
    new_envelope: &Signed<Root>,
) -> Result<u32, Error> {
    verify_role::<Root>(previous, new_envelope)
}

/// Authorize a public key for `role`: place it in `root.keys` and add its
/// keyid to the role's keyids list.
///
/// The ceremony path. Unlike [`enroll`] this needs no private key, so an
/// offline root signer can authorize a clerk key it has only ever seen the
/// public half of -- which is the whole point of keeping the root key on a
/// machine the clerk key never touches.
///
/// The key is validated rather than trusted: these bytes are operator input,
/// typically transcribed, and a dropped character would otherwise reach a
/// signed root and only surface as an unverifiable role later.
///
/// Idempotent. Enrolling a key already listed for the role is a no-op.
pub fn enroll_key(root: &mut Root, role: RoleName, key: &Key) -> Result<(), Error> {
    key.check_ed25519()?;
    let kid = keyid_for(key)?;
    root.keys.entry(kid.clone()).or_insert_with(|| key.clone());
    let entry = root
        .roles
        .entry(role.as_str().to_string())
        .or_insert(RoleEntry {
            keyids: Vec::new(),
            threshold: 1,
        });
    if !entry.keyids.contains(&kid) {
        entry.keyids.push(kid);
    }
    Ok(())
}

/// Convenience over [`enroll_key`] for a signer whose private half is at hand.
/// Used when bootstrapping a fresh Root.
pub fn enroll(root: &mut Root, role: RoleName, signer: &Signer) -> Result<(), Error> {
    enroll_key(root, role, &signer.key())
}

/// Withdraw `keyid`'s authorization for `role`.
///
/// Returns whether the keyid was actually listed. A ceremony wants that
/// answer: a mistyped keyid that silently revokes nothing leaves the key the
/// operator believes they retired still signing.
///
/// Refuses to leave a role that can never meet its own threshold. Dropping
/// below `threshold` keyids yields a structurally unverifiable root -- a
/// bricked repo, discovered when a client next refreshes rather than here.
/// So at threshold 1 the order is enroll-then-revoke, never the reverse.
///
/// The key leaves `root.keys` once no role still references it. A key
/// enrolled for several roles (the single-key bootstrap shape) survives there
/// until the last of them lets it go, because a role naming a keyid absent
/// from `keys` is itself a verification failure.
pub fn revoke(root: &mut Root, role: RoleName, keyid: &str) -> Result<bool, Error> {
    let entry = root
        .roles
        .get_mut(role.as_str())
        .ok_or(Error::MissingRole(role.as_str()))?;
    let Some(pos) = entry.keyids.iter().position(|k| k == keyid) else {
        return Ok(false);
    };
    let remaining = (entry.keyids.len() - 1) as u32;
    if remaining < entry.threshold {
        return Err(Error::ThresholdExceedsKeyids {
            role: role.as_str(),
            threshold: entry.threshold,
            keyids: remaining,
        });
    }
    entry.keyids.remove(pos);
    let still_used = root
        .roles
        .values()
        .any(|e| e.keyids.iter().any(|k| k == keyid));
    if !still_used {
        root.keys.remove(keyid);
    }
    Ok(true)
}
