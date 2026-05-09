//! Key ID derivation.
//!
//! Per TUF, a keyid is the SHA-256 of the canonical-JSON encoding of the Key
//! object (`{keytype, scheme, keyval}`), hex-encoded. Same key produces the
//! same id everywhere, which is what lets `roles[name].keyids` cross-reference
//! `keys` without baking ordering into the format.

use sha2::Digest;

use crate::Error;
use crate::canonical_json;
use crate::role::Key;

pub fn keyid_for(key: &Key) -> Result<String, Error> {
    let bytes = canonical_json::to_bytes(key)?;
    let digest = sha2::Sha256::digest(&bytes);
    Ok(hex::encode(digest))
}
