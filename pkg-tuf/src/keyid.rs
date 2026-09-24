//! A keyid is the hex SHA-256 of the key's canonical JSON (TUF).

use sha2::Digest;

use crate::Error;
use crate::canonical_json;
use crate::role::Key;

pub fn keyid_for(key: &Key) -> Result<String, Error> {
    let bytes = canonical_json::to_bytes(key)?;
    let digest = sha2::Sha256::digest(&bytes);
    Ok(hex::encode(digest))
}
