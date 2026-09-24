//! A `signed` body plus detached signatures. Each signature covers the
//! canonical JSON of `signed` alone, so signers can be appended without
//! re-emitting the body.

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::role::Role;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sig {
    pub keyid: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed<T> {
    pub signed: T,
    pub signatures: Vec<Sig>,
}

impl<T: Role> Signed<T> {
    pub fn parse(bytes: &[u8]) -> Result<Signed<T>, Error> {
        let s: Signed<T> = serde_json::from_slice(bytes)?;
        s.signed.check_type()?;
        Ok(s)
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>, Error> {
        let v = serde_json::to_vec(self)?;
        Ok(v)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        crate::canonical_json::to_bytes(&self.signed)
    }
}
