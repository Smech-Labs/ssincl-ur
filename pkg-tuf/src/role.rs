//! TUF role data structures.
//!
//! Four roles, each carrying its own metadata and a fixed `_type` discriminator
//! per the TUF spec. The on-disk format is JSON; this module defines the typed
//! representation that `parse` deserializes into and that `canonical_json`
//! serializes back out for signing.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::Error;

pub const SPEC_VERSION: &str = "1.0.30";
pub const KEYTYPE_ED25519: &str = "ed25519";
pub const SCHEME_ED25519: &str = "ed25519";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleName {
    Root,
    Targets,
    Snapshot,
    Timestamp,
}

impl RoleName {
    pub fn as_str(self) -> &'static str {
        match self {
            RoleName::Root => "root",
            RoleName::Targets => "targets",
            RoleName::Snapshot => "snapshot",
            RoleName::Timestamp => "timestamp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Key {
    pub keytype: String,
    pub scheme: String,
    pub keyval: KeyVal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyVal {
    pub public: String,
}

impl Key {
    pub fn ed25519(public_hex: String) -> Key {
        Key {
            keytype: KEYTYPE_ED25519.to_string(),
            scheme: SCHEME_ED25519.to_string(),
            keyval: KeyVal { public: public_hex },
        }
    }

    /// Validate the key and return its raw 32 bytes.
    pub fn check_ed25519(&self) -> Result<[u8; 32], Error> {
        if self.keytype != KEYTYPE_ED25519 {
            return Err(Error::UnsupportedKeyType(self.keytype.clone()));
        }
        if self.scheme != SCHEME_ED25519 {
            return Err(Error::UnsupportedKeyScheme(self.scheme.clone()));
        }
        let bytes = hex::decode(&self.keyval.public)
            .map_err(|e| Error::InvalidKeyEncoding(format!("not hex: {e}")))?;
        let bytes: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            Error::InvalidKeyEncoding(format!("expected 32 bytes, got {}", bytes.len()))
        })?;
        // The keyid hashes the hex as written, so "AB.." and "ab.." would be
        // two keyids for one key and count twice toward a threshold.
        if hex::encode(bytes) != self.keyval.public {
            return Err(Error::InvalidKeyEncoding(
                "public key hex must be lowercase".to_string(),
            ));
        }
        Ok(bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleEntry {
    pub keyids: Vec<String>,
    pub threshold: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Root {
    #[serde(rename = "_type")]
    pub _type: String,
    pub spec_version: String,
    pub version: u64,
    pub expires: String,
    pub consistent_snapshot: bool,
    #[serde(deserialize_with = "crate::de::unique_btreemap")]
    pub keys: BTreeMap<String, Key>,
    #[serde(deserialize_with = "crate::de::unique_btreemap")]
    pub roles: BTreeMap<String, RoleEntry>,
}

impl Root {
    pub fn new(version: u64, expires: String) -> Root {
        Root {
            _type: "root".to_string(),
            spec_version: SPEC_VERSION.to_string(),
            version,
            expires,
            consistent_snapshot: true,
            keys: BTreeMap::new(),
            roles: BTreeMap::new(),
        }
    }

    pub fn role(&self, name: RoleName) -> Result<&RoleEntry, Error> {
        self.roles
            .get(name.as_str())
            .ok_or(Error::MissingRole(name.as_str()))
    }
}

// No `Eq`: `custom` is an opaque `serde_json::Value`, which is not `Eq`
// (it can hold floats). Nothing keys a map on `TargetFile`/`Targets` or
// requires an `Eq` bound, so `PartialEq` is sufficient.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetFile {
    pub length: u64,
    #[serde(deserialize_with = "crate::de::unique_btreemap")]
    pub hashes: BTreeMap<String, String>,
    /// TUF-spec opaque per-target metadata. Omitted from the signed
    /// bytes when absent, so targets that carry no custom serialize
    /// byte-identically to before this field existed.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub custom: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Targets {
    #[serde(rename = "_type")]
    pub _type: String,
    pub spec_version: String,
    pub version: u64,
    pub expires: String,
    #[serde(deserialize_with = "crate::de::unique_btreemap")]
    pub targets: BTreeMap<String, TargetFile>,
}

impl Targets {
    pub fn new(version: u64, expires: String) -> Targets {
        Targets {
            _type: "targets".to_string(),
            spec_version: SPEC_VERSION.to_string(),
            version,
            expires,
            targets: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaFile {
    pub version: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub length: Option<u64>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "crate::de::unique_btreemap_opt"
    )]
    pub hashes: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(rename = "_type")]
    pub _type: String,
    pub spec_version: String,
    pub version: u64,
    pub expires: String,
    #[serde(deserialize_with = "crate::de::unique_btreemap")]
    pub meta: BTreeMap<String, MetaFile>,
}

impl Snapshot {
    pub fn new(version: u64, expires: String) -> Snapshot {
        Snapshot {
            _type: "snapshot".to_string(),
            spec_version: SPEC_VERSION.to_string(),
            version,
            expires,
            meta: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timestamp {
    #[serde(rename = "_type")]
    pub _type: String,
    pub spec_version: String,
    pub version: u64,
    pub expires: String,
    #[serde(deserialize_with = "crate::de::unique_btreemap")]
    pub meta: BTreeMap<String, MetaFile>,
}

impl Timestamp {
    pub fn new(version: u64, expires: String) -> Timestamp {
        Timestamp {
            _type: "timestamp".to_string(),
            spec_version: SPEC_VERSION.to_string(),
            version,
            expires,
            meta: BTreeMap::new(),
        }
    }
}

pub trait Role: Serialize + for<'de> Deserialize<'de> {
    const NAME: RoleName;
    fn version(&self) -> u64;
    fn expires(&self) -> &str;
    fn check_type(&self) -> Result<(), Error>;
}

impl Role for Root {
    const NAME: RoleName = RoleName::Root;
    fn version(&self) -> u64 {
        self.version
    }
    fn expires(&self) -> &str {
        &self.expires
    }
    fn check_type(&self) -> Result<(), Error> {
        check_role_type(self._type.as_str(), "root")?;
        check_spec_version(&self.spec_version)
    }
}

impl Role for Targets {
    const NAME: RoleName = RoleName::Targets;
    fn version(&self) -> u64 {
        self.version
    }
    fn expires(&self) -> &str {
        &self.expires
    }
    fn check_type(&self) -> Result<(), Error> {
        check_role_type(self._type.as_str(), "targets")?;
        check_spec_version(&self.spec_version)
    }
}

impl Role for Snapshot {
    const NAME: RoleName = RoleName::Snapshot;
    fn version(&self) -> u64 {
        self.version
    }
    fn expires(&self) -> &str {
        &self.expires
    }
    fn check_type(&self) -> Result<(), Error> {
        check_role_type(self._type.as_str(), "snapshot")?;
        check_spec_version(&self.spec_version)
    }
}

impl Role for Timestamp {
    const NAME: RoleName = RoleName::Timestamp;
    fn version(&self) -> u64 {
        self.version
    }
    fn expires(&self) -> &str {
        &self.expires
    }
    fn check_type(&self) -> Result<(), Error> {
        check_role_type(self._type.as_str(), "timestamp")?;
        check_spec_version(&self.spec_version)
    }
}

/// Reject role bodies whose `spec_version` does not match this build's
/// supported version. Without this guard a v2.x role from the wild
/// would parse and verify cleanly, then behavior would diverge silently
/// from whatever the v2.x spec actually says -- the textbook
/// forward-compatibility footgun.
fn check_spec_version(got: &str) -> Result<(), Error> {
    if got != SPEC_VERSION {
        return Err(Error::UnsupportedSpecVersion(got.to_string()));
    }
    Ok(())
}

fn check_role_type(got: &str, expected: &'static str) -> Result<(), Error> {
    if got != expected {
        return Err(Error::WrongRoleType {
            expected,
            got: got.to_string(),
        });
    }
    Ok(())
}
