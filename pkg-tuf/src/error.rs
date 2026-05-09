use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("not utf-8")]
    NotUtf8,

    #[error("json parse error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("unexpected role type: expected {expected}, got {got}")]
    WrongRoleType { expected: &'static str, got: String },

    #[error("unsupported spec_version: {0}")]
    UnsupportedSpecVersion(String),

    #[error("unsupported keytype: {0}")]
    UnsupportedKeyType(String),

    #[error("unsupported key scheme: {0}")]
    UnsupportedKeyScheme(String),

    #[error("invalid public key encoding: {0}")]
    InvalidKeyEncoding(String),

    #[error("invalid signature encoding for keyid {keyid}: {reason}")]
    InvalidSignatureEncoding { keyid: String, reason: String },

    #[error("threshold not met for role {role}: have {got} valid signatures, need {threshold}")]
    ThresholdNotMet {
        role: &'static str,
        got: u32,
        threshold: u32,
    },

    #[error("threshold of zero is not allowed for role {0}")]
    ZeroThreshold(&'static str),

    #[error("threshold {threshold} exceeds available keyids {keyids} for role {role}")]
    ThresholdExceedsKeyids {
        role: &'static str,
        threshold: u32,
        keyids: u32,
    },

    #[error("duplicate keyid in role {role}: {keyid}")]
    DuplicateKeyid { role: &'static str, keyid: String },

    #[error("role {role} references unknown keyid {keyid}")]
    UnknownKeyid { role: &'static str, keyid: String },

    #[error("invalid expires timestamp: {0}")]
    InvalidExpires(String),

    #[error("canonical encode error: numbers must be integers (got non-integer)")]
    NonIntegerNumber,

    #[error("missing required role {0} in root")]
    MissingRole(&'static str),

    #[error("invalid version: must be >= 1, got {0}")]
    InvalidVersion(u64),
}
