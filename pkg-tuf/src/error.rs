use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("json parse error: {0}")]
    Json(#[from] serde_json::Error),

    /// A demoted target map (`current.json`, `archive.json`) that cannot be
    /// read as one. Distinct from [`Error::Json`]: the bytes may be valid JSON
    /// and still not describe a target map.
    #[error("target map malformed: {0}")]
    TargetMapMalformed(String),

    #[error("targets pins metadata/current.json but it was not supplied")]
    CurrentMapMissing,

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

    #[error(
        "threshold not met for role {role}: have {got} valid signatures, need {threshold}{}",
        rejected_suffix(rejected)
    )]
    ThresholdNotMet {
        role: &'static str,
        got: u32,
        threshold: u32,
        /// One `"<keyid prefix>: <reason>"` per signature that did not count.
        rejected: Vec<String>,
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

    #[error(
        "keyid {keyid} in role {role} does not name the key stored under it (key derives to {derived})"
    )]
    KeyidMismatch {
        role: &'static str,
        keyid: String,
        derived: String,
    },

    #[error("invalid expires timestamp: {0}")]
    InvalidExpires(String),

    #[error("canonical encode error: numbers must be integers (got non-integer)")]
    NonIntegerNumber,

    #[error("missing required role {0} in root")]
    MissingRole(&'static str),

    #[error("invalid version: must be >= 1, got {0}")]
    InvalidVersion(u64),

    #[error("root version {got} does not succeed trusted root version {previous}")]
    RootVersionNotSuccessor { previous: u64, got: u64 },

    #[error("role {role} meta is missing required entry {filename}")]
    MissingMetaEntry {
        role: &'static str,
        filename: &'static str,
    },

    #[error(
        "role {role} meta[{filename}] declares version {expected} but {filename} body has version {got}"
    )]
    MetaVersionMismatch {
        role: &'static str,
        filename: &'static str,
        expected: u64,
        got: u64,
    },

    #[error(
        "role {role} meta[{filename}] declares length {expected} but {filename} body is {got} bytes"
    )]
    MetaLengthMismatch {
        role: &'static str,
        filename: &'static str,
        expected: u64,
        got: u64,
    },

    #[error("role {role} meta[{filename}] {algorithm} hash mismatch")]
    MetaHashMismatch {
        role: &'static str,
        filename: &'static str,
        algorithm: String,
    },

    #[error("role {role} meta[{filename}] lists an empty hashes map")]
    MetaHashesEmpty {
        role: &'static str,
        filename: &'static str,
    },

    #[error("unsupported hash algorithm: {0}")]
    UnsupportedHashAlgorithm(String),

    #[error("role {role} expired at {expires}")]
    Expired { role: &'static str, expires: String },

    #[error(
        "rollback detected for role {role}: trusted version {trusted}, candidate version {candidate}"
    )]
    Rollback {
        role: &'static str,
        trusted: u64,
        candidate: u64,
    },

    #[error("target length mismatch: declared {expected}, got {got}")]
    TargetLengthMismatch { expected: u64, got: u64 },

    #[error("target {algorithm} hash mismatch")]
    TargetHashMismatch { algorithm: String },

    #[error("target.hashes is empty: cannot verify blob bytes by length alone")]
    TargetHashesEmpty,

    #[error("missing {role} role: empty bytes")]
    MissingRoleBytes { role: &'static str },

    #[error("invalid {role} envelope: {source}")]
    InvalidRoleEnvelope {
        role: &'static str,
        source: Box<Error>,
    },
}

fn rejected_suffix(rejected: &[String]) -> String {
    if rejected.is_empty() {
        String::new()
    } else {
        format!(" ({})", rejected.join("; "))
    }
}
