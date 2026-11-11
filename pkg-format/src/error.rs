#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("invalid TOML: {0}")]
    Toml(String),

    #[error("invalid UTF-8 in manifest input")]
    NotUtf8,

    #[error("invalid mode {value:?} at {context}: must be 4 octal digits like \"0755\"")]
    InvalidMode { context: String, value: String },

    #[error("invalid sha256 {value:?} at {context}: must be 64 lowercase hex characters")]
    InvalidSha256 { context: String, value: String },

    #[error("invalid path {value:?} at {context}: must be absolute and non-empty")]
    InvalidPath { context: String, value: String },

    #[error("duplicate file path {0:?}")]
    DuplicateFile(String),

    #[error("invalid package field {field}: {message}")]
    InvalidPackageField { field: &'static str, message: String },

    #[error("invalid signature algorithm {0:?}: only \"ed25519\" is supported")]
    UnsupportedSignatureAlgorithm(String),

    #[error(
        "invalid signature.{field} {value:?}: expected {expected_len} lowercase hex characters for algorithm {algorithm:?}, got {actual_len}"
    )]
    InvalidSignatureHexLength {
        algorithm: String,
        field: &'static str,
        value: String,
        expected_len: usize,
        actual_len: usize,
    },

    #[error(
        "invalid signature.{field} {value:?}: must be lowercase hex (0-9, a-f) for algorithm {algorithm:?}"
    )]
    InvalidSignatureHexChars {
        algorithm: String,
        field: &'static str,
        value: String,
    },

    #[error("invalid payload algorithm {0:?}: only \"tar.zst\" is supported")]
    UnsupportedPayloadAlgorithm(String),

    #[error(
        "invalid build_id {value:?} at {context}: must be non-empty, even-length, lowercase hex"
    )]
    InvalidBuildId { context: String, value: String },

    #[error(
        "invalid capability namespace {0:?}: must be a non-empty lowercase identifier [a-z][a-z0-9_]*"
    )]
    InvalidNamespace(String),

    #[error("empty capability name in {context} under namespace {namespace:?}")]
    EmptyCapabilityName { context: String, namespace: String },

    #[error("invalid meta field {field}: {message}")]
    InvalidMetaField { field: &'static str, message: String },

    #[error("manifest schema {found} is newer than this build reads (up to {supported}); a newer pkg is needed")]
    SchemaTooNew { found: u32, supported: u32 },

    #[error("manifest schema {found} is retired (this build reads {min} and later)")]
    SchemaRetired { found: u32, min: u32 },

    #[error("manifest declares schema {declared} but its content is schema {derived}")]
    SchemaMismatch { declared: u32, derived: u32 },

    #[error("invalid schema declaration: {0}")]
    InvalidSchemaLine(String),
}

impl From<toml::de::Error> for Error {
    fn from(value: toml::de::Error) -> Self {
        Error::Toml(value.to_string())
    }
}
