use std::io;
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] io::Error),

    #[error("http error: {0}")]
    Http(String),

    #[error("response from {url} exceeds the {limit}-byte cap")]
    Oversize { url: String, limit: u64 },

    #[error("openpgp error: {0}")]
    Pgp(String),

    #[error("config field {field:?} is missing or invalid: {reason}")]
    ConfigInvalid { field: &'static str, reason: String },

    #[error("toml parse error in {path}: {source}")]
    TomlParse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
}
