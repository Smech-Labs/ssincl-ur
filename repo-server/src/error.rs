use std::path::PathBuf;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("io at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("malformed pkg-meta at {path}: {source}")]
    Manifest {
        path: PathBuf,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    #[error("repo root does not exist: {path}")]
    RootMissing { path: PathBuf },

    #[error(
        "data blob at {path} hashes to {actual} but the canonical layout puts it at sha {expected}"
    )]
    DataBlobShaMismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },

    #[error(
        "payload sha mismatch for {label}: caller claimed {claimed}, payload hashes to {actual}"
    )]
    PayloadShaMismatch {
        label: String,
        claimed: String,
        actual: String,
    },

    #[error("unsafe path component in {field}: {value:?} (empty, control byte, or a /../. traversal segment)")]
    UnsafePathComponent { field: String, value: String },

    #[error("no signed TUF metadata to retract from: {path}")]
    TufMetadataMissing { path: PathBuf },

    #[error("no targets matching {name}/_/{version}-{release}/{arch}")]
    RetractNoMatch {
        name: String,
        version: String,
        release: u64,
        arch: String,
    },

    #[error("no targets for build {name} {version}-{release} in archive.json")]
    EvictNoMatch {
        name: String,
        version: String,
        release: u64,
    },

    #[error("{key} is in the current set; a current build is never evicted")]
    EvictCurrent { key: String },

    #[error("tuf: {0}")]
    Tuf(String),

    #[error("signer keyid {keyid} is not enrolled for the {role} role in root v{root_version}; refusing to write metadata the repo's trust root cannot verify")]
    SignerNotEnrolled {
        keyid: String,
        role: &'static str,
        root_version: u64,
    },

    #[error("gc refused: {} provenance record(s) or stub(s) could not be read, first {}", malformed.len(), malformed[0].display())]
    GcRefused { malformed: Vec<PathBuf> },

    #[error("malformed TUF metadata at {path}: {message}")]
    TufFormat { path: PathBuf, message: String },

    #[error("root refused: {message}")]
    RootRefused { message: String },

    #[error("retention refused: {message}")]
    RetentionRefused { message: String },
}

impl Error {
    pub(crate) fn tuf(e: pkg_tuf::Error) -> Self {
        Error::Tuf(format!("{e}"))
    }
}
