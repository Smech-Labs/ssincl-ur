use thiserror::Error;

/// `.pkgtar` read and write failures, ordered roughly by the layer that
/// catches them; a tampered bundle reports the first layer it trips.
#[derive(Debug, Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    /// A filesystem operation on a known path failed during extract.
    #[error("{op} {path:?}: {source}")]
    IoAt {
        op: &'static str,
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Write side: a manifest's `payload.sha256` is not 64 lowercase hex.
    #[error("manifest payload.sha256 not valid hex: {value:?}")]
    InvalidPayloadSha256Hex { value: String },

    /// A manifest's payload blob is not in the closure or bundle.
    #[error("manifest references payload blob {sha256_hex}, which is not carried")]
    MissingBlob { sha256_hex: String },

    /// A blob no manifest references; refused so no unvouched bytes reach a mirror.
    #[error("orphan blob {sha256_hex}: no manifest references it")]
    OrphanBlob { sha256_hex: String },

    /// Write side: a `data_blobs` entry's bytes do not hash to its key.
    #[error("data_blobs entry keyed {key_hex} hashes to {actual_hex}")]
    BlobHashMismatch { key_hex: String, actual_hex: String },

    /// A manifest's `payload.size` differs from its blob's length.
    #[error("manifest payload.size {expected} != blob length {actual} for {sha256_hex}")]
    BlobSizeMismatch {
        sha256_hex: String,
        expected: u64,
        actual: u64,
    },

    /// A role envelope did not parse as a pkg-tuf `Signed<T>`.
    #[error("tuf snapshot {role} envelope did not parse: {source}")]
    InvalidTufEnvelope {
        role: &'static str,
        #[source]
        source: pkg_tuf::Error,
    },

    /// A required `metadata/*.json` entry is absent or empty.
    #[error("bundle missing required metadata entry: metadata/{name}")]
    MissingMetadataFile { name: &'static str },

    /// A tar entry outside `pkgs/.../pkg-meta`, `data/`, and the three roles.
    #[error("unknown tar entry path: {path}")]
    UnknownTarEntry { path: String },

    /// Two tar entries claimed the same path.
    #[error("duplicate tar entry: {path}")]
    DuplicateTarEntry { path: String },

    /// A `pkg-meta` entry did not parse as a pkg-format manifest.
    #[error("manifest parse failed for {path}: {source}")]
    ManifestParse {
        path: String,
        #[source]
        source: pkg_format::Error,
    },

    /// A `pkg-meta` is not at its manifest's canonical key; two such entries would collide on extract.
    #[error("pkg-meta at {path} declares a manifest whose key is {expected}")]
    ManifestPathMismatch { path: String, expected: String },

    /// A `data/` entry is not at `data/<sha[:2]>/<sha[2:4]>/<sha>`.
    #[error("invalid data blob path layout: {path}")]
    BadBlobPath { path: String },

    /// A `data/` entry's bytes do not hash to its path.
    #[error("blob at {path} hashes to {actual_hex}")]
    BlobPathHashMismatch { path: String, actual_hex: String },

    /// An entry's size is over `max_entry_bytes`; refused before the read.
    #[error(
        "tar entry {path:?} declares {declared} bytes, exceeds the per-entry cap of {max} bytes"
    )]
    EntryTooLarge {
        path: String,
        declared: u64,
        max: u64,
    },

    /// Summed entry sizes pass `max_total_bytes`; refused before the read.
    #[error(
        "bundle entries total exceeds the cap of {max} bytes (next entry {path:?} would push past it)"
    )]
    TotalBytesExceeded { path: String, max: u64 },

    /// More tar entries than `max_entries`.
    #[error("bundle has more than {max} tar entries")]
    TooManyEntries { max: u64 },

    /// A tar entry path is longer than any bundle key can be.
    #[error("tar entry path is {len} bytes, over the {max}-byte limit")]
    PathTooLong { len: usize, max: usize },

    /// The decoded stream passed `max_total_bytes` plus header framing,
    /// which is how an oversized long-name or PAX body shows up.
    #[error("decoded bundle stream exceeds {max} bytes")]
    StreamTooLarge { max: u64 },

    /// A manifest's fields do not form a safe `pkgs/` key.
    #[error("manifest key: {0}")]
    UnsafeManifestKey(#[from] repo_layout::LayoutError),

    /// An extract path built from manifest fields would leave `dest`.
    #[error("refusing to extract path that would escape dest: {rel}")]
    UnsafeExtractPath { rel: String },

    /// A rename failed after `committed_count` others landed in `dest`;
    /// they stay, all tmps are removed. Re-extract into a clean directory.
    #[error(
        "extract_to_repo: rename of {target:?} failed after {committed_count} files committed: {source}"
    )]
    ExtractCommitFailed {
        target: std::path::PathBuf,
        committed_count: usize,
        #[source]
        source: std::io::Error,
    },
}
