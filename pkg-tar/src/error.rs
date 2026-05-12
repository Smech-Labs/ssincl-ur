use thiserror::Error;

/// Failures that surface from `.pkgtar` read/write.
///
/// Variants are ordered by the layer that detected them: I/O at the
/// outside, tar/zstd framing one step in, then bundle-shape / manifest /
/// TUF / payload-hash checks at the verification layers. A tampered
/// bundle surfaces at the *first* layer that catches it; tests pin the
/// exact variant per tamper class.
#[derive(Debug, Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    /// A manifest's `[payload].sha256` is not 64 lowercase hex chars.
    /// Caught at write time before any tar bytes are emitted.
    #[error("manifest payload.sha256 not valid hex: {value:?}")]
    InvalidPayloadSha256Hex { value: String },

    /// A manifest in the closure references a payload blob that
    /// `closure.data_blobs` does not contain. The bundle would be
    /// non-self-contained, so the writer refuses to emit it.
    #[error("closure references payload blob {sha256_hex} but no matching data_blobs entry")]
    MissingBlob { sha256_hex: String },

    /// A `data_blobs` entry's bytes do not hash to its key. The writer
    /// always rechecks because the caller controls both sides of the
    /// (key, bytes) map and a mismatch is silent corruption otherwise.
    #[error("data_blobs entry keyed {key_hex} hashes to {actual_hex}")]
    BlobHashMismatch { key_hex: String, actual_hex: String },

    /// A manifest's `[payload].size` does not match the length of its
    /// referenced blob bytes. Caught at write time so size-drift cannot
    /// be smuggled into a bundle.
    #[error("manifest payload.size {expected} != blob length {actual} for {sha256_hex}")]
    BlobSizeMismatch {
        sha256_hex: String,
        expected: u64,
        actual: u64,
    },

    /// One of the three role envelopes in [`crate::TufSnapshot`] did
    /// not parse as a pkg-tuf `Signed<T>`. The `role` field names which
    /// one (`targets` / `snapshot` / `timestamp`).
    #[error("tuf snapshot {role} envelope did not parse: {source}")]
    InvalidTufEnvelope {
        role: &'static str,
        #[source]
        source: pkg_tuf::Error,
    },

    #[error("scaffold: {0} not yet implemented")]
    NotImplemented(&'static str),
}
