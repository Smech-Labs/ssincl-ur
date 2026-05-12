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

    #[error("scaffold: {0} not yet implemented")]
    NotImplemented(&'static str),
}
