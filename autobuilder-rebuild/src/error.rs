use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    /// The candidate manifest's package name disagrees with the
    /// previous build's package name. A consumer of this crate
    /// should not be passing two manifests for different packages
    /// to `diff_abi`.
    #[error(
        "candidate/previous manifest name mismatch: candidate={candidate}, previous={previous}"
    )]
    NameMismatch {
        candidate: String,
        previous: String,
    },
}
