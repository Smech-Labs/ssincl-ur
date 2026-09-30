use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    /// `diff_abi` was handed manifests of two different `name/subpkg` packages.
    #[error(
        "candidate/previous manifest name mismatch: candidate={candidate}, previous={previous}"
    )]
    NameMismatch {
        candidate: String,
        previous: String,
    },
}
