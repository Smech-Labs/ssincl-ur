/// Errors from planning a crate package build.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("Cargo.toml parse error: {0}")]
    Manifest(String),

    /// A manifest dependency has no artifact staged in the sysroot.
    #[error("dependency {dep:?} of crate {of:?} is not staged in the sysroot")]
    NotStaged { of: String, dep: String },
}
