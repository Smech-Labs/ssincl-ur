/// Errors from planning a crate package build.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("Cargo.toml parse error: {0}")]
    Manifest(String),

    /// A manifest dependency has no artifact staged in the sysroot.
    #[error("dependency {dep:?} of crate {of:?} is not staged in the sysroot")]
    NotStaged { of: String, dep: String },

    /// The dependency's ident IS staged, but not the artifact the recipe's
    /// declared build-dep package provides: two semver lines of the crate
    /// coexist in the sysroot and the declared line's rustlib package is
    /// absent. Binding the other line instead is what made a missing-feature
    /// compile error look like a feature-resolution bug.
    #[error(
        "dependency {dep:?} of crate {of:?} is staged in the sysroot at token(s) {staged}, \
         but the recipe declared {declared} -- that artifact is not staged"
    )]
    DeclaredNotStaged {
        of: String,
        dep: String,
        staged: String,
        declared: String,
    },
}
