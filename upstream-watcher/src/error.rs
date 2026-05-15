use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    /// The polling backend, PR-opening backend, or watch loop has
    /// not been written yet. Returned by every public entry point in
    /// the current scaffold.
    #[error("not implemented")]
    NotImplemented,
}
