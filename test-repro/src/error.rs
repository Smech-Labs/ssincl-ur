use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("n_rebuilds must be >= {min}; got {got}")]
    InsufficientRebuilds { min: u32, got: u32 },

    #[error("scaffold: {0} not yet implemented")]
    NotImplemented(&'static str),
}
