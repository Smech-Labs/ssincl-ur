use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("n_rebuilds must be >= {min}; got {got}")]
    InsufficientRebuilds { min: u32, got: u32 },

    #[error("failed to create scratch directory for rebuild {rebuild_index}: {source}")]
    Scratch {
        rebuild_index: u32,
        #[source]
        source: std::io::Error,
    },

    #[error("rebuild {rebuild_index} failed: {source}; scratch trees kept: {kept_trees:?}")]
    BuildFailed {
        rebuild_index: u32,
        #[source]
        source: pkg_build::Error,
        kept_trees: Vec<std::path::PathBuf>,
    },
}
