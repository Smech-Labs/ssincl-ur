use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o error on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse schedule {path}: {source}")]
    ParseSchedule {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("failed to parse outcomes {path}: {source}")]
    ParseOutcomes {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error("crate '{name}' is not declared in the schedule")]
    UnknownCrate { name: String },

    #[error("crate '{name}' has no mutants in outcomes (cargo-mutants ran 0 testable mutants -- is the package name correct, or are all mutants Unviable?)")]
    NoMutants { name: String },

    #[error("schedule {path} declares no [[crate]] entries; an empty gate passes nothing")]
    EmptySchedule { path: PathBuf },

    #[error("crate '{name}' is declared more than once in the schedule")]
    DuplicateCrate { name: String },

    #[error("kill_rate_target for crate '{name}' is {value}; must be in 0..=100")]
    InvalidTarget { name: String, value: u32 },
}
