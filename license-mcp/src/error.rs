use thiserror::Error;

/// Errors surfaced by license-mcp. The variants here are the
/// scaffold seed; new variants land as the scan engine, journal
/// schema, and MCP tool dispatch fill in.
#[derive(Debug, Error)]
pub enum Error {
    /// Catch-all for the scaffold phase; real variants replace
    /// these as the implementation slices land.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),

    #[error("io {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}
