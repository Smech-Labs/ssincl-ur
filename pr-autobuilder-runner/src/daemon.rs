use crate::{Config, Error};

/// Top-level daemon handle. Owns the async runtime, the HTTP server,
/// the scheduler, and the supervised state of every in-flight worker.
///
/// Scaffold: [`Daemon::run`] returns [`Error::NotImplemented`]. The
/// implementing phase wires tokio + axum + the SQLite state store
/// behind this surface without changing the public API.
pub struct Daemon {
    config: Config,
}

impl Daemon {
    /// Build a daemon from a validated configuration. Validation
    /// failures (missing paths, unresolvable references between
    /// registries and stage repos, malformed keys) surface as
    /// [`Error::ConfigInvalid`].
    ///
    /// Scaffold: no validation beyond what [`crate::load_config`]
    /// already did at parse time.
    pub fn from_config(config: Config) -> Result<Daemon, Error> {
        Ok(Daemon { config })
    }

    /// Run the daemon to completion. Blocks the calling thread; returns
    /// when the daemon receives a shutdown signal or hits a fatal error.
    ///
    /// Scaffold: returns [`Error::NotImplemented`].
    pub fn run(self) -> Result<(), Error> {
        let _ = self.config;
        Err(Error::NotImplemented)
    }
}
