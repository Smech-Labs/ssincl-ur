use crate::config::WatchConfig;
use crate::error::Error;
use crate::version::NewVersion;

/// Run the watcher as a long-lived service: poll forever on the
/// configured interval, opening PRs when a new version appears.
///
/// Scaffold: returns [`Error::NotImplemented`].
pub fn watch(_config: WatchConfig) -> Result<(), Error> {
    Err(Error::NotImplemented)
}

/// Poll the configured upstream exactly once.
///
/// Returns `Ok(Some(_))` when a version newer than the last-seen
/// version recorded in the git tree is observed, `Ok(None)` when
/// the upstream is unchanged.
///
/// Scaffold: returns [`Error::NotImplemented`].
pub fn poll_once(_config: &WatchConfig) -> Result<Option<NewVersion>, Error> {
    Err(Error::NotImplemented)
}
