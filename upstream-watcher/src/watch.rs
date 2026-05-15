use crate::config::{SourceKind, WatchConfig};
use crate::error::Error;
use crate::state::{TreeState, load};
use crate::version::NewVersion;

/// Run the watcher as a long-lived service: poll forever on the
/// configured interval, opening PRs when a new version appears.
///
/// Scaffold: returns [`Error::NotImplemented`] -- the per-iteration
/// flow (sleep, poll_once, PR-open, persist state) lands once the
/// PR-opening backend exists.
pub fn watch(_config: WatchConfig) -> Result<(), Error> {
    Err(Error::NotImplemented)
}

/// Poll the configured upstream exactly once.
///
/// Loads the per-tree last-seen-version state, dispatches to the
/// source-kind backend to ask "what version is upstream right
/// now?", and returns `Ok(Some(_))` iff the observed version
/// differs from the recorded last-seen. Returns `Ok(None)` when
/// upstream is unchanged or no version was observable.
///
/// "Differs from last-seen" is intentionally string-equality for
/// the moment: it over-fires on a regression (upstream rolled back)
/// and never under-fires. A proper ordered comparator replaces this
/// once the upstream-version corpus exists to calibrate against.
///
/// State is *not* persisted here -- this function is read-only.
/// The caller decides whether to open a PR and, on success, records
/// the new `last_seen` via [`crate::store_state`].
pub fn poll_once(config: &WatchConfig) -> Result<Option<NewVersion>, Error> {
    let prior = load(&config.git_tree)?;
    let observed = poll_source(&config.source_kind, &config.upstream_url)?;
    Ok(filter_new(prior.as_ref(), observed))
}

fn poll_source(
    source_kind: &SourceKind,
    _upstream_url: &str,
) -> Result<Option<NewVersion>, Error> {
    match source_kind {
        SourceKind::GithubReleases { .. }
        | SourceKind::GitlabReleases { .. }
        | SourceKind::ReleaseMonitoringOrg { .. }
        | SourceKind::FtpIndex { .. }
        | SourceKind::Rss { .. } => Err(Error::NotImplemented),
    }
}

fn filter_new(
    prior: Option<&TreeState>,
    observed: Option<NewVersion>,
) -> Option<NewVersion> {
    let observed = observed?;
    match prior {
        Some(p) if p.last_seen == observed.raw => None,
        _ => Some(observed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::Duration;
    use tempfile::tempdir;

    use crate::state::{TreeState, store};

    fn cfg(git_tree: PathBuf) -> WatchConfig {
        WatchConfig {
            source_kind: SourceKind::GithubReleases { repo: "x/y".into() },
            upstream_url: "https://api.github.com".into(),
            git_tree,
            poll_interval: Duration::from_secs(60),
        }
    }

    #[test]
    fn poll_once_reads_state_before_dispatching_backend() {
        // Corrupt state.toml -> Parse error must surface (proves
        // state load happens before the NotImplemented dispatch).
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join(".upstream-watcher");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(state_dir.join("state.toml"), "= broken").unwrap();
        let err = poll_once(&cfg(dir.path().into())).unwrap_err();
        assert!(matches!(err, Error::Parse { .. }), "{err:?}");
    }

    #[test]
    fn poll_once_dispatches_to_backend_when_state_loads_clean() {
        // No state file: load returns None, dispatch returns
        // NotImplemented from the source-kind stub.
        let dir = tempdir().unwrap();
        let err = poll_once(&cfg(dir.path().into())).unwrap_err();
        assert!(matches!(err, Error::NotImplemented), "{err:?}");
    }

    #[test]
    fn poll_once_dispatches_with_prior_state_present() {
        let dir = tempdir().unwrap();
        store(dir.path(), &TreeState { last_seen: "1.0".into() }).unwrap();
        let err = poll_once(&cfg(dir.path().into())).unwrap_err();
        assert!(matches!(err, Error::NotImplemented), "{err:?}");
    }

    #[test]
    fn filter_new_drops_observed_matching_last_seen() {
        let prior = TreeState { last_seen: "1.2.3".into() };
        let observed = NewVersion {
            raw: "1.2.3".into(),
            artifact_url: "u".into(),
        };
        assert_eq!(filter_new(Some(&prior), Some(observed)), None);
    }

    #[test]
    fn filter_new_keeps_observed_differing_from_last_seen() {
        let prior = TreeState { last_seen: "1.2.3".into() };
        let observed = NewVersion {
            raw: "1.2.4".into(),
            artifact_url: "u".into(),
        };
        assert_eq!(filter_new(Some(&prior), Some(observed.clone())), Some(observed));
    }

    #[test]
    fn filter_new_keeps_observed_when_no_prior_state() {
        let observed = NewVersion {
            raw: "0.1".into(),
            artifact_url: "u".into(),
        };
        assert_eq!(filter_new(None, Some(observed.clone())), Some(observed));
    }

    #[test]
    fn filter_new_returns_none_when_backend_observed_nothing() {
        let prior = TreeState { last_seen: "1.0".into() };
        assert_eq!(filter_new(Some(&prior), None), None);
        assert_eq!(filter_new(None, None), None);
    }
}
