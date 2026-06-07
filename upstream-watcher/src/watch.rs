use crate::anitya;
use crate::config::{SourceKind, WatchConfig};
use crate::error::Error;
use crate::fetcher::{Fetcher, UreqFetcher};
use crate::github;
use crate::state::{TreeState, load};
use crate::version::NewVersion;

/// Run the watcher as a long-lived service: poll forever on the
/// configured interval, submitting a bump candidate to the designer
/// when a new version appears.
///
/// Scaffold: returns [`Error::NotImplemented`] -- the per-iteration
/// flow (sleep, poll_once, fetch + hash, bump, designer handoff,
/// persist state) lands once the designer-mcp client exists.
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
/// The caller decides whether to submit a bump candidate to the
/// designer and, on success, records the new `last_seen` via
/// [`crate::store_state`].
pub fn poll_once(config: &WatchConfig) -> Result<Option<NewVersion>, Error> {
    let fetcher = UreqFetcher::new();
    poll_once_with(config, &fetcher)
}

/// Variant of [`poll_once`] that takes an explicit [`Fetcher`].
/// Used internally by `poll_once` (with [`UreqFetcher`]) and by
/// tests (with a mock fetcher) so the network never touches a
/// `cargo test` run.
pub fn poll_once_with(
    config: &WatchConfig,
    fetcher: &dyn Fetcher,
) -> Result<Option<NewVersion>, Error> {
    let name = upstream_name(config)?;
    let prior = load(&config.state_root, name)?;
    let observed = poll_source(&config.source_kind, &config.upstream_url, fetcher)?;
    Ok(filter_new(prior.as_ref(), observed))
}

/// The state-file key for this watch: the recipe dir's terminal
/// directory name, which by registry convention is the recipe name.
fn upstream_name(config: &WatchConfig) -> Result<&str, Error> {
    config
        .recipe_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::RecipeDirName {
            path: config.recipe_dir.clone(),
        })
}

fn poll_source(
    source_kind: &SourceKind,
    upstream_url: &str,
    fetcher: &dyn Fetcher,
) -> Result<Option<NewVersion>, Error> {
    match source_kind {
        SourceKind::GithubReleases { repo } => github::poll(upstream_url, repo, fetcher),
        SourceKind::ReleaseMonitoringOrg { distro, package } => {
            anitya::poll(upstream_url, distro, package, fetcher)
        }
        SourceKind::GitlabReleases { .. }
        | SourceKind::FtpIndex { .. }
        | SourceKind::Rss { .. } => Err(Error::NotImplemented),
    }
}

fn filter_new(prior: Option<&TreeState>, observed: Option<NewVersion>) -> Option<NewVersion> {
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
    use std::sync::Mutex;
    use std::time::Duration;
    use tempfile::tempdir;

    use crate::fetcher::HttpResponse;
    use crate::state::{TreeState, store};

    struct MockFetcher {
        response: Mutex<Option<HttpResponse>>,
    }

    impl MockFetcher {
        fn new(status: u16, body: &str) -> Self {
            Self {
                response: Mutex::new(Some(HttpResponse {
                    status,
                    body: body.into(),
                })),
            }
        }
    }

    impl Fetcher for MockFetcher {
        fn get(&self, _url: &str) -> Result<HttpResponse, Error> {
            Ok(self.response.lock().unwrap().take().expect("called twice"))
        }
    }

    fn github_cfg(base: &std::path::Path) -> WatchConfig {
        WatchConfig {
            source_kind: SourceKind::GithubReleases {
                repo: "owner/repo".into(),
            },
            upstream_url: "https://api.github.com".into(),
            recipe_dir: base.join("repo"),
            state_root: base.join("state"),
            poll_interval: Duration::from_secs(60),
        }
    }

    fn gitlab_cfg(base: &std::path::Path) -> WatchConfig {
        WatchConfig {
            source_kind: SourceKind::GitlabReleases {
                project: "g/p".into(),
            },
            upstream_url: "https://gitlab.example".into(),
            recipe_dir: base.join("proj"),
            state_root: base.join("state"),
            poll_interval: Duration::from_secs(60),
        }
    }

    const RELEASE_OK: &str = r#"{
      "tag_name": "v1.2.3",
      "tarball_url": "https://api.github.com/repos/owner/repo/tarball/v1.2.3"
    }"#;

    #[test]
    fn poll_once_reads_state_before_dispatching_backend() {
        // Corrupt state file -> Parse error must surface (proves
        // state load happens before any fetcher call).
        let dir = tempdir().unwrap();
        let cfg = github_cfg(dir.path());
        std::fs::create_dir_all(&cfg.state_root).unwrap();
        std::fs::write(cfg.state_root.join("repo.toml"), "= broken").unwrap();
        // Fetcher should never be invoked -- this'd panic on .take()
        // a second time if we erroneously fell through to the call.
        let m = MockFetcher::new(500, "");
        let err = poll_once_with(&cfg, &m).unwrap_err();
        assert!(matches!(err, Error::Parse { .. }), "{err:?}");
    }

    #[test]
    fn poll_once_dispatches_to_github_backend() {
        let dir = tempdir().unwrap();
        let m = MockFetcher::new(200, RELEASE_OK);
        let v = poll_once_with(&github_cfg(dir.path()), &m).unwrap();
        assert_eq!(v.unwrap().raw, "v1.2.3");
    }

    #[test]
    fn poll_once_filters_against_prior_state() {
        let dir = tempdir().unwrap();
        let cfg = github_cfg(dir.path());
        store(
            &cfg.state_root,
            "repo",
            &TreeState {
                last_seen: "v1.2.3".into(),
            },
        )
        .unwrap();
        let m = MockFetcher::new(200, RELEASE_OK);
        assert_eq!(poll_once_with(&cfg, &m).unwrap(), None);
    }

    #[test]
    fn poll_once_state_is_keyed_by_recipe_dir_name() {
        // Same state root, different recipe dir -> prior state for
        // another upstream must not suppress this one.
        let dir = tempdir().unwrap();
        let cfg = github_cfg(dir.path());
        store(
            &cfg.state_root,
            "other-upstream",
            &TreeState {
                last_seen: "v1.2.3".into(),
            },
        )
        .unwrap();
        let m = MockFetcher::new(200, RELEASE_OK);
        let v = poll_once_with(&cfg, &m).unwrap();
        assert_eq!(v.unwrap().raw, "v1.2.3");
    }

    #[test]
    fn poll_once_rejects_nameless_recipe_dir() {
        let dir = tempdir().unwrap();
        let mut cfg = github_cfg(dir.path());
        cfg.recipe_dir = PathBuf::from("/");
        let m = MockFetcher::new(200, RELEASE_OK);
        let err = poll_once_with(&cfg, &m).unwrap_err();
        assert!(matches!(err, Error::RecipeDirName { .. }), "{err:?}");
    }

    #[test]
    fn poll_once_dispatches_to_anitya_backend() {
        let dir = tempdir().unwrap();
        let m = MockFetcher::new(
            200,
            r#"{"items": [{"name": "bash", "ecosystem": "e", "stable_version": "5.3"}]}"#,
        );
        let cfg = WatchConfig {
            source_kind: SourceKind::ReleaseMonitoringOrg {
                distro: "Fedora".into(),
                package: "bash".into(),
            },
            upstream_url: "https://release-monitoring.org".into(),
            recipe_dir: dir.path().join("bash"),
            state_root: dir.path().join("state"),
            poll_interval: Duration::from_secs(60),
        };
        let v = poll_once_with(&cfg, &m).unwrap();
        assert_eq!(v.unwrap().raw, "5.3");
    }

    #[test]
    fn poll_once_other_source_kinds_still_not_implemented() {
        let dir = tempdir().unwrap();
        let m = MockFetcher::new(200, "");
        let err = poll_once_with(&gitlab_cfg(dir.path()), &m).unwrap_err();
        assert!(matches!(err, Error::NotImplemented), "{err:?}");
    }

    #[test]
    fn filter_new_drops_observed_matching_last_seen() {
        let prior = TreeState {
            last_seen: "1.2.3".into(),
        };
        let observed = NewVersion {
            raw: "1.2.3".into(),
            artifact_url: "u".into(),
        };
        assert_eq!(filter_new(Some(&prior), Some(observed)), None);
    }

    #[test]
    fn filter_new_keeps_observed_differing_from_last_seen() {
        let prior = TreeState {
            last_seen: "1.2.3".into(),
        };
        let observed = NewVersion {
            raw: "1.2.4".into(),
            artifact_url: "u".into(),
        };
        assert_eq!(
            filter_new(Some(&prior), Some(observed.clone())),
            Some(observed)
        );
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
        let prior = TreeState {
            last_seen: "1.0".into(),
        };
        assert_eq!(filter_new(Some(&prior), None), None);
        assert_eq!(filter_new(None, None), None);
    }
}
