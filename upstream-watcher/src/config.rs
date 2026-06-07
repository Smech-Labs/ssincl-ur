use std::path::PathBuf;
use std::time::Duration;

/// Configuration for a single upstream watch.
///
/// One `WatchConfig` corresponds to one upstream project, one
/// watched recipe. A watcher service typically holds many of these
/// and polls each on its own schedule.
#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub source_kind: SourceKind,
    /// Upstream feed/index URL. Interpretation depends on
    /// [`source_kind`](Self::source_kind); for example
    /// [`SourceKind::GithubReleases`] uses it as the API base.
    pub upstream_url: String,
    /// Per-upstream directory holding the watched `recipe.toml`.
    /// Read-only: the watcher never writes here. Its terminal
    /// directory name keys this upstream's state file under
    /// [`state_root`](Self::state_root).
    pub recipe_dir: PathBuf,
    /// Watcher-owned directory holding last-seen-version state,
    /// one `<name>.toml` per watched upstream (no in-memory cache
    /// affects correctness). Lives outside any recipe tree.
    pub state_root: PathBuf,
    pub poll_interval: Duration,
}

/// The kind of upstream release feed a [`WatchConfig`] points at.
///
/// Each variant carries the source-specific addressing detail. The
/// shared `upstream_url` on [`WatchConfig`] is the feed root; the
/// per-variant fields here narrow it to a specific project or
/// pattern.
#[derive(Debug, Clone)]
pub enum SourceKind {
    /// GitHub releases API for `owner/repo`.
    GithubReleases { repo: String },
    /// GitLab releases API for a project path or numeric id.
    GitlabReleases { project: String },
    /// release-monitoring.org (Anitya) entry for `distro` + `package`.
    ReleaseMonitoringOrg { distro: String, package: String },
    /// FTP / HTTP directory index; `version_regex` selects version
    /// strings from filenames. Stored as a string until the polling
    /// backend lands and the regex is compiled once at watch start.
    FtpIndex { url: String, version_regex: String },
    /// RSS feed with an XPath expression picking the version field.
    Rss { url: String, version_xpath: String },
}
