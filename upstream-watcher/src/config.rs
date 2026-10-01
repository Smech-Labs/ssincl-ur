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
    /// crates.io registry entry for a crate. The API reports the crate's
    /// newest stable version directly (like GitHub's `releases/latest`), so
    /// no history comparator is needed.
    CratesIo { crate_name: String },
    /// MetaCPAN entry for a CPAN distribution (`Class-Inspector`, not the
    /// module name `Class::Inspector`). Unlike every other backend the
    /// artifact url here is not derivable from the version -- it is filed
    /// under the uploading author's id -- so the poll answer carries the
    /// real `download_url`.
    MetaCpan { distribution: String },
}

impl SourceKind {
    /// The feed root a [`WatchConfig`] uses when no explicit
    /// `upstream_url` override is configured.
    pub fn default_api_base(&self) -> &str {
        match self {
            SourceKind::GithubReleases { .. } => "https://api.github.com",
            SourceKind::GitlabReleases { .. } => "https://gitlab.com",
            SourceKind::ReleaseMonitoringOrg { .. } => "https://release-monitoring.org",
            SourceKind::CratesIo { .. } => "https://crates.io",
            SourceKind::MetaCpan { .. } => "https://fastapi.metacpan.org",
            SourceKind::FtpIndex { url, .. } | SourceKind::Rss { url, .. } => url,
        }
    }

    /// Human provenance string recorded on the designer's target row
    /// (which feed observed the version).
    pub fn provenance(&self) -> String {
        match self {
            SourceKind::GithubReleases { repo } => {
                format!("https://github.com/{repo} (releases)")
            }
            SourceKind::GitlabReleases { project } => {
                format!("https://gitlab.com/{project} (releases)")
            }
            SourceKind::ReleaseMonitoringOrg { distro, package } => {
                format!("https://release-monitoring.org/ ({distro} package {package})")
            }
            SourceKind::FtpIndex { url, .. } => format!("{url} (directory index)"),
            SourceKind::Rss { url, .. } => format!("{url} (rss)"),
            SourceKind::CratesIo { crate_name } => {
                format!("https://crates.io/crates/{crate_name} (crates.io)")
            }
            SourceKind::MetaCpan { distribution } => {
                format!("https://metacpan.org/dist/{distribution} (metacpan)")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_source_kind_names_its_feed_and_provenance() {
        let cases = [
            (SourceKind::GithubReleases { repo: "o/r".into() }, "https://api.github.com", "https://github.com/o/r (releases)"),
            (SourceKind::GitlabReleases { project: "g/p".into() }, "https://gitlab.com", "https://gitlab.com/g/p (releases)"),
            (
                SourceKind::ReleaseMonitoringOrg { distro: "Fedora".into(), package: "gnupg2".into() },
                "https://release-monitoring.org",
                "https://release-monitoring.org/ (Fedora package gnupg2)",
            ),
            (SourceKind::CratesIo { crate_name: "serde".into() }, "https://crates.io", "https://crates.io/crates/serde (crates.io)"),
            (
                SourceKind::MetaCpan { distribution: "Class-Inspector".into() },
                "https://fastapi.metacpan.org",
                "https://metacpan.org/dist/Class-Inspector (metacpan)",
            ),
            (
                SourceKind::FtpIndex { url: "https://h/d/".into(), version_regex: "x-(.*)".into() },
                "https://h/d/",
                "https://h/d/ (directory index)",
            ),
            (SourceKind::Rss { url: "https://h/feed".into(), version_xpath: "//v".into() }, "https://h/feed", "https://h/feed (rss)"),
        ];
        for (kind, base, prov) in cases {
            assert_eq!(kind.default_api_base(), base);
            assert_eq!(kind.provenance(), prov);
        }
    }
}
