# upstream-watcher

**Layer:** Ops infrastructure
**Sizing:** M (~5 weeks)
**Status:** Not started

## Purpose

Polls upstream release feeds (release-monitoring.org, GitHub/GitLab releases, FTP indices, RSS) and opens PRs against per-upstream git trees with a bumped `recipe.toml` (the [recipe] version + release and the primary [[source]] url + sha256, all in one contiguous diff at the top of the file). Fully automated; humans review the resulting PR diffs.

## Position in architecture

- **Depends on:** autobuilder-core (CLI; the watcher invokes it via subprocess on PR creation).
- **Depended on by:** the maintainer workflow -- upstream releases -> bot opens PR -> CI runs autobuilder -> maintainer reviews diff.

## Public API surface (CLI / service config)

```rust
pub struct WatchConfig {
    pub source_kind: SourceKind,
    pub upstream_url: Url,
    pub git_tree: PathBuf,
    pub poll_interval: Duration,
}

pub enum SourceKind {
    GithubReleases { repo: String },
    GitlabReleases { project: String },
    ReleaseMonitoringOrg { distro: String, package: String },
    FtpIndex { url: Url, version_regex: Regex },
    Rss { url: Url, version_xpath: String },
}

pub fn watch(config: WatchConfig) -> Result<(), Error>;     // long-running service
pub fn poll_once(config: &WatchConfig) -> Result<Option<NewVersion>, Error>;
```

## Key invariants

- Stateless polling: no in-memory cache that affects correctness. State lives in the git tree (last-seen-version recorded in a metadata file).
- Idempotent: polling twice for the same version doesn't open two PRs.
- Rate-limited: respects upstream API rate limits (especially GitHub).
- Failures are observable (logged + reported); polling continues despite transient failures.

## Test requirements

- **Unit:** version comparison logic per source kind; new-version detection.
- **Integration:** real polls against test upstreams (GitHub releases test repo, FTP index fixture).
- **Edge cases:** version-string oddities (release candidates, date-stamped, hash-suffixed); rate-limiting backoff.

## Acceptance criteria for MVP

- [ ] All source-kind types work end-to-end.
- [ ] PR opening via gitea/forgejo/gitlab API works.
- [ ] Idempotent on repeated polls.
- [ ] Rate-limiting respected.
- [ ] Coverage >=85%.

## References

- release-monitoring.org: https://release-monitoring.org/
