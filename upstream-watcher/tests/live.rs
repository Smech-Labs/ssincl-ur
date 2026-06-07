//! Layer-2 validation: real polls against real upstreams. Every
//! test here is `#[ignore]` so `cargo test` stays offline; run them
//! deliberately when network is available:
//!
//!   cargo test -p upstream-watcher -- --ignored

use std::time::Duration;

use tempfile::tempdir;
use upstream_watcher::{SourceKind, WatchConfig, poll_once};

#[test]
#[ignore = "network: polls api.github.com"]
fn github_releases_live() {
    // rhash/RHash: stable upstream already in the dev registry.
    let dir = tempdir().unwrap();
    let cfg = WatchConfig {
        source_kind: SourceKind::GithubReleases {
            repo: "rhash/RHash".into(),
        },
        upstream_url: "https://api.github.com".into(),
        recipe_dir: dir.path().join("rhash"),
        state_root: dir.path().join("state"),
        poll_interval: Duration::from_secs(0),
    };
    let v = poll_once(&cfg)
        .expect("poll")
        .expect("rhash has published releases");
    assert!(!v.raw.is_empty());
    assert!(v.artifact_url.starts_with("https://"), "{}", v.artifact_url);
}
