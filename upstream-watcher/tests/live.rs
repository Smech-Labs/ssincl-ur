//! Layer-2 validation: real polls against real upstreams. Every
//! test here is `#[ignore]` so `cargo test` stays offline; run them
//! deliberately when network is available:
//!
//!   cargo test -p upstream-watcher -- --ignored
//!
//! `record_backend_fixtures` re-records the offline fixtures that
//! `recorded.rs` replays (tests/data/recorded/); review the diff.

mod common;

use std::time::Duration;

use tempfile::tempdir;
use upstream_watcher::{SourceKind, WatchConfig, observe_with, poll_once, poll_once_with};

#[test]
#[ignore = "network: re-records tests/data/recorded from every live backend"]
fn record_backend_fixtures() {
    let scratch = tempdir().unwrap();
    for case in common::cases() {
        let rec = common::Record::new(common::recorded_dir().join(case.name));
        let cfg = common::config(&case, scratch.path());
        poll_once_with(&cfg, &rec).unwrap_or_else(|e| panic!("{}: poll: {e}", case.name));
        observe_with(&cfg, &rec).unwrap_or_else(|e| panic!("{}: history: {e}", case.name));
    }
}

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

#[test]
#[ignore = "network: polls fastapi.metacpan.org"]
fn metacpan_live() {
    // Class-Inspector: pinned at 1.36 in Common, last released 2019, so the
    // assertion below is stable. What matters is the artifact url -- the
    // author triple (/P/PL/PLICEASE/) is exactly what no url deriver can
    // guess, and getting it from the API is the reason this backend exists.
    let dir = tempdir().unwrap();
    let cfg = WatchConfig {
        source_kind: SourceKind::MetaCpan {
            distribution: "Class-Inspector".into(),
        },
        upstream_url: "https://fastapi.metacpan.org".into(),
        recipe_dir: dir.path().join("perl-Class-Inspector"),
        state_root: dir.path().join("state"),
        poll_interval: Duration::from_secs(0),
    };
    let v = poll_once(&cfg).expect("poll").expect("Class-Inspector is released");
    assert!(!v.raw.is_empty());
    assert!(
        v.artifact_url.contains("/authors/id/"),
        "not a CPAN archive url: {}",
        v.artifact_url
    );
    assert!(
        v.artifact_url.ends_with(&format!("Class-Inspector-{}.tar.gz", v.raw)),
        "url does not name the observed version: {} / {}",
        v.artifact_url,
        v.raw
    );
}
