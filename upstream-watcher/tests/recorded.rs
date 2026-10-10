//! One recorded real response set per live backend (tests/data/recorded,
//! taken 2026-10-10 and re-recorded by `live.rs`'s
//! `record_backend_fixtures`), parsed offline through the real poll and
//! history paths. Catches a parser change that no longer reads what an
//! upstream actually sends; drift in the upstream itself is the live
//! tests' job.

mod common;

use upstream_watcher::{NewVersion, observe_with, poll_once_with};

fn replay(name: &str) -> (NewVersion, Vec<String>) {
    let case = common::cases().into_iter().find(|c| c.name == name).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let fetcher = common::Replay::load(&common::recorded_dir().join(name));
    let cfg = common::config(&case, scratch.path());
    let latest = poll_once_with(&cfg, &fetcher)
        .unwrap_or_else(|e| panic!("{name}: poll: {e}"))
        .unwrap_or_else(|| panic!("{name}: poll saw no version"));
    let history = observe_with(&cfg, &fetcher).unwrap_or_else(|e| panic!("{name}: history: {e}"));
    assert!(fetcher.misses.lock().unwrap().is_empty(), "{name}: unrecorded urls {:?}", fetcher.misses);
    assert!(history.contains(&latest.raw), "{name}: {} not in history {history:?}", latest.raw);
    (latest, history)
}

#[test]
fn github_releases_recording() {
    let (latest, history) = replay("github");
    assert_eq!(latest.raw, "v1.4.6");
    assert_eq!(latest.artifact_url, "https://api.github.com/repos/rhash/RHash/tarball/v1.4.6");
    assert_eq!(history.len(), 22);
    assert_eq!(history[..3], ["v1.4.6", "v1.4.5", "v1.4.4"]);
}

#[test]
fn anitya_recording() {
    let (latest, history) = replay("anitya");
    assert_eq!(latest.raw, "710");
    assert_eq!(latest.artifact_url, "https://gnu.org/s/less/");
    assert_eq!(history.len(), 101);
    assert_eq!(history[..3], ["710", "704", "702"]);
}

#[test]
fn ftp_index_recording() {
    let (latest, history) = replay("index");
    assert_eq!(latest.raw, "2.25");
    assert_eq!(latest.artifact_url, "https://ftp.gnu.org/gnu/which/which-2.25.tar.gz");
    assert_eq!(history.len(), 32);
    assert!(history.iter().all(|v| v.starts_with("2.")), "{history:?}");
}

#[test]
fn crates_io_recording() {
    let (latest, history) = replay("cratesio");
    assert_eq!(latest.raw, "1.0.5");
    assert_eq!(latest.artifact_url, "https://crates.io/api/v1/crates/cfg-if/1.0.5/download");
    assert_eq!(history.len(), 17);
    assert_eq!(history[..3], ["1.0.5", "1.0.4", "1.0.3"]);
}

#[test]
fn metacpan_recording() {
    let (latest, history) = replay("metacpan");
    assert_eq!(latest.raw, "1.36");
    assert_eq!(
        latest.artifact_url,
        "https://cpan.metacpan.org/authors/id/P/PL/PLICEASE/Class-Inspector-1.36.tar.gz"
    );
    assert_eq!(history.len(), 32);
    assert_eq!(history[..3], ["1.36", "1.34", "1.32"]);
}
