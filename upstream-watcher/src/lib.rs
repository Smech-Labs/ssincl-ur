#![forbid(unsafe_code)]
//! Upstream release-feed watcher for the Ur Project.
//!
//! Polls upstream release feeds (release-monitoring.org, GitHub /
//! GitLab releases, FTP directory indices, RSS) on a configured
//! interval and, on an observed new version, produces a bumped
//! `recipe.toml` candidate for the designer (handoff via the
//! designer-mcp tool surface). The designer's existing machinery
//! builds, gates, and human-reviews the candidate; the watcher
//! never writes the canonical recipe tree.
//!
//! [`poll_once`] is live for GithubReleases and
//! ReleaseMonitoringOrg (Anitya); the parked source-kind backends
//! (GitlabReleases, FtpIndex, Rss) return [`Error::NotImplemented`]
//! until a recipe needs one. The [`watch`] loop drives the full
//! pipeline (poll -> fetch + hash -> bump -> designer handoff) for
//! every entry in a [`watchfile`] config, each on its own interval
//! with failure backoff.
//!
//! Authoritative spec: `docs/components/upstream-watcher.md`.

mod anitya;
pub mod artifact;
pub mod branch;
pub mod bump;
mod config;
mod cratesio;
pub mod curation;
pub mod db;
mod error;
mod fetcher;
pub mod generate;
mod github;
pub mod handoff;
mod index;
mod lua;
mod metacpan;
pub mod reconcile;
mod state;
pub mod status;
pub mod track;
mod version;
mod watch;
pub mod watchfile;

pub use config::{SourceKind, WatchConfig};
pub use error::Error;
pub use fetcher::{Fetcher, HttpResponse, UreqFetcher, github_token_from_env};
pub use state::{
    FileStore, LastSeenStore, TreeState, default_state_root, load as load_state, state_path,
    store as store_state,
};
pub use track::Track;
/// Compile-check a per-recipe Lua snippet (track predicate, version
/// pack/unpack) without running it, so the CLI rejects a bad one at
/// assign time rather than on the next poll.
pub use lua::validate as validate_lua;
pub use version::NewVersion;
/// Compile-check an index `pattern` (regex with one version capture).
pub fn validate_index_pattern(pattern: &str, index_url: &str) -> Result<(), Error> {
    index::compile(pattern, index_url).map(|_| ())
}
pub use branch::BranchEvidence;
pub use watch::{
    Outcome, Report, Scheduler, assess_bump, bump_to_version, bump_to_version_store, observe,
    bump_to_version_with, latest_of, poll_once, poll_once_store, poll_once_with, submit_once, submit_once_store,
    submit_once_with, watch, watch_db,
};
pub use status::StatusRecord;
pub use curation::{ImportReport, export_curation, import_curation};
pub use reconcile::{
    ReconcileReport, ServiceDefaults, import_file_state, reconcile, watch_entry,
};
pub use watchfile::{Coverage, WatchEntry, WatchSet, coverage};
