#![forbid(unsafe_code)]
//! Upstream release-feed watcher for urlinux.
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
//! ReleaseMonitoringOrg (Anitya); the other source-kind backends,
//! the designer handoff, and the [`watch`] loop return
//! [`Error::NotImplemented`] until they land.
//!
//! Authoritative spec: `docs/components/upstream-watcher.md`.

mod anitya;
pub mod artifact;
pub mod bump;
mod config;
mod error;
mod fetcher;
mod github;
pub mod handoff;
mod state;
mod version;
mod watch;

pub use config::{SourceKind, WatchConfig};
pub use error::Error;
pub use fetcher::{Fetcher, HttpResponse, UreqFetcher};
pub use state::{TreeState, load as load_state, state_path, store as store_state};
pub use version::NewVersion;
pub use watch::{poll_once, poll_once_with, watch};
