#![forbid(unsafe_code)]
//! Upstream release-feed watcher for urlinux.
//!
//! Polls upstream release feeds (release-monitoring.org, GitHub /
//! GitLab releases, FTP directory indices, RSS) on a configured
//! interval and opens PRs against per-upstream git trees with a
//! bumped `recipe.toml`. Fully automated; humans review the
//! resulting PR diffs.
//!
//! Status: scaffold. Public types are pinned so the surface is
//! stable for early consumers; [`watch`] and [`poll_once`] return
//! [`Error::NotImplemented`] until each source-kind backend and the
//! PR-opening path land.
//!
//! Authoritative spec: `docs/components/upstream-watcher.md`.

pub mod artifact;
pub mod bump;
mod config;
mod error;
mod fetcher;
mod forge;
mod github;
mod state;
mod version;
mod watch;

pub use config::{SourceKind, WatchConfig};
pub use error::Error;
pub use fetcher::{Fetcher, HttpResponse, UreqFetcher};
pub use forge::{Forge, PrInfo, PrRequest, RecordingForge};
pub use state::{TreeState, load as load_state, state_path, store as store_state};
pub use version::NewVersion;
pub use watch::{poll_once, poll_once_with, watch};
