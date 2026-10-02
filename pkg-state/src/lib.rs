//! Transactional metadata store for installed packages, with a history
//! record per committed transaction; see docs/design/history.md.

#![forbid(unsafe_code)]

mod error;
#[cfg(feature = "fuzz")]
pub mod fuzz;
mod history;
mod id;
mod index;
mod journal;
mod lock;
mod roots;
mod state;
mod transaction;

pub use error::Error;
pub use history::{
    Action, Build, Change, Entry, History, PruneReport, Record, Retention, RootsDelta, RootsEdit,
    Snapshot, TxnContext, state_digest,
};
pub use id::PackageId;
pub use roots::Roots;
pub use state::State;
pub use transaction::Transaction;

pub fn open(root: &std::path::Path) -> Result<State, Error> {
    State::open(root)
}

/// Open for reading without touching the store: no lock, no writes, and the
/// last coherent committed state rather than whatever the tree happens to
/// hold mid-commit. See [`State::open_readonly`]. This is what a command that
/// only answers questions should call, so it works for an unprivileged user.
pub fn open_readonly(root: &std::path::Path) -> Result<State, Error> {
    State::open_readonly(root)
}

const INSTALLED_DIR: &str = "installed";
const STAGING_DIR: &str = "installed.staging";
const MANIFEST_FILE: &str = "manifest.toml";
const ROOTS_FILE: &str = "roots.toml";
const LOCK_FILE: &str = ".lock";
