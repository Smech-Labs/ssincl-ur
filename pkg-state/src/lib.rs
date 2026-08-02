#![forbid(unsafe_code)]

mod error;
mod id;
mod index;
mod journal;
mod lock;
mod roots;
mod state;
mod transaction;

pub use error::Error;
pub use id::PackageId;
pub use roots::Roots;
pub use state::State;
pub use transaction::Transaction;

pub fn open(root: &std::path::Path) -> Result<State, Error> {
    State::open(root)
}

/// Open for reading without touching the store. See [`State::open_readonly`];
/// this is what a command that only answers questions should call, so it
/// works for an unprivileged user.
pub fn open_readonly(root: &std::path::Path) -> Result<State, Error> {
    State::open_readonly(root)
}

const INSTALLED_DIR: &str = "installed";
const STAGING_DIR: &str = "installed.staging";
const INDEX_DIR: &str = "index";
const MANIFEST_FILE: &str = "manifest.toml";
const ROOTS_FILE: &str = "roots.toml";
const LOCK_FILE: &str = ".lock";
