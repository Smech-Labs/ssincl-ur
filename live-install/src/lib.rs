//! The installer on the live medium.
//!
//! Design: [`docs/design/installer.md`](../../docs/design/installer.md).
//! Spec: [`docs/components/live-install.md`](../../docs/components/live-install.md).
//!
//! Everything that can fail lives here rather than in the GUI, which is a
//! feature flag and a shell. [`probe::verdict`] holds every eligibility rule,
//! [`seed`] every rule about what reaches the disk, and [`state`] the wizard's
//! transitions -- all three pure enough to test without a display, a disk, or
//! privilege.

use std::path::{Path, PathBuf};

pub mod plan;
pub mod probe;
pub mod profile;
pub mod seed;
pub mod state;
#[cfg(feature = "gui")]
pub mod ui;

pub use probe::{Disk, Verdict};
pub use profile::Profile;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("profile: {0}")]
    Profile(String),
    #[error("seed: {0}")]
    Seed(String),
}

impl Error {
    pub(crate) fn io(path: &Path, source: std::io::Error) -> Self {
        Error::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}
