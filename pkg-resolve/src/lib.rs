#![forbid(unsafe_code)]

mod error;
mod index;
mod version;

pub use error::{Conflict, ResolutionError};
pub use index::{PackageId, PackageSpec, RepoIndex, StateView};
pub use version::{VersionConstraint, vercmp};
