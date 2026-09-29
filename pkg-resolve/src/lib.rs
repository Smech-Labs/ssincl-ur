//! Dependency resolver: goals in, [`Closure`] out. Semantics, including why
//! there is no downgrade goal, are in docs/components/pkg-resolve.md.

#![forbid(unsafe_code)]

mod error;
mod index;
mod resolver;
mod version;

pub use error::{Conflict, ConflictReason, ResolutionError};
pub use index::{PackageId, PackageSpec, RepoIndex, Selected, StateView};
pub use resolver::{Closure, Goal, ResolveMode, Resolver};
pub use version::{VersionConstraint, cmp_nvr, parse_release, vercmp};

pub fn from_repo(repo: &RepoIndex) -> Resolver<'_> {
    Resolver::from_repo(repo)
}

pub fn from_state(state: &StateView) -> Resolver<'_> {
    Resolver::from_state(state)
}

pub fn from_both<'a>(repo: &'a RepoIndex, state: &'a StateView) -> Resolver<'a> {
    Resolver::from_both(repo, state)
}
