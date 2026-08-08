//! Dependency resolver: goals in, [`Closure`] out.
//!
//! ### Reverting is not a goal
//!
//! There is deliberately no `Goal::Downgrade`, and there will not be one.
//! [`Goal::Converge`] already moves in every direction: it resolves the
//! artifact named by a digest and installs it over whatever is there, with no
//! comparison against the installed version. Converging onto an older build is
//! a downgrade; onto a newer one, an upgrade; onto an equal-N-V-R build from
//! another repo, neither. The direction is an OUTCOME of where the pointer
//! moved, never an input to the goal.
//!
//! `Goal::Upgrade` used to exist and encoded the opposite assumption
//! (max-over-repo, strictly-higher-than-installed). It was removed rather than
//! twinned with a `Downgrade`, because a directional pair re-introduces exactly
//! the asymmetry [`Goal::Converge`] exists to erase. `Install` with an exact
//! version constraint moves downward too, by the same mechanism.
//!
//! ### What revert still needs (not this crate's work)
//!
//! Resolving a revert is done. Making one *stick* is not, and none of it lives
//! here:
//!
//! - **Durability.** Nothing keeps a revert. The next `pkg upgrade` converges
//!   every installed package onto its repo pin and silently undoes the move.
//!   [`Goal::Hold`] is the in-crate half of the answer and is currently
//!   unreachable -- no CLI surface, no persistence. See `pkg-cli`'s
//!   `common::repos` for the local-pin-override design.
//! - **Naming the target.** Superseded N-V-Rs live in the repo's cold
//!   `archive.json`, not the current `targets.json`, so a revert needs the
//!   history index (`pkg-cli`'s `repo_index_for_history`).
//! - **A revert horizon.** Whether the old artifact still exists at all is a
//!   producer-side retention question. See `repo-server`.
//! - **Whole-system revert.** Needs a point to converge ONTO: a local
//!   transaction ledger (`pkg-state`) or a generation-stamped pin snapshot
//!   (`repo-server`). Given either, whole-system revert is just one `Converge`
//!   per entry -- no new resolver capability.
//!
//! One caveat this crate does own: converging a package downward does not
//! cascade to its dependencies. Requires are walked, but candidate selection
//! takes the highest match, so higher libraries usually still satisfy a lower
//! consumer. When they do not -- a lower build carrying an upper-bound require
//! against something newer that is installed -- resolution FAILS rather than
//! dragging the closure backwards. Refusing is intended; the caller widens the
//! revert by naming more packages.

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
