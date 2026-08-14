use thiserror::Error;

use crate::index::PackageId;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ResolutionError {
    #[error("no candidate satisfies '{constraint}' for '{name}'")]
    NoCandidate { name: String, constraint: String },

    #[error("constraint conflict: {0}")]
    Conflict(Box<Conflict>),

    #[error("invalid version constraint '{0}'")]
    BadConstraint(String),

    #[error("invalid version '{0}'")]
    BadVersion(String),

    #[error("multi-installable disabled but multiple versions of '{0}' would be installed")]
    MultiVersionDisallowed(String),

    #[error("package not found: '{0}'")]
    NotFound(PackageId),

    #[error("hold violated: '{id}' must remain at version '{version}'")]
    HoldViolated { id: PackageId, version: String },

    // Goal::Hold(id) only has meaning when there is an installed instance
    // to pin. Spec (docs/components/pkg-resolve.md): "pins every installed
    // instance of `id`. No upgrades or removes of any instance may proceed
    // while the hold is in effect." Holding a not-yet-installed id pins
    // nothing -- silently accepting it lets the operator believe a future
    // Install will be blocked when it will not. Reject loudly so the
    // operator can either install first or remove the Hold from the
    // goals.
    #[error("hold on not-installed package: '{0}' is not present in state; there is nothing to pin")]
    HoldOnNonInstalled(PackageId),

    #[error(
        "cannot remove '{being_removed}': '{dependent}' still requires '{requirement}'"
    )]
    DependentBlocksRemoval {
        being_removed: PackageId,
        dependent: PackageId,
        requirement: String,
    },
}

impl ResolutionError {
    /// Whether `--force` may downgrade this refusal to a warning
    /// (`Resolver::resolve_forced`).
    ///
    /// The line is drawn at what force can actually deliver. A refusal
    /// about a *consequence* -- an edge that will be left dangling, a
    /// dependent that will be left broken -- describes damage the
    /// operator is entitled to accept. Everything else describes a
    /// request that cannot be carried out at all: `NotFound` and
    /// `NoCandidate` want bytes no repo has, `MultiVersionDisallowed`
    /// and `HoldOnNonInstalled` are incoherent as stated, and
    /// `BadConstraint` / `BadVersion` are malformed metadata. Forcing
    /// any of those produces nothing to install, so the flag would only
    /// be swapping a clear refusal for a confusing one.
    ///
    /// `HoldViolated` is the deliberate near-miss: it *is* a
    /// consequence refusal, and force still leaves it alone. A hold is
    /// a standing instruction the operator already gave; letting a
    /// later flag quietly outrank it is how a pin stops meaning
    /// anything. Release the hold -- that is a one-word command and an
    /// explicit change of mind.
    ///
    /// Note this predicate does not distinguish a goal's failure from
    /// an edge's; a `Conflict` looks the same either way. The caller
    /// supplies that context by only consulting it during the phases
    /// that walk inferred edges.
    pub fn is_relaxable(&self) -> bool {
        matches!(
            self,
            ResolutionError::Conflict(_) | ResolutionError::DependentBlocksRemoval { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub requirer: PackageId,
    pub requirement: String,
    pub conflicting: PackageId,
    pub reason: ConflictReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictReason {
    NoVersionMatches { available: Vec<String>, constraint: String },
    ExplicitConflict { conflict_expr: String },
    MissingProvider { missing: String },
}

impl std::fmt::Display for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A conflict needs two parties to read as one. Some failures have
        // only the requirer -- nothing provides the capability at all, or
        // the requirer's own id has no version in range -- and those set
        // `conflicting` to the requirer for want of anything better. Naming
        // it as the blocker then sends the operator hunting for a conflict
        // that does not exist ("why would xrandr/bin block itself?"), when
        // the answer is simply a missing package.
        if self.conflicting == self.requirer {
            return write!(f, "{} requires '{}': {}", self.requirer, self.requirement, self.reason);
        }
        write!(
            f,
            "{} requires '{}' but {} blocks it ({})",
            self.requirer, self.requirement, self.conflicting, self.reason
        )
    }
}

impl std::fmt::Display for ConflictReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConflictReason::NoVersionMatches { available, constraint } => {
                write!(f, "no available version matches '{}'; have: {}", constraint, available.join(", "))
            }
            ConflictReason::ExplicitConflict { conflict_expr } => {
                write!(f, "explicit conflict: {}", conflict_expr)
            }
            ConflictReason::MissingProvider { missing } => {
                write!(f, "no installed or candidate package provides '{}'", missing)
            }
        }
    }
}
