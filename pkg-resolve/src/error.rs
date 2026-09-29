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

    // Holding an id with nothing installed pins nothing; reject so the
    // operator is not misled.
    #[error("hold on not-installed package: '{0}' is not present in state; there is nothing to pin")]
    HoldOnNonInstalled(PackageId),

    #[error("contradictory goals: '{0}' is both removed and installed")]
    ContradictoryGoals(PackageId),

    #[error(
        "cannot remove '{being_removed}': '{dependent}' still requires '{requirement}'"
    )]
    DependentBlocksRemoval {
        being_removed: PackageId,
        dependent: PackageId,
        requirement: String,
    },

    #[error(
        "cannot replace '{being_replaced}': '{dependent}' still requires '{requirement}'"
    )]
    DependentBlocksReplacement {
        being_replaced: PackageId,
        dependent: PackageId,
        requirement: String,
    },
}

impl ResolutionError {
    /// Whether `--force` may override this refusal on an inferred edge;
    /// see the component doc's "Forced resolution".
    pub fn is_relaxable(&self) -> bool {
        matches!(
            self,
            ResolutionError::Conflict(_)
                | ResolutionError::DependentBlocksRemoval { .. }
                | ResolutionError::DependentBlocksReplacement { .. }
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
        // A one-party failure must not name the requirer as its own blocker.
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
                let have = if available.is_empty() { "(none)".to_string() } else { available.join(", ") };
                write!(f, "no available version matches '{}'; have: {}", constraint, have)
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
