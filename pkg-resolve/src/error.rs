use thiserror::Error;

use crate::index::PackageId;

#[derive(Debug, Error, Clone)]
pub enum ResolutionError {
    #[error("no candidate satisfies '{constraint}' for '{name}'")]
    NoCandidate { name: String, constraint: String },

    #[error("constraint conflict: {0}")]
    Conflict(Conflict),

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

    #[error(
        "cannot remove '{being_removed}': '{dependent}' still requires '{requirement}'"
    )]
    DependentBlocksRemoval {
        being_removed: PackageId,
        dependent: PackageId,
        requirement: String,
    },
}

#[derive(Debug, Clone)]
pub struct Conflict {
    pub requirer: PackageId,
    pub requirement: String,
    pub conflicting: PackageId,
    pub reason: ConflictReason,
}

#[derive(Debug, Clone)]
pub enum ConflictReason {
    NoVersionMatches { available: Vec<String>, constraint: String },
    ExplicitConflict { conflict_expr: String },
    MissingProvider { missing: String },
}

impl std::fmt::Display for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
