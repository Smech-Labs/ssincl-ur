use serde::{Deserialize, Serialize};

use crate::index::AffectedConsumers;
use crate::types::RecipeName;

/// Opaque job identifier. The dispatcher owns the namespace;
/// this crate just propagates ids through `RebuildJob::triggered_by`.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct JobId(pub String);

impl JobId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for JobId {
    fn from(s: String) -> Self {
        JobId(s)
    }
}

impl From<&str> for JobId {
    fn from(s: &str) -> Self {
        JobId(s.to_string())
    }
}

/// A rebuild job dispatched in response to an upstream ABI break.
///
/// Wire shape matches the dispatcher's normal `recipe-rebuild`
/// job, with two extra audit fields (`cause`, `triggered_by`)
/// the dispatcher records but doesn't otherwise interpret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebuildJob {
    pub recipe: RecipeName,
    /// Human-readable rationale recorded in the audit log.
    /// Conventional form: `abi-rebuild-of: <parent>@<ver>`.
    pub cause: String,
    /// The id of the build that produced the ABI-broken artifact.
    pub triggered_by: JobId,
    /// Cascade depth. 1 for jobs emitted in direct response to a
    /// human-initiated build; N+1 for a cascaded rebuild. The
    /// dispatcher caps cascade depth.
    pub depth: u32,
}

/// Build the rebuild-job list from a resolved consumer set.
///
/// Deterministic: jobs sorted by recipe name. Idempotent: each
/// recipe appears at most once even if multiple sonames hit it.
pub fn rebuild_jobs(
    affected: &AffectedConsumers,
    parent_job: JobId,
    parent_recipe: &RecipeName,
    parent_version: &str,
    depth: u32,
) -> Vec<RebuildJob> {
    let cause = format!(
        "abi-rebuild-of: {}@{}",
        parent_recipe.as_str(),
        parent_version
    );
    let mut jobs: Vec<RebuildJob> = affected
        .recipes
        .iter()
        .map(|recipe| RebuildJob {
            recipe: recipe.clone(),
            cause: cause.clone(),
            triggered_by: parent_job.clone(),
            depth,
        })
        .collect();
    jobs.sort_by(|a, b| a.recipe.cmp(&b.recipe));
    jobs
}
