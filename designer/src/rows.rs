//! Strongly-typed row structs for every journal table.
//!
//! These are exact reflections of the SQL schema (one field per
//! column). Inserts use slimmer "new" variants that omit the ID and
//! timestamps; the journal populates those.

use crate::id::*;
use crate::model::*;

/// `closures` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closure {
    pub id: ClosureId,
    pub name: String,
    pub spec_path: String,
    pub state: ClosureState,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewClosure {
    pub name: String,
    pub spec_path: String,
}

/// `targets` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub id: TargetId,
    pub closure_id: ClosureId,
    pub name: String,
    pub upstream: String,
    pub topo_rank: i64,
    pub state: TargetState,
    pub attempts_used: i64,
    pub blocked_on: Option<BlockId>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTarget {
    pub closure_id: ClosureId,
    pub name: String,
    pub upstream: String,
    pub topo_rank: i64,
}

/// `attempts` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    pub id: AttemptId,
    pub target_id: TargetId,
    pub parent_id: Option<AttemptId>,
    pub recipe_path: String,
    pub mutation: String,
    pub rule_id: Option<RuleId>,
    pub run_id: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub verdict: Option<AttemptVerdict>,
    pub error_excerpt: Option<String>,
    pub log_path: Option<String>,
    pub budget_class: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAttempt {
    pub target_id: TargetId,
    pub parent_id: Option<AttemptId>,
    pub recipe_path: String,
    pub mutation: String,
    pub rule_id: Option<RuleId>,
    pub budget_class: Option<String>,
}

/// `proposals` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub id: ProposalId,
    pub target_id: TargetId,
    pub winning_attempt_id: AttemptId,
    pub rationale: String,
    pub state: ProposalState,
    pub created_at: String,
    pub decided_at: Option<String>,
    pub decided_by: Option<String>,
    pub decision_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewProposal {
    pub target_id: TargetId,
    pub winning_attempt_id: AttemptId,
    pub rationale: String,
}

/// `blocks` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub id: BlockId,
    pub target_id: Option<TargetId>,
    pub closure_id: Option<ClosureId>,
    pub kind: BlockKind,
    pub summary: String,
    pub detail: String,
    /// JSON: `["<attempt-ulid>", ...]`. Stored as a string; callers
    /// can parse if they need typed access.
    pub attempts_ladder: String,
    pub state: BlockState,
    pub created_at: String,
    pub resolved_at: Option<String>,
    pub resolved_by: Option<String>,
    pub resolution: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewBlock {
    pub target_id: Option<TargetId>,
    pub closure_id: Option<ClosureId>,
    pub kind: BlockKind,
    pub summary: String,
    pub detail: String,
    pub attempts_ladder: String,
}
