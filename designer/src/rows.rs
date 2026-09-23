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
    /// Free-form operator note. Populated by `closure_abandon`'s
    /// `reason` argument today; future closure_pause / resume may
    /// also write here. `None` for closures never decided on.
    pub note: Option<String>,
    /// Retention marker, orthogonal to `state`. `Some(ts)` once
    /// `closure_reap` has reclaimed the closure's on-disk iteration
    /// artifacts; `None` while they are still present (or never
    /// existed). Journal rows survive a reap, so this is a marker,
    /// not a tombstone -- and re-editing a recipe into the closure
    /// clears it via `revive_closure`, so a reaped closure comes back.
    pub reaped_at: Option<String>,
    /// Canonical registry this closure's promotions land in, resolved
    /// against the `[[registry]]` map in designer config at promote /
    /// landing / reconcile time. `None` means "use the instance
    /// default registry" -- the only value pre-multi-registry rows
    /// carry, and the default for single-registry deployments.
    pub registry: Option<String>,
    /// Operator-driven staged promotion. When true, accepting a
    /// proposal in this closure runs every promotion gate and advances
    /// the target to `Accepted` but writes nothing to canonical; the
    /// operator flushes the batch explicitly. False (the default) is
    /// the pre-existing promote-on-accept behaviour. See
    /// docs/design/staged-promotion.md.
    pub stage_mode: bool,
    /// The token sub whose designer-api request created the closure.
    /// `None` for closures made elsewhere or predating migration 0026;
    /// see docs/design/rbac.md "Closure ownership".
    pub created_by: Option<String>,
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
    /// Absolute path to a pre-existing recipe directory designer
    /// dispatches as-is. None until designer's recipe generator
    /// lands; today every dispatchable target carries this from
    /// either the closure.toml seed or `designer add-seed`.
    pub recipe_path: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    /// Who/what put this target into the closure. Defaults to
    /// `Operator` for rows seeded before the column existed.
    pub origin: Origin,
    /// Why: the origin-specific fact the proposal rationale prints
    /// after the origin token (CVE ids, the ABI capability vector, the
    /// consumer a dep was expanded for). `None` where the origin needs
    /// no qualifier, and for rows filed before the column existed. See
    /// [`crate::model::Attribution`].
    pub cause: Option<String>,
    /// The planned set this target belongs to, when a planner filed it
    /// (`rustplan:<digest>`). Members of one plan land all-or-none: see
    /// [`crate::promote::flush_closure`]. `None` for an ordinary target.
    pub plan_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTarget {
    pub closure_id: ClosureId,
    pub name: String,
    pub upstream: String,
    pub topo_rank: i64,
    pub recipe_path: Option<String>,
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
    /// Dispatcher worker job id of the single scratch job this attempt
    /// spawned. Recorded at finalize time so downstream readers can
    /// walk straight from `proposals.winning_attempt_id` to the
    /// scratch-published pkg-meta at `<scratch_root>/<job_id>/pkgs/...`.
    /// Carries `Some` once the attempt has dispatched and the
    /// dispatcher has returned the run's job list; `None` for pre-
    /// dispatch attempts and for attempts that errored before
    /// `submit_build` completed.
    pub job_id: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub verdict: Option<AttemptVerdict>,
    pub error_excerpt: Option<String>,
    pub log_path: Option<String>,
    pub budget_class: Option<String>,
    pub created_at: String,
    /// Content digest of the candidate recipe directory captured when a
    /// `Pass` verdict was stamped -- the bytes that actually built. `None`
    /// for non-Pass verdicts and pre-migration attempts. The promote gate
    /// recomputes it over the current candidate and refuses a drift, so a
    /// post-build in-place edit cannot promote never-built content.
    pub recipe_digest: Option<String>,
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
    /// Set when `kind = WaitingOnTarget`: the target this block is
    /// pausing on. When that target reaches `Proposed`, the journal
    /// auto-resolves this block and returns its parent target to
    /// `Building`.
    pub waiting_for_target_id: Option<TargetId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewBlock {
    pub target_id: Option<TargetId>,
    pub closure_id: Option<ClosureId>,
    pub kind: BlockKind,
    pub summary: String,
    pub detail: String,
    pub attempts_ladder: String,
    pub waiting_for_target_id: Option<TargetId>,
}

/// `knowledge_rules` row -- a pattern designer (or the operator)
/// believes generalizes across recipes. The `kind` discriminates
/// what happens on match: `mutation` rewrites the recipe and
/// fires a fresh attempt autonomously; `classification` emits a
/// `seed_suggestion` for operator review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnowledgeRule {
    pub id: RuleId,
    /// Short slug, unique. Conventionally kebab-case
    /// (e.g. "add-readline-to-build-deps").
    pub slug: String,
    pub state: RuleState,
    pub kind: RuleKind,
    pub description: String,
    /// JSON / TOML body describing when the rule applies. Parsed
    /// downstream; the journal treats it as opaque text.
    pub condition: String,
    /// JSON / TOML body describing the side effect on match.
    /// Shape depends on `kind`: mutation rules carry
    /// `{add_build_deps: [...]}` or similar; classification rules
    /// carry an `emit_suggestion` body. Parsed downstream; the
    /// journal treats it as opaque text.
    pub mutation: String,
    /// One of "default", "known_pattern", "known_pattern_2x",
    /// "expensive_build". The runner derives the next attempt's
    /// budget from this string when the rule fires. Only
    /// meaningful for mutation-kind rules; classification rules
    /// carry it for graduation back-compat but don't consult it.
    pub budget_class: String,
    pub successes: i64,
    pub failures: i64,
    pub derived_from_block_id: Option<BlockId>,
    pub created_at: String,
    pub promoted_at: Option<String>,
    pub promoted_by: Option<String>,
    pub retired_at: Option<String>,
    pub retired_by: Option<String>,
    pub retire_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKnowledgeRule {
    pub slug: String,
    pub description: String,
    pub condition: String,
    pub mutation: String,
    /// Optional budget class. `None` falls back to "default".
    pub budget_class: Option<String>,
    /// Optional rule kind. `None` falls back to `Mutation` to
    /// match the legacy implicit behaviour of every existing
    /// rule-authoring path.
    pub kind: Option<RuleKind>,
    /// Set when the rule was proposed from a specific block's
    /// resolution (the typical path via `block_resolve(propose_rule)`).
    /// `None` when the operator authors a rule directly.
    pub derived_from_block_id: Option<BlockId>,
}

/// `seed_suggestions` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedSuggestion {
    pub id: SuggestionId,
    pub name: String,
    pub detail: String,
    pub source_kind: SuggestionSource,
    pub source_attempt_id: Option<AttemptId>,
    pub confidence: SuggestionConfidence,
    pub state: SuggestionState,
    /// New release version proposed by an `UpstreamBump` suggestion.
    /// `None` for sources that don't carry one (operator, name-only
    /// closure expansion, etc.).
    pub version: Option<String>,
    /// Explicit closure binding (independent of source_attempt_id).
    /// Populated for load-time build_dep emissions; lets the
    /// suggestion_accept auto-seed step locate the closure even
    /// when no attempt has run yet.
    pub closure_id: Option<ClosureId>,
    /// Set when this suggestion was emitted by a classification
    /// rule firing against a failed attempt's log. Accept/reject
    /// of the suggestion bumps the rule's successes/failures
    /// counters. `None` for suggestions emitted by any other
    /// path (manifest scan, closure expand, operator).
    pub derived_from_rule_id: Option<RuleId>,
    pub created_at: String,
    pub decided_at: Option<String>,
    pub decided_by: Option<String>,
    pub decision_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSeedSuggestion {
    pub name: String,
    pub detail: String,
    pub source_kind: SuggestionSource,
    pub source_attempt_id: Option<AttemptId>,
    pub confidence: SuggestionConfidence,
    pub version: Option<String>,
    pub closure_id: Option<ClosureId>,
    pub derived_from_rule_id: Option<RuleId>,
}

/// `curation_rules` row -- a durable operator-authored policy
/// that auto-rejects matching seed suggestions at insert time
/// (and retroactively when the rule is first added). See
/// `docs/components/designer.md` "Curation rules".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurationRule {
    pub id: CurationRuleId,
    /// Short slug, unique across the rule table. Used as the
    /// stable identifier in audit fields
    /// (`auto-curation:<slug>`).
    pub slug: String,
    pub kind: CurationRuleKind,
    pub match_type: CurationMatchType,
    pub pattern: String,
    pub reason: String,
    pub state: CurationRuleState,
    pub created_at: String,
    pub created_by: String,
    pub retired_at: Option<String>,
    pub retired_by: Option<String>,
    pub retired_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCurationRule {
    pub slug: String,
    pub kind: CurationRuleKind,
    pub match_type: CurationMatchType,
    pub pattern: String,
    pub reason: String,
    pub created_by: String,
}

impl CurationRule {
    /// True when this rule's pattern matches `name` under its
    /// `match_type`. `state` is **not** consulted here; callers
    /// filter for `state = Active` before invoking.
    pub fn matches(&self, name: &str) -> bool {
        match self.match_type {
            CurationMatchType::Exact => self.pattern == name,
            CurationMatchType::Prefix => name.starts_with(&self.pattern),
            CurationMatchType::Substring => name.contains(&self.pattern),
        }
    }
}

/// `license_scans` row: a completed license-mcp scan recorded
/// against a recipe's source sha-set. Keyed by (recipe_name,
/// source_sha256s) rather than target id so the record survives
/// re-proposals across closures and goes stale exactly when the
/// sources change. Promotion refuses a candidate without a
/// matching row (see promote.rs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseScan {
    pub id: LicenseScanId,
    pub recipe_name: String,
    /// Sorted, comma-joined sha256 of every `[[source]]` entry;
    /// "" for recipes with no fetched sources.
    pub source_sha256s: String,
    /// license-mcp journal scan ULID (audit pointer; designer
    /// never opens that database).
    pub scan_id: String,
    /// SPDX expression the scan settled on.
    pub aggregate: String,
    /// Unknowns still open when attached. Advisory: completion is
    /// the gate, not zero unknowns.
    pub unknown_unresolved: i64,
    pub attached_by: String,
    pub attached_at: String,
    pub note: Option<String>,
    /// Lifecycle: who recorded the verdict, and whether a human
    /// still needs to decide the aggregate. Promotion accepts
    /// everything except `NeedsReview`.
    pub status: crate::model::LicenseScanStatus,
    /// Why a `needs_review` row needs review: 'noassertion',
    /// 'low_confidence', or 'recipe_policy'. None otherwise.
    pub review_reason: Option<String>,
    pub resolved_by: Option<String>,
    pub resolved_at: Option<String>,
    /// The scanned recipe's own `license_hint`, offered to the
    /// reviewer. Advisory; None on rows predating migration 0025.
    pub license_hint: Option<String>,
}

/// Payload for [`crate::journal::Journal::supersede_license_scan`]:
/// a fresh daemon re-scan replacing a needs_review verdict in
/// place (scanner improvements land between scans; sources are
/// unchanged so the append-only (recipe, sha-set) key cannot take
/// a second row). Human-decided rows are never superseded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupersedeLicenseScan {
    pub scan_id: String,
    pub aggregate: String,
    pub unknown_unresolved: i64,
    pub attached_by: String,
    pub status: crate::model::LicenseScanStatus,
    pub review_reason: Option<String>,
    pub license_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLicenseScan {
    pub recipe_name: String,
    pub source_sha256s: String,
    pub scan_id: String,
    pub aggregate: String,
    pub unknown_unresolved: i64,
    pub attached_by: String,
    pub note: Option<String>,
    pub status: crate::model::LicenseScanStatus,
    pub review_reason: Option<String>,
    /// The scanned recipe's own `license_hint`.
    pub license_hint: Option<String>,
}

/// A license-scan verdict carried in from another node's export
/// bundle, for [`crate::journal::Journal::import_license_scan`].
/// Unlike [`NewLicenseScan`], it preserves the original provenance
/// (attached_at, resolver identity) verbatim: the bundle's whole
/// point is that a verdict is a portable fact about a sha-set, not
/// local history to be re-earned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportLicenseScan {
    pub recipe_name: String,
    pub source_sha256s: String,
    pub scan_id: String,
    pub aggregate: String,
    pub unknown_unresolved: i64,
    pub attached_by: String,
    pub attached_at: String,
    pub note: Option<String>,
    pub status: crate::model::LicenseScanStatus,
    pub review_reason: Option<String>,
    pub resolved_by: Option<String>,
    pub resolved_at: Option<String>,
}

/// What [`crate::journal::Journal::import_license_scan`] did with one
/// carried-in verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseImportApplied {
    /// No local row for this (recipe, sha-set); the verdict was
    /// inserted with its provenance preserved.
    Inserted,
    /// A local `needs_review` row existed and the carried-in verdict
    /// was settled (auto/resolved); the remote verdict replaced it.
    Superseded,
    /// A local row already held a settled verdict, or the carried-in
    /// row was itself `needs_review`; the local row was left as-is.
    Skipped,
}

/// Projection emitted by `Journal::list_blocked_targets_with_dep_hints`:
/// one row per blocked target, with the aggregated list of seed
/// names hinted by its prior failed attempts' classification-rule
/// suggestions. Drives the stale-block sweep (a blocked target
/// whose hinted dep is now built in the stage registry gets
/// auto-retried with that dep added).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedTargetDepHints {
    pub target_id: TargetId,
    pub block_id: BlockId,
    pub recipe_path: String,
    /// Distinct, alphabetically sorted.
    pub hinted_dep_names: Vec<String>,
}

/// `build_metrics` insert variant. The journal mints the id +
/// `recorded_at`; the runner fills these from a finished job's check
/// result (docs/design/package-testing.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewBuildMetric {
    pub closure_id: ClosureId,
    pub recipe_name: String,
    pub version: String,
    pub release: i64,
    pub arch: String,
    pub passed: i64,
    pub failed: i64,
    pub skipped: i64,
    pub errored: i64,
    pub xfailed: i64,
    pub status: String,
    pub extra_json: Option<String>,
}

/// `build_metrics` row as read for the cross-closure test-result diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildMetric {
    pub recipe_name: String,
    pub version: String,
    pub release: i64,
    pub arch: String,
    pub passed: i64,
    pub failed: i64,
    pub skipped: i64,
    pub errored: i64,
    pub xfailed: i64,
    pub status: String,
    pub recorded_at: String,
}

/// A `source_attestations` row: the pin-time upstream signature
/// provenance for one source, content-keyed by `sha256`. `verified_at`
/// is stamped by the journal on write, so it is absent from the fields
/// a caller supplies (they are the same struct on read; `verified_at`
/// is not read back here because nothing consumes it yet). See
/// docs/design/upstream-signature-attestation.md.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceAttestationRow {
    pub sha256: String,
    pub source_name: String,
    pub verified_by: String,
    pub key_fpr: String,
    pub sig_created: Option<String>,
    pub target_id: Option<String>,
}

/// `promotions` row -- the intent behind one member's canonical write.
///
/// Written before the commit and finalized after it, so a crash in
/// between is recoverable: see migration 0024.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Promotion {
    pub target_id: TargetId,
    pub proposal_id: ProposalId,
    pub registry: String,
    /// Repository HEAD when the promotion started.
    pub head_before: String,
    /// `None` until the commit exists.
    pub commit_sha: Option<String>,
    pub state: PromotionState,
    pub created_at: String,
    pub updated_at: String,
}

pub struct NewTestVerdict {
    pub target_id: TargetId,
    pub recipe_name: String,
    pub version: String,
    pub release: i64,
    pub registry: Option<String>,
    /// `Waived` | `Rejected`.
    pub status: String,
    pub rationale: String,
    pub decided_by: String,
}

/// A recorded curator disposition of a test regression for one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestVerdict {
    pub id: TestVerdictId,
    pub target_id: TargetId,
    pub recipe_name: String,
    pub version: String,
    pub release: i64,
    pub registry: Option<String>,
    pub status: String,
    pub rationale: String,
    pub decided_by: String,
    pub decided_at: String,
}
