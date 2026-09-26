//! Local-designer read endpoint.
//!
//! `GET /local/designer` -- not proxied; dispatch-web opens
//! designer's SQLite journal under `<designer-dir>/journal.sqlite`
//! in read-only mode and projects a flat snapshot of closure /
//! target / proposal / suggestion / rule / block counts.
//!
//! Frame this view as "what designer has proposed" (and the
//! intermediate state behind those proposals), not "what designer
//! has done" -- the promotion gate remains operator-driven via
//! designer-mcp + commit; see the project's human-gated promotion
//! convention.
//!
//! Schema reference: `designer/migrations/000?_*.sql`. Column
//! names are duplicated here rather than via a designer path dep;
//! designer is `api_stable = false` and a path dep would pull in
//! the whole designer crate for what amounts to a handful of
//! SELECTs.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::Serialize;

/// Read-side handle threaded into the server. `journal_path` is
/// the absolute path to `<designer-dir>/journal.sqlite`. `None`
/// when no `--designer-dir` was supplied and the conventional
/// `<data-dir>/designer/journal.sqlite` is absent.
#[derive(Clone, Default)]
pub struct LocalDesigner {
    pub journal_path: Option<Arc<PathBuf>>,
    /// Per-closure store parent (`<data-dir>/designer/closures/`), used
    /// to compute each closure's on-disk footprint for the closures
    /// list. `None` disables the pkgs/disk columns (they render blank).
    pub closures_root: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DesignerView {
    pub journal_path: String,
    pub schema_version: i64,
    pub closures: Vec<ClosureView>,
    pub pending_proposals: Vec<ProposalView>,
    pub pending_suggestions: Vec<SuggestionView>,
    /// Proposals whose state is no longer `pending` -- approved,
    /// rejected, or withdrawn. Ordered by `decided_at` descending,
    /// capped at `RECENT_LIMIT`. Drives the "filed + decided" pair
    /// of rows the SPA's activity feed renders per decision.
    pub recent_proposal_decisions: Vec<ProposalView>,
    /// Suggestions whose state is no longer `pending` -- accepted,
    /// rejected, or snoozed. Same shape and rationale as
    /// `recent_proposal_decisions`.
    pub recent_suggestion_decisions: Vec<SuggestionView>,
    pub curated_rules: Vec<RuleView>,
    /// Candidate (not-yet-promoted) knowledge rules. Surfaced so the
    /// web approval SPA can offer admin promote / graduate.
    pub candidate_rules: Vec<RuleView>,
    /// Active curation (deny) rules. Surfaced so the SPA can offer
    /// curator retire and show what is auto-rejecting suggestions.
    pub curation_rules: Vec<CurationRuleView>,
    pub open_blocks: Vec<BlockView>,
    pub recent_attempts: Vec<AttemptView>,
    pub totals: Totals,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Totals {
    pub closures: i64,
    pub targets: i64,
    pub pending_proposals: i64,
    pub pending_suggestions: i64,
    pub curated_rules: i64,
    pub open_blocks: i64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ClosureView {
    pub id: String,
    pub name: String,
    pub state: String,
    pub created_at: String,
    pub updated_at: String,
    /// Retention marker. `Some(ts)` once the closure has been reaped
    /// (its on-disk iteration artifacts reclaimed). Reaped closures
    /// are filtered out of this view, so in practice this is `None`
    /// here; carried for completeness and for the SPA to render the
    /// reap affordance only on terminal, un-reaped rows.
    pub reaped_at: Option<String>,
    /// Canonical registry this closure's promotions land in
    /// (`base` / `common` / ...), or `None` for an unscoped closure
    /// (and on a pre-0016 journal that predates the `registry` column).
    pub registry: Option<String>,
    /// Staged promotion: accepts in this closure run every promotion
    /// gate and stop at `accepted`, writing nothing to canonical until
    /// the operator flushes the batch. `false` on a pre-0020 journal
    /// that predates the column. See docs/design/staged-promotion.md.
    pub stage_mode: bool,
    pub target_counts: TargetCounts,
    /// On-disk scratch-store footprint, filled in by the server handler
    /// (the journal has no disk sizes). `pkgs` is the published package
    /// count; `disk_bytes` the summed compressed payload. Both `0` until
    /// enriched, or when the closure has no store yet.
    pub pkgs: i64,
    pub disk_bytes: u64,
    /// Per-target rows belonging to this closure. Ordered by
    /// state-priority (pending / building first, terminal last)
    /// then name. Empty when the closure has no targets yet.
    pub targets: Vec<TargetView>,
}

#[derive(Debug, Serialize, PartialEq, Eq, Default)]
pub struct TargetCounts {
    pub pending: i64,
    pub building: i64,
    pub proposed: i64,
    /// Reviewed + accepted but staged (ABI cascade): held until the
    /// soname-bumping dependency is accepted, then flushed atomically.
    pub accepted: i64,
    pub promoted: i64,
    pub blocked: i64,
    pub abandoned: i64,
    pub total: i64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TargetView {
    pub id: String,
    pub name: String,
    pub state: String,
    pub topo_rank: i64,
    /// True when `targets.recipe_path` is set. Auto-seeded
    /// rows surfaced by `suggestion_accept` start with this
    /// false; an operator needs to land a recipe via
    /// `designer add-seed --from-url` before designer can
    /// dispatch a build.
    pub has_recipe_path: bool,
    pub attempts_used: i64,
    pub blocked_on: Option<String>,
    pub updated_at: String,
    /// Id of the open proposal for this target, when one exists.
    /// Lets the closure page offer approve/withdraw/reject inline
    /// without a round-trip to each target's detail page.
    pub pending_proposal_id: Option<String>,
    /// Version + release lifted from `<recipe_path>/recipe.toml`
    /// when `recipe_path` is set and the file is parseable.
    /// `None` for auto-seeded rows that haven't received a recipe
    /// yet, or when the recipe doesn't parse.
    pub version: Option<String>,
    pub release: Option<u32>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ProposalView {
    pub id: String,
    pub target_id: String,
    /// FK to attempts.id -- the build whose success triggered the
    /// proposal. The SPA chases this to find the published pkg-meta
    /// (via `attempts.job_id` in scratch) so an operator reviewing
    /// the proposal sees the exact subpackages that would land in
    /// the stage repo if they approve.
    pub winning_attempt_id: String,
    pub rationale: String,
    pub state: String,
    pub created_at: String,
    /// `decided_at` / `decided_by` / `decision_note` are populated
    /// only for decided rows -- approved / rejected / withdrawn.
    /// Pending rows leave them all `None`.
    pub decided_at: Option<String>,
    pub decided_by: Option<String>,
    pub decision_note: Option<String>,
    /// Target name from the targets table, with v/r read from the
    /// *winning attempt's* `recipe_path` -- the candidate this
    /// proposal is a proposal of. The target's current `recipe_path`
    /// moves on after a release bump, which would silently re-stamp
    /// already-decided proposals with an N-V-R they never proposed.
    /// The SPA renders "name-v-r" when populated, otherwise the
    /// abbreviated ULID fallback so the row is still identifiable.
    pub target_name: Option<String>,
    pub target_version: Option<String>,
    pub target_release: Option<u32>,
    /// Parent closure name resolved from the target's `closure_id`.
    /// `None` only when the join misses (orphan target row).
    pub closure_name: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SuggestionView {
    pub id: String,
    /// Recipe / target name the suggestion is about.
    pub name: String,
    /// Where the suggestion came from (e.g. "build_dep_scan",
    /// "manifest_scan", "operator").
    pub source_kind: String,
    pub detail: String,
    pub confidence: String,
    pub state: String,
    pub created_at: String,
    /// Closure this suggestion belongs to. `None` for pre-0007 rows
    /// that never recorded a closure_id, or sources that don't set one.
    pub closure_id: Option<String>,
    /// Parent closure name resolved from `closures`. `None` when
    /// `closure_id` is absent or the closure row was hard-deleted.
    pub closure_name: Option<String>,
    /// `decided_at` / `decided_by` / `decision_note` are populated
    /// only for decided rows -- accepted / rejected / snoozed.
    /// Pending rows leave them all `None`.
    pub decided_at: Option<String>,
    pub decided_by: Option<String>,
    pub decision_note: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RuleView {
    pub id: String,
    pub slug: String,
    pub state: String,
    pub description: String,
    pub successes: i64,
    pub failures: i64,
    pub promoted_at: Option<String>,
    pub promoted_by: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CurationRuleView {
    pub id: String,
    pub slug: String,
    pub kind: String,
    pub match_type: String,
    pub pattern: String,
    pub reason: String,
    pub created_at: String,
    pub created_by: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct BlockView {
    pub id: String,
    pub target_id: Option<String>,
    pub closure_id: Option<String>,
    pub closure_name: Option<String>,
    pub kind: String,
    pub summary: String,
    pub state: String,
    pub created_at: String,
    /// Target name + NVR resolved from the targets table for the
    /// block's `target_id`. `target_name` is `None` only when the
    /// block has no `target_id` or the join misses (orphan row).
    /// `target_version` / `target_release` are populated when the
    /// target's `recipe_path` is set and the recipe parses.
    pub target_name: Option<String>,
    pub target_version: Option<String>,
    pub target_release: Option<u32>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct AttemptView {
    pub id: String,
    pub target_id: String,
    /// Attempt this one is a retry of, if any. The designer journal's
    /// attempts table self-references its parent via this column; on
    /// the target detail page the SPA renders it as a scroll-to-row
    /// chip so the chain (root attempt -> retry -> retry-of-retry)
    /// stays navigable. None on root attempts.
    pub parent_id: Option<String>,
    pub run_id: Option<String>,
    /// Dispatcher worker job-id of the single scratch job this attempt
    /// spawned. Captured at attempt finalize time. Keyed identically to
    /// `<scratch_root>/<job_id>/pkgs/...` so the SPA can drill straight
    /// into the published pkg-meta without re-resolving via the
    /// dispatcher. `None` for attempts that errored before the
    /// dispatcher returned a job list.
    pub job_id: Option<String>,
    pub verdict: Option<String>,
    pub budget_class: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub created_at: String,
    /// Target name from the targets table, but v/r read from
    /// *this attempt's own* `recipe_path` -- the candidate snapshot
    /// it actually built. Reading the target's current `recipe_path`
    /// instead would re-stamp every historical attempt with whatever
    /// N-V-R the target holds today, so a release bump would make
    /// the release-1 attempts read as release 2. `target_version` /
    /// `target_release` fall to `None` when the candidate dir is
    /// gone; the SPA then shows the bare name rather than a lie.
    pub target_name: Option<String>,
    pub target_version: Option<String>,
    pub target_release: Option<u32>,
    /// Raw mutation JSON and the authoring rule's slug. Populated
    /// only on the target-detail projection, where the SPA walks
    /// `parent_id` to render the page-level mutation chain; omitted
    /// from the main-view `recent_attempts` rollup.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mutation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_slug: Option<String>,
}

/// One run-id -> closure/target back-link. Unlike `recent_attempts`
/// (capped at `RECENT_LIMIT`), the run index is complete: it covers
/// every attempt that dispatched a scratch run, so the builds list
/// can name the closure behind any closure build, not just recent
/// ones.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RunClosureView {
    pub run_id: String,
    pub closure_id: String,
    pub closure_name: String,
    pub target_id: String,
    pub target_name: String,
    /// The closure's registry; a scratch run's own registry is `_scratch`.
    pub registry: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RunIndexView {
    pub runs: Vec<RunClosureView>,
}

/// One editable candidate: a target carrying a `recipe_path` (a candidate
/// dir under `data/designer/candidates/`). Drives the `#/candidates`
/// index so an operator can find and reopen any in-flight recipe. The
/// editor route is keyed by `(closure, name)`; `registry` is the
/// closure's explicit registry (`None` -- undecided until promote -- for
/// scratch / web-new closures).
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CandidateView {
    pub target_id: String,
    pub closure: String,
    pub registry: Option<String>,
    pub name: String,
    pub state: String,
    pub version: Option<String>,
    pub release: Option<u32>,
    pub updated_at: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CandidateIndexView {
    pub candidates: Vec<CandidateView>,
}

const RECENT_LIMIT: usize = 50;

/// Per-target rollup projection returned by `GET /local/designer/targets/{id}`.
///
/// Combines the canonical target row (state, recipe_path, attempts_used,
/// timestamps) with the cross-table rollups an operator needs to triage
/// a single target: every attempt for this target (newest first, no
/// limit -- targets cap at a small attempt budget per the spec), every
/// open block, the current pending proposal if any, plus a decision
/// history. `closure_id` + `closure_name` back-link to the parent
/// closure on the main `#/designer` view.
///
/// Shaped so the SPA renders one full page from one HTTP call; no
/// chained fetches from the client.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TargetDetailView {
    pub target: TargetDetailRow,
    pub closure_id: String,
    pub closure_name: String,
    /// Every attempt for this target, newest first. No limit -- the
    /// per-target attempt cap (config-defined per failure class, ~3-20)
    /// keeps this bounded.
    pub attempts: Vec<AttemptView>,
    pub open_blocks: Vec<BlockView>,
    /// At most one pending proposal per target by spec (the journal
    /// state machine refuses a second pending while one is open).
    /// `None` when no pending row exists.
    pub pending_proposal: Option<ProposalView>,
    /// Approved / rejected / withdrawn proposals for this target,
    /// newest decision first. Operator history; not capped because
    /// the per-target proposal volume is small.
    pub decided_proposals: Vec<ProposalView>,
    /// `"new"` when no canonical recipe dir exists for this target's
    /// name, `"update"` when one does -- same classification designer's
    /// `proposal_diff` uses, resolved from the `canonical_recipes_root`
    /// in the designer `config.toml` next to the journal. `None` when
    /// that config (or the key) is unreadable; the SPA then keeps the
    /// review diff collapsed instead of guessing.
    pub recipe_kind: Option<String>,
    /// Every `license_scans` row recorded for this target's recipe
    /// name, newest first. Usually one row; version bumps leave the
    /// prior sha-set's row behind as history. Empty when the daemon
    /// has not scanned yet (it scans at first dispatch) or the
    /// journal predates migration 0012.
    pub license_scans: Vec<LicenseScanView>,
    /// Upstream sources whose tarball sha moved between the canonical
    /// baseline and this target's candidate recipe -- the version-bump
    /// source-diff review surface. The SPA fetches the dispatcher's
    /// `/api/v1/source-diff/stat?old=&new=` per ref and renders a
    /// collapsed diffstat. Empty for a new recipe (no baseline), an
    /// unchanged source, or a recipe with no remote sources.
    pub source_diffs: Vec<SourceDiffRef>,
    /// The candidate's package-check counts (FROM = source closure).
    /// `None` when no check was recorded for this target.
    pub candidate_check: Option<TestMetricView>,
    /// The canonical recipe's N-V-R (TO = target repo baseline). The SPA
    /// queries the dispatcher's `/api/v1/check-result` for this N-V-R +
    /// `test_registry` to get the baseline counts to diff against.
    pub canonical_test_nvr: Option<CanonicalNvr>,
    /// The registry (== repo, 1:1) the proposal would merge into, for the
    /// dispatcher baseline query. The closure's explicit `registry`, else
    /// the instance default. `None` -> the SPA queries unfiltered.
    pub test_registry: Option<String>,
    /// The recorded curator verdict on this target's test regression, if
    /// any (newest). `None` when undisposed or the journal predates 0017.
    pub test_verdict: Option<TestVerdictView>,
}

/// One upstream source whose sha differs between the canonical
/// baseline and the candidate recipe, paired by `[[source]]` name.
/// `old_sha` / `new_sha` are the two content-addressed tarball shas
/// the dispatcher's source-diff endpoints take.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SourceDiffRef {
    pub name: String,
    pub old_sha: String,
    pub new_sha: String,
}

/// One license-scan verdict. Field names deliberately mirror
/// designer-api's `license_scan_json` (designer/src/http.rs), the
/// shape `GET /designer/v1/license-scans` serves the #/license
/// view -- so the SPA hands rows from EITHER source to the same
/// evidence modal / resolve flow (bundle.js openScanDetailModal /
/// licenseScanResolve). Renaming a field here or there breaks the
/// other consumer; keep the two in lockstep.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct LicenseScanView {
    pub id: String,
    pub recipe: String,
    pub source_sha256s: String,
    pub scan_id: String,
    pub aggregate: String,
    pub status: String,
    pub review_reason: Option<String>,
    pub unknown_unresolved: i64,
    pub attached_by: String,
    pub attached_at: String,
    pub note: Option<String>,
    pub resolved_by: Option<String>,
    pub resolved_at: Option<String>,
    /// Whether this row's sha-set matches the recipe's CURRENT
    /// `[[source]]` sha-set -- `Some(false)` means the verdict was
    /// recorded for different sources (stale; the daemon will
    /// re-scan). `None` when the comparison is indeterminate: no
    /// recipe_path, unreadable recipe.toml, or a `path =` source
    /// (designer hashes those payloads into the set; replicating
    /// that walk here would duplicate the digest, so we abstain
    /// rather than risk disagreeing with it).
    pub matches_sources: Option<bool>,
}

/// The candidate (source-closure) package-check counts for this target,
/// the newest `build_metrics` row for `(closure_id, recipe_name)`. The
/// SPA compares this against the target repo's baseline (fetched from the
/// dispatcher) to classify the Testing review line. `None` when no check
/// was recorded (or the journal predates migration 0015).
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TestMetricView {
    pub version: String,
    pub release: i64,
    pub arch: String,
    pub passed: i64,
    pub failed: i64,
    pub skipped: i64,
    pub errored: i64,
    pub xfailed: i64,
    /// `ran` / `no_suite` / `parse_error` / `failed_to_run` / `timed_out` /
    /// `no_tests`.
    pub status: String,
}

/// The canonical recipe's current N-V-R -- the baseline build the SPA
/// asks the dispatcher for via `GET /api/v1/check-result`. `None` when
/// the canonical root or recipe is unreadable (a new recipe with no
/// baseline, or unresolvable config).
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CanonicalNvr {
    pub version: String,
    pub release: i64,
}

/// A recorded curator disposition of a test regression for this target
/// (newest wins). `version`/`release` scope it to the candidate build it
/// dispositioned, so the SPA can ignore a stale verdict after a rebuild.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TestVerdictView {
    pub id: String,
    /// `Waived` | `Rejected`.
    pub status: String,
    pub version: String,
    pub release: i64,
    pub rationale: String,
    pub decided_by: String,
    pub decided_at: String,
}

/// Single-row target projection. Strict superset of [`TargetView`]: adds
/// the upstream URL and the raw `recipe_path` (the closure-embedded
/// `TargetView` only carries `has_recipe_path: bool` since the table
/// row doesn't need the literal path).
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TargetDetailRow {
    pub id: String,
    pub name: String,
    pub state: String,
    pub topo_rank: i64,
    pub upstream: String,
    pub recipe_path: Option<String>,
    pub attempts_used: i64,
    pub blocked_on: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    /// Version + release lifted from `<recipe_path>/recipe.toml` when
    /// the path is set and parseable. None for auto-seeded stubs or
    /// when the recipe doesn't parse.
    pub version: Option<String>,
    pub release: Option<u32>,
}

use crate::recipe_nvr::read_recipe_vr as read_recipe_nvr;

pub fn load_view(journal_path: &Path) -> Result<DesignerView, String> {
    if !journal_path.is_file() {
        return Err(format!(
            "journal {} does not exist (is designer initialised?)",
            journal_path.display()
        ));
    }
    let conn = Connection::open_with_flags(
        journal_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|e| format!("open {} read-only: {e}", journal_path.display()))?;

    let schema_version: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |row| row.get(0),
        )
        .map_err(|e| format!("schema_version: {e}"))?;

    let closures = load_closures(&conn).map_err(|e| format!("closures: {e}"))?;
    let pending_proposals =
        load_pending_proposals(&conn).map_err(|e| format!("proposals: {e}"))?;
    let pending_suggestions =
        load_pending_suggestions(&conn).map_err(|e| format!("suggestions: {e}"))?;
    let recent_proposal_decisions = load_recent_proposal_decisions(&conn)
        .map_err(|e| format!("decided proposals: {e}"))?;
    let recent_suggestion_decisions = load_recent_suggestion_decisions(&conn)
        .map_err(|e| format!("decided suggestions: {e}"))?;
    let curated_rules = load_curated_rules(&conn).map_err(|e| format!("rules: {e}"))?;
    let candidate_rules =
        load_candidate_rules(&conn).map_err(|e| format!("candidate rules: {e}"))?;
    let curation_rules =
        load_curation_rules(&conn).map_err(|e| format!("curation rules: {e}"))?;
    let open_blocks = load_open_blocks(&conn).map_err(|e| format!("blocks: {e}"))?;
    let recent_attempts =
        load_recent_attempts(&conn).map_err(|e| format!("attempts: {e}"))?;

    let totals = Totals {
        closures: closures.len() as i64,
        targets: closures.iter().map(|c| c.target_counts.total).sum(),
        pending_proposals: pending_proposals.len() as i64,
        pending_suggestions: pending_suggestions.len() as i64,
        curated_rules: curated_rules.len() as i64,
        open_blocks: open_blocks.len() as i64,
    };

    Ok(DesignerView {
        journal_path: journal_path.display().to_string(),
        schema_version,
        closures,
        pending_proposals,
        pending_suggestions,
        recent_proposal_decisions,
        recent_suggestion_decisions,
        curated_rules,
        candidate_rules,
        curation_rules,
        open_blocks,
        recent_attempts,
        totals,
    })
}

/// Build the complete run-id -> closure/target index. One row per
/// scratch-dispatching attempt, newest first, deduplicated by run-id
/// (an attempt mints a unique scratch run, but guard anyway).
pub fn load_run_index(journal_path: &Path) -> Result<RunIndexView, String> {
    if !journal_path.is_file() {
        return Err(format!(
            "journal {} does not exist (is designer initialised?)",
            journal_path.display()
        ));
    }
    let conn = Connection::open_with_flags(
        journal_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|e| format!("open {} read-only: {e}", journal_path.display()))?;
    let runs = load_run_closures(&conn).map_err(|e| format!("run index: {e}"))?;
    Ok(RunIndexView { runs })
}

fn load_run_closures(conn: &Connection) -> rusqlite::Result<Vec<RunClosureView>> {
    let reg_col = if column_exists(conn, "closures", "registry")? {
        "c.registry"
    } else {
        "NULL"
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT a.run_id, c.id, c.name, t.id, t.name, {reg_col}
         FROM attempts a
         JOIN targets t ON t.id = a.target_id
         JOIN closures c ON c.id = t.closure_id
         WHERE a.run_id IS NOT NULL
         ORDER BY a.created_at DESC"
    ))?;
    let rows = stmt.query_map([], |row| {
        Ok(RunClosureView {
            run_id: row.get(0)?,
            closure_id: row.get(1)?,
            closure_name: row.get(2)?,
            target_id: row.get(3)?,
            target_name: row.get(4)?,
            registry: row.get(5)?,
        })
    })?;
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for r in rows {
        let r = r?;
        if seen.insert(r.run_id.clone()) {
            out.push(r);
        }
    }
    Ok(out)
}

/// Every editable candidate (target with a `recipe_path`) across all
/// un-reaped closures, newest-updated first. Powers the `#/candidates`
/// index. Tolerates a pre-0016 journal (no `closures.registry`) by
/// projecting `registry: None`.
pub fn load_candidates(journal_path: &Path) -> Result<CandidateIndexView, String> {
    if !journal_path.is_file() {
        return Err(format!(
            "journal {} does not exist (is designer initialised?)",
            journal_path.display()
        ));
    }
    let conn = Connection::open_with_flags(
        journal_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|e| format!("open {} read-only: {e}", journal_path.display()))?;
    let candidates = load_candidate_rows(&conn).map_err(|e| format!("candidates: {e}"))?;
    Ok(CandidateIndexView { candidates })
}

fn column_exists(conn: &Connection, table: &str, col: &str) -> rusqlite::Result<bool> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
        rusqlite::params![table, col],
        |row| row.get(0),
    )?;
    Ok(n > 0)
}

fn load_candidate_rows(conn: &Connection) -> rusqlite::Result<Vec<CandidateView>> {
    let reg_col = if column_exists(conn, "closures", "registry")? {
        "c.registry"
    } else {
        "NULL"
    };
    let sql = format!(
        "SELECT t.id, c.name, {reg_col}, t.name, t.state, t.recipe_path, t.updated_at
         FROM targets t JOIN closures c ON c.id = t.closure_id
         WHERE t.recipe_path IS NOT NULL AND c.reaped_at IS NULL
         ORDER BY t.updated_at DESC, c.name ASC, t.name ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |row| {
        let recipe_path: Option<String> = row.get(5)?;
        let (version, release) = recipe_path
            .as_deref()
            .and_then(read_recipe_nvr)
            .map(|(v, r)| (Some(v), Some(r)))
            .unwrap_or((None, None));
        Ok(CandidateView {
            target_id: row.get(0)?,
            closure: row.get(1)?,
            registry: row.get(2)?,
            name: row.get(3)?,
            state: row.get(4)?,
            version,
            release,
            updated_at: row.get(6)?,
        })
    })?;
    rows.collect()
}

/// Load one target's full rollup: target row + parent closure + all
/// attempts + open blocks + current proposal + decision history.
///
/// Returns `Err("target not found: <id>")` when the id does not match.
/// Any sqlite error during a sub-query propagates with the same
/// "<phase>: <e>" framing the top-level [`load_view`] uses.
pub fn load_target_detail(
    journal_path: &Path,
    target_id: &str,
) -> Result<TargetDetailView, String> {
    if !journal_path.is_file() {
        return Err(format!(
            "journal {} does not exist (is designer initialised?)",
            journal_path.display()
        ));
    }
    let conn = Connection::open_with_flags(
        journal_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|e| format!("open {} read-only: {e}", journal_path.display()))?;

    let target = load_target_row(&conn, target_id)
        .map_err(|e| format!("target: {e}"))?
        .ok_or_else(|| format!("target not found: {target_id}"))?;

    let (closure_id, closure_name) = load_closure_identity(&conn, &target.id)
        .map_err(|e| format!("closure identity: {e}"))?;

    let attempts = load_attempts_for_target(&conn, target_id)
        .map_err(|e| format!("attempts: {e}"))?;
    let open_blocks = load_open_blocks_for_target(&conn, target_id)
        .map_err(|e| format!("open blocks: {e}"))?;
    let pending_proposal = load_pending_proposal_for_target(&conn, target_id)
        .map_err(|e| format!("pending proposal: {e}"))?;
    let decided_proposals = load_decided_proposals_for_target(&conn, target_id)
        .map_err(|e| format!("decided proposals: {e}"))?;
    let test_registry = baseline_registry(&conn, journal_path, &closure_id);
    let recipe_kind = classify_recipe_kind(journal_path, &target.name, test_registry.as_deref());
    let license_scans =
        load_license_scans_for_recipe(&conn, &target.name, target.recipe_path.as_deref())
            .map_err(|e| format!("license scans: {e}"))?;
    let source_diffs =
        resolve_source_diffs(
            journal_path,
            &target.name,
            target.recipe_path.as_deref(),
            test_registry.as_deref(),
        );
    let candidate_check = load_candidate_build_metric(&conn, &closure_id, &target.name)
        .map_err(|e| format!("candidate check: {e}"))?;
    let canonical_test_nvr =
        canonical_recipe_nvr(journal_path, &target.name, test_registry.as_deref());
    let test_verdict = load_test_verdict_for_target(&conn, &target.id)
        .map_err(|e| format!("test verdict: {e}"))?;

    Ok(TargetDetailView {
        target,
        closure_id,
        closure_name,
        attempts,
        open_blocks,
        pending_proposal,
        decided_proposals,
        recipe_kind,
        license_scans,
        source_diffs,
        candidate_check,
        canonical_test_nvr,
        test_registry,
        test_verdict,
    })
}

/// The newest `build_metrics` row for `(closure_id, recipe_name)` -- the
/// candidate's package-check counts. Tolerates a pre-0015 journal (no
/// `build_metrics` table) by returning `None`, like
/// [`load_license_scans_for_recipe`] does for pre-0012.
fn load_candidate_build_metric(
    conn: &Connection,
    closure_id: &str,
    recipe_name: &str,
) -> rusqlite::Result<Option<TestMetricView>> {
    if !table_exists(conn, "build_metrics")? {
        return Ok(None);
    }
    conn.query_row(
        "SELECT version, release, arch, check_passed, check_failed, check_skipped, \
                check_errored, check_xfailed, check_status \
         FROM build_metrics WHERE closure_id = ?1 AND recipe_name = ?2 \
         ORDER BY recorded_at DESC LIMIT 1",
        rusqlite::params![closure_id, recipe_name],
        |row| {
            Ok(TestMetricView {
                version: row.get(0)?,
                release: row.get(1)?,
                arch: row.get(2)?,
                passed: row.get(3)?,
                failed: row.get(4)?,
                skipped: row.get(5)?,
                errored: row.get(6)?,
                xfailed: row.get(7)?,
                status: row.get(8)?,
            })
        },
    )
    .optional()
}

/// The newest `test_verdicts` row for a target. Read by `rowid` (same-ms
/// ULIDs are not monotonic, matching designer's own read). Tolerates a
/// pre-0017 journal by returning `None`.
fn load_test_verdict_for_target(
    conn: &Connection,
    target_id: &str,
) -> rusqlite::Result<Option<TestVerdictView>> {
    if !table_exists(conn, "test_verdicts")? {
        return Ok(None);
    }
    conn.query_row(
        "SELECT id, status, version, release, rationale, decided_by, decided_at \
         FROM test_verdicts WHERE target_id = ?1 ORDER BY rowid DESC LIMIT 1",
        rusqlite::params![target_id],
        |row| {
            Ok(TestVerdictView {
                id: row.get(0)?,
                status: row.get(1)?,
                version: row.get(2)?,
                release: row.get(3)?,
                rationale: row.get(4)?,
                decided_by: row.get(5)?,
                decided_at: row.get(6)?,
            })
        },
    )
    .optional()
}

fn table_exists(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        rusqlite::params![name],
        |row| row.get(0),
    )?;
    Ok(count > 0)
}

/// The canonical recipe's current `(version, release)` -- the baseline
/// N-V-R for the test diff. Mirrors designer `proposal_diff::read_recipe_nvr`
/// against `<canonical_recipes_root>/recipes/<name>/recipe.toml`. `None`
/// for a new recipe (no canonical dir) or unresolvable config.
fn canonical_recipe_nvr(
    journal_path: &Path,
    target_name: &str,
    registry: Option<&str>,
) -> Option<CanonicalNvr> {
    let recipe = canonical_recipes_root(journal_path, registry)?
        .join("recipes")
        .join(target_name)
        .join("recipe.toml");
    let doc: toml::Value = std::fs::read_to_string(recipe).ok()?.parse().ok()?;
    let r = doc.get("recipe")?;
    Some(CanonicalNvr {
        version: r.get("version")?.as_str()?.to_string(),
        release: r.get("release")?.as_integer()?,
    })
}

/// The registry (== repo, 1:1) a closure's promotions land in, for the
/// dispatcher baseline query. The closure's explicit `registry` column
/// wins; otherwise the instance default from the designer `config.toml`
/// (`default_registry`, then `canonical_registry_name`, then the basename
/// of `canonical_recipes_root`) -- mirroring designer's resolution order.
/// `None` leaves the SPA's baseline query unfiltered.
fn baseline_registry(conn: &Connection, journal_path: &Path, closure_id: &str) -> Option<String> {
    if let Ok(Some(r)) = closure_registry(conn, closure_id) {
        return Some(r);
    }
    default_registry_name(journal_path)
}

fn closure_registry(conn: &Connection, closure_id: &str) -> rusqlite::Result<Option<String>> {
    // The `registry` column arrived with migration 0016; tolerate older
    // journals that lack it.
    let has_col: i64 = conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('closures') WHERE name = 'registry'",
        [],
        |row| row.get(0),
    )?;
    if has_col == 0 {
        return Ok(None);
    }
    conn.query_row(
        "SELECT registry FROM closures WHERE id = ?1",
        rusqlite::params![closure_id],
        |row| row.get::<_, Option<String>>(0),
    )
    .optional()
    .map(Option::flatten)
}

fn default_registry_name(journal_path: &Path) -> Option<String> {
    let config_path = journal_path.parent()?.join("config.toml");
    let doc: toml::Value = std::fs::read_to_string(config_path).ok()?.parse().ok()?;
    let from = |k: &str| {
        doc.get(k)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    from("default_registry")
        .or_else(|| from("canonical_registry_name"))
        .or_else(|| {
            let root = doc.get("canonical_recipes_root")?.as_str()?;
            Path::new(root)
                .file_name()
                .and_then(|s| s.to_str())
                .map(str::to_string)
        })
}

/// All scan verdicts recorded under this recipe name, newest first.
/// Tolerates a pre-0012 journal (no `license_scans` table) by
/// returning empty rather than erroring the whole target page.
fn load_license_scans_for_recipe(
    conn: &Connection,
    recipe_name: &str,
    recipe_path: Option<&str>,
) -> rusqlite::Result<Vec<LicenseScanView>> {
    let table_exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'license_scans'",
        [],
        |row| row.get(0),
    )?;
    if table_exists == 0 {
        return Ok(Vec::new());
    }
    let current = recipe_path.and_then(current_source_sha_set);
    let mut stmt = conn.prepare(
        "SELECT id, recipe_name, source_sha256s, scan_id, aggregate, status,
                review_reason, unknown_unresolved, attached_by, attached_at,
                note, resolved_by, resolved_at
         FROM license_scans WHERE recipe_name = ?1
         ORDER BY attached_at DESC",
    )?;
    let rows = stmt.query_map(rusqlite::params![recipe_name], |row| {
        let source_sha256s: String = row.get(2)?;
        let matches_sources = current.as_deref().map(|c| c == source_sha256s);
        Ok(LicenseScanView {
            id: row.get(0)?,
            recipe: row.get(1)?,
            source_sha256s,
            scan_id: row.get(3)?,
            aggregate: row.get(4)?,
            status: row.get(5)?,
            review_reason: row.get(6)?,
            unknown_unresolved: row.get(7)?,
            attached_by: row.get(8)?,
            attached_at: row.get(9)?,
            note: row.get(10)?,
            resolved_by: row.get(11)?,
            resolved_at: row.get(12)?,
            matches_sources,
        })
    })?;
    rows.collect()
}

/// The recipe's current sha-set in the framing of designer's
/// `source_sha_set` (designer/src/promote.rs -- the canonical
/// computation the promotion gate and scan daemon share): every
/// `[[source]].sha256`, sorted, comma-joined ("" for sourceless
/// recipes). Designer additionally hashes `path =` payloads into
/// `path:<digest>` entries; any path-source here returns None
/// (indeterminate) instead of recomputing that digest -- a partial
/// reimplementation that could drift would be worse than
/// abstaining. If designer ever changes the key shape, this
/// comparison (not the rows themselves) is what goes stale.
fn current_source_sha_set(recipe_path: &str) -> Option<String> {
    let text = std::fs::read_to_string(Path::new(recipe_path).join("recipe.toml")).ok()?;
    let doc: toml::Value = text.parse().ok()?;
    let mut shas: Vec<String> = Vec::new();
    if let Some(sources) = doc.get("source").and_then(|s| s.as_array()) {
        for src in sources {
            shas.push(src.get("sha256")?.as_str()?.to_string());
        }
    }
    shas.sort();
    Some(shas.join(","))
}

/// The canonical recipe registry root from the designer `config.toml`
/// sitting next to the journal. `None` when that file or the key is
/// absent.
/// The canonical recipe root for `registry`, else the single-registry
/// fallback.
///
/// `canonical_recipes_root` is the pre-multi-registry key and is unset on any
/// instance that has moved to `[[registries]]` -- which is every instance with
/// more than one registry. Reading only that key therefore resolved to `None`,
/// and every consumer treats `None` as "no canonical recipe", so a target with
/// a perfectly good canonical rendered as a brand-new package with no baseline
/// to diff against.
///
/// A registry name is required to answer correctly once there is more than one
/// root, and required *twice over* once streams exist: two streams fork the
/// same registry, so `common` and a later stream's `common` are different
/// trees whose recipes share every name. Resolving without the registry would
/// silently diff a candidate against the other product line's canonical.
fn canonical_recipes_root(journal_path: &Path, registry: Option<&str>) -> Option<PathBuf> {
    let config_path = journal_path.parent()?.join("config.toml");
    let text = std::fs::read_to_string(config_path).ok()?;
    let doc: toml::Value = text.parse().ok()?;
    if let Some(name) = registry
        && let Some(entries) = doc.get("registries").and_then(|r| r.as_array())
    {
        let hit = entries.iter().find(|e| {
            e.get("name").and_then(|n| n.as_str()) == Some(name)
        });
        if let Some(root) = hit.and_then(|e| e.get("root")).and_then(|r| r.as_str()) {
            return Some(PathBuf::from(root));
        }
    }
    Some(PathBuf::from(doc.get("canonical_recipes_root")?.as_str()?))
}

/// Mirror designer `proposal_diff`'s new-vs-update classification:
/// `"update"` iff `<canonical_recipes_root>/recipes/<name>` is a
/// directory. `None` (unknown) when the canonical root is unresolvable
/// rather than defaulting either way.
fn classify_recipe_kind(
    journal_path: &Path,
    target_name: &str,
    registry: Option<&str>,
) -> Option<String> {
    let dir = canonical_recipes_root(journal_path, registry)?
        .join("recipes")
        .join(target_name);
    Some(if dir.is_dir() { "update".into() } else { "new".into() })
}

/// Each `[[source]]` with a remote `sha256` as `(name, sha)` in recipe
/// order; in-tree `path =` sources are skipped (no cached tarball to
/// diff). Mirrors designer's `promote::remote_sources` -- dispatch-web
/// reads the recipe trees independently, the same way
/// `current_source_sha_set` mirrors `source_sha_set`. A source without
/// an explicit `name` falls back to `source<index>` so the old/new
/// pairing has a stable key.
fn remote_sources(recipe_dir: &Path) -> Vec<(String, String)> {
    let Ok(text) = std::fs::read_to_string(recipe_dir.join("recipe.toml")) else {
        return Vec::new();
    };
    let Ok(doc) = text.parse::<toml::Value>() else {
        return Vec::new();
    };
    let mut out: Vec<(String, String)> = Vec::new();
    if let Some(sources) = doc.get("source").and_then(|s| s.as_array()) {
        for (i, src) in sources.iter().enumerate() {
            if let Some(sha) = src.get("sha256").and_then(|v| v.as_str()) {
                let name = src
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("source{i}"));
                out.push((name, sha.to_string()));
            }
        }
    }
    out
}

/// Pair the candidate recipe's remote sources against the canonical
/// baseline's by `[[source]]` name and keep only those whose sha
/// moved -- the set the source-diff section renders. Empty when the
/// target has no candidate recipe, no canonical baseline (a new
/// recipe), or no remote sources changed.
fn resolve_source_diffs(
    journal_path: &Path,
    target_name: &str,
    recipe_path: Option<&str>,
    registry: Option<&str>,
) -> Vec<SourceDiffRef> {
    let Some(recipe_path) = recipe_path else {
        return Vec::new();
    };
    let new_sources = remote_sources(Path::new(recipe_path));
    if new_sources.is_empty() {
        return Vec::new();
    }
    let Some(root) = canonical_recipes_root(journal_path, registry) else {
        return Vec::new();
    };
    let canonical_dir = root.join("recipes").join(target_name);
    if !canonical_dir.is_dir() {
        return Vec::new();
    }
    let old_sources = remote_sources(&canonical_dir);
    let mut out = Vec::new();
    for (name, new_sha) in new_sources {
        if let Some((_, old_sha)) = old_sources.iter().find(|(n, _)| n == &name)
            && old_sha != &new_sha
        {
            out.push(SourceDiffRef {
                name,
                old_sha: old_sha.clone(),
                new_sha,
            });
        }
    }
    out
}

fn load_target_row(
    conn: &Connection,
    target_id: &str,
) -> rusqlite::Result<Option<TargetDetailRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, state, topo_rank, upstream, recipe_path,
                attempts_used, blocked_on, created_at, updated_at
         FROM targets WHERE id = ?1",
    )?;
    let mut rows = stmt.query(rusqlite::params![target_id])?;
    if let Some(row) = rows.next()? {
        let recipe_path: Option<String> = row.get(5)?;
        let (version, release) = recipe_path
            .as_deref()
            .and_then(read_recipe_nvr)
            .map(|(v, r)| (Some(v), Some(r)))
            .unwrap_or((None, None));
        Ok(Some(TargetDetailRow {
            id: row.get(0)?,
            name: row.get(1)?,
            state: row.get(2)?,
            topo_rank: row.get(3)?,
            upstream: row.get(4)?,
            recipe_path,
            attempts_used: row.get(6)?,
            blocked_on: row.get(7)?,
            created_at: row.get(8)?,
            updated_at: row.get(9)?,
            version,
            release,
        }))
    } else {
        Ok(None)
    }
}

fn load_closure_identity(
    conn: &Connection,
    target_id: &str,
) -> rusqlite::Result<(String, String)> {
    conn.query_row(
        "SELECT c.id, c.name
         FROM targets t JOIN closures c ON c.id = t.closure_id
         WHERE t.id = ?1",
        rusqlite::params![target_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
}

fn load_attempts_for_target(
    conn: &Connection,
    target_id: &str,
) -> rusqlite::Result<Vec<AttemptView>> {
    let mut stmt = conn.prepare(
        "SELECT a.id, a.target_id, a.parent_id, a.run_id, a.job_id, a.verdict, a.budget_class,
                a.started_at, a.finished_at, a.created_at, a.log_path,
                t.name, a.recipe_path, a.mutation, r.slug
         FROM attempts a
         LEFT JOIN targets t ON t.id = a.target_id
         LEFT JOIN knowledge_rules r ON r.id = a.rule_id
         WHERE a.target_id = ?1
         ORDER BY a.created_at DESC",
    )?;
    let rows = stmt.query_map(rusqlite::params![target_id], |row| {
        let target_name: Option<String> = row.get(11)?;
        let recipe_path: Option<String> = row.get(12)?;
        let (target_version, target_release) = recipe_path
            .as_deref()
            .and_then(read_recipe_nvr)
            .map(|(v, r)| (Some(v), Some(r)))
            .unwrap_or((None, None));
        let job_id_raw: Option<String> = row.get(4)?;
        let log_path: Option<String> = row.get(10)?;
        let job_id = job_id_raw.or_else(|| derive_job_id_from_log_path(log_path.as_deref()));
        Ok(AttemptView {
            id: row.get(0)?,
            target_id: row.get(1)?,
            parent_id: row.get(2)?,
            run_id: row.get(3)?,
            job_id,
            verdict: row.get(5)?,
            budget_class: row.get(6)?,
            started_at: row.get(7)?,
            finished_at: row.get(8)?,
            created_at: row.get(9)?,
            target_name,
            target_version,
            target_release,
            mutation: row.get(13)?,
            rule_slug: row.get(14)?,
        })
    })?;
    rows.collect()
}

/// Pre-0010 attempts have `job_id IS NULL` because the column didn't
/// exist when they were finalized. The dispatcher's log_path is
/// `<logs_root>/<job_id>.log` by convention, so the basename without
/// `.log` is the job_id. This back-compat fallback lets old proposals
/// keep showing build outputs on the target page; new attempts always
/// have the column populated directly.
fn derive_job_id_from_log_path(log_path: Option<&str>) -> Option<String> {
    let p = std::path::Path::new(log_path?);
    let stem = p.file_stem()?.to_str()?;
    if stem.is_empty() {
        return None;
    }
    Some(stem.to_string())
}

fn load_open_blocks_for_target(
    conn: &Connection,
    target_id: &str,
) -> rusqlite::Result<Vec<BlockView>> {
    let mut stmt = conn.prepare(
        "SELECT b.id, b.target_id, b.closure_id, b.kind, b.summary,
                b.state, b.created_at,
                t.name, t.recipe_path, c.name
         FROM blocks b
         LEFT JOIN targets t ON t.id = b.target_id
         LEFT JOIN closures c ON c.id = COALESCE(b.closure_id, t.closure_id)
         WHERE b.target_id = ?1 AND b.state = 'open'
         ORDER BY b.created_at DESC",
    )?;
    let rows = stmt.query_map(rusqlite::params![target_id], |row| {
        let target_name: Option<String> = row.get(7)?;
        let recipe_path: Option<String> = row.get(8)?;
        let closure_name: Option<String> = row.get(9)?;
        let (target_version, target_release) = recipe_path
            .as_deref()
            .and_then(read_recipe_nvr)
            .map(|(v, r)| (Some(v), Some(r)))
            .unwrap_or((None, None));
        Ok(BlockView {
            id: row.get(0)?,
            target_id: row.get(1)?,
            closure_id: row.get(2)?,
            closure_name,
            kind: row.get(3)?,
            summary: row.get(4)?,
            state: row.get(5)?,
            created_at: row.get(6)?,
            target_name,
            target_version,
            target_release,
        })
    })?;
    rows.collect()
}

fn load_pending_proposal_for_target(
    conn: &Connection,
    target_id: &str,
) -> rusqlite::Result<Option<ProposalView>> {
    let mut stmt = conn.prepare(
        "SELECT p.id, p.target_id, p.winning_attempt_id, p.rationale, p.state, p.created_at,
                t.name, wa.recipe_path, c.name
         FROM proposals p
         LEFT JOIN targets t ON t.id = p.target_id
         LEFT JOIN attempts wa ON wa.id = p.winning_attempt_id
         LEFT JOIN closures c ON c.id = t.closure_id
         WHERE p.target_id = ?1 AND p.state = 'pending'
         ORDER BY p.created_at DESC
         LIMIT 1",
    )?;
    let mut rows = stmt.query(rusqlite::params![target_id])?;
    if let Some(row) = rows.next()? {
        let target_name: Option<String> = row.get(6)?;
        let recipe_path: Option<String> = row.get(7)?;
        let (target_version, target_release) = recipe_path
            .as_deref()
            .and_then(read_recipe_nvr)
            .map(|(v, r)| (Some(v), Some(r)))
            .unwrap_or((None, None));
        Ok(Some(ProposalView {
            id: row.get(0)?,
            target_id: row.get(1)?,
            winning_attempt_id: row.get(2)?,
            rationale: row.get(3)?,
            state: row.get(4)?,
            created_at: row.get(5)?,
            decided_at: None,
            decided_by: None,
            decision_note: None,
            target_name,
            target_version,
            target_release,
            closure_name: row.get(8)?,
        }))
    } else {
        Ok(None)
    }
}

fn load_decided_proposals_for_target(
    conn: &Connection,
    target_id: &str,
) -> rusqlite::Result<Vec<ProposalView>> {
    let mut stmt = conn.prepare(
        "SELECT p.id, p.target_id, p.winning_attempt_id, p.rationale, p.state, p.created_at,
                p.decided_at, p.decided_by, p.decision_note,
                t.name, wa.recipe_path, c.name
         FROM proposals p
         LEFT JOIN targets t ON t.id = p.target_id
         LEFT JOIN attempts wa ON wa.id = p.winning_attempt_id
         LEFT JOIN closures c ON c.id = t.closure_id
         WHERE p.target_id = ?1 AND p.state != 'pending' AND p.decided_at IS NOT NULL
         ORDER BY p.decided_at DESC",
    )?;
    let rows = stmt.query_map(rusqlite::params![target_id], |row| {
        let target_name: Option<String> = row.get(9)?;
        let recipe_path: Option<String> = row.get(10)?;
        let (target_version, target_release) = recipe_path
            .as_deref()
            .and_then(read_recipe_nvr)
            .map(|(v, r)| (Some(v), Some(r)))
            .unwrap_or((None, None));
        Ok(ProposalView {
            id: row.get(0)?,
            target_id: row.get(1)?,
            winning_attempt_id: row.get(2)?,
            rationale: row.get(3)?,
            state: row.get(4)?,
            created_at: row.get(5)?,
            decided_at: row.get(6)?,
            decided_by: row.get(7)?,
            decision_note: row.get(8)?,
            target_name,
            target_version,
            target_release,
            closure_name: row.get(11)?,
        })
    })?;
    rows.collect()
}

fn load_closures(conn: &Connection) -> rusqlite::Result<Vec<ClosureView>> {
    let reg_col = if column_exists(conn, "closures", "registry")? {
        "c.registry"
    } else {
        "NULL"
    };
    let stage_col = if column_exists(conn, "closures", "stage_mode")? {
        "c.stage_mode"
    } else {
        "0"
    };
    let sql = format!(
        "SELECT c.id, c.name, c.state, c.created_at, c.updated_at, c.reaped_at,
                SUM(CASE WHEN t.state = 'pending'   THEN 1 ELSE 0 END),
                SUM(CASE WHEN t.state = 'building'  THEN 1 ELSE 0 END),
                SUM(CASE WHEN t.state = 'proposed'  THEN 1 ELSE 0 END),
                SUM(CASE WHEN t.state = 'promoted'  THEN 1 ELSE 0 END),
                SUM(CASE WHEN t.state = 'blocked'   THEN 1 ELSE 0 END),
                SUM(CASE WHEN t.state = 'abandoned' THEN 1 ELSE 0 END),
                SUM(CASE WHEN t.state = 'accepted'  THEN 1 ELSE 0 END),
                COUNT(t.id), {reg_col}, {stage_col}
         FROM closures c
         LEFT JOIN targets t ON t.closure_id = c.id
         WHERE c.reaped_at IS NULL
         GROUP BY c.id ORDER BY c.name ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut closures: Vec<ClosureView> = stmt
        .query_map([], |row| {
            Ok(ClosureView {
                id: row.get(0)?,
                name: row.get(1)?,
                state: row.get(2)?,
                created_at: row.get(3)?,
                updated_at: row.get(4)?,
                reaped_at: row.get(5)?,
                registry: row.get(14)?,
                stage_mode: row.get::<_, i64>(15)? != 0,
                target_counts: TargetCounts {
                    pending: row.get(6)?,
                    building: row.get(7)?,
                    proposed: row.get(8)?,
                    promoted: row.get(9)?,
                    blocked: row.get(10)?,
                    abandoned: row.get(11)?,
                    accepted: row.get(12)?,
                    total: row.get(13)?,
                },
                pkgs: 0,
                disk_bytes: 0,
                targets: Vec::new(),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    // Single pass over targets, grouped into the matching closure.
    // Order: state-priority asc (actionable first), then name.
    let mut grouped = load_targets_grouped(conn)?;
    for c in closures.iter_mut() {
        if let Some(rows) = grouped.remove(&c.id) {
            c.targets = rows;
        }
    }
    Ok(closures)
}

fn load_targets_grouped(
    conn: &Connection,
) -> rusqlite::Result<std::collections::HashMap<String, Vec<TargetView>>> {
    let mut stmt = conn.prepare(
        "SELECT closure_id, id, name, state, topo_rank,
                recipe_path,
                attempts_used, blocked_on, updated_at,
                (SELECT p.id FROM proposals p
                  WHERE p.target_id = targets.id AND p.state = 'pending'
                  ORDER BY p.created_at DESC LIMIT 1)
         FROM targets
         ORDER BY closure_id ASC,
                  CASE state
                      WHEN 'pending'   THEN 0
                      WHEN 'building'  THEN 1
                      WHEN 'blocked'   THEN 2
                      WHEN 'proposed'  THEN 3
                      WHEN 'accepted'  THEN 4
                      WHEN 'promoted'  THEN 5
                      WHEN 'abandoned' THEN 6
                      ELSE 7
                  END ASC,
                  name ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        let closure_id: String = row.get(0)?;
        let recipe_path: Option<String> = row.get(5)?;
        let (version, release) = recipe_path
            .as_deref()
            .and_then(read_recipe_nvr)
            .map(|(v, r)| (Some(v), Some(r)))
            .unwrap_or((None, None));
        let target = TargetView {
            id: row.get(1)?,
            name: row.get(2)?,
            state: row.get(3)?,
            topo_rank: row.get(4)?,
            has_recipe_path: recipe_path.is_some(),
            attempts_used: row.get(6)?,
            blocked_on: row.get(7)?,
            updated_at: row.get(8)?,
            pending_proposal_id: row.get(9)?,
            version,
            release,
        };
        Ok((closure_id, target))
    })?;
    let mut grouped: std::collections::HashMap<String, Vec<TargetView>> =
        std::collections::HashMap::new();
    for row in rows {
        let (cid, t) = row?;
        grouped.entry(cid).or_default().push(t);
    }
    Ok(grouped)
}

/// Pending proposals are the operator's actionable approval backlog,
/// not a history feed: at most one pending row per target, so the
/// volume is bounded by closure size. Unlike `recent_*` history,
/// this returns all of them -- a cap here would silently hide
/// approvable rows (and make `totals.pending_proposals` lie).
fn load_pending_proposals(conn: &Connection) -> rusqlite::Result<Vec<ProposalView>> {
    let mut stmt = conn.prepare(
        // Pending proposals whose closure is terminal (completed /
        // abandoned) are dead weight -- abandoning or reaping a closure
        // deliberately leaves its targets in `proposed`, so their
        // proposals linger; keep them out of the operator's queue.
        // active / paused closures stay visible (paused is transient);
        // a NULL closure (orphan / operator target) can't be attributed
        // to a dead closure, so it stays too. Mirrors
        // `load_pending_suggestions`.
        "SELECT p.id, p.target_id, p.winning_attempt_id, p.rationale, p.state, p.created_at,
                t.name, wa.recipe_path, c.name
         FROM proposals p
         LEFT JOIN targets t ON t.id = p.target_id
         LEFT JOIN attempts wa ON wa.id = p.winning_attempt_id
         LEFT JOIN closures c ON c.id = t.closure_id
         WHERE p.state = 'pending'
           AND (c.id IS NULL OR c.state IN ('active', 'paused'))
         ORDER BY p.created_at DESC",
    )?;
    let rows = stmt.query_map([], |row| {
        let target_name: Option<String> = row.get(6)?;
        let recipe_path: Option<String> = row.get(7)?;
        let (target_version, target_release) = recipe_path
            .as_deref()
            .and_then(read_recipe_nvr)
            .map(|(v, r)| (Some(v), Some(r)))
            .unwrap_or((None, None));
        Ok(ProposalView {
            id: row.get(0)?,
            target_id: row.get(1)?,
            winning_attempt_id: row.get(2)?,
            rationale: row.get(3)?,
            state: row.get(4)?,
            created_at: row.get(5)?,
            decided_at: None,
            decided_by: None,
            decision_note: None,
            target_name,
            target_version,
            target_release,
            closure_name: row.get(8)?,
        })
    })?;
    rows.collect()
}

fn load_recent_proposal_decisions(
    conn: &Connection,
) -> rusqlite::Result<Vec<ProposalView>> {
    // `decided_at IS NOT NULL` belt-and-braces against any rows
    // that somehow advanced state without recording the timestamp;
    // we sort on `decided_at` and the SPA dereferences it.
    let mut stmt = conn.prepare(
        "SELECT p.id, p.target_id, p.winning_attempt_id, p.rationale, p.state, p.created_at,
                p.decided_at, p.decided_by, p.decision_note,
                t.name, wa.recipe_path, c.name
         FROM proposals p
         LEFT JOIN targets t ON t.id = p.target_id
         LEFT JOIN attempts wa ON wa.id = p.winning_attempt_id
         LEFT JOIN closures c ON c.id = t.closure_id
         WHERE p.state != 'pending' AND p.decided_at IS NOT NULL
         ORDER BY p.decided_at DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([RECENT_LIMIT as i64], |row| {
        let target_name: Option<String> = row.get(9)?;
        let recipe_path: Option<String> = row.get(10)?;
        let (target_version, target_release) = recipe_path
            .as_deref()
            .and_then(read_recipe_nvr)
            .map(|(v, r)| (Some(v), Some(r)))
            .unwrap_or((None, None));
        Ok(ProposalView {
            id: row.get(0)?,
            target_id: row.get(1)?,
            winning_attempt_id: row.get(2)?,
            rationale: row.get(3)?,
            state: row.get(4)?,
            created_at: row.get(5)?,
            decided_at: row.get(6)?,
            decided_by: row.get(7)?,
            decision_note: row.get(8)?,
            target_name,
            target_version,
            target_release,
            closure_name: row.get(11)?,
        })
    })?;
    rows.collect()
}

fn load_pending_suggestions(conn: &Connection) -> rusqlite::Result<Vec<SuggestionView>> {
    let mut stmt = conn.prepare(
        // Pending suggestions whose closure is terminal (completed /
        // abandoned) are dead weight -- the closure they would expand
        // no longer exists. Keep them out of the operator's queue.
        // active / paused closures stay visible (paused is transient);
        // a NULL closure_id (operator / upstream sources) can't be
        // attributed to a dead closure, so it stays too.
        "SELECT s.id, s.name, s.source_kind, s.detail, s.confidence, s.state,
                s.created_at, s.closure_id, c.name
         FROM seed_suggestions s
         LEFT JOIN closures c ON c.id = s.closure_id
         WHERE s.state = 'pending'
           AND (s.closure_id IS NULL OR c.state IN ('active', 'paused'))
         ORDER BY s.created_at DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([RECENT_LIMIT as i64], |row| {
        Ok(SuggestionView {
            id: row.get(0)?,
            name: row.get(1)?,
            source_kind: row.get(2)?,
            detail: row.get(3)?,
            confidence: row.get(4)?,
            state: row.get(5)?,
            created_at: row.get(6)?,
            closure_id: row.get(7)?,
            closure_name: row.get(8)?,
            decided_at: None,
            decided_by: None,
            decision_note: None,
        })
    })?;
    rows.collect()
}

fn load_recent_suggestion_decisions(
    conn: &Connection,
) -> rusqlite::Result<Vec<SuggestionView>> {
    let mut stmt = conn.prepare(
        "SELECT s.id, s.name, s.source_kind, s.detail, s.confidence, s.state,
                s.created_at, s.decided_at, s.decided_by, s.decision_note,
                s.closure_id, c.name
         FROM seed_suggestions s
         LEFT JOIN closures c ON c.id = s.closure_id
         WHERE s.state != 'pending' AND s.decided_at IS NOT NULL
         ORDER BY s.decided_at DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([RECENT_LIMIT as i64], |row| {
        Ok(SuggestionView {
            id: row.get(0)?,
            name: row.get(1)?,
            source_kind: row.get(2)?,
            detail: row.get(3)?,
            confidence: row.get(4)?,
            state: row.get(5)?,
            created_at: row.get(6)?,
            decided_at: row.get(7)?,
            decided_by: row.get(8)?,
            decision_note: row.get(9)?,
            closure_id: row.get(10)?,
            closure_name: row.get(11)?,
        })
    })?;
    rows.collect()
}

fn load_curated_rules(conn: &Connection) -> rusqlite::Result<Vec<RuleView>> {
    let mut stmt = conn.prepare(
        "SELECT id, slug, state, description, successes, failures, promoted_at, promoted_by
         FROM knowledge_rules
         WHERE state = 'curated'
         ORDER BY slug ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(RuleView {
            id: row.get(0)?,
            slug: row.get(1)?,
            state: row.get(2)?,
            description: row.get(3)?,
            successes: row.get(4)?,
            failures: row.get(5)?,
            promoted_at: row.get(6)?,
            promoted_by: row.get(7)?,
        })
    })?;
    rows.collect()
}

fn load_candidate_rules(conn: &Connection) -> rusqlite::Result<Vec<RuleView>> {
    let mut stmt = conn.prepare(
        "SELECT id, slug, state, description, successes, failures, promoted_at, promoted_by
         FROM knowledge_rules
         WHERE state = 'candidate'
         ORDER BY slug ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(RuleView {
            id: row.get(0)?,
            slug: row.get(1)?,
            state: row.get(2)?,
            description: row.get(3)?,
            successes: row.get(4)?,
            failures: row.get(5)?,
            promoted_at: row.get(6)?,
            promoted_by: row.get(7)?,
        })
    })?;
    rows.collect()
}

fn load_curation_rules(conn: &Connection) -> rusqlite::Result<Vec<CurationRuleView>> {
    // dispatch-web reads a journal it does not own; an older designer
    // schema (pre-migration-0008) has no curation_rules table. Treat
    // that as "no curation rules" rather than failing the whole view.
    let has_table: bool = conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='curation_rules'",
        [],
        |_| Ok(true),
    )
    .optional()?
    .unwrap_or(false);
    if !has_table {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT id, slug, kind, match_type, pattern, reason, created_at, created_by
         FROM curation_rules
         WHERE state = 'active'
         ORDER BY slug ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(CurationRuleView {
            id: row.get(0)?,
            slug: row.get(1)?,
            kind: row.get(2)?,
            match_type: row.get(3)?,
            pattern: row.get(4)?,
            reason: row.get(5)?,
            created_at: row.get(6)?,
            created_by: row.get(7)?,
        })
    })?;
    rows.collect()
}

fn load_open_blocks(conn: &Connection) -> rusqlite::Result<Vec<BlockView>> {
    let mut stmt = conn.prepare(
        "SELECT b.id, b.target_id, b.closure_id, b.kind, b.summary,
                b.state, b.created_at,
                t.name, t.recipe_path, c.name
         FROM blocks b
         LEFT JOIN targets t ON t.id = b.target_id
         LEFT JOIN closures c ON c.id = COALESCE(b.closure_id, t.closure_id)
         WHERE b.state = 'open' AND c.state = 'active'
         ORDER BY b.kind ASC, b.created_at DESC",
    )?;
    let rows = stmt.query_map([], |row| {
        let target_name: Option<String> = row.get(7)?;
        let recipe_path: Option<String> = row.get(8)?;
        let closure_name: Option<String> = row.get(9)?;
        let (target_version, target_release) = recipe_path
            .as_deref()
            .and_then(read_recipe_nvr)
            .map(|(v, r)| (Some(v), Some(r)))
            .unwrap_or((None, None));
        Ok(BlockView {
            id: row.get(0)?,
            target_id: row.get(1)?,
            closure_id: row.get(2)?,
            closure_name,
            kind: row.get(3)?,
            summary: row.get(4)?,
            state: row.get(5)?,
            created_at: row.get(6)?,
            target_name,
            target_version,
            target_release,
        })
    })?;
    rows.collect()
}

fn load_recent_attempts(conn: &Connection) -> rusqlite::Result<Vec<AttemptView>> {
    let mut stmt = conn.prepare(
        "SELECT a.id, a.target_id, a.parent_id, a.run_id, a.job_id, a.verdict, a.budget_class,
                a.started_at, a.finished_at, a.created_at,
                t.name, a.recipe_path
         FROM attempts a
         LEFT JOIN targets t ON t.id = a.target_id
         ORDER BY a.created_at DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([RECENT_LIMIT as i64], |row| {
        let target_name: Option<String> = row.get(10)?;
        let recipe_path: Option<String> = row.get(11)?;
        let (target_version, target_release) = recipe_path
            .as_deref()
            .and_then(read_recipe_nvr)
            .map(|(v, r)| (Some(v), Some(r)))
            .unwrap_or((None, None));
        Ok(AttemptView {
            id: row.get(0)?,
            target_id: row.get(1)?,
            parent_id: row.get(2)?,
            run_id: row.get(3)?,
            job_id: row.get(4)?,
            verdict: row.get(5)?,
            budget_class: row.get(6)?,
            started_at: row.get(7)?,
            finished_at: row.get(8)?,
            created_at: row.get(9)?,
            target_name,
            target_version,
            target_release,
            mutation: None,
            rule_slug: None,
        })
    })?;
    rows.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_view_rejects_missing_journal() {
        let err = load_view(Path::new("/nonexistent/journal.sqlite")).unwrap_err();
        assert!(err.contains("does not exist"), "got: {err}");
    }

    #[test]
    fn load_view_against_a_real_empty_journal() {
        // Create a journal via designer's own initializer so the
        // schema matches what we query. Then close + reopen
        // read-only via our path.
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            // Minimal schema -- mirrors designer migration 0001 +
            // 0002 (suggestions) + the schema_version sentinel,
            // pared to what load_view actually selects from.
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (7, '2026-05-18T00:00:00Z');
                 CREATE TABLE closures (id TEXT, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        assert_eq!(v.schema_version, 7);
        assert!(v.closures.is_empty());
        assert!(v.pending_proposals.is_empty());
        assert!(v.pending_suggestions.is_empty());
        assert!(v.curated_rules.is_empty());
        assert!(v.open_blocks.is_empty());
        assert!(v.recent_attempts.is_empty());
        assert_eq!(v.totals.closures, 0);
        assert_eq!(v.totals.targets, 0);
    }

    #[test]
    fn load_view_aggregates_target_counts_per_closure() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (7, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);
                 INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t1', 'c1', 'm4', 'proposed');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t2', 'c1', 'readline', 'proposed');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t3', 'c1', 'tar', 'pending');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t4', 'c1', 'libfoo', 'blocked');",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        assert_eq!(v.closures.len(), 1);
        let c = &v.closures[0];
        assert_eq!(c.name, "stage1");
        assert_eq!(c.target_counts.proposed, 2);
        assert_eq!(c.target_counts.pending, 1);
        assert_eq!(c.target_counts.blocked, 1);
        assert_eq!(c.target_counts.total, 4);
        assert_eq!(v.totals.targets, 4);
        // Per-target rows surface, ordered by state-priority then name.
        assert_eq!(c.targets.len(), 4);
        let names: Vec<&str> = c.targets.iter().map(|t| t.name.as_str()).collect();
        // pending (tar) -> blocked (libfoo) -> proposed (m4, readline alphabetical).
        assert_eq!(names, vec!["tar", "libfoo", "m4", "readline"]);
        // has_recipe_path is false for the bare-state fixture rows.
        assert!(c.targets.iter().all(|t| !t.has_recipe_path));
    }

    #[test]
    fn load_candidates_filters_to_recipe_path_targets_with_registry() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (16, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT, registry TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0, recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0, blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 INSERT INTO closures VALUES ('c1', 'web-new-foo', 'active', 't0', 't0', NULL, NULL);
                 INSERT INTO closures VALUES ('c2', 'edit-bar', 'active', 't0', 't0', NULL, 'dev');
                 INSERT INTO closures VALUES ('c3', 'reaped', 'abandoned', 't0', 't0', 'tr', 'dev');
                 INSERT INTO targets (id, closure_id, name, state, recipe_path, updated_at) VALUES ('t1', 'c1', 'foo', 'building', '/no/such/cand', 't2');
                 INSERT INTO targets (id, closure_id, name, state, recipe_path, updated_at) VALUES ('t2', 'c2', 'bar', 'proposed', '/no/such/cand2', 't3');
                 INSERT INTO targets (id, closure_id, name, state, recipe_path) VALUES ('t3', 'c1', 'nostub', 'pending', NULL);
                 INSERT INTO targets (id, closure_id, name, state, recipe_path) VALUES ('t4', 'c3', 'gone', 'abandoned', '/reaped/cand');",
            )
            .unwrap();
        }
        let v = load_candidates(&p).unwrap();
        // No-recipe-path (t3) and reaped-closure (t4) rows excluded; ordered
        // by updated_at desc -> bar (t3) before foo (t2).
        let names: Vec<&str> = v.candidates.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["bar", "foo"]);
        assert_eq!(v.candidates[0].closure, "edit-bar");
        assert_eq!(v.candidates[0].registry.as_deref(), Some("dev"));
        assert_eq!(v.candidates[1].closure, "web-new-foo");
        assert_eq!(v.candidates[1].registry, None);
    }

    #[test]
    fn load_candidates_tolerates_pre_0016_journal_without_registry_column() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (7, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0, recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0, blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 INSERT INTO closures VALUES ('c1', 'web-new-foo', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, recipe_path) VALUES ('t1', 'c1', 'foo', 'building', '/no/such/cand');",
            )
            .unwrap();
        }
        let v = load_candidates(&p).unwrap();
        assert_eq!(v.candidates.len(), 1);
        assert_eq!(v.candidates[0].name, "foo");
        assert_eq!(v.candidates[0].registry, None);
    }

    #[test]
    fn load_view_shows_abandoned_unreaped_but_hides_reaped() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (11, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0, recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0, blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);
                 INSERT INTO closures VALUES ('c1', 'active1',   'active',    't0', 't0', NULL);
                 INSERT INTO closures VALUES ('c2', 'dropped',   'abandoned', 't0', 't0', NULL);
                 INSERT INTO closures VALUES ('c3', 'gone',      'abandoned', 't0', 't0', 't9');",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        let names: Vec<&str> = v.closures.iter().map(|c| c.name.as_str()).collect();
        // The reap candidate (abandoned, un-reaped) is visible so an
        // operator can reap it; the already-reaped one is gone.
        assert_eq!(names, vec!["active1", "dropped"]);
        assert!(v.closures.iter().all(|c| c.reaped_at.is_none()));
    }

    #[test]
    fn target_view_carries_recipe_path_flag_and_state() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (8, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);
                 INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, recipe_path, attempts_used, topo_rank)
                     VALUES ('m4',  'c1', 'm4',  'building', '/abs/recipes/m4', 3, 0);
                 INSERT INTO targets (id, closure_id, name, state)
                     VALUES ('tar', 'c1', 'tar', 'pending');",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        let c = &v.closures[0];
        assert_eq!(c.targets.len(), 2);

        // Order: pending first (tar), then building (m4).
        assert_eq!(c.targets[0].name, "tar");
        assert!(!c.targets[0].has_recipe_path,
            "auto-seeded row without recipe_path");
        assert_eq!(c.targets[0].attempts_used, 0);

        assert_eq!(c.targets[1].name, "m4");
        assert!(c.targets[1].has_recipe_path,
            "row with explicit recipe_path");
        assert_eq!(c.targets[1].attempts_used, 3);
    }

    #[test]
    fn closure_targets_carry_pending_proposal_id() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (8, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);
                 INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t-open', 'c1', 'aaa', 'proposed');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t-done', 'c1', 'bbb', 'promoted');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t-none', 'c1', 'ccc', 'pending');
                 INSERT INTO proposals (id, target_id, winning_attempt_id, rationale, state, created_at) VALUES ('p-old', 't-open', 'a1', 'r', 'pending', 't1');
                 INSERT INTO proposals (id, target_id, winning_attempt_id, rationale, state, created_at) VALUES ('p-new', 't-open', 'a2', 'r', 'pending', 't2');
                 INSERT INTO proposals (id, target_id, winning_attempt_id, rationale, state, created_at) VALUES ('p-gone', 't-done', 'a3', 'r', 'approved', 't1');",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        let by_name = |n: &str| {
            v.closures[0].targets.iter().find(|t| t.name == n).unwrap()
        };
        // Newest open proposal wins when a target has more than one.
        assert_eq!(by_name("aaa").pending_proposal_id.as_deref(), Some("p-new"));
        // A decided proposal is not actionable, so it must not surface.
        assert_eq!(by_name("bbb").pending_proposal_id, None);
        assert_eq!(by_name("ccc").pending_proposal_id, None);
    }

    #[test]
    fn targets_grouped_per_closure() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (8, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);
                 INSERT INTO closures VALUES ('cA', 'alpha', 'active', 't0', 't0', NULL);
                 INSERT INTO closures VALUES ('cB', 'beta',  'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('1', 'cA', 'a1', 'pending');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('2', 'cB', 'b1', 'pending');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('3', 'cB', 'b2', 'pending');",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        let by_name: std::collections::HashMap<&str, &ClosureView> =
            v.closures.iter().map(|c| (c.name.as_str(), c)).collect();
        assert_eq!(by_name["alpha"].targets.len(), 1);
        assert_eq!(by_name["alpha"].targets[0].name, "a1");
        assert_eq!(by_name["beta"].targets.len(), 2);
        let beta_names: Vec<&str> =
            by_name["beta"].targets.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(beta_names, vec!["b1", "b2"]);
    }

    #[test]
    fn load_view_filters_proposals_to_pending() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (7, 'x');
                 CREATE TABLE closures (id TEXT, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);
                 INSERT INTO closures VALUES ('cA', 'alpha', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t1', 'cA', 'hello', 'pending');
                 INSERT INTO proposals VALUES ('p1', 't1', 'a1', 'hello passed', 'pending',  '2026-05-18T00:00:00Z', NULL, NULL, NULL);
                 INSERT INTO proposals VALUES ('p2', 't2', 'a2', 'm4 passed',    'approved', '2026-05-18T00:00:01Z', '2026-05-19T10:00:00Z', 'auke', 'LGTM');
                 INSERT INTO proposals VALUES ('p3', 't3', 'a3', 'x failed',     'rejected', '2026-05-18T00:00:02Z', '2026-05-19T11:00:00Z', 'auke', NULL);
                 INSERT INTO proposals VALUES ('p4', 't4', 'a4', 'taken back',   'withdrawn', '2026-05-18T00:00:03Z', '2026-05-19T12:00:00Z', 'auke', NULL);",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        assert_eq!(v.pending_proposals.len(), 1);
        assert_eq!(v.pending_proposals[0].id, "p1");
        assert_eq!(v.pending_proposals[0].closure_name.as_deref(), Some("alpha"));
        // decided proposals show up in their own bucket, sorted
        // newest-first.
        assert_eq!(v.recent_proposal_decisions.len(), 3);
        assert_eq!(v.recent_proposal_decisions[0].id, "p4");
        assert_eq!(v.recent_proposal_decisions[0].state, "withdrawn");
        assert_eq!(v.recent_proposal_decisions[0].decided_by.as_deref(), Some("auke"));
        assert_eq!(v.recent_proposal_decisions[1].id, "p3");
        assert_eq!(v.recent_proposal_decisions[2].id, "p2");
        assert_eq!(v.recent_proposal_decisions[2].decision_note.as_deref(), Some("LGTM"));
    }

    #[test]
    fn load_view_hides_pending_proposals_of_terminal_closures() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (7, 'x');
                 CREATE TABLE closures (id TEXT, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);
                 INSERT INTO closures VALUES ('cA', 'alpha',   'active',    't0', 't0', NULL);
                 INSERT INTO closures VALUES ('cP', 'paused',  'paused',    't0', 't0', NULL);
                 INSERT INTO closures VALUES ('cX', 'dropped', 'abandoned', 't0', 't0', NULL);
                 INSERT INTO closures VALUES ('cC', 'done',    'completed', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t1', 'cA', 'live',    'proposed');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t2', 'cP', 'held',    'proposed');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t3', 'cX', 'reaped',  'proposed');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t4', 'cC', 'shipped', 'proposed');
                 INSERT INTO proposals VALUES ('p1', 't1', 'a', 'r', 'pending', '2026-05-18T00:00:01Z', NULL, NULL, NULL);
                 INSERT INTO proposals VALUES ('p2', 't2', 'a', 'r', 'pending', '2026-05-18T00:00:02Z', NULL, NULL, NULL);
                 INSERT INTO proposals VALUES ('p3', 't3', 'a', 'r', 'pending', '2026-05-18T00:00:03Z', NULL, NULL, NULL);
                 INSERT INTO proposals VALUES ('p4', 't4', 'a', 'r', 'pending', '2026-05-18T00:00:04Z', NULL, NULL, NULL);",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        // active + paused closures stay; abandoned + completed are hidden.
        let ids: Vec<&str> = v.pending_proposals.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["p2", "p1"]);
        assert_eq!(v.totals.pending_proposals, 2);
    }

    #[test]
    fn pending_proposals_are_not_capped_at_recent_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        let n = RECENT_LIMIT + 47; // a wave bigger than the old cap
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (7, 'x');
                 CREATE TABLE closures (id TEXT, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);",
            )
            .unwrap();
            for i in 0..n {
                conn.execute(
                    "INSERT INTO proposals VALUES (?1, ?2, 'a', 'r', 'pending', ?3, NULL, NULL, NULL)",
                    rusqlite::params![
                        format!("p{i}"),
                        format!("t{i}"),
                        format!("2026-05-18T00:{:02}:{:02}Z", i / 60, i % 60)
                    ],
                )
                .unwrap();
            }
        }
        let v = load_view(&p).unwrap();
        assert_eq!(v.pending_proposals.len(), n);
        assert_eq!(v.totals.pending_proposals, n as i64);
    }

    #[test]
    fn load_view_buckets_decided_suggestions_separately() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY);
                 INSERT INTO schema_version VALUES (1);
                 CREATE TABLE closures (id TEXT, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets   (id TEXT, closure_id TEXT, name TEXT, state TEXT,
                                         topo_rank INTEGER NOT NULL DEFAULT 0,
                                         recipe_path TEXT,
                                         attempts_used INTEGER NOT NULL DEFAULT 0,
                                         blocked_on TEXT,
                                         updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);
                 INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO seed_suggestions VALUES ('s1', 'readline', 'closure_expand', 'd', 'high', 'pending',  '2026-05-18T00:00:00Z', NULL, NULL, NULL, 'c1');
                 INSERT INTO seed_suggestions VALUES ('s2', 'qtbase',   'closure_expand', 'd', 'high', 'accepted', '2026-05-18T00:00:01Z', '2026-05-19T09:00:00Z', 'auke', 'sure', 'c1');
                 INSERT INTO seed_suggestions VALUES ('s3', 'shim',     'manifest_scan',  'd', 'low',  'rejected', '2026-05-18T00:00:02Z', '2026-05-19T10:00:00Z', 'tui', NULL, NULL);
                 INSERT INTO seed_suggestions VALUES ('s4', 'curl',     'operator',       'd', 'high', 'snoozed',  '2026-05-18T00:00:03Z', '2026-05-19T11:00:00Z', 'auke', 'later', 'c1');",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        assert_eq!(v.pending_suggestions.len(), 1);
        assert_eq!(v.pending_suggestions[0].id, "s1");
        // closure_id resolves to the parent closure name via the join.
        assert_eq!(v.pending_suggestions[0].closure_id.as_deref(), Some("c1"));
        assert_eq!(
            v.pending_suggestions[0].closure_name.as_deref(),
            Some("stage1")
        );
        // A null closure_id (s3) leaves the name unresolved.
        let s3 = v
            .recent_suggestion_decisions
            .iter()
            .find(|s| s.id == "s3")
            .unwrap();
        assert!(s3.closure_id.is_none());
        assert!(s3.closure_name.is_none());
        // Decisions ordered newest decided_at first.
        assert_eq!(v.recent_suggestion_decisions.len(), 3);
        assert_eq!(v.recent_suggestion_decisions[0].state, "snoozed");
        assert_eq!(v.recent_suggestion_decisions[1].state, "rejected");
        assert_eq!(v.recent_suggestion_decisions[2].state, "accepted");
        // Pending row leaves decision fields None even when surfaced.
        assert!(v.pending_suggestions[0].decided_at.is_none());
        assert!(v.pending_suggestions[0].decided_by.is_none());
    }

    /// Pending suggestions belonging to a terminal closure (completed
    /// / abandoned) are dropped from the queue; active / paused closures
    /// and NULL-closure suggestions stay.
    #[test]
    fn pending_suggestions_for_terminal_closures_are_hidden() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY);
                 INSERT INTO schema_version VALUES (1);
                 CREATE TABLE closures (id TEXT, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets   (id TEXT, closure_id TEXT, name TEXT, state TEXT,
                                         topo_rank INTEGER NOT NULL DEFAULT 0,
                                         recipe_path TEXT,
                                         attempts_used INTEGER NOT NULL DEFAULT 0,
                                         blocked_on TEXT,
                                         updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);
                 INSERT INTO closures VALUES ('ca', 'live',    'active',    't0', 't0', NULL);
                 INSERT INTO closures VALUES ('cp', 'held',    'paused',    't0', 't0', NULL);
                 INSERT INTO closures VALUES ('cd', 'done',    'completed', 't0', 't0', NULL);
                 INSERT INTO closures VALUES ('cx', 'dropped', 'abandoned', 't0', 't0', NULL);
                 INSERT INTO seed_suggestions VALUES ('s-active',    'a', 'closure_expand', 'd', 'high', 'pending', '2026-05-18T00:00:00Z', NULL, NULL, NULL, 'ca');
                 INSERT INTO seed_suggestions VALUES ('s-paused',    'b', 'closure_expand', 'd', 'high', 'pending', '2026-05-18T00:00:01Z', NULL, NULL, NULL, 'cp');
                 INSERT INTO seed_suggestions VALUES ('s-completed', 'c', 'closure_expand', 'd', 'high', 'pending', '2026-05-18T00:00:02Z', NULL, NULL, NULL, 'cd');
                 INSERT INTO seed_suggestions VALUES ('s-abandoned', 'd', 'closure_expand', 'd', 'high', 'pending', '2026-05-18T00:00:03Z', NULL, NULL, NULL, 'cx');
                 INSERT INTO seed_suggestions VALUES ('s-null',      'e', 'operator',       'd', 'high', 'pending', '2026-05-18T00:00:04Z', NULL, NULL, NULL, NULL);",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        let ids: Vec<&str> = v
            .pending_suggestions
            .iter()
            .map(|s| s.id.as_str())
            .collect();
        assert!(ids.contains(&"s-active"));
        assert!(ids.contains(&"s-paused"));
        assert!(ids.contains(&"s-null"));
        assert!(!ids.contains(&"s-completed"));
        assert!(!ids.contains(&"s-abandoned"));
        assert_eq!(v.pending_suggestions.len(), 3);
    }

    /// When a target has a `recipe_path` pointing at a parseable
    /// recipe.toml on disk, the target row carries the version
    /// and release. SPA renders the row as `name-version-release`
    /// instead of bare `name` so the operator can tell which
    /// version of e.g. "patch" is currently in flight.
    #[test]
    fn target_view_carries_nvr_from_recipe_toml() {
        let tmp = tempfile::tempdir().unwrap();
        let recipe_dir = tmp.path().join("patch-recipe");
        std::fs::create_dir(&recipe_dir).unwrap();
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            r#"[recipe]
name    = "patch"
version = "2.8"
release = 3
"#,
        )
        .unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(&format!(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (9, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);
                 INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, recipe_path)
                     VALUES ('patch', 'c1', 'patch', 'proposed', '{}');
                 INSERT INTO targets (id, closure_id, name, state)
                     VALUES ('tar',   'c1', 'tar',   'pending');",
                recipe_dir.display(),
            ))
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        let c = &v.closures[0];
        let by_name: std::collections::HashMap<&str, &TargetView> =
            c.targets.iter().map(|t| (t.name.as_str(), t)).collect();
        assert_eq!(by_name["patch"].version.as_deref(), Some("2.8"));
        assert_eq!(by_name["patch"].release, Some(3));
        assert!(by_name["patch"].has_recipe_path);
        // Auto-seeded row without recipe_path leaves NVR None.
        assert_eq!(by_name["tar"].version, None);
        assert_eq!(by_name["tar"].release, None);
        assert!(!by_name["tar"].has_recipe_path);
    }

    /// When the recipe.toml is missing or unparseable, the v/r
    /// fields fall back to None rather than failing the whole
    /// view. has_recipe_path stays true (the path is set, just
    /// unreadable) so the SPA can still tell stub from real.
    #[test]
    fn target_view_nvr_is_none_when_recipe_toml_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let missing_dir = tmp.path().join("no-such-dir");
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(&format!(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (9, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);
                 INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, recipe_path)
                     VALUES ('x', 'c1', 'x', 'pending', '{}');",
                missing_dir.display(),
            ))
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        let t = &v.closures[0].targets[0];
        assert!(t.has_recipe_path);
        assert_eq!(t.version, None);
        assert_eq!(t.release, None);
    }

    /// Blocks join with the targets table so the SPA can render
    /// the human-readable target name (and NVR when available)
    /// next to "novel_failure" instead of a truncated ULID. A
    /// block whose target has no recipe_path still gets the
    /// name; only v/r fall back to None.
    #[test]
    fn block_view_carries_target_name_and_nvr() {
        let tmp = tempfile::tempdir().unwrap();
        let recipe_dir = tmp.path().join("patch-recipe");
        std::fs::create_dir(&recipe_dir).unwrap();
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            r#"[recipe]
name    = "patch"
version = "2.8"
release = 1
"#,
        )
        .unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(&format!(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (9, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);
                 INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, recipe_path)
                     VALUES ('patch', 'c1', 'patch', 'building', '{}');
                 INSERT INTO targets (id, closure_id, name, state)
                     VALUES ('libfoo', 'c1', 'libfoo', 'pending');
                 INSERT INTO blocks VALUES ('b1', 'patch',  'c1', 'novel_failure', 'configure crash', 'open', '2026-05-19T10:00:00Z');
                 INSERT INTO blocks VALUES ('b2', 'libfoo', 'c1', 'novel_failure', 'no recipe yet',   'open', '2026-05-19T11:00:00Z');
                 INSERT INTO blocks VALUES ('b3', NULL,     'c1', 'closure_stuck', 'orphan',          'open', '2026-05-19T12:00:00Z');",
                recipe_dir.display(),
            ))
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        let by_id: std::collections::HashMap<&str, &BlockView> =
            v.open_blocks.iter().map(|b| (b.id.as_str(), b)).collect();

        // b1: target with recipe -> name + NVR populated.
        assert_eq!(by_id["b1"].target_name.as_deref(), Some("patch"));
        assert_eq!(by_id["b1"].target_version.as_deref(), Some("2.8"));
        assert_eq!(by_id["b1"].target_release, Some(1));

        // b2: target without recipe_path -> name yes, NVR no.
        assert_eq!(by_id["b2"].target_name.as_deref(), Some("libfoo"));
        assert_eq!(by_id["b2"].target_version, None);
        assert_eq!(by_id["b2"].target_release, None);

        // b3: no target_id at all -> name itself is None.
        assert_eq!(by_id["b3"].target_name, None);
        assert_eq!(by_id["b3"].target_version, None);
    }

    #[test]
    fn open_blocks_only_from_active_closures() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (9, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);
                 INSERT INTO closures VALUES ('ca', 'live',    'active',    't0', 't0', NULL);
                 INSERT INTO closures VALUES ('cp', 'disabled','paused',    't0', 't0', NULL);
                 INSERT INTO closures VALUES ('cx', 'dropped', 'abandoned', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('ta', 'ca', 'a1', 'building');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('tp', 'cp', 'p1', 'building');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('tx', 'cx', 'x1', 'building');
                 -- active closure: shows.
                 INSERT INTO blocks VALUES ('b_active', 'ta', 'ca', 'novel_failure', 'live block', 'open', '2026-05-19T10:00:00Z');
                 -- paused (disabled) closure via direct closure_id: hidden.
                 INSERT INTO blocks VALUES ('b_paused', 'tp', 'cp', 'novel_failure', 'paused block', 'open', '2026-05-19T11:00:00Z');
                 -- abandoned closure: hidden.
                 INSERT INTO blocks VALUES ('b_aband',  'tx', 'cx', 'novel_failure', 'aband block', 'open', '2026-05-19T12:00:00Z');
                 -- paused closure reached only via target (null closure_id): hidden.
                 INSERT INTO blocks VALUES ('b_coalesce', 'tp', NULL, 'closure_stuck', 'via target', 'open', '2026-05-19T13:00:00Z');
                 -- active closure but resolved: hidden by block state.
                 INSERT INTO blocks VALUES ('b_resolved', 'ta', 'ca', 'novel_failure', 'done', 'resolved', '2026-05-19T14:00:00Z');",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        let ids: Vec<&str> = v.open_blocks.iter().map(|b| b.id.as_str()).collect();
        assert_eq!(ids, vec!["b_active"]);
    }

    /// Build a journal with the schema columns load_target_detail
    /// SELECTs (a strict superset of load_view's needs -- targets here
    /// carries `upstream` + `created_at`, and proposals + blocks +
    /// attempts carry the closure_id/parent_id columns referenced by
    /// the cross-join helpers).
    fn empty_target_detail_journal() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (7, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       upstream TEXT NOT NULL DEFAULT '',
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       created_at TEXT NOT NULL DEFAULT 't0',
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);",
            )
            .unwrap();
        }
        (tmp, p)
    }

    #[test]
    fn load_target_detail_rejects_missing_journal() {
        let err = load_target_detail(Path::new("/nonexistent/journal.sqlite"), "anything")
            .unwrap_err();
        assert!(err.contains("does not exist"), "got: {err}");
    }

    #[test]
    fn load_target_detail_rejects_unknown_target() {
        let (_tmp, p) = empty_target_detail_journal();
        let err = load_target_detail(&p, "01J-NOT-PRESENT").unwrap_err();
        assert!(
            err.starts_with("target not found:"),
            "expected 'target not found:' prefix, got: {err}"
        );
        assert!(err.contains("01J-NOT-PRESENT"), "missing id in error: {err}");
    }

    #[test]
    fn load_target_detail_returns_empty_rollups_for_a_bare_target() {
        let (_tmp, p) = empty_target_detail_journal();
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, topo_rank, upstream, created_at, updated_at)
                     VALUES ('t1', 'c1', 'patch', 'pending', 7, 'https://ftp.gnu.org/gnu/patch/', 't0', 't0');",
            )
            .unwrap();
        }
        let v = load_target_detail(&p, "t1").unwrap();
        assert_eq!(v.target.id, "t1");
        assert_eq!(v.target.name, "patch");
        assert_eq!(v.target.state, "pending");
        assert_eq!(v.target.topo_rank, 7);
        assert_eq!(v.target.upstream, "https://ftp.gnu.org/gnu/patch/");
        assert_eq!(v.target.recipe_path, None);
        assert_eq!(v.target.attempts_used, 0);
        assert_eq!(v.closure_id, "c1");
        assert_eq!(v.closure_name, "stage1");
        assert!(v.attempts.is_empty());
        assert!(v.open_blocks.is_empty());
        assert!(v.pending_proposal.is_none());
        assert!(v.decided_proposals.is_empty());
        // The fixture journal predates migration 0012 (no
        // license_scans table); the page degrades to "no scans"
        // instead of erroring.
        assert!(v.license_scans.is_empty());
        // Likewise pre-0015/0017: no build_metrics / test_verdicts
        // tables, no config -> the Testing fields all degrade to None.
        assert!(v.candidate_check.is_none());
        assert!(v.canonical_test_nvr.is_none());
        assert!(v.test_registry.is_none());
        assert!(v.test_verdict.is_none());
    }

    /// A config that has moved to `[[registries]]` sets no
    /// `canonical_recipes_root`, so reading only that key resolved to None and
    /// every target rendered as a brand-new package with no baseline.
    #[test]
    fn canonical_root_resolves_through_the_multi_registry_form() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("config.toml"),
            r#"
[[registries]]
name = "base"
root = "/srv/recipes/base"
[[registries]]
name = "common"
root = "/srv/recipes/common"
"#,
        )
        .unwrap();
        let journal = d.path().join("journal.sqlite");
        assert_eq!(
            canonical_recipes_root(&journal, Some("common")),
            Some(PathBuf::from("/srv/recipes/common"))
        );
        assert_eq!(
            canonical_recipes_root(&journal, Some("base")),
            Some(PathBuf::from("/srv/recipes/base"))
        );
    }

    /// Two streams fork one registry, so their recipe trees share every name.
    /// Resolving without the registry would diff a candidate against the other
    /// product line's canonical -- silently, and in the direction that looks
    /// plausible.
    #[test]
    fn canonical_root_keeps_two_streams_apart() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("config.toml"),
            r#"
[[registries]]
name = "sandcastle-common"
root = "/srv/recipes/sandcastle-common"
[[registries]]
name = "khufu-common"
root = "/srv/recipes/khufu-common"
"#,
        )
        .unwrap();
        let journal = d.path().join("journal.sqlite");
        assert_eq!(
            canonical_recipes_root(&journal, Some("khufu-common")),
            Some(PathBuf::from("/srv/recipes/khufu-common"))
        );
        assert_ne!(
            canonical_recipes_root(&journal, Some("khufu-common")),
            canonical_recipes_root(&journal, Some("sandcastle-common"))
        );
    }

    /// An unknown registry must not silently fall back to some other stream's
    /// tree. With no single-registry key set there is no answer, and None is
    /// the honest one.
    #[test]
    fn canonical_root_has_no_answer_for_an_unknown_registry() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("config.toml"),
            "[[registries]]\nname = \"base\"\nroot = \"/srv/recipes/base\"\n",
        )
        .unwrap();
        let journal = d.path().join("journal.sqlite");
        assert_eq!(canonical_recipes_root(&journal, Some("nope")), None);
    }

    /// The single-registry key still answers when it is the only thing set.
    #[test]
    fn canonical_root_still_honours_the_single_registry_key() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("config.toml"),
            "canonical_recipes_root = \"/srv/recipes/base\"\n",
        )
        .unwrap();
        let journal = d.path().join("journal.sqlite");
        assert_eq!(
            canonical_recipes_root(&journal, None),
            Some(PathBuf::from("/srv/recipes/base"))
        );
        assert_eq!(
            canonical_recipes_root(&journal, Some("base")),
            Some(PathBuf::from("/srv/recipes/base"))
        );
    }

    /// build_metrics per migration 0015, pared to the columns
    /// load_candidate_build_metric SELECTs.
    fn add_build_metrics_table(p: &Path) {
        Connection::open(p)
            .unwrap()
            .execute_batch(
                "CREATE TABLE build_metrics (
                     id TEXT PRIMARY KEY, closure_id TEXT NOT NULL, recipe_name TEXT NOT NULL,
                     version TEXT NOT NULL, release INTEGER NOT NULL, arch TEXT NOT NULL,
                     check_passed INTEGER NOT NULL, check_failed INTEGER NOT NULL,
                     check_skipped INTEGER NOT NULL, check_errored INTEGER NOT NULL,
                     check_xfailed INTEGER NOT NULL, check_status TEXT NOT NULL,
                     check_extra TEXT, recorded_at TEXT NOT NULL);",
            )
            .unwrap();
    }

    /// test_verdicts per migration 0017.
    fn add_test_verdicts_table(p: &Path) {
        Connection::open(p)
            .unwrap()
            .execute_batch(
                "CREATE TABLE test_verdicts (
                     id TEXT PRIMARY KEY, target_id TEXT NOT NULL, recipe_name TEXT NOT NULL,
                     version TEXT NOT NULL, release INTEGER NOT NULL, registry TEXT,
                     status TEXT NOT NULL, rationale TEXT NOT NULL,
                     decided_by TEXT NOT NULL, decided_at TEXT NOT NULL);",
            )
            .unwrap();
    }

    #[test]
    fn load_target_detail_collects_candidate_check_and_baseline_nvr() {
        let (tmp, p) = empty_target_detail_journal();
        add_build_metrics_table(&p);
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, upstream)
                     VALUES ('t1', 'c1', 'bash', 'building', 'https://example');
                 INSERT INTO build_metrics VALUES
                     ('m0','c1','bash','5.1',1,'x86_64',5,5,0,0,0,'ran',NULL,'t0'),
                     ('m1','c1','bash','5.2',7,'x86_64',12,3,1,0,0,'ran',NULL,'t1');",
            )
            .unwrap();
        }
        // The newest build_metric (by recorded_at) is the candidate.
        let v = load_target_detail(&p, "t1").unwrap();
        let cand = v.candidate_check.expect("candidate check present");
        assert_eq!(cand.version, "5.2");
        assert_eq!(cand.release, 7);
        assert_eq!(cand.passed, 12);
        assert_eq!(cand.failed, 3);
        assert_eq!(cand.status, "ran");

        // Baseline N-V-R + registry come from the canonical recipe and
        // the designer config.
        let canon = tmp.path().join("canon");
        std::fs::create_dir_all(canon.join("recipes").join("bash")).unwrap();
        std::fs::write(
            canon.join("recipes").join("bash").join("recipe.toml"),
            "[recipe]\nversion = \"5.2\"\nrelease = 6\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("config.toml"),
            format!(
                "canonical_recipes_root = {:?}\ndefault_registry = \"dev\"\n",
                canon.display().to_string()
            ),
        )
        .unwrap();
        let v = load_target_detail(&p, "t1").unwrap();
        let nvr = v.canonical_test_nvr.expect("baseline nvr present");
        assert_eq!(nvr.version, "5.2");
        assert_eq!(nvr.release, 6);
        assert_eq!(v.test_registry.as_deref(), Some("dev"));
    }

    #[test]
    fn baseline_registry_prefers_the_closures_explicit_registry() {
        let (tmp, p) = empty_target_detail_journal();
        {
            let conn = Connection::open(&p).unwrap();
            // Add the 0016 registry column and a closure that sets it.
            conn.execute_batch(
                "ALTER TABLE closures ADD COLUMN registry TEXT;
                 INSERT INTO closures (id, name, state, created_at, updated_at, registry)
                     VALUES ('c1', 'stage1', 'active', 't0', 't0', 'edge');
                 INSERT INTO targets (id, closure_id, name, state, upstream)
                     VALUES ('t1', 'c1', 'bash', 'building', 'https://example');",
            )
            .unwrap();
        }
        // config default is 'dev', but the closure's explicit 'edge' wins.
        std::fs::write(
            tmp.path().join("config.toml"),
            "canonical_recipes_root = \"/x/dev\"\ndefault_registry = \"dev\"\n",
        )
        .unwrap();
        assert_eq!(
            load_target_detail(&p, "t1").unwrap().test_registry.as_deref(),
            Some("edge")
        );
    }

    #[test]
    fn load_target_detail_collects_newest_test_verdict() {
        let (_tmp, p) = empty_target_detail_journal();
        add_test_verdicts_table(&p);
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, upstream)
                     VALUES ('t1', 'c1', 'bash', 'building', 'https://example');
                 INSERT INTO test_verdicts VALUES
                     ('v0','t1','bash','5.2',7,'dev','Waived','first','auke','t0'),
                     ('v1','t1','bash','5.2',7,'dev','Rejected','final','auke','t1');",
            )
            .unwrap();
        }
        // Newest by rowid wins.
        let verdict = load_target_detail(&p, "t1").unwrap().test_verdict.expect("verdict");
        assert_eq!(verdict.id, "v1");
        assert_eq!(verdict.status, "Rejected");
        assert_eq!(verdict.rationale, "final");
        assert_eq!(verdict.decided_by, "auke");
    }

    /// license_scans table per migrations 0012 + 0013, pared to the
    /// columns load_license_scans_for_recipe SELECTs.
    fn add_license_scans_table(p: &Path) {
        let conn = Connection::open(p).unwrap();
        conn.execute_batch(
            "CREATE TABLE license_scans (
                 id TEXT PRIMARY KEY,
                 recipe_name TEXT NOT NULL,
                 source_sha256s TEXT NOT NULL,
                 scan_id TEXT NOT NULL,
                 aggregate TEXT NOT NULL,
                 unknown_unresolved INTEGER NOT NULL,
                 attached_by TEXT NOT NULL,
                 attached_at TEXT NOT NULL,
                 note TEXT,
                 status TEXT NOT NULL DEFAULT 'attached',
                 review_reason TEXT,
                 resolved_by TEXT,
                 resolved_at TEXT);",
        )
        .unwrap();
    }

    #[test]
    fn load_target_detail_collects_license_scans_by_recipe_name_newest_first() {
        let (_tmp, p) = empty_target_detail_journal();
        add_license_scans_table(&p);
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t1', 'c1', 'patch', 'building');
                 INSERT INTO license_scans (id, recipe_name, source_sha256s, scan_id, aggregate,
                                            unknown_unresolved, attached_by, attached_at, status, review_reason)
                     VALUES ('ls1', 'patch', 'aaa', 'scan-old', 'GPL-3.0-or-later', 0,
                             'designer', '2026-06-01T00:00:00Z', 'auto', NULL),
                            ('ls2', 'patch', 'bbb', 'scan-new', 'NOASSERTION', 3,
                             'designer', '2026-06-06T00:00:00Z', 'needs_review', 'noassertion'),
                            ('ls3', 'tar',   'ccc', 'scan-tar', 'GPL-3.0-or-later', 0,
                             'designer', '2026-06-05T00:00:00Z', 'auto', NULL);",
            )
            .unwrap();
        }
        let v = load_target_detail(&p, "t1").unwrap();
        let ids: Vec<&str> = v.license_scans.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, vec!["ls2", "ls1"], "this recipe only, newest first");
        let s = &v.license_scans[0];
        assert_eq!(s.recipe, "patch");
        assert_eq!(s.scan_id, "scan-new");
        assert_eq!(s.aggregate, "NOASSERTION");
        assert_eq!(s.status, "needs_review");
        assert_eq!(s.review_reason.as_deref(), Some("noassertion"));
        assert_eq!(s.unknown_unresolved, 3);
        // No recipe_path on the target -> sha-set comparison abstains.
        assert!(v.license_scans.iter().all(|s| s.matches_sources.is_none()));
    }

    #[test]
    fn license_scan_sha_set_comparison_flags_current_vs_stale() {
        let (tmp, p) = empty_target_detail_journal();
        add_license_scans_table(&p);
        let recipe_dir = tmp.path().join("candidates").join("patch");
        std::fs::create_dir_all(&recipe_dir).unwrap();
        // Two sources, deliberately out of sorted order in the file:
        // the computed set must sort before joining, like designer's
        // source_sha_set does.
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            "[recipe]\nname = \"patch\"\nversion = \"2.8\"\nrelease = 1\n\
             [[source]]\nurl = \"https://x/2.tar\"\nsha256 = \"bbb\"\n\
             [[source]]\nurl = \"https://x/1.tar\"\nsha256 = \"aaa\"\n",
        )
        .unwrap();
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute(
                "INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO targets (id, closure_id, name, state, recipe_path)
                 VALUES ('t1', 'c1', 'patch', 'building', ?1)",
                rusqlite::params![recipe_dir.display().to_string()],
            )
            .unwrap();
            conn.execute_batch(
                "INSERT INTO license_scans (id, recipe_name, source_sha256s, scan_id, aggregate,
                                            unknown_unresolved, attached_by, attached_at, status)
                     VALUES ('ls1', 'patch', 'aaa,bbb', 'scan-cur', 'GPL-3.0-or-later', 0,
                             'designer', '2026-06-06T00:00:00Z', 'auto'),
                            ('ls2', 'patch', 'old-sha', 'scan-old', 'GPL-3.0-or-later', 0,
                             'designer', '2026-06-01T00:00:00Z', 'auto');",
            )
            .unwrap();
        }
        let v = load_target_detail(&p, "t1").unwrap();
        assert_eq!(v.license_scans[0].id, "ls1");
        assert_eq!(v.license_scans[0].matches_sources, Some(true));
        assert_eq!(v.license_scans[1].matches_sources, Some(false));
    }

    #[test]
    fn license_scan_sha_set_abstains_on_path_sources() {
        let (tmp, p) = empty_target_detail_journal();
        add_license_scans_table(&p);
        let recipe_dir = tmp.path().join("candidates").join("filesystem");
        std::fs::create_dir_all(&recipe_dir).unwrap();
        // A path-source carries no sha256; designer hashes the payload
        // into the set, which we do not replicate -- comparison must
        // come back None, not Some(false).
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            "[recipe]\nname = \"filesystem\"\nversion = \"1\"\nrelease = 1\n\
             [[source]]\npath = \"payload\"\n",
        )
        .unwrap();
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute(
                "INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO targets (id, closure_id, name, state, recipe_path)
                 VALUES ('t1', 'c1', 'filesystem', 'building', ?1)",
                rusqlite::params![recipe_dir.display().to_string()],
            )
            .unwrap();
            conn.execute_batch(
                "INSERT INTO license_scans (id, recipe_name, source_sha256s, scan_id, aggregate,
                                            unknown_unresolved, attached_by, attached_at, status)
                     VALUES ('ls1', 'filesystem', 'path:deadbeef', 'scan-1', 'MIT', 0,
                             'designer', '2026-06-06T00:00:00Z', 'auto');",
            )
            .unwrap();
        }
        let v = load_target_detail(&p, "t1").unwrap();
        assert_eq!(v.license_scans[0].matches_sources, None);
    }

    #[test]
    fn load_run_index_maps_every_dispatching_attempt_to_its_closure() {
        let (_tmp, p) = empty_target_detail_journal();
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "INSERT INTO closures VALUES ('c1', 'rebuild', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state)
                     VALUES ('t1', 'c1', 'glibc', 'building'),
                            ('t2', 'c1', 'openssl', 'building');
                 INSERT INTO attempts (id, target_id, run_id, created_at)
                     VALUES
                     ('a1', 't1', 'r-glibc',   '2026-06-03T00:00:00Z'),
                     ('a2', 't2', 'r-openssl', '2026-06-03T01:00:00Z'),
                     ('a3', 't1', NULL,        '2026-06-03T02:00:00Z');",
            )
            .unwrap();
        }
        let v = load_run_index(&p).unwrap();
        // Newest-first; the NULL-run attempt is excluded.
        let pairs: Vec<(&str, &str, &str)> = v
            .runs
            .iter()
            .map(|r| (r.run_id.as_str(), r.closure_name.as_str(), r.target_name.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("r-openssl", "rebuild", "openssl"),
                ("r-glibc", "rebuild", "glibc"),
            ]
        );
        assert_eq!(v.runs[0].closure_id, "c1");
        assert_eq!(v.runs[1].target_id, "t1");
    }

    #[test]
    fn load_run_index_dedupes_by_run_id_keeping_newest() {
        let (_tmp, p) = empty_target_detail_journal();
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "INSERT INTO closures VALUES ('c1', 'rebuild', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state)
                     VALUES ('t1', 'c1', 'glibc', 'building');
                 INSERT INTO attempts (id, target_id, run_id, created_at)
                     VALUES
                     ('a1', 't1', 'r-dup', '2026-06-03T00:00:00Z'),
                     ('a2', 't1', 'r-dup', '2026-06-03T02:00:00Z');",
            )
            .unwrap();
        }
        let v = load_run_index(&p).unwrap();
        assert_eq!(v.runs.len(), 1, "one row per run_id");
        assert_eq!(v.runs[0].run_id, "r-dup");
    }

    #[test]
    fn load_run_index_carries_the_closure_registry() {
        let (_tmp, p) = empty_target_detail_journal();
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "ALTER TABLE closures ADD COLUMN registry TEXT;
                 INSERT INTO closures VALUES ('c1', 'fix', 'active', 't0', 't0', NULL, 'common');
                 INSERT INTO targets (id, closure_id, name, state)
                     VALUES ('t1', 'c1', 'clang', 'proposed');
                 INSERT INTO attempts (id, target_id, run_id, created_at)
                     VALUES ('a1', 't1', 'r-clang', '2026-06-03T00:00:00Z');",
            )
            .unwrap();
        }
        let v = load_run_index(&p).unwrap();
        assert_eq!(v.runs[0].registry.as_deref(), Some("common"));
    }

    #[test]
    fn load_target_detail_collects_attempts_newest_first_with_parent_chain() {
        // Chain: a1 (root) <- a2 (retry of a1) <- a3 (retry of a2).
        // The projection must expose parent_id on each row so the SPA
        // can render a follow-link chip pointing back at the prior
        // attempt. Also pins newest-first ordering and per-target
        // filtering.
        let (_tmp, p) = empty_target_detail_journal();
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, upstream)
                     VALUES ('t1', 'c1', 'patch', 'building', 'https://example');
                 INSERT INTO knowledge_rules (id, slug) VALUES ('kr1', 'add-gzip-dep');
                 INSERT INTO attempts (id, target_id, parent_id, run_id, verdict, budget_class,
                                       started_at, finished_at, created_at, mutation, rule_id)
                     VALUES
                     ('a1', 't1', NULL, 'r1', 'fail', 'fast', 't1-s', 't1-f', '2026-05-21T00:00:00Z', '{\"source\":\"seed\"}', NULL),
                     ('a2', 't1', 'a1', 'r2', 'fail', 'fast', 't2-s', 't2-f', '2026-05-21T01:00:00Z', '{\"build_deps\":[\"gzip\"]}', 'kr1'),
                     ('a3', 't1', 'a2', 'r3', 'pass', 'normal', 't3-s', 't3-f', '2026-05-21T02:00:00Z', '{}', NULL),
                     ('aX', 'tOTHER', NULL, 'rOTHER', 'pass', 'fast', 't-s', 't-f', '2026-05-21T03:00:00Z', '{}', NULL);",
            )
            .unwrap();
        }
        let v = load_target_detail(&p, "t1").unwrap();
        let ids: Vec<&str> = v.attempts.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["a3", "a2", "a1"],
            "attempts must be newest-first and exclude other targets"
        );
        let parents: Vec<Option<&str>> =
            v.attempts.iter().map(|a| a.parent_id.as_deref()).collect();
        assert_eq!(
            parents,
            vec![Some("a2"), Some("a1"), None],
            "parent_id chain must propagate end-to-end so the SPA can render follow-links"
        );
        let verdicts: Vec<Option<&str>> =
            v.attempts.iter().map(|a| a.verdict.as_deref()).collect();
        assert_eq!(verdicts, vec![Some("pass"), Some("fail"), Some("fail")]);
        let mutations: Vec<Option<&str>> =
            v.attempts.iter().map(|a| a.mutation.as_deref()).collect();
        assert_eq!(
            mutations,
            vec![
                Some("{}"),
                Some("{\"build_deps\":[\"gzip\"]}"),
                Some("{\"source\":\"seed\"}"),
            ],
            "mutation JSON must ride along so the SPA can render the chain"
        );
        let slugs: Vec<Option<&str>> =
            v.attempts.iter().map(|a| a.rule_slug.as_deref()).collect();
        assert_eq!(
            slugs,
            vec![None, Some("add-gzip-dep"), None],
            "rule slug resolves via knowledge_rules join, NULL for seed/manual"
        );
    }

    /// Write `<tmp>/<dir>/recipe.toml` and return the dir path, for
    /// fixtures that need two candidate snapshots of the same recipe
    /// at different releases.
    fn candidate_dir(tmp: &Path, dir: &str, name: &str, version: &str, release: u32) -> PathBuf {
        let d = tmp.join(dir);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("recipe.toml"),
            format!("[recipe]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = {release}\n"),
        )
        .unwrap();
        d
    }

    /// An attempt's N-V-R must come from the candidate it actually
    /// built, not from wherever the target's `recipe_path` points
    /// now. A release bump repoints the target at a fresh candidate
    /// dir; reading v/r from there re-stamped every historical
    /// attempt with the new release, so a log of three attempts
    /// against release 1 and 2 read as three attempts against
    /// release 2 -- the operator loses the ability to tell which
    /// failures the bump already fixed.
    #[test]
    fn attempt_nvr_comes_from_its_own_candidate_not_the_targets_current_recipe() {
        let (tmp, p) = empty_target_detail_journal();
        let r1 = candidate_dir(tmp.path(), "cand-r1", "glibmm", "2.84.0", 1);
        let r2 = candidate_dir(tmp.path(), "cand-r2", "glibmm", "2.84.0", 2);
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, recipe_path)
                     VALUES ('t1', 'c1', 'glibmm', 'proposed', '{r2}');
                 INSERT INTO attempts (id, target_id, run_id, verdict, created_at, recipe_path)
                     VALUES
                     ('a1', 't1', 'r1', 'fail_compile', '2026-07-29T00:00:00Z', '{r1}'),
                     ('a2', 't1', 'r2', 'pass',         '2026-07-29T01:00:00Z', '{r1}'),
                     ('a3', 't1', 'r3', 'pass',         '2026-07-29T02:00:00Z', '{r2}');",
                r1 = r1.display(),
                r2 = r2.display(),
            ))
            .unwrap();
        }
        let v = load_target_detail(&p, "t1").unwrap();
        let vr: Vec<(&str, Option<u32>)> = v
            .attempts
            .iter()
            .map(|a| (a.id.as_str(), a.target_release))
            .collect();
        assert_eq!(
            vr,
            vec![("a3", Some(2)), ("a2", Some(1)), ("a1", Some(1))],
            "each attempt keeps the release it built, not the target's current one"
        );
        for a in &v.attempts {
            assert_eq!(a.target_name.as_deref(), Some("glibmm"));
            assert_eq!(a.target_version.as_deref(), Some("2.84.0"));
        }
    }

    /// Candidate dirs are reapable. When an attempt's snapshot is
    /// gone the v/r degrade to None -- the SPA then renders the bare
    /// target name, which is honest, rather than borrowing whatever
    /// release the target holds today.
    #[test]
    fn attempt_nvr_is_none_when_its_candidate_dir_is_gone() {
        let (tmp, p) = empty_target_detail_journal();
        let r2 = candidate_dir(tmp.path(), "cand-r2", "glibmm", "2.84.0", 2);
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, recipe_path)
                     VALUES ('t1', 'c1', 'glibmm', 'proposed', '{r2}');
                 INSERT INTO attempts (id, target_id, run_id, verdict, created_at, recipe_path)
                     VALUES ('a1', 't1', 'r1', 'fail_compile', '2026-07-29T00:00:00Z', '/reaped/gone');",
                r2 = r2.display(),
            ))
            .unwrap();
        }
        let v = load_target_detail(&p, "t1").unwrap();
        assert_eq!(v.attempts[0].target_name.as_deref(), Some("glibmm"));
        assert_eq!(v.attempts[0].target_version, None);
        assert_eq!(v.attempts[0].target_release, None);
    }

    /// Same defect on the proposal rows: a decided proposal is a
    /// historical record of the candidate it proposed, so its N-V-R
    /// comes from the winning attempt, not the target's current
    /// recipe_path.
    #[test]
    fn proposal_nvr_comes_from_its_winning_attempt() {
        let (tmp, p) = empty_target_detail_journal();
        let r1 = candidate_dir(tmp.path(), "cand-r1", "glibmm", "2.84.0", 1);
        let r2 = candidate_dir(tmp.path(), "cand-r2", "glibmm", "2.84.0", 2);
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, recipe_path)
                     VALUES ('t1', 'c1', 'glibmm', 'proposed', '{r2}');
                 INSERT INTO attempts (id, target_id, run_id, verdict, created_at, recipe_path)
                     VALUES
                     ('a1', 't1', 'r1', 'pass', '2026-07-29T00:00:00Z', '{r1}'),
                     ('a2', 't1', 'r2', 'pass', '2026-07-29T02:00:00Z', '{r2}');
                 INSERT INTO proposals (id, target_id, winning_attempt_id, rationale, state, created_at, decided_at, decided_by)
                     VALUES ('p-old', 't1', 'a1', 'built clean', 'rejected', '2026-07-29T00:10:00Z', '2026-07-29T00:20:00Z', 'sofar');
                 INSERT INTO proposals (id, target_id, winning_attempt_id, rationale, state, created_at)
                     VALUES ('p-new', 't1', 'a2', 'built clean', 'pending', '2026-07-29T02:10:00Z');",
                r1 = r1.display(),
                r2 = r2.display(),
            ))
            .unwrap();
        }
        let v = load_target_detail(&p, "t1").unwrap();
        let pending = v.pending_proposal.unwrap();
        assert_eq!(pending.id, "p-new");
        assert_eq!(pending.target_release, Some(2));
        assert_eq!(v.decided_proposals.len(), 1);
        assert_eq!(v.decided_proposals[0].id, "p-old");
        assert_eq!(
            v.decided_proposals[0].target_release,
            Some(1),
            "a decided proposal keeps the release it proposed"
        );
    }

    #[test]
    fn load_target_detail_classifies_recipe_kind_from_designer_config() {
        // recipe_kind mirrors designer proposal_diff: "update" iff
        // <canonical_recipes_root>/recipes/<name> exists, "new"
        // otherwise, None when no config.toml sits next to the journal.
        let (tmp, p) = empty_target_detail_journal();
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, upstream)
                     VALUES ('t1', 'c1', 'patch', 'building', 'https://example');",
            )
            .unwrap();
        }
        assert_eq!(
            load_target_detail(&p, "t1").unwrap().recipe_kind,
            None,
            "no config.toml next to the journal -> unknown"
        );

        let canon = tmp.path().join("canon");
        std::fs::write(
            tmp.path().join("config.toml"),
            format!("canonical_recipes_root = {:?}\n", canon.display().to_string()),
        )
        .unwrap();
        assert_eq!(
            load_target_detail(&p, "t1").unwrap().recipe_kind.as_deref(),
            Some("new"),
            "configured root but no recipes/patch dir -> new"
        );

        std::fs::create_dir_all(canon.join("recipes").join("patch")).unwrap();
        assert_eq!(
            load_target_detail(&p, "t1").unwrap().recipe_kind.as_deref(),
            Some("update"),
            "recipes/patch exists in the canonical tree -> update"
        );
    }

    #[test]
    fn load_target_detail_resolves_source_diffs() {
        let (tmp, p) = empty_target_detail_journal();
        let cand = tmp.path().join("cand");
        std::fs::create_dir_all(&cand).unwrap();
        let recipe = |ver: &str, sha: &str| {
            format!(
                "[recipe]\nname = \"patch\"\nversion = \"{ver}\"\nrelease = 1\n\
                 license_hint = \"GPL-3.0-or-later\"\n\n[[source]]\nname = \"main\"\n\
                 url = \"https://example/patch-{ver}.tar.gz\"\nsha256 = \"{sha}\"\n"
            )
        };
        let old = "a".repeat(64);
        let new = "b".repeat(64);
        std::fs::write(cand.join("recipe.toml"), recipe("2.8", &new)).unwrap();
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, upstream, recipe_path)
                     VALUES ('t1', 'c1', 'patch', 'proposed', 'https://example', '{}');",
                cand.display()
            ))
            .unwrap();
        }
        let canon = tmp.path().join("canon");
        std::fs::write(
            tmp.path().join("config.toml"),
            format!("canonical_recipes_root = {:?}\n", canon.display().to_string()),
        )
        .unwrap();

        // No canonical baseline yet -> new recipe, nothing to diff.
        assert!(
            load_target_detail(&p, "t1").unwrap().source_diffs.is_empty(),
            "new recipe has no baseline source to diff"
        );

        // Canonical baseline with a DIFFERENT source sha -> one changed ref.
        std::fs::create_dir_all(canon.join("recipes").join("patch")).unwrap();
        std::fs::write(
            canon.join("recipes").join("patch").join("recipe.toml"),
            recipe("2.7", &old),
        )
        .unwrap();
        let diffs = load_target_detail(&p, "t1").unwrap().source_diffs;
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].name, "main");
        assert_eq!(diffs[0].old_sha, old);
        assert_eq!(diffs[0].new_sha, new);

        // Canonical baseline with the SAME source sha -> unchanged, empty.
        std::fs::write(
            canon.join("recipes").join("patch").join("recipe.toml"),
            recipe("2.8", &new),
        )
        .unwrap();
        assert!(
            load_target_detail(&p, "t1").unwrap().source_diffs.is_empty(),
            "unchanged source sha is not a diff"
        );
    }

    #[test]
    fn load_target_detail_separates_pending_from_decided_proposals() {
        let (_tmp, p) = empty_target_detail_journal();
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, upstream)
                     VALUES ('t1', 'c1', 'patch', 'proposed', 'https://example');
                 INSERT INTO proposals VALUES
                     ('p1', 't1', 'a1', 'first try',   'rejected', '2026-05-20T00:00:00Z', '2026-05-20T01:00:00Z', 'alice', 'nope'),
                     ('p2', 't1', 'a2', 'second try',  'pending',  '2026-05-21T00:00:00Z', NULL, NULL, NULL),
                     ('pX', 'tOTHER', 'aX', 'unrelated', 'pending', '2026-05-21T05:00:00Z', NULL, NULL, NULL);",
            )
            .unwrap();
        }
        let v = load_target_detail(&p, "t1").unwrap();
        let pending = v.pending_proposal.expect("pending proposal");
        assert_eq!(pending.id, "p2");
        assert_eq!(pending.state, "pending");
        assert_eq!(v.decided_proposals.len(), 1, "only the rejected one");
        assert_eq!(v.decided_proposals[0].id, "p1");
        assert_eq!(v.decided_proposals[0].state, "rejected");
        assert_eq!(v.decided_proposals[0].decided_by.as_deref(), Some("alice"));
    }

    #[test]
    fn load_target_detail_filters_blocks_to_open_for_this_target() {
        let (_tmp, p) = empty_target_detail_journal();
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0', NULL);
                 INSERT INTO targets (id, closure_id, name, state, upstream)
                     VALUES ('t1', 'c1', 'patch', 'blocked', 'https://example');
                 INSERT INTO blocks VALUES
                     ('b-open',   't1', 'c1', 'missing_dep',  'needs foo',   'open',     '2026-05-21T00:00:00Z'),
                     ('b-closed', 't1', 'c1', 'test_failure', 'fixed',       'resolved', '2026-05-20T00:00:00Z'),
                     ('b-other',  'tX', 'c1', 'missing_dep',  'other target','open',     '2026-05-21T01:00:00Z');",
            )
            .unwrap();
        }
        let v = load_target_detail(&p, "t1").unwrap();
        assert_eq!(v.open_blocks.len(), 1, "only b-open survives the filter");
        assert_eq!(v.open_blocks[0].id, "b-open");
        assert_eq!(v.open_blocks[0].state, "open");
    }

    #[test]
    fn load_view_surfaces_rules_curation_rules_and_attempts() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (11, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT, reaped_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0, recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0, blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, winning_attempt_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT, closure_id TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE curation_rules (id TEXT, slug TEXT, kind TEXT, match_type TEXT, pattern TEXT, reason TEXT, state TEXT, created_at TEXT, created_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, parent_id TEXT, run_id TEXT, job_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT, log_path TEXT, mutation TEXT, rule_id TEXT, recipe_path TEXT);
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t1', 'c1', 'm4', 'pending');
                 INSERT INTO knowledge_rules VALUES ('r1', 'mature-rule', 'curated', 'a mature rule', 3, 0, 't0', 'auke');
                 INSERT INTO knowledge_rules VALUES ('r2', 'baby-rule', 'candidate', 'a probationary rule', 0, 0, NULL, NULL);
                 INSERT INTO curation_rules VALUES ('cr1', 'deny-foo', 'deny', 'glob', 'foo-*', 'banned upstream', 'active', 't0', 'auke');
                 INSERT INTO attempts (id, target_id, run_id, job_id, verdict, created_at) VALUES ('a1', 't1', 'run1', 'job1', 'pass', 't5');",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        assert_eq!(v.curated_rules.len(), 1);
        assert_eq!(v.curated_rules[0].slug, "mature-rule");
        assert_eq!(v.candidate_rules.len(), 1);
        assert_eq!(v.candidate_rules[0].slug, "baby-rule");
        assert_eq!(v.curation_rules.len(), 1);
        assert_eq!(v.curation_rules[0].slug, "deny-foo");
        assert_eq!(v.recent_attempts.len(), 1);
        assert_eq!(v.recent_attempts[0].id, "a1");
    }

    #[test]
    fn derive_job_id_strips_log_extension_from_the_basename() {
        assert_eq!(
            derive_job_id_from_log_path(Some("/data/state/logs/01KJOB.log")).as_deref(),
            Some("01KJOB")
        );
        // No extension is fine: the whole basename is the stem.
        assert_eq!(
            derive_job_id_from_log_path(Some("01KBARE")).as_deref(),
            Some("01KBARE")
        );
        assert_eq!(derive_job_id_from_log_path(None), None);
        // A path that is all directory has no file stem.
        assert_eq!(derive_job_id_from_log_path(Some("/")), None);
    }
}
