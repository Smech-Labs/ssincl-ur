//! The design journal -- a SQLite database under
//! `data/designer/journal.sqlite`.
//!
//! Two layers:
//!
//! - [`Journal::open_or_init`] applies the embedded migration and
//!   exposes the raw connection for ad-hoc queries.
//! - Typed CRUD methods (`insert_closure`, `insert_target`,
//!   `insert_attempt`, `advance_target_state`, `open_block`,
//!   `resolve_block`, `propose_promotion`, plus their `get_*` /
//!   `list_*` counterparts) cover the design-loop hot path.
//!
//! Single-statement write methods rely on autocommit mode; compound
//! writes that touch more than one row (`open_block`, `resolve_block`,
//! `abandon_target_for_block`, `advance_target_state`,
//! `decide_proposal`, `decide_suggestion`, `insert_curation_rule`)
//! wrap their statements in an explicit `unchecked_transaction` +
//! `commit` so a crash mid-write cannot leave the journal
//! half-updated. The connection's WAL configuration makes both
//! durable enough for our use case (one designer process, one writer
//! at a time, designer-mcp readonly).

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::Error;
use crate::id::*;
use crate::model::*;
use crate::rows::*;

pub const SCHEMA_SQL: &str = include_str!("../migrations/0001_initial.sql");
pub const SCHEMA_VERSION: i64 = 26;

/// All migrations in order. Each tuple is `(version, sql)`. The
/// initial migration uses `IF NOT EXISTS` so it is safe to apply
/// unconditionally; later migrations gate on `schema_version`.
const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_initial.sql")),
    (2, include_str!("../migrations/0002_seed_suggestions_and_waits.sql")),
    (3, include_str!("../migrations/0003_suggestion_version.sql")),
    (4, include_str!("../migrations/0004_closure_note.sql")),
    (5, include_str!("../migrations/0005_rule_retirement.sql")),
    (6, include_str!("../migrations/0006_rule_budget_class.sql")),
    (7, include_str!("../migrations/0007_suggestion_closure.sql")),
    (8, include_str!("../migrations/0008_curation_rules.sql")),
    (9, include_str!("../migrations/0009_classification_rules.sql")),
    (10, include_str!("../migrations/0010_attempt_job_id.sql")),
    (11, include_str!("../migrations/0011_closure_reaped_at.sql")),
    (12, include_str!("../migrations/0012_license_scans.sql")),
    (13, include_str!("../migrations/0013_license_scan_status.sql")),
    (14, include_str!("../migrations/0014_target_origin.sql")),
    (15, include_str!("../migrations/0015_build_metrics.sql")),
    (16, include_str!("../migrations/0016_closure_registry.sql")),
    (17, include_str!("../migrations/0017_test_verdicts.sql")),
    (18, include_str!("../migrations/0018_attempt_recipe_digest.sql")),
    (19, include_str!("../migrations/0019_source_attestations.sql")),
    (20, include_str!("../migrations/0020_closure_stage_mode.sql")),
    (21, include_str!("../migrations/0021_target_cause.sql")),
    (22, include_str!("../migrations/0022_target_plan_id.sql")),
    (23, include_str!("../migrations/0023_withdraw_stranded_proposals.sql")),
    (24, include_str!("../migrations/0024_promotion_commits.sql")),
    (25, include_str!("../migrations/0025_license_scan_hint.sql")),
    (26, include_str!("../migrations/0026_closure_created_by.sql")),
];

/// Per-connection settings. `0001` carries the same lines for a
/// hand-opened shell, but it only runs on a fresh journal: re-running
/// its `CREATE TABLE IF NOT EXISTS` would resurrect tables that later
/// migrations dropped.
const PRAGMAS: &str = "PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;";

fn promotion_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Promotion> {
    Ok(Promotion {
        target_id: row.get(0)?,
        proposal_id: row.get(1)?,
        registry: row.get(2)?,
        head_before: row.get(3)?,
        commit_sha: row.get(4)?,
        state: parse_state_column(row.get::<_, String>(5)?, "promotions.state")?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

pub struct Journal {
    conn: Connection,
}

impl Journal {
    /// Open the journal at `path`, creating + migrating if absent.
    /// Pragmas (WAL, FK on, NORMAL sync) are applied on every open.
    pub fn open_or_init(path: &Path) -> Result<Self, Error> {
        let conn = Connection::open(path)?;
        apply_migrations(&conn)?;
        Ok(Self { conn })
    }

    pub fn open_in_memory() -> Result<Self, Error> {
        let conn = Connection::open_in_memory()?;
        apply_migrations(&conn)?;
        Ok(Self { conn })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Read the highest applied schema version.
    pub fn schema_version(&self) -> Result<Option<i64>, Error> {
        let v: Option<i64> = self
            .conn
            .query_row(
                "SELECT MAX(version) FROM schema_version",
                [],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten();
        Ok(v)
    }

    /// Count rows in a (whitelisted) table. Convenience for the
    /// `designer status` CLI and smoke tests; not a hot path.
    pub fn count(&self, table: &str) -> Result<i64, Error> {
        let sql = format!("SELECT COUNT(*) FROM {}", validate_table_name(table)?);
        let n: i64 = self.conn.query_row(&sql, [], |row| row.get(0))?;
        Ok(n)
    }

    pub fn insert_closure(&self, new: &NewClosure) -> Result<ClosureId, Error> {
        self.insert_closure_with_state(new, ClosureState::Active, None, None)
    }

    /// Insert a closure in an explicit initial state, optionally with an
    /// operator note. `insert_closure` defaults to `Active` and no note;
    /// `closure_create --paused` uses `Paused` so a mass import can file
    /// every target before the runner sees any of them. Only `Active`
    /// and `Paused` are sensible starts; terminal states are reachable
    /// only via `set_closure_state`.
    pub fn insert_closure_with_state(
        &self,
        new: &NewClosure,
        state: ClosureState,
        note: Option<&str>,
        registry: Option<&str>,
    ) -> Result<ClosureId, Error> {
        let id = ClosureId::new();
        let now = now_rfc3339();
        self.conn.execute(
            "INSERT INTO closures (id, name, spec_path, state, created_at, updated_at, note, registry) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?7)",
            params![&id, &new.name, &new.spec_path, state.as_str(), &now, note, registry],
        )?;
        Ok(id)
    }

    pub fn get_closure(&self, id: &ClosureId) -> Result<Option<Closure>, Error> {
        self.conn
            .query_row(
                "SELECT id, name, spec_path, state, created_at, updated_at, note, reaped_at, registry, stage_mode, created_by \
                 FROM closures WHERE id = ?1",
                params![id],
                row_to_closure,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn closure_by_name(&self, name: &str) -> Result<Option<Closure>, Error> {
        self.conn
            .query_row(
                "SELECT id, name, spec_path, state, created_at, updated_at, note, reaped_at, registry, stage_mode, created_by \
                 FROM closures WHERE name = ?1",
                params![name],
                row_to_closure,
            )
            .optional()
            .map_err(Into::into)
    }

    /// Backfill a closure's canonical registry when it is currently
    /// unset. NULL resolves build_deps against the instance default
    /// registry, so a closure created without one (e.g. the lazily
    /// created web-edit closures, or rows predating this fix) silently
    /// builds against the wrong overlay. Redoing a recipe from a known
    /// registry backfills it. A registry already set is left untouched.
    /// Returns true when a row was updated.
    pub fn set_closure_registry_if_unset(
        &self,
        name: &str,
        registry: &str,
    ) -> Result<bool, Error> {
        let now = now_rfc3339();
        let updated = self.conn.execute(
            "UPDATE closures SET registry = ?1, updated_at = ?2 \
             WHERE name = ?3 AND registry IS NULL",
            params![registry, &now, name],
        )?;
        Ok(updated > 0)
    }

    /// Record `sub` as the closure's creator, unless one is already
    /// recorded -- a closure's owner never changes. Returns true when a
    /// row was updated. See docs/design/rbac.md "Closure ownership".
    pub fn claim_closure(&self, name: &str, sub: &str) -> Result<bool, Error> {
        let updated = self.conn.execute(
            "UPDATE closures SET created_by = ?1 WHERE name = ?2 AND created_by IS NULL",
            params![sub, name],
        )?;
        Ok(updated > 0)
    }

    /// Toggle a closure's staged-promotion mode by name. Returns the
    /// updated row. Unlike `set_closure_state` this accepts a no-op
    /// (setting the mode to what it already is) -- the operator toggle
    /// is idempotent, and a double-click should not surface an error.
    /// Toggling never touches target states: turning the mode off
    /// leaves already-staged targets `Accepted` for an explicit flush,
    /// so a mode change is never a canonical-tree write. See
    /// docs/design/staged-promotion.md.
    pub fn set_closure_stage_mode(&self, name: &str, enabled: bool) -> Result<Closure, Error> {
        let now = now_rfc3339();
        let updated = self.conn.execute(
            "UPDATE closures SET stage_mode = ?1, updated_at = ?2 WHERE name = ?3",
            params![i64::from(enabled), &now, name],
        )?;
        if updated == 0 {
            return Err(Error::ConfigInvalid {
                field: "closure.name",
                reason: format!("closure {name:?} not found"),
            });
        }
        self.closure_by_name(name)?.ok_or(Error::ConfigInvalid {
            field: "closure.name",
            reason: format!("closure {name:?} disappeared after stage-mode update"),
        })
    }

    /// Transition a closure's state by name. Returns the updated
    /// row. Caller picks valid (from, to) per the closure state
    /// machine; this helper rejects no-op transitions so callers
    /// see "closure not in expected state" rather than a silent
    /// success. `note` is written even when the new state is the
    /// same as one of the allowed origins, since `closure_abandon`
    /// always carries one.
    pub fn set_closure_state(
        &self,
        name: &str,
        next: ClosureState,
        allowed_from: &[ClosureState],
        note: Option<&str>,
    ) -> Result<Closure, Error> {
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        transition_closure(&tx, name, next, allowed_from, note, &now)?;
        tx.commit()?;
        self.closure_by_name(name)?.ok_or_else(|| {
            Error::NotImplemented("closure disappeared between update and read")
        })
    }

    /// Abandon a closure, refusing while it still holds staged
    /// (`Accepted`) members unless `force`.
    ///
    /// `Accepted` in a stage-mode or plan closure means reviewed,
    /// gated, built and journal-recorded but *not* in canonical -- it
    /// is waiting on `flush_closure`, the only path that writes the
    /// batch. A bare abandon neither flushes nor reopens, so the work
    /// becomes unreachable through the normal review surfaces with
    /// nothing on disk to show it was ever decided. That is how
    /// `flagger` 0.1.0 vanished on 2026-08-07: accepted at 22:27:06,
    /// closure abandoned "completed work" at 22:27:13, never landed.
    ///
    /// The three clean exits are a flush (land them), a per-target
    /// `revert_acceptance` (take the decision back, keeping the target
    /// rebuildable), or a per-target `abandon_target` (withdraw them --
    /// an abandoned member does not hold its plan). `force` records
    /// that the operator chose none of them and is discarding the
    /// staged set knowingly.
    ///
    /// The staged check shares one transaction with the state write so
    /// a concurrent accept cannot slip a member in behind it.
    pub fn abandon_closure(
        &self,
        name: &str,
        reason: &str,
        force: bool,
    ) -> Result<Closure, Error> {
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        if !force {
            let staged = staged_member_names(&tx, name)?;
            if !staged.is_empty() {
                return Err(Error::ClosureHasStagedMembers {
                    count: staged.len(),
                    names: preview_names(&staged),
                    name: name.to_string(),
                });
            }
        }
        transition_closure(
            &tx,
            name,
            ClosureState::Abandoned,
            &[ClosureState::Active, ClosureState::Paused],
            Some(reason),
            &now,
        )?;
        tx.commit()?;
        self.closure_by_name(name)?.ok_or_else(|| {
            Error::NotImplemented("closure disappeared between update and read")
        })
    }

    /// Stamp `closures.reaped_at` (and bump `updated_at`) to the
    /// current time. Idempotent at the SQL layer; reaping a closure
    /// that already carries a stamp simply rewrites it. The caller
    /// (`reap::reap_closure`) enforces the terminal-state and
    /// already-reaped preconditions before reaching here.
    pub fn mark_closure_reaped(&self, name: &str) -> Result<Closure, Error> {
        let now = now_rfc3339();
        let updated = self.conn.execute(
            "UPDATE closures SET reaped_at = ?1, updated_at = ?1 WHERE name = ?2",
            params![&now, name],
        )?;
        if updated == 0 {
            return Err(Error::ConfigInvalid {
                field: "closure",
                reason: format!("closure {name:?} not found"),
            });
        }
        self.closure_by_name(name)?
            .ok_or(Error::NotImplemented("closure disappeared between update and read"))
    }

    /// Resurrect a closure that fresh work is being filed into. Clears
    /// any `reaped_at` stamp and, if the closure is terminal
    /// (`abandoned` / `completed`), returns it to `active` so the runner
    /// picks it up again. `paused` (a deliberate operator hold) and
    /// `active` are left as-is -- an edit clears the reclamation marker
    /// but never silently un-pauses.
    ///
    /// This is what makes reaping non-terminal: a reap reclaims disk and
    /// stamps `reaped_at`, but re-editing a recipe into the closure (the
    /// `redo` / candidate-submit paths) revives it here. Idempotent for a
    /// closure that is already `active` and unreaped.
    pub fn revive_closure(&self, name: &str) -> Result<Closure, Error> {
        let now = now_rfc3339();
        let updated = self.conn.execute(
            "UPDATE closures \
             SET state = CASE WHEN state IN ('abandoned', 'completed') THEN 'active' ELSE state END, \
                 reaped_at = NULL, \
                 updated_at = ?1 \
             WHERE name = ?2",
            params![&now, name],
        )?;
        if updated == 0 {
            return Err(Error::ConfigInvalid {
                field: "closure",
                reason: format!("closure {name:?} not found"),
            });
        }
        self.closure_by_name(name)?
            .ok_or(Error::NotImplemented("closure disappeared between update and read"))
    }

    /// Every target in a closure, regardless of state, in topo order.
    /// `reap` walks this to find the per-attempt on-disk artifacts to
    /// reclaim; unlike [`list_targets_by_state`] it does not filter.
    pub fn all_targets_in_closure(&self, closure_id: &ClosureId) -> Result<Vec<Target>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, closure_id, name, upstream, topo_rank, state, attempts_used, \
                    blocked_on, recipe_path, created_at, updated_at, origin, cause, plan_id \
             FROM targets WHERE closure_id = ?1 \
             ORDER BY topo_rank ASC, name ASC",
        )?;
        let rows = stmt
            .query_map(params![closure_id], row_to_target)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Set a target's `topo_rank` (the closure planner's layer index).
    /// A no-op-safe field update; callers only write when the rank moves.
    pub fn set_target_topo_rank(&self, id: &TargetId, rank: i64) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE targets SET topo_rank = ?1, updated_at = ?2 WHERE id = ?3",
            params![rank, now_rfc3339(), id],
        )?;
        Ok(())
    }

    /// True if `target` already carries an open block of `kind` -- the
    /// idempotency guard so a re-plan does not pile duplicate blocks
    /// (e.g. a fresh `DepCycle` every pass) onto a target already flagged.
    pub fn has_open_block_of_kind(
        &self,
        target: &TargetId,
        kind: BlockKind,
    ) -> Result<bool, Error> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM blocks \
                 WHERE target_id = ?1 AND kind = ?2 AND state = 'open' LIMIT 1",
                params![target, kind.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Operator-initiated target abandonment. If the target has an
    /// open block (via `blocked_on`), it gets resolved with the
    /// reason; otherwise we just transition the target's state
    /// directly. Idempotent: re-abandoning a target already in
    /// `abandoned` is a tool error so callers can distinguish
    /// "happened just now" from "was already abandoned."
    pub fn abandon_target(
        &self,
        id: &TargetId,
        resolved_by: &str,
        reason: &str,
    ) -> Result<Target, Error> {
        let target = self.get_target(id)?.ok_or_else(|| Error::ConfigInvalid {
            field: "target.id",
            reason: format!("target {} not found", id.as_str()),
        })?;
        if matches!(
            target.state,
            TargetState::Abandoned | TargetState::Promoted
        ) {
            return Err(Error::ConfigInvalid {
                field: "target.state",
                reason: format!(
                    "target {} is already in {:?}; refusing to abandon",
                    id.as_str(),
                    target.state.as_str(),
                ),
            });
        }
        if let Some(block_id) = target.blocked_on.clone() {
            // abandon_target_for_block already handles the
            // block-state and target-state updates atomically.
            self.abandon_target_for_block(&block_id, resolved_by, reason)?;
        } else {
            let now = now_rfc3339();
            self.conn.execute(
                "UPDATE targets SET state = ?1, updated_at = ?2 WHERE id = ?3",
                params![TargetState::Abandoned.as_str(), &now, id],
            )?;
        }
        // An abandoned target's pending proposal is stranded the same way a
        // terminal closure's are: nothing can decide it, and the review
        // surfaces reach it through a target that no longer wants deciding.
        // Same reap, one level down -- and this is the level the closure
        // abandon's own refusal points operators at as a clean exit.
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        withdraw_pending_proposals(
            &tx,
            "id = ?4",
            id.as_str(),
            resolved_by,
            &format!("target abandoned: {reason}"),
            &now,
        )?;
        tx.commit()?;
        self.get_target(id)?.ok_or_else(|| {
            Error::NotImplemented("target disappeared between update and read")
        })
    }

    /// Operator-initiated retry. If the target has an open block,
    /// resolve it with "retry"; otherwise transition state to
    /// Building directly. Refuses to re-trigger a target in a
    /// terminal state (Promoted / Abandoned) so the caller gets a
    /// clear error rather than a silent no-op.
    pub fn retry_target(
        &self,
        id: &TargetId,
        resolved_by: &str,
    ) -> Result<Target, Error> {
        let target = self.get_target(id)?.ok_or_else(|| Error::ConfigInvalid {
            field: "target.id",
            reason: format!("target {} not found", id.as_str()),
        })?;
        if matches!(
            target.state,
            TargetState::Promoted | TargetState::Abandoned
        ) {
            return Err(Error::ConfigInvalid {
                field: "target.state",
                reason: format!(
                    "target {} is in terminal state {:?}; refusing to retry",
                    id.as_str(),
                    target.state.as_str(),
                ),
            });
        }
        if let Some(block_id) = target.blocked_on.clone() {
            self.resolve_block(&block_id, resolved_by, "retry")?;
        } else {
            let now = now_rfc3339();
            // Pending, not Building: the runner's pick_next_target
            // only sees Pending targets, and the runner is what
            // advances Pending -> Building on entry to a new
            // attempt. Setting Building here would leave the
            // target stranded (no in-flight attempt + invisible
            // to the loop).
            self.conn.execute(
                "UPDATE targets SET state = ?1, blocked_on = NULL, updated_at = ?2 \
                 WHERE id = ?3",
                params![TargetState::Pending.as_str(), &now, id],
            )?;
        }
        // Same invariant `reopen_target` keeps: a rebuilding target must
        // not carry a live proposal. The revert-then-retry pairing makes
        // this reachable -- `revert_acceptance` files a fresh pending row
        // to put the member back in review, and retrying instead of
        // re-deciding it would leave that row approvable, re-staging the
        // build being rebuilt.
        self.conn.execute(
            "UPDATE proposals SET state = ?1, decided_at = ?2, decided_by = ?3, \
                                  decision_note = ?4 \
             WHERE target_id = ?5 AND state = 'pending'",
            params![
                ProposalState::Withdrawn.as_str(),
                &now_rfc3339(),
                "system:retry",
                "superseded by retry",
                id
            ],
        )?;
        self.get_target(id)?.ok_or_else(|| {
            Error::NotImplemented("target disappeared between update and read")
        })
    }

    /// Take back a staged acceptance: `Accepted` -> `Proposed`. The
    /// approved proposal is withdrawn and a fresh pending one is filed
    /// against the same winning attempt, so the target re-enters review
    /// rather than sitting in `proposed` with nothing to decide.
    ///
    /// Nothing canonical is touched, because a staged accept never
    /// wrote there -- that gap is the whole point of stage mode, and is
    /// what makes this cheap where un-promoting would not be.
    ///
    /// Returns to `Proposed` rather than `Abandoned` so the ordinary
    /// rebuild path still applies: `retry_target` refuses terminal
    /// states, so abandoning a staged target to un-stage it strands it.
    /// Only `Accepted` can be reverted; `Promoted` is a rollback, a
    /// different operation, and every other state has no acceptance to
    /// take back. See docs/design/staged-promotion.md.
    pub fn revert_acceptance(
        &self,
        id: &TargetId,
        reverted_by: &str,
        note: Option<&str>,
    ) -> Result<(Target, ProposalId), Error> {
        let target = self.get_target(id)?.ok_or_else(|| Error::ConfigInvalid {
            field: "target.id",
            reason: format!("target {} not found", id.as_str()),
        })?;
        if !matches!(target.state, TargetState::Accepted) {
            return Err(Error::ConfigInvalid {
                field: "target.state",
                reason: format!(
                    "target {} is in {}, not accepted; only a staged acceptance can be reverted",
                    id.as_str(),
                    target.state.as_str(),
                ),
            });
        }
        let tx = self.conn.unchecked_transaction()?;
        let new_id = Self::revert_acceptance_in(&tx, id, &now_rfc3339(), reverted_by, note)?;
        tx.commit()?;
        let target = self.get_target(id)?.ok_or_else(|| {
            Error::NotImplemented("target disappeared between update and read")
        })?;
        Ok((target, new_id))
    }

    /// Back out every staged acceptance in a closure: the batch form of
    /// [`Journal::revert_acceptance`], in one transaction so it is
    /// all-or-none -- one member mid-promotion refuses the whole set. An
    /// empty set is not an error. See docs/design/staged-promotion.md.
    pub fn revert_staged_acceptances(
        &self,
        closure_id: &ClosureId,
        reverted_by: &str,
        note: Option<&str>,
    ) -> Result<Vec<(Target, ProposalId)>, Error> {
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        let ids: Vec<TargetId> = {
            let mut stmt = tx.prepare(
                "SELECT id FROM targets WHERE closure_id = ?1 AND state = 'accepted' \
                 ORDER BY topo_rank, name",
            )?;
            let rows = stmt.query_map(params![closure_id], |r| r.get(0))?;
            rows.collect::<Result<Vec<TargetId>, rusqlite::Error>>()?
        };
        let mut refiled = Vec::with_capacity(ids.len());
        for id in &ids {
            refiled.push(Self::revert_acceptance_in(&tx, id, &now, reverted_by, note)?);
        }
        tx.commit()?;
        ids.iter()
            .zip(refiled)
            .map(|(id, proposal)| {
                let target = self.get_target(id)?.ok_or_else(|| {
                    Error::NotImplemented("target disappeared between update and read")
                })?;
                Ok((target, proposal))
            })
            .collect()
    }

    /// The writes of one revert, inside the caller's transaction.
    fn revert_acceptance_in(
        tx: &rusqlite::Transaction<'_>,
        id: &TargetId,
        now: &str,
        reverted_by: &str,
        note: Option<&str>,
    ) -> Result<ProposalId, Error> {
        // A promotion that has written its intent row but not yet
        // confirmed its commit is mid-flight: the commit may already
        // exist, and taking the acceptance back would leave canonical
        // holding a recipe whose target is back in review. The state
        // check below cannot see that, because such a target is still
        // `accepted`. Inside the transaction for the same reason the
        // state check is.
        let committing: i64 = tx.query_row(
            "SELECT COUNT(*) FROM promotions WHERE target_id = ?1 AND state = 'committing'",
            params![id],
            |r| r.get(0),
        )?;
        if committing > 0 {
            return Err(Error::ConfigInvalid {
                field: "promotions.state",
                reason: format!(
                    "target {} is mid-promotion (a commit may already exist); \
                     let it finish or resolve it on restart before reverting",
                    id.as_str(),
                ),
            });
        }
        // The state check shares this transaction with the state write:
        // checking outside it would leave a window in which a
        // concurrent flush promotes the member behind the guard.
        let reverted = tx.execute(
            "UPDATE targets SET state = ?1, updated_at = ?2 \
             WHERE id = ?3 AND state = 'accepted'",
            params![TargetState::Proposed.as_str(), now, id],
        )?;
        if reverted == 0 {
            return Err(Error::ConfigInvalid {
                field: "target.state",
                reason: format!(
                    "target {} left accepted concurrently; refusing to revert",
                    id.as_str(),
                ),
            });
        }
        let approved: Option<(ProposalId, AttemptId, String)> = tx
            .query_row(
                "SELECT id, winning_attempt_id, rationale FROM proposals \
                 WHERE target_id = ?1 AND state = 'approved' \
                 ORDER BY decided_at DESC LIMIT 1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (old_id, winning_attempt_id, rationale) =
            approved.ok_or_else(|| Error::ConfigInvalid {
                field: "target.state",
                reason: format!(
                    "target {} is accepted but carries no approved proposal",
                    id.as_str(),
                ),
            })?;
        tx.execute(
            "UPDATE proposals SET state = ?1, decided_at = ?2, decided_by = ?3, \
                                  decision_note = ?4 \
             WHERE id = ?5",
            params![
                ProposalState::Withdrawn.as_str(),
                now,
                reverted_by,
                note.unwrap_or("acceptance reverted"),
                &old_id
            ],
        )?;
        // A fresh row rather than flipping the old one back to pending:
        // the withdrawn row stays as the durable record that the accept
        // happened and was taken back.
        let new_id = ProposalId::new();
        tx.execute(
            "INSERT INTO proposals (id, target_id, winning_attempt_id, rationale, state, \
                                    created_at, decided_at, decided_by, decision_note) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, NULL)",
            params![
                &new_id,
                id,
                &winning_attempt_id,
                &rationale,
                ProposalState::Pending.as_str(),
                now,
            ],
        )?;
        Ok(new_id)
    }

    /// True when the target's *latest* proposal still stands --
    /// `pending` (awaiting a decision) or `approved` (staged). False
    /// means the last word on this build was a withdrawal or a
    /// rejection, so nothing vouches for it.
    ///
    /// The closure overlay reads this: a target parked in `proposed`
    /// with no live proposal has had its option dropped by an operator,
    /// and must stop contributing its N-V-R to the pin map. See
    /// docs/design/closure-resolution.md.
    ///
    /// Latest, not any: a promotion leaves its proposal `approved`
    /// forever and `reopen_target` withdraws only `pending` rows, so an
    /// already-promoted member that is reopened for a bump carries a
    /// stale `approved` row for the rest of its life. Counting history
    /// would report every such member as vouched-for and silently
    /// no-op the drop on exactly the packages most likely to be bumped.
    pub fn target_has_live_proposal(&self, id: &TargetId) -> Result<bool, Error> {
        let latest: Option<String> = self
            .conn
            .query_row(
                // rowid, not id, as the tiebreak: proposal ids are
                // ULIDs, whose ordering within one millisecond is
                // random. rowid is insertion order, which is what
                // "latest" means here.
                "SELECT state FROM proposals WHERE target_id = ?1 \
                 ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(matches!(latest.as_deref(), Some("pending") | Some("approved")))
    }

    // ---- targets ----

    pub fn insert_target(&self, new: &NewTarget) -> Result<TargetId, Error> {
        let id = TargetId::new();
        let now = now_rfc3339();
        self.conn.execute(
            "INSERT INTO targets (id, closure_id, name, upstream, topo_rank, state, \
                                  attempts_used, blocked_on, recipe_path, \
                                  created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, NULL, ?7, ?8, ?8)",
            params![
                &id,
                &new.closure_id,
                &new.name,
                &new.upstream,
                new.topo_rank,
                TargetState::Pending.as_str(),
                new.recipe_path.as_deref(),
                &now
            ],
        )?;
        Ok(id)
    }

    /// Re-attribute a target: who filed it and why. Inserts default to
    /// `Operator` with no cause (the SQL column defaults); every filing
    /// path calls this right after insert/reopen so the proposal
    /// rationale names the real submitter and the fact behind it.
    ///
    /// Both fields are written together, including a `None` cause: a
    /// re-file supersedes the previous attribution wholesale, so an
    /// operator redo of a target a CVE bump once owned must not keep
    /// claiming the CVE. Idempotent.
    pub fn set_target_attribution(
        &self,
        id: &TargetId,
        attribution: &Attribution,
    ) -> Result<(), Error> {
        let now = now_rfc3339();
        let updated = self.conn.execute(
            "UPDATE targets SET origin = ?1, cause = ?2, updated_at = ?3 WHERE id = ?4",
            params![
                attribution.origin.as_str(),
                attribution.cause.as_deref(),
                &now,
                id
            ],
        )?;
        if updated == 0 {
            return Err(Error::NotImplemented(
                "target not found in set_target_attribution",
            ));
        }
        Ok(())
    }

    pub fn get_target(&self, id: &TargetId) -> Result<Option<Target>, Error> {
        self.conn
            .query_row(
                "SELECT id, closure_id, name, upstream, topo_rank, state, attempts_used, \
                        blocked_on, recipe_path, created_at, updated_at, origin, cause, plan_id \
                 FROM targets WHERE id = ?1",
                params![id],
                row_to_target,
            )
            .optional()
            .map_err(Into::into)
    }

    /// The target with `name` in `closure_id`, regardless of state.
    /// `(closure_id, name)` is unique, so at most one row. Used by
    /// `redo` to decide whether to insert a fresh target or re-open
    /// an existing one (the latter is how a promoted package advances
    /// to a new N-V-R).
    pub fn target_by_name_in_closure(
        &self,
        closure_id: &ClosureId,
        name: &str,
    ) -> Result<Option<Target>, Error> {
        self.conn
            .query_row(
                "SELECT id, closure_id, name, upstream, topo_rank, state, attempts_used, \
                        blocked_on, recipe_path, created_at, updated_at, origin, cause, plan_id \
                 FROM targets WHERE closure_id = ?1 AND name = ?2 LIMIT 1",
                params![closure_id, name],
                row_to_target,
            )
            .optional()
            .map_err(Into::into)
    }

    /// Re-open a target for a fresh build cycle against a new recipe
    /// (a release/version bump). Repoints `recipe_path`, clears any
    /// open block, resets the attempt budget, and returns the target
    /// to `Pending` so the runner picks it up. Unlike `retry_target`,
    /// this is permitted from the terminal `Promoted` state: it
    /// supersedes the promoted build with the new N-V-R in place.
    /// Same-N-V-R abuse is caught downstream by the stage repo's
    /// path-immutability check at publish, so no gate is enforced
    /// here -- a re-open is an explicit operator action.
    /// Return a target to `Pending` against `recipe_path`, withdrawing
    /// any pending proposal.
    ///
    /// `edited_by` is who caused it: an operator who saved over the
    /// candidate, or `system:reopen` for a re-iteration nobody asked
    /// for by hand. A promotion commit renders it as `Edited-By`, so
    /// history shows when the bytes that landed carry a human's edit
    /// rather than only the loop's output.
    pub fn reopen_target(
        &self,
        id: &TargetId,
        recipe_path: &str,
        edited_by: &str,
    ) -> Result<Target, Error> {
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        let updated = tx.execute(
            "UPDATE targets SET state = ?1, blocked_on = NULL, attempts_used = 0, \
                    recipe_path = ?2, updated_at = ?3 WHERE id = ?4",
            params![TargetState::Pending.as_str(), recipe_path, &now, id],
        )?;
        if updated == 0 {
            return Err(Error::ConfigInvalid {
                field: "target.id",
                reason: format!("target {} not found", id.as_str()),
            });
        }
        // A pending proposal is only valid while its target sits in
        // `proposed`. Re-iterating the recipe supersedes it: withdraw
        // any pending proposal so the target never carries two live
        // proposals (which lets an operator approve a stale recipe
        // whose artifact was built from a now-replaced candidate).
        tx.execute(
            "UPDATE proposals SET state = ?1, decided_at = ?2, decided_by = ?3, \
                                  decision_note = ?4 \
             WHERE target_id = ?5 AND state = 'pending'",
            params![
                ProposalState::Withdrawn.as_str(),
                &now,
                edited_by,
                "superseded by recipe re-iteration",
                id
            ],
        )?;
        tx.commit()?;
        self.get_target(id)?
            .ok_or_else(|| Error::NotImplemented("target disappeared between update and read"))
    }

    pub fn list_targets_by_state(
        &self,
        closure_id: &ClosureId,
        state: TargetState,
    ) -> Result<Vec<Target>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, closure_id, name, upstream, topo_rank, state, attempts_used, \
                    blocked_on, recipe_path, created_at, updated_at, origin, cause, plan_id \
             FROM targets WHERE closure_id = ?1 AND state = ?2 \
             ORDER BY topo_rank ASC, name ASC",
        )?;
        let rows = stmt
            .query_map(params![closure_id, state.as_str()], row_to_target)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// All targets with a given `name` in a given `state`, across
    /// every closure. Used by `reconcile_registry_with_targets`
    /// to find Proposed rows that the canonical tree has already
    /// promoted. Returns an empty Vec when no rows match.
    pub fn list_targets_by_name_in_state(
        &self,
        name: &str,
        state: TargetState,
    ) -> Result<Vec<Target>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, closure_id, name, upstream, topo_rank, state, attempts_used, \
                    blocked_on, recipe_path, created_at, updated_at, origin, cause, plan_id \
             FROM targets WHERE name = ?1 AND state = ?2 \
             ORDER BY closure_id ASC",
        )?;
        let rows = stmt
            .query_map(params![name, state.as_str()], row_to_target)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Every target named `name`, in any state and closure, newest
    /// first. The license rescan looks through their candidate recipes
    /// for the one whose sources a verdict was recorded against.
    pub fn list_targets_by_name(&self, name: &str) -> Result<Vec<Target>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, closure_id, name, upstream, topo_rank, state, attempts_used, \
                    blocked_on, recipe_path, created_at, updated_at, origin, cause, plan_id \
             FROM targets WHERE name = ?1 \
             ORDER BY updated_at DESC, id DESC",
        )?;
        let rows = stmt
            .query_map(params![name], row_to_target)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Find the lowest-topo-rank pending target in this closure.
    /// The design loop picks the next leaf to attempt here.
    pub fn next_pending_target(&self, closure_id: &ClosureId) -> Result<Option<Target>, Error> {
        self.conn
            .query_row(
                "SELECT id, closure_id, name, upstream, topo_rank, state, attempts_used, \
                        blocked_on, recipe_path, created_at, updated_at, origin, cause, plan_id \
                 FROM targets \
                 WHERE closure_id = ?1 AND state = 'pending' \
                 ORDER BY topo_rank ASC, name ASC LIMIT 1",
                params![closure_id],
                row_to_target,
            )
            .optional()
            .map_err(Into::into)
    }

    /// Transition a target's state. Returns the new row.
    ///
    /// When `next == Proposed`, the journal also auto-resolves any
    /// `WaitingOnTarget` blocks pointing at this target -- their
    /// parent targets transition back to `Building` and re-enter
    /// the design loop. This is what closes the dep-discovery loop:
    /// X paused on Y resumes the moment Y has a successful attempt.
    /// Attach a `recipe_path` to a target that had none, without
    /// changing its state. Used when the runner resolves a bare
    /// build-dep seed against an existing canonical recipe.
    /// Mark `id` as a member of a planned set. Set once, by the planner
    /// that filed it; a re-plan that re-files the same target overwrites
    /// with the new plan's id, so the target belongs to the plan that last
    /// described it rather than to a set it has fallen out of.
    pub fn set_target_plan_id(&self, id: &TargetId, plan_id: &str) -> Result<Target, Error> {
        let now = now_rfc3339();
        let updated = self.conn.execute(
            "UPDATE targets SET plan_id = ?1, updated_at = ?2 WHERE id = ?3",
            params![plan_id, &now, id],
        )?;
        if updated == 0 {
            return Err(Error::NotImplemented("target not found in set_target_plan_id"));
        }
        self.get_target(id)?
            .ok_or_else(|| Error::NotImplemented("target disappeared between update and read"))
    }

    pub fn set_target_recipe_path(
        &self,
        id: &TargetId,
        recipe_path: &str,
    ) -> Result<Target, Error> {
        let now = now_rfc3339();
        let updated = self.conn.execute(
            "UPDATE targets SET recipe_path = ?1, updated_at = ?2 WHERE id = ?3",
            params![recipe_path, &now, id],
        )?;
        if updated == 0 {
            return Err(Error::NotImplemented("target not found in set_target_recipe_path"));
        }
        self.get_target(id)?.ok_or_else(|| {
            Error::NotImplemented("target disappeared between update and read")
        })
    }

    /// Advance every named target to `Promoted` in one transaction.
    /// The commit half of a staged-promotion flush: the canonical tree
    /// is already written, and either all members become `Promoted` or
    /// none do, so a crash can never leave half a batch recorded
    /// against a fully written tree. `Promoted` never triggers the
    /// waiter auto-resolve (only `Proposed` does), so this is a plain
    /// update loop. See docs/design/staged-promotion.md.
    ///
    /// Each update re-asserts `state = 'accepted'`. The flush reads its
    /// member list, writes the canonical tree, and only then commits
    /// here, so a `revert_acceptance` from another process can land in
    /// between; without the guard the revert would be silently
    /// overwritten and the target promoted while carrying the fresh
    /// pending proposal the revert filed. Failing instead rolls the
    /// whole flush back, which is the all-or-none contract.
    pub fn promote_targets_atomic(&self, ids: &[TargetId]) -> Result<(), Error> {
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        for id in ids {
            let updated = tx.execute(
                "UPDATE targets SET state = ?1, updated_at = ?2 \
                 WHERE id = ?3 AND state = 'accepted'",
                params![TargetState::Promoted.as_str(), &now, id],
            )?;
            if updated == 0 {
                return Err(Error::ConfigInvalid {
                    field: "target.state",
                    reason: format!(
                        "target {} is missing or left accepted during the flush",
                        id.as_str()
                    ),
                });
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Record that a canonical write into `registry` is starting, one
    /// row per member, all naming the repository head it starts from.
    ///
    /// Written before the commit, so a crash between the commit and the
    /// journal advance leaves evidence a human decision was behind it.
    /// A commit's trailer alone cannot prove that: anyone who can write
    /// to the repository can write a trailer. See migration 0024.
    ///
    /// Replaces any earlier row for the same target -- a promotion that
    /// aborted is retried, and the retry starts from a new head.
    pub fn begin_promotions(
        &self,
        members: &[(TargetId, ProposalId)],
        registry: &str,
        head_before: &str,
    ) -> Result<(), Error> {
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        for (target_id, proposal_id) in members {
            tx.execute(
                "INSERT INTO promotions (target_id, proposal_id, registry, head_before, \
                                         commit_sha, state, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?6) \
                 ON CONFLICT(target_id) DO UPDATE SET \
                     proposal_id = ?2, registry = ?3, head_before = ?4, commit_sha = NULL, \
                     state = ?5, updated_at = ?6",
                params![
                    target_id,
                    proposal_id,
                    registry,
                    head_before,
                    PromotionState::Committing.as_str(),
                    &now
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Advance every member to `promoted` and stamp the commit that
    /// carried them, in one transaction.
    ///
    /// The two writes share a transaction because a target that is
    /// `promoted` with its promotion row still `committing` would be
    /// swept by recovery as unfinished work.
    pub fn finish_promotions(
        &self,
        ids: &[TargetId],
        commit_sha: Option<&str>,
    ) -> Result<(), Error> {
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        for id in ids {
            let updated = tx.execute(
                "UPDATE targets SET state = ?1, updated_at = ?2 \
                 WHERE id = ?3 AND state = 'accepted'",
                params![TargetState::Promoted.as_str(), &now, id],
            )?;
            if updated == 0 {
                return Err(Error::ConfigInvalid {
                    field: "target.state",
                    reason: format!(
                        "target {} is missing or left accepted during the flush",
                        id.as_str()
                    ),
                });
            }
            if let Some(sha) = commit_sha {
                tx.execute(
                    "UPDATE promotions SET state = ?1, commit_sha = ?2, updated_at = ?3 \
                     WHERE target_id = ?4",
                    params![PromotionState::Committed.as_str(), sha, &now, id],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Give up on an unfinished promotion: no commit was found for it.
    /// The target keeps whatever state it has, which for a promotion
    /// that never committed is `accepted` -- retryable.
    pub fn abort_promotion(&self, target_id: &TargetId) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE promotions SET state = ?1, updated_at = ?2 WHERE target_id = ?3",
            params![PromotionState::Aborted.as_str(), now_rfc3339(), target_id],
        )?;
        Ok(())
    }

    /// Every promotion still mid-flight, oldest first. The recovery
    /// sweep's whole working set; also what tells a second flush that a
    /// registry is busy.
    pub fn committing_promotions(&self) -> Result<Vec<Promotion>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT target_id, proposal_id, registry, head_before, commit_sha, state, \
                    created_at, updated_at \
             FROM promotions WHERE state = 'committing' ORDER BY created_at",
        )?;
        let rows = stmt
            .query_map([], promotion_from_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn promotion_for_target(&self, id: &TargetId) -> Result<Option<Promotion>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT target_id, proposal_id, registry, head_before, commit_sha, state, \
                    created_at, updated_at \
             FROM promotions WHERE target_id = ?1",
        )?;
        let mut rows = stmt.query_map(params![id], promotion_from_row)?;
        rows.next().transpose().map_err(Into::into)
    }

    pub fn advance_target_state(
        &self,
        id: &TargetId,
        next: TargetState,
    ) -> Result<Target, Error> {
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        let updated = tx.execute(
            "UPDATE targets SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![next.as_str(), &now, id],
        )?;
        if updated == 0 {
            return Err(Error::NotImplemented("target not found in advance_target_state"));
        }
        if matches!(next, TargetState::Proposed) {
            self.auto_resolve_waiters_for(&tx, id)?;
        }
        tx.commit()?;
        self.get_target(id)?.ok_or_else(|| {
            Error::NotImplemented("target disappeared between update and read")
        })
    }

    /// For every open `WaitingOnTarget` block whose
    /// `waiting_for_target_id` is `target_id`: resolve it (with a
    /// canonical resolution string) and return its parent target to
    /// `Building`. Called by `advance_target_state` when a target
    /// becomes `Proposed`.
    fn auto_resolve_waiters_for(
        &self,
        tx: &Connection,
        target_id: &TargetId,
    ) -> Result<(), Error> {
        let now = now_rfc3339();
        let resolution = format!(
            "auto-resolved: dependency target {} reached Proposed",
            target_id.as_str()
        );
        // Find every open waiter, then resolve each via the
        // existing path so target.state and target.blocked_on stay
        // consistent.
        let waiter_ids: Vec<BlockId> = {
            let mut stmt = tx.prepare(
                "SELECT id FROM blocks \
                 WHERE state = 'open' AND kind = 'waiting_on_target' \
                 AND waiting_for_target_id = ?1",
            )?;
            stmt.query_map(params![target_id], |row| row.get::<_, BlockId>(0))?
                .collect::<Result<Vec<_>, _>>()?
        };
        for bid in waiter_ids {
            tx.execute(
                "UPDATE blocks SET state = 'resolved', resolved_at = ?1, \
                                   resolved_by = 'designer', resolution = ?2 \
                 WHERE id = ?3",
                params![&now, &resolution, &bid],
            )?;
            if let Some(parent) = self
                .get_block(&bid)?
                .and_then(|b| b.target_id)
            {
                tx.execute(
                    "UPDATE targets SET state = ?1, blocked_on = NULL, updated_at = ?2 \
                     WHERE id = ?3",
                    params![TargetState::Pending.as_str(), &now, &parent],
                )?;
            }
        }
        Ok(())
    }

    /// Idempotent backstop for the create-after-publish race in
    /// `hold_on_unbacked_peer`: a `WaitingOnTarget` hold opened a hair *after*
    /// its awaited peer reached `Proposed` misses the `advance_target_state` ->
    /// `auto_resolve_waiters_for` event (it already fired) and would stay stuck
    /// forever, freezing the whole dependency cone behind it. Resolve every open
    /// `WaitingOnTarget` hold whose awaited peer is ALREADY `Proposed`, returning
    /// each parent to `Pending`. Returns the number of distinct peers healed.
    ///
    /// The caller runs this ONCE per watch tick (not in a tight retry loop): a
    /// target that immediately re-holds -- because a *different* peer is still
    /// genuinely unbacked -- must not be re-resolved in a spin. The next tick
    /// re-evaluates once the outstanding peer publishes.
    pub fn resolve_satisfied_peer_holds(&self) -> Result<usize, Error> {
        let tx = self.conn.unchecked_transaction()?;
        let peers: Vec<TargetId> = {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT b.waiting_for_target_id \
                 FROM blocks b JOIN targets t ON t.id = b.waiting_for_target_id \
                 WHERE b.state = 'open' AND b.kind = 'waiting_on_target' \
                   AND b.waiting_for_target_id IS NOT NULL \
                   AND t.state = 'proposed'",
            )?;
            stmt.query_map([], |row| row.get::<_, TargetId>(0))?
                .collect::<Result<Vec<_>, _>>()?
        };
        for peer in &peers {
            self.auto_resolve_waiters_for(&tx, peer)?;
        }
        tx.commit()?;
        Ok(peers.len())
    }

    /// True if adding a `WaitingOnTarget` block whose parent is
    /// `from` and whose `waiting_for_target_id` is `to` would
    /// create a cycle in the wait-graph. Walks the chain from `to`
    /// through every other target's open WaitingOnTarget block
    /// (bounded by total target count) and returns true if it lands
    /// back at `from`.
    pub fn wait_graph_has_cycle(
        &self,
        from: &TargetId,
        to: &TargetId,
    ) -> Result<bool, Error> {
        if from == to {
            return Ok(true);
        }
        let mut current = to.clone();
        let mut steps = 0;
        let limit: i64 = self.count("targets")?;
        loop {
            // What is `current` waiting on, if anything?
            let next: Option<TargetId> = self
                .conn
                .query_row(
                    "SELECT b.waiting_for_target_id FROM blocks b \
                     WHERE b.state = 'open' AND b.kind = 'waiting_on_target' \
                       AND b.target_id = ?1 \
                     ORDER BY b.created_at DESC LIMIT 1",
                    params![&current],
                    |row| row.get::<_, Option<TargetId>>(0),
                )
                .optional()?
                .flatten();
            let Some(next_target) = next else {
                return Ok(false);
            };
            if &next_target == from {
                return Ok(true);
            }
            current = next_target;
            steps += 1;
            if steps > limit {
                // Safety: shouldn't happen if the graph is sane, but
                // never let the loop run forever.
                return Ok(true);
            }
        }
    }

    // ---- seed_suggestions ----

    /// Insert a new seed suggestion, consulting active curation
    /// rules first. If any active deny-rule matches the candidate
    /// `name`, the row lands as `state=rejected` with `decided_by`
    /// encoding the matching rule's slug and `decision_note`
    /// carrying the rule's reason. Otherwise it lands as
    /// `state=pending`, the historical behavior.
    pub fn insert_suggestion(&self, new: &NewSeedSuggestion) -> Result<SuggestionId, Error> {
        let id = SuggestionId::new();
        let now = now_rfc3339();
        let auto_rejection = self.find_first_curation_match(&new.name)?;
        let (state, decided_by, decision_note) = match auto_rejection.as_ref() {
            Some(rule) => (
                SuggestionState::Rejected,
                Some(format!("auto-curation:{}", rule.slug)),
                Some(rule.reason.clone()),
            ),
            None => (SuggestionState::Pending, None, None),
        };
        let decided_at: Option<&str> = if auto_rejection.is_some() {
            Some(now.as_str())
        } else {
            None
        };
        self.conn.execute(
            "INSERT INTO seed_suggestions \
                (id, name, detail, source_kind, source_attempt_id, \
                 confidence, state, version, closure_id, derived_from_rule_id, \
                 created_at, decided_at, decided_by, decision_note) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                &id,
                &new.name,
                &new.detail,
                new.source_kind.as_str(),
                new.source_attempt_id.as_ref(),
                new.confidence.as_str(),
                state.as_str(),
                new.version.as_deref(),
                new.closure_id.as_ref(),
                new.derived_from_rule_id.as_ref(),
                &now,
                decided_at,
                decided_by.as_deref(),
                decision_note.as_deref(),
            ],
        )?;
        Ok(id)
    }

    pub fn get_suggestion(&self, id: &SuggestionId) -> Result<Option<SeedSuggestion>, Error> {
        self.conn
            .query_row(
                "SELECT id, name, detail, source_kind, source_attempt_id, confidence, \
                        state, version, closure_id, derived_from_rule_id, created_at, decided_at, \
                        decided_by, decision_note \
                 FROM seed_suggestions WHERE id = ?1",
                params![id],
                row_to_suggestion,
            )
            .optional()
            .map_err(Into::into)
    }

    /// True if any target in `closure_id` carries this name. The
    /// manifest-driven suggestion path uses this to avoid proposing
    /// a dep that's already a target.
    pub fn target_name_exists_in_closure(
        &self,
        closure_id: &ClosureId,
        name: &str,
    ) -> Result<bool, Error> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM targets WHERE closure_id = ?1 AND name = ?2",
            params![closure_id, name],
            |row| row.get(0),
        )?;
        Ok(n > 0)
    }

    /// True if a pending `seed_suggestions` row already exists for
    /// `name` *within `closure_id`*. Used together with
    /// [`target_name_exists_in_closure`] to dedup the recipe
    /// build_deps suggestion path. Scoped per closure: the same dep
    /// name may be pending independently in another closure, and a
    /// row carrying a different (or NULL) closure_id never matches.
    pub fn pending_suggestion_exists_in_closure(
        &self,
        closure_id: &ClosureId,
        name: &str,
    ) -> Result<bool, Error> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM seed_suggestions \
             WHERE state = 'pending' AND closure_id = ?1 AND name = ?2",
            params![closure_id, name],
            |row| row.get(0),
        )?;
        Ok(n > 0)
    }

    /// True if a non-rejected `seed_suggestions` row already exists
    /// for `name` *within `closure_id`* -- pending, accepted, or
    /// snoozed. Stricter dedupe gate than
    /// [`pending_suggestion_exists_in_closure`]; covers the
    /// accepted-but-target-not-yet-created window and any operator
    /// snooze. Rejected rows are ignored (re-emission after explicit
    /// rejection requires the operator to clear the row). Scoped per
    /// closure, same as the pending gate.
    pub fn active_suggestion_exists_in_closure(
        &self,
        closure_id: &ClosureId,
        name: &str,
    ) -> Result<bool, Error> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM seed_suggestions \
             WHERE closure_id = ?1 AND name = ?2 \
               AND state IN ('pending', 'accepted', 'snoozed')",
            params![closure_id, name],
            |row| row.get(0),
        )?;
        Ok(n > 0)
    }

    pub fn list_suggestions_by_state(
        &self,
        state: SuggestionState,
    ) -> Result<Vec<SeedSuggestion>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, detail, source_kind, source_attempt_id, confidence, \
                    state, version, closure_id, derived_from_rule_id, created_at, decided_at, \
                    decided_by, decision_note \
             FROM seed_suggestions WHERE state = ?1 ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map(params![state.as_str()], row_to_suggestion)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// All `accepted` suggestions whose suggested package is `name`.
    /// Used by the post-promotion rebuild hook: when target `name`
    /// reaches `Promoted`, every recipe that ever asked for `name`
    /// gets a fresh scratch build against the now-canonical version.
    /// Suggestions in `pending` or `rejected` state are filtered out
    /// -- pending ones haven't bound a suggester to the package, and
    /// rejected ones explicitly opted out.
    pub fn list_accepted_suggestions_for_name(
        &self,
        name: &str,
    ) -> Result<Vec<SeedSuggestion>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, detail, source_kind, source_attempt_id, confidence, \
                    state, version, closure_id, derived_from_rule_id, created_at, decided_at, \
                    decided_by, decision_note \
             FROM seed_suggestions WHERE state = 'accepted' AND name = ?1 \
             ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map(params![name], row_to_suggestion)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Mark a suggestion accepted; record who accepted it.
    /// Does NOT insert a target row -- that's the caller's job
    /// (typically `Journal::insert_target` with a closure_id picked
    /// at accept time).
    pub fn accept_suggestion(
        &self,
        id: &SuggestionId,
        decided_by: &str,
        note: Option<&str>,
    ) -> Result<SeedSuggestion, Error> {
        self.decide_suggestion(id, SuggestionState::Accepted, decided_by, note)
    }

    pub fn reject_suggestion(
        &self,
        id: &SuggestionId,
        decided_by: &str,
        note: Option<&str>,
    ) -> Result<SeedSuggestion, Error> {
        self.decide_suggestion(id, SuggestionState::Rejected, decided_by, note)
    }

    fn decide_suggestion(
        &self,
        id: &SuggestionId,
        state: SuggestionState,
        decided_by: &str,
        note: Option<&str>,
    ) -> Result<SeedSuggestion, Error> {
        if matches!(state, SuggestionState::Pending) {
            return Err(Error::ConfigInvalid {
                field: "suggestion.state",
                reason: "decide_suggestion cannot set state=pending".into(),
            });
        }
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        let updated = tx.execute(
            "UPDATE seed_suggestions \
             SET state = ?1, decided_at = ?2, decided_by = ?3, decision_note = ?4 \
             WHERE id = ?5 AND state = 'pending'",
            params![state.as_str(), &now, decided_by, note, id],
        )?;
        if updated == 0 {
            return Err(Error::ConfigInvalid {
                field: "suggestion.id",
                reason: "suggestion not found or already decided".into(),
            });
        }
        let row = self.get_suggestion(id)?.ok_or_else(|| {
            Error::NotImplemented("suggestion disappeared between update and read")
        })?;
        // If this suggestion was emitted by a classification rule,
        // bump that rule's success / failure counter so dead /
        // misfiring rules accumulate visible evidence for the
        // operator's retirement pass.
        if let Some(rule_id) = row.derived_from_rule_id.as_ref() {
            let column = match state {
                SuggestionState::Accepted => Some("successes"),
                SuggestionState::Rejected => Some("failures"),
                _ => None,
            };
            if let Some(col) = column {
                tx.execute(
                    &format!("UPDATE knowledge_rules SET {col} = {col} + 1 WHERE id = ?1"),
                    params![rule_id],
                )?;
            }
        }
        tx.commit()?;
        Ok(row)
    }

    /// Increment `attempts_used`. Designer calls this each time it
    /// dispatches a new attempt. Returns the new count.
    pub fn bump_attempts_used(&self, id: &TargetId) -> Result<i64, Error> {
        let now = now_rfc3339();
        self.conn.execute(
            "UPDATE targets SET attempts_used = attempts_used + 1, updated_at = ?1 \
             WHERE id = ?2",
            params![&now, id],
        )?;
        let count: i64 = self.conn.query_row(
            "SELECT attempts_used FROM targets WHERE id = ?1",
            params![id],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    // ---- attempts ----

    pub fn insert_attempt(&self, new: &NewAttempt) -> Result<AttemptId, Error> {
        let id = AttemptId::new();
        let now = now_rfc3339();
        self.conn.execute(
            "INSERT INTO attempts (id, target_id, parent_id, recipe_path, mutation, \
                                   rule_id, run_id, started_at, finished_at, verdict, \
                                   error_excerpt, log_path, budget_class, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, NULL, NULL, NULL, NULL, ?7, ?8)",
            params![
                &id,
                &new.target_id,
                new.parent_id.as_ref(),
                &new.recipe_path,
                &new.mutation,
                new.rule_id.as_ref(),
                new.budget_class.as_deref(),
                &now,
            ],
        )?;
        Ok(id)
    }

    pub fn get_attempt(&self, id: &AttemptId) -> Result<Option<Attempt>, Error> {
        self.conn
            .query_row(
                "SELECT id, target_id, parent_id, recipe_path, mutation, rule_id, run_id, \
                        job_id, started_at, finished_at, verdict, error_excerpt, log_path, \
                        budget_class, created_at, recipe_digest \
                 FROM attempts WHERE id = ?1",
                params![id],
                row_to_attempt,
            )
            .optional()
            .map_err(Into::into)
    }

    /// Count attempts on `target_id` that recorded the given
    /// `budget_class`. Used by the runner's per-class budget gate:
    /// once the count >= `ExploreBudget::cap_for(class)`, further
    /// attempts in that class trigger a BudgetExhausted block.
    pub fn count_attempts_for_target_in_class(
        &self,
        target_id: &TargetId,
        budget_class: &str,
    ) -> Result<i64, Error> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM attempts \
             WHERE target_id = ?1 AND budget_class = ?2",
            params![target_id, budget_class],
            |row| row.get(0),
        )?;
        Ok(n)
    }

    /// True when this target has at least one attempt that passed. Used to
    /// tell a first-time failure (no option ever served) from a failed
    /// supersede (a prior passing build was serving and is now dropped).
    pub fn has_passing_attempt(&self, target_id: &TargetId) -> Result<bool, Error> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM attempts \
                 WHERE target_id = ?1 AND verdict = ?2 LIMIT 1",
                params![target_id, AttemptVerdict::Pass.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn list_attempts_for_target(&self, target_id: &TargetId) -> Result<Vec<Attempt>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, target_id, parent_id, recipe_path, mutation, rule_id, run_id, \
                    job_id, started_at, finished_at, verdict, error_excerpt, log_path, \
                    budget_class, created_at, recipe_digest \
             FROM attempts WHERE target_id = ?1 ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map(params![target_id], row_to_attempt)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Record the dispatcher run-id and the worker job-id once
    /// designer has POSTed the build and the dispatcher has reported
    /// which job materialized the run. The pair is recorded together
    /// because the call sites that have one always have the other --
    /// keeping them in lockstep avoids the half-set state where the
    /// run is known but the job's scratch directory can't be located.
    pub fn attempt_set_dispatch(
        &self,
        id: &AttemptId,
        run_id: &str,
        job_id: Option<&str>,
    ) -> Result<(), Error> {
        let now = now_rfc3339();
        self.conn.execute(
            "UPDATE attempts SET run_id = ?1, job_id = ?2, started_at = ?3 WHERE id = ?4",
            params![run_id, job_id, &now, id],
        )?;
        Ok(())
    }

    /// Finalize an attempt with classifier verdict + log pointers.
    pub fn attempt_finish(
        &self,
        id: &AttemptId,
        verdict: AttemptVerdict,
        error_excerpt: Option<&str>,
        log_path: Option<&str>,
    ) -> Result<(), Error> {
        let now = now_rfc3339();
        // Snapshot the candidate directory's content digest at the moment
        // a Pass verdict is stamped -- the bytes that actually built.
        // Promotion refuses a candidate whose current digest has drifted
        // from this, so a post-build in-place edit cannot promote
        // never-built content. Best-effort: an unreadable recipe dir (a
        // synthetic test attempt) stores NULL, and the promote gate then
        // cannot verify rather than blocking.
        let recipe_digest = if verdict == AttemptVerdict::Pass {
            self.conn
                .query_row(
                    "SELECT recipe_path FROM attempts WHERE id = ?1",
                    params![id],
                    |row| row.get::<_, String>(0),
                )
                .ok()
                .and_then(|p| crate::promote::recipe_dir_digest(std::path::Path::new(&p)).ok())
        } else {
            None
        };
        self.conn.execute(
            "UPDATE attempts \
             SET finished_at = ?1, verdict = ?2, error_excerpt = ?3, log_path = ?4, \
                 recipe_digest = ?5 \
             WHERE id = ?6",
            params![&now, verdict.as_str(), error_excerpt, log_path, recipe_digest, id],
        )?;
        Ok(())
    }

    // ---- build_metrics ----

    /// Mirror a finished build's package-check result, keyed by N-V-R +
    /// closure. N-V-R-only identity: a rebuild of the same N-V-R in the
    /// same closure REPLACEs the prior row (newest wins). Advisory data;
    /// see docs/design/package-testing.md.
    pub fn record_build_metric(&self, m: &NewBuildMetric) -> Result<(), Error> {
        let id = BuildMetricId::new();
        let now = now_rfc3339();
        self.conn.execute(
            "INSERT OR REPLACE INTO build_metrics \
             (id, closure_id, recipe_name, version, release, arch, \
              check_passed, check_failed, check_skipped, check_errored, \
              check_xfailed, check_status, check_extra, recorded_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                &id,
                &m.closure_id,
                &m.recipe_name,
                &m.version,
                m.release,
                &m.arch,
                m.passed,
                m.failed,
                m.skipped,
                m.errored,
                m.xfailed,
                &m.status,
                &m.extra_json,
                &now,
            ],
        )?;
        Ok(())
    }

    /// All package-check results recorded for a closure, ordered by
    /// package name then arch. Drives the cross-closure test diff.
    pub fn build_metrics_for_closure(
        &self,
        closure_id: &ClosureId,
    ) -> Result<Vec<BuildMetric>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT recipe_name, version, release, arch, check_passed, check_failed, \
                    check_skipped, check_errored, check_xfailed, check_status, recorded_at \
             FROM build_metrics WHERE closure_id = ?1 \
             ORDER BY recipe_name, arch",
        )?;
        let rows = stmt
            .query_map(params![closure_id], |row| {
                Ok(BuildMetric {
                    recipe_name: row.get(0)?,
                    version: row.get(1)?,
                    release: row.get(2)?,
                    arch: row.get(3)?,
                    passed: row.get(4)?,
                    failed: row.get(5)?,
                    skipped: row.get(6)?,
                    errored: row.get(7)?,
                    xfailed: row.get(8)?,
                    status: row.get(9)?,
                    recorded_at: row.get(10)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // ---- source_attestations ----

    /// Record a pin-time upstream signature attestation. Content-keyed
    /// by (sha256, source_name): re-verifying the same bytes REPLACEs
    /// the row (newest `verified_at` wins), so a re-attach or a re-run
    /// refreshes rather than duplicates. `verified_at` is stamped here.
    /// See docs/design/upstream-signature-attestation.md.
    pub fn record_source_attestation(&self, a: &SourceAttestationRow) -> Result<(), Error> {
        let now = now_rfc3339();
        self.conn.execute(
            "INSERT OR REPLACE INTO source_attestations \
             (sha256, source_name, verified_by, key_fpr, sig_created, \
              verified_at, target_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &a.sha256,
                &a.source_name,
                &a.verified_by,
                &a.key_fpr,
                &a.sig_created,
                &now,
                &a.target_id,
            ],
        )?;
        Ok(())
    }

    /// The attestation recorded for a source pin, if any. Keyed by the
    /// bytes so the later manifest-propagation step can look it up by a
    /// recipe's `[[source]].sha256`.
    pub fn source_attestation(
        &self,
        sha256: &str,
        source_name: &str,
    ) -> Result<Option<SourceAttestationRow>, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT sha256, source_name, verified_by, key_fpr, sig_created, target_id \
                 FROM source_attestations WHERE sha256 = ?1 AND source_name = ?2",
                params![sha256, source_name],
                |row| {
                    Ok(SourceAttestationRow {
                        sha256: row.get(0)?,
                        source_name: row.get(1)?,
                        verified_by: row.get(2)?,
                        key_fpr: row.get(3)?,
                        sig_created: row.get(4)?,
                        target_id: row.get(5)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Any attestation recorded for a source pin at `sha256`, ignoring
    /// source name. The build job joins by sha256 alone, so this is the
    /// lookup the dispatch path uses to attach the fact to a recipe's
    /// sources. At most one row per (sha256, source_name); returns the
    /// first.
    pub fn attestation_by_sha256(
        &self,
        sha256: &str,
    ) -> Result<Option<SourceAttestationRow>, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT sha256, source_name, verified_by, key_fpr, sig_created, target_id \
                 FROM source_attestations WHERE sha256 = ?1 LIMIT 1",
                params![sha256],
                |row| {
                    Ok(SourceAttestationRow {
                        sha256: row.get(0)?,
                        source_name: row.get(1)?,
                        verified_by: row.get(2)?,
                        key_fpr: row.get(3)?,
                        sig_created: row.get(4)?,
                        target_id: row.get(5)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    // ---- test_verdicts ----

    /// Append a curator's disposition of a test regression. Append-only:
    /// the newest row per target_id is the current verdict, so a
    /// re-decision is a new row, not an update.
    pub fn record_test_verdict(&self, v: &NewTestVerdict) -> Result<TestVerdict, Error> {
        let id = TestVerdictId::new();
        let now = now_rfc3339();
        self.conn.execute(
            "INSERT INTO test_verdicts \
             (id, target_id, recipe_name, version, release, registry, \
              status, rationale, decided_by, decided_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                &id,
                &v.target_id,
                &v.recipe_name,
                &v.version,
                v.release,
                &v.registry,
                &v.status,
                &v.rationale,
                &v.decided_by,
                &now,
            ],
        )?;
        Ok(TestVerdict {
            id,
            target_id: v.target_id.clone(),
            recipe_name: v.recipe_name.clone(),
            version: v.version.clone(),
            release: v.release,
            registry: v.registry.clone(),
            status: v.status.clone(),
            rationale: v.rationale.clone(),
            decided_by: v.decided_by.clone(),
            decided_at: now,
        })
    }

    /// The current (newest) test verdict for a target, or None.
    pub fn latest_test_verdict_for_target(
        &self,
        target_id: &TargetId,
    ) -> Result<Option<TestVerdict>, Error> {
        self.conn
            .query_row(
                // rowid is the reliable insertion order: ULIDs minted in
                // the same millisecond are not monotonic (random low bits).
                "SELECT id, target_id, recipe_name, version, release, registry, \
                        status, rationale, decided_by, decided_at \
                 FROM test_verdicts WHERE target_id = ?1 \
                 ORDER BY rowid DESC LIMIT 1",
                params![target_id],
                |row| {
                    Ok(TestVerdict {
                        id: row.get::<_, String>(0)?.into(),
                        target_id: row.get::<_, String>(1)?.into(),
                        recipe_name: row.get(2)?,
                        version: row.get(3)?,
                        release: row.get(4)?,
                        registry: row.get(5)?,
                        status: row.get(6)?,
                        rationale: row.get(7)?,
                        decided_by: row.get(8)?,
                        decided_at: row.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(Error::from)
    }

    // ---- knowledge_rules ----

    pub fn insert_rule(&self, new: &NewKnowledgeRule) -> Result<RuleId, Error> {
        let budget_class = new.budget_class.as_deref().unwrap_or("default");
        if !crate::config::is_known_budget_class(budget_class) {
            return Err(Error::ConfigInvalid {
                field: "rule.budget_class",
                reason: format!(
                    "{budget_class:?} is not one of {:?}",
                    crate::config::BUDGET_CLASSES
                ),
            });
        }
        let id = RuleId::new();
        let now = now_rfc3339();
        let kind = new.kind.unwrap_or(RuleKind::Mutation);
        self.conn.execute(
            "INSERT INTO knowledge_rules \
                (id, slug, state, kind, description, condition, mutation, budget_class, \
                 successes, failures, derived_from_block_id, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0, ?9, ?10)",
            params![
                &id,
                &new.slug,
                RuleState::Candidate.as_str(),
                kind.as_str(),
                &new.description,
                &new.condition,
                &new.mutation,
                budget_class,
                new.derived_from_block_id.as_ref(),
                &now,
            ],
        )?;
        Ok(id)
    }

    pub fn get_rule(&self, id: &RuleId) -> Result<Option<KnowledgeRule>, Error> {
        self.conn
            .query_row(
                "SELECT id, slug, state, kind, description, condition, mutation, \
                        budget_class, successes, failures, derived_from_block_id, \
                        created_at, promoted_at, promoted_by, retired_at, retired_by, \
                        retire_reason \
                 FROM knowledge_rules WHERE id = ?1",
                params![id],
                row_to_rule,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn rule_by_slug(&self, slug: &str) -> Result<Option<KnowledgeRule>, Error> {
        self.conn
            .query_row(
                "SELECT id, slug, state, kind, description, condition, mutation, \
                        budget_class, successes, failures, derived_from_block_id, \
                        created_at, promoted_at, promoted_by, retired_at, retired_by, \
                        retire_reason \
                 FROM knowledge_rules WHERE slug = ?1",
                params![slug],
                row_to_rule,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn list_rules_by_state(&self, state: RuleState) -> Result<Vec<KnowledgeRule>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, slug, state, kind, description, condition, mutation, \
                    budget_class, successes, failures, derived_from_block_id, \
                    created_at, promoted_at, promoted_by, retired_at, retired_by, \
                    retire_reason \
             FROM knowledge_rules WHERE state = ?1 ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map(params![state.as_str()], row_to_rule)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Return every curated rule. Used by the auto-retirement
    /// pass; it'll filter by the in-Rust `RuleRetirement` policy
    /// rather than the journal so the policy stays editable
    /// without a schema change.
    pub fn list_curated_rules(&self) -> Result<Vec<KnowledgeRule>, Error> {
        self.list_rules_by_state(RuleState::Curated)
    }

    /// Every rule the runner may fire: mature (`curated`) first,
    /// then probationary (`candidate`). The ordering encodes
    /// priority -- a mature rule wins over a probationary one when
    /// both match the same attempt. Retired rules never fire and
    /// are excluded.
    pub fn list_firing_rules(&self) -> Result<Vec<KnowledgeRule>, Error> {
        let mut rules = self.list_rules_by_state(RuleState::Curated)?;
        rules.extend(self.list_rules_by_state(RuleState::Candidate)?);
        Ok(rules)
    }

    /// Count this rule's `rule_applications` rows still recorded as
    /// `neutral`. Feeds the three-way lifecycle score: a permanent
    /// neutral (the idempotent no-op firing) costs the rule a
    /// fraction of a point, in-flight neutrals resolve to
    /// helped/harmful on the next verdict.
    pub fn count_neutral_applications(&self, rule_id: &RuleId) -> Result<i64, Error> {
        let n = self.conn.query_row(
            "SELECT COUNT(*) FROM rule_applications \
             WHERE rule_id = ?1 AND outcome = 'neutral'",
            params![rule_id],
            |row| row.get::<_, i64>(0),
        )?;
        Ok(n)
    }

    /// Count distinct `building` targets currently driven by a
    /// probationary (`candidate`-state) rule -- a target in state
    /// `building` with an unsettled (`neutral`) rule_application
    /// whose rule is still a candidate. This is the live count of
    /// probationary builds consuming a scratch-build slot; the
    /// scheduler gates new probationary builds against
    /// `probation_max_inflight` using it. (Pending probationary
    /// retries waiting to be picked are deliberately excluded --
    /// they aren't consuming a slot yet.)
    pub fn count_inflight_probationary_firings(&self) -> Result<i64, Error> {
        let n = self.conn.query_row(
            "SELECT COUNT(DISTINCT t.id) \
             FROM targets t \
             JOIN attempts a ON a.target_id = t.id \
             JOIN rule_applications ra ON ra.attempt_id = a.id \
             JOIN knowledge_rules kr ON kr.id = ra.rule_id \
             WHERE t.state = 'building' AND ra.outcome = 'neutral' \
               AND kr.state = 'candidate'",
            [],
            |row| row.get::<_, i64>(0),
        )?;
        Ok(n)
    }

    /// Like [`Self::next_pending_target`] but skips targets that are
    /// probationary retries -- pending targets carrying an unsettled
    /// (`neutral`) rule_application from a `candidate`-state rule.
    /// The scheduler uses this when the probationary in-flight cap is
    /// reached, so proven work still flows while unproven retries
    /// wait their turn (they stay `pending`, never stranded).
    pub fn next_pending_target_excluding_probationary(
        &self,
        closure_id: &ClosureId,
    ) -> Result<Option<Target>, Error> {
        self.conn
            .query_row(
                "SELECT id, closure_id, name, upstream, topo_rank, state, attempts_used, \
                        blocked_on, recipe_path, created_at, updated_at, origin, cause, plan_id \
                 FROM targets t \
                 WHERE t.closure_id = ?1 AND t.state = 'pending' \
                   AND NOT EXISTS ( \
                     SELECT 1 FROM rule_applications ra \
                     JOIN attempts a ON a.id = ra.attempt_id \
                     JOIN knowledge_rules kr ON kr.id = ra.rule_id \
                     WHERE a.target_id = t.id AND ra.outcome = 'neutral' \
                       AND kr.state = 'candidate' \
                   ) \
                 ORDER BY topo_rank ASC, name ASC LIMIT 1",
                params![closure_id],
                row_to_target,
            )
            .optional()
            .map_err(Into::into)
    }

    /// Candidate -> Curated via the automatic maturity pass.
    /// Stamps `promoted_by = "auto-mature"`. Thin wrapper over
    /// [`Self::promote_rule`] so the audit trail distinguishes
    /// auto-maturity from a manual `rule_promote`.
    pub fn mature_rule(&self, id: &RuleId) -> Result<KnowledgeRule, Error> {
        self.promote_rule(id, "auto-mature")
    }

    /// Candidate -> Curated. Records who promoted and when.
    pub fn promote_rule(
        &self,
        id: &RuleId,
        promoted_by: &str,
    ) -> Result<KnowledgeRule, Error> {
        let now = now_rfc3339();
        let updated = self.conn.execute(
            "UPDATE knowledge_rules \
             SET state = ?1, promoted_at = ?2, promoted_by = ?3 \
             WHERE id = ?4 AND state = 'candidate'",
            params![RuleState::Curated.as_str(), &now, promoted_by, id],
        )?;
        if updated == 0 {
            return Err(Error::ConfigInvalid {
                field: "rule.id",
                reason: "rule not found or not in candidate state".into(),
            });
        }
        self.get_rule(id)?.ok_or_else(|| {
            Error::NotImplemented("rule disappeared between update and read")
        })
    }

    /// Convert a curated classification rule into a mutation rule.
    /// The condition is preserved; the mutation body is replaced
    /// with `new_mutation` (caller validates the shape). The
    /// caller has already verified the rule is currently
    /// kind=classification AND state=curated; this is the durable
    /// write step.
    pub fn graduate_classification_rule(
        &self,
        id: &RuleId,
        new_mutation: &str,
        _graduated_by: &str,
    ) -> Result<(), Error> {
        let updated = self.conn.execute(
            "UPDATE knowledge_rules SET kind = ?1, mutation = ?2 \
             WHERE id = ?3 AND kind = 'classification' AND state = 'curated'",
            params![RuleKind::Mutation.as_str(), new_mutation, id],
        )?;
        if updated == 0 {
            return Err(Error::ConfigInvalid {
                field: "rule.id",
                reason: "rule not found, not curated, or not classification kind".into(),
            });
        }
        Ok(())
    }

    /// Any non-retired state -> Retired. Records audit metadata.
    pub fn retire_rule(
        &self,
        id: &RuleId,
        retired_by: &str,
        reason: &str,
    ) -> Result<KnowledgeRule, Error> {
        let now = now_rfc3339();
        let updated = self.conn.execute(
            "UPDATE knowledge_rules \
             SET state = ?1, retired_at = ?2, retired_by = ?3, retire_reason = ?4 \
             WHERE id = ?5 AND state != 'retired'",
            params![RuleState::Retired.as_str(), &now, retired_by, reason, id],
        )?;
        if updated == 0 {
            return Err(Error::ConfigInvalid {
                field: "rule.id",
                reason: "rule not found or already retired".into(),
            });
        }
        self.get_rule(id)?.ok_or_else(|| {
            Error::NotImplemented("rule disappeared between update and read")
        })
    }

    /// Record a single application of a rule against an attempt
    /// with its provisional outcome. The runner inserts
    /// `outcome=neutral` at application time; the post-next-
    /// attempt refinement pass (see [`refine_rule_application`])
    /// updates the outcome to `helped` / `harmful`.
    pub fn insert_rule_application(
        &self,
        rule_id: &RuleId,
        attempt_id: &AttemptId,
        outcome: RuleApplicationOutcome,
    ) -> Result<RuleApplicationId, Error> {
        let id = RuleApplicationId::new();
        let now = now_rfc3339();
        self.conn.execute(
            "INSERT INTO rule_applications (id, rule_id, attempt_id, outcome, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&id, rule_id, attempt_id, outcome.as_str(), &now],
        )?;
        Ok(id)
    }

    /// Rollup of every blocked target paired with the names hinted
    /// by classification-rule suggestions emitted from its prior
    /// failed attempts. Drives the stale-block sweep: if any of the
    /// hinted names is now built in the stage registry, the target
    /// can be auto-retried with those deps added.
    ///
    /// Inclusion rules:
    /// - target.state = 'blocked' AND target.blocked_on IS NOT NULL
    ///   AND target.recipe_path IS NOT NULL (need a recipe to mutate).
    /// - suggestion linked via seed_suggestions.source_attempt_id ->
    ///   attempts.target_id = target.id (the suggestion was emitted
    ///   *by* one of this target's failed attempts).
    /// - suggestion.state IN ('pending', 'accepted', 'snoozed') --
    ///   rejected suggestions reflect an explicit operator no and
    ///   are excluded.
    ///
    /// Multiple hints per target are aggregated into a single entry
    /// with a deduped name list, alphabetically ordered.
    pub fn list_blocked_targets_with_dep_hints(
        &self,
    ) -> Result<Vec<BlockedTargetDepHints>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT t.id, t.blocked_on, t.recipe_path, s.name \
             FROM targets t \
             JOIN attempts a ON a.target_id = t.id \
             JOIN seed_suggestions s ON s.source_attempt_id = a.id \
             WHERE t.state = 'blocked' \
               AND t.blocked_on IS NOT NULL \
               AND t.recipe_path IS NOT NULL \
               AND s.state IN ('pending', 'accepted', 'snoozed') \
             ORDER BY t.id ASC, s.name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, TargetId>(0)?,
                row.get::<_, BlockId>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        let mut grouped: Vec<BlockedTargetDepHints> = Vec::new();
        for r in rows {
            let (tid, bid, recipe_path, name) = r?;
            match grouped.last_mut() {
                Some(last) if last.target_id == tid => {
                    if !last.hinted_dep_names.contains(&name) {
                        last.hinted_dep_names.push(name);
                    }
                }
                _ => grouped.push(BlockedTargetDepHints {
                    target_id: tid,
                    block_id: bid,
                    recipe_path,
                    hinted_dep_names: vec![name],
                }),
            }
        }
        Ok(grouped)
    }

    /// Find the most-recent rule_application row with
    /// `outcome='neutral'` whose underlying attempt was on
    /// `target_id`. Returns `None` if none exists. Used by the
    /// runner to decide which application to refine when the
    /// next attempt's verdict lands.
    pub fn find_unsettled_rule_application_for_target(
        &self,
        target_id: &TargetId,
    ) -> Result<Option<(RuleApplicationId, RuleId, Option<String>)>, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT ra.id, ra.rule_id, a.log_path FROM rule_applications ra \
                 JOIN attempts a ON a.id = ra.attempt_id \
                 WHERE a.target_id = ?1 AND ra.outcome = 'neutral' \
                 ORDER BY ra.created_at DESC LIMIT 1",
                params![target_id],
                |row| {
                    Ok((
                        row.get::<_, RuleApplicationId>(0)?,
                        row.get::<_, RuleId>(1)?,
                        row.get::<_, Option<String>>(2)?,
                    ))
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Update a rule_application's outcome from `neutral` to
    /// `helped` / `harmful` and bump the corresponding counter on
    /// the linked rule. Refuses to refine an outcome that's
    /// already non-neutral, so the runner doesn't double-count if
    /// two callers race on the same row.
    pub fn refine_rule_application(
        &self,
        app_id: &RuleApplicationId,
        rule_id: &RuleId,
        outcome: RuleApplicationOutcome,
    ) -> Result<(), Error> {
        if matches!(outcome, RuleApplicationOutcome::Neutral) {
            return Err(Error::ConfigInvalid {
                field: "rule_application.outcome",
                reason: "refine_rule_application cannot set outcome=neutral".into(),
            });
        }
        let updated = self.conn.execute(
            "UPDATE rule_applications SET outcome = ?1 \
             WHERE id = ?2 AND outcome = 'neutral'",
            params![outcome.as_str(), app_id],
        )?;
        if updated == 0 {
            // Already refined by an earlier pass; counter was
            // bumped then too. Treat as idempotent success.
            return Ok(());
        }
        let column = match outcome {
            RuleApplicationOutcome::Helped => "successes",
            RuleApplicationOutcome::Harmful => "failures",
            RuleApplicationOutcome::Neutral => unreachable!(),
        };
        self.conn.execute(
            &format!(
                "UPDATE knowledge_rules SET {column} = {column} + 1 WHERE id = ?1"
            ),
            params![rule_id],
        )?;
        Ok(())
    }

    // ---- proposals ----

    pub fn propose_promotion(&self, new: &NewProposal) -> Result<ProposalId, Error> {
        let id = ProposalId::new();
        let now = now_rfc3339();
        self.conn.execute(
            "INSERT INTO proposals (id, target_id, winning_attempt_id, rationale, state, \
                                    created_at, decided_at, decided_by, decision_note) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, NULL)",
            params![
                &id,
                &new.target_id,
                &new.winning_attempt_id,
                &new.rationale,
                ProposalState::Pending.as_str(),
                &now,
            ],
        )?;
        Ok(id)
    }

    /// File a promotion proposal, withdrawing any still-`pending`
    /// proposal on the same target in the same transaction. Returns the
    /// new id plus the superseded ones so the caller can log the repair.
    ///
    /// A target must never carry two live proposals: the older one is
    /// pinned to a superseded candidate, and approving it would land
    /// bytes the newest build never vouched for. The runner files
    /// through here so a rebuild of edited content supersedes rather
    /// than stacking, whatever path put the target back in `building`.
    pub fn propose_promotion_superseding(
        &self,
        new: &NewProposal,
    ) -> Result<(ProposalId, Vec<ProposalId>), Error> {
        let id = ProposalId::new();
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        let superseded = Self::withdraw_pending_for_target_tx(
            &tx,
            &new.target_id,
            &now,
            "system:supersede",
            "superseded by a rebuild of edited candidate content",
        )?;
        tx.execute(
            "INSERT INTO proposals (id, target_id, winning_attempt_id, rationale, state, \
                                    created_at, decided_at, decided_by, decision_note) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, NULL)",
            params![
                &id,
                &new.target_id,
                &new.winning_attempt_id,
                &new.rationale,
                ProposalState::Pending.as_str(),
                &now,
            ],
        )?;
        tx.commit()?;
        Ok((id, superseded))
    }

    /// The approved proposal behind an accepted target -- the decision
    /// a promotion commit records. `None` for a target that reached
    /// `accepted` by some path that filed none.
    pub fn approved_proposal_for_target(
        &self,
        id: &TargetId,
    ) -> Result<Option<Proposal>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, target_id, winning_attempt_id, rationale, state, created_at, \
                    decided_at, decided_by, decision_note \
             FROM proposals WHERE target_id = ?1 AND state = 'approved' \
             ORDER BY decided_at DESC LIMIT 1",
        )?;
        let mut rows = stmt.query_map(params![id], row_to_proposal)?;
        rows.next().transpose().map_err(Into::into)
    }

    /// Who last saved over this target's candidate, if anyone did.
    ///
    /// An editor save withdraws the pending proposal and stamps itself
    /// as the decider, so the withdrawal record is where the edit is
    /// written down. `system:reopen` means the loop re-iterated rather
    /// than a person editing, and is not an operator edit.
    pub fn last_candidate_editor(&self, id: &TargetId) -> Result<Option<String>, Error> {
        self.conn
            .query_row(
                "SELECT decided_by FROM proposals \
                 WHERE target_id = ?1 AND state = 'withdrawn' \
                   AND decision_note = 'superseded by recipe re-iteration' \
                   AND decided_by IS NOT NULL AND decided_by NOT LIKE 'system:%' \
                 ORDER BY decided_at DESC LIMIT 1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn get_proposal(&self, id: &ProposalId) -> Result<Option<Proposal>, Error> {
        self.conn
            .query_row(
                "SELECT id, target_id, winning_attempt_id, rationale, state, created_at, \
                        decided_at, decided_by, decision_note \
                 FROM proposals WHERE id = ?1",
                params![id],
                row_to_proposal,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn list_proposals_by_state(&self, state: ProposalState) -> Result<Vec<Proposal>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, target_id, winning_attempt_id, rationale, state, created_at, \
                    decided_at, decided_by, decision_note \
             FROM proposals WHERE state = ?1 ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map(params![state.as_str()], row_to_proposal)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// The most recent pending proposal for `target_id` whose winning
    /// attempt was built from `recipe_path` *and* from the same bytes
    /// (`recipe_digest`), if any. An identical rebuild must not stack a
    /// second pending proposal on the first; the runner consults this
    /// before filing a promotion proposal so duplicate proposals never
    /// accumulate.
    ///
    /// The digest is part of the key because the candidate editor
    /// rewrites a recipe in place: path alone would dedup an edited
    /// rebuild against the pre-edit proposal, pinning the proposal to
    /// bytes that no longer exist on disk and leaving the target
    /// permanently unpromotable (`refuse_on_content_drift`). Matching
    /// on `IS` rather than `=` keeps NULL semantics honest -- a
    /// pre-migration attempt with no digest never dedups against a
    /// digested one, so the runner supersedes instead, and the fresh
    /// proposal is one the promote gate can actually verify.
    pub fn pending_proposal_for_target_recipe(
        &self,
        target_id: &TargetId,
        recipe_path: &str,
        recipe_digest: Option<&str>,
    ) -> Result<Option<ProposalId>, Error> {
        self.conn
            .query_row(
                "SELECT p.id FROM proposals p \
                      JOIN attempts a ON a.id = p.winning_attempt_id \
                 WHERE p.target_id = ?1 AND p.state = 'pending' \
                       AND a.recipe_path = ?2 AND a.recipe_digest IS ?3 \
                 ORDER BY p.created_at DESC LIMIT 1",
                params![target_id, recipe_path, recipe_digest],
                |row| row.get::<_, ProposalId>(0),
            )
            .optional()
            .map_err(Into::into)
    }

    /// Approve / reject / withdraw a proposal. Records who decided
    /// and when. Designer never calls this; designer-mcp does.
    ///
    /// Side effect: on `Rejected` the parent target transitions
    /// back to `Building` so designer's loop picks it up and tries
    /// another mutation. `Approved` / `Withdrawn` leave the target
    /// untouched -- promotion is the dispatch UI's job, and a
    /// withdrawal is a soft revoke that doesn't reopen the work.
    pub fn decide_proposal(
        &self,
        id: &ProposalId,
        state: ProposalState,
        decided_by: &str,
        note: Option<&str>,
    ) -> Result<Proposal, Error> {
        if matches!(state, ProposalState::Pending) {
            return Err(Error::ConfigInvalid {
                field: "proposal.state",
                reason: "decide_proposal cannot set state=pending".into(),
            });
        }
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        let updated = tx.execute(
            "UPDATE proposals SET state = ?1, decided_at = ?2, decided_by = ?3, \
                                  decision_note = ?4 \
             WHERE id = ?5 AND state = 'pending'",
            params![state.as_str(), &now, decided_by, note, id],
        )?;
        if updated == 0 {
            return Err(Error::ConfigInvalid {
                field: "proposal.id",
                reason: "proposal not found or already decided".into(),
            });
        }
        let proposal = self.get_proposal(id)?.ok_or_else(|| {
            Error::NotImplemented("proposal disappeared between update and read")
        })?;
        if matches!(state, ProposalState::Rejected) {
            tx.execute(
                "UPDATE targets SET state = ?1, updated_at = ?2 WHERE id = ?3",
                params![TargetState::Pending.as_str(), &now, &proposal.target_id],
            )?;
        }
        tx.commit()?;
        Ok(proposal)
    }

    /// Approve a proposal and advance its target to `Accepted` in a
    /// single transaction. The two writes must commit together: a crash
    /// between separate `decide_proposal` + `advance_target_state` calls
    /// would leave the proposal `Approved` while the target stayed
    /// `Proposed` -- a pair no heal sweep repairs (the reconcile sweep
    /// only mends `Promoted` + `pending`), permanently wedging the
    /// target against re-approval. Returns the advanced target.
    pub fn accept_proposal_advancing_target(
        &self,
        proposal_id: &ProposalId,
        decided_by: &str,
        note: Option<&str>,
    ) -> Result<Target, Error> {
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        let updated = tx.execute(
            "UPDATE proposals SET state = ?1, decided_at = ?2, decided_by = ?3, \
                                  decision_note = ?4 \
             WHERE id = ?5 AND state = 'pending'",
            params![ProposalState::Approved.as_str(), &now, decided_by, note, proposal_id],
        )?;
        if updated == 0 {
            return Err(Error::ConfigInvalid {
                field: "proposal.id",
                reason: "proposal not found or already decided".into(),
            });
        }
        let target_id = self
            .get_proposal(proposal_id)?
            .ok_or(Error::NotImplemented(
                "proposal disappeared between update and read",
            ))?
            .target_id;
        let advanced = tx.execute(
            "UPDATE targets SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![TargetState::Accepted.as_str(), &now, &target_id],
        )?;
        if advanced == 0 {
            return Err(Error::NotImplemented(
                "target not found in accept_proposal_advancing_target",
            ));
        }
        tx.commit()?;
        self.get_target(&target_id)?.ok_or(Error::NotImplemented(
            "target disappeared between update and read",
        ))
    }

    /// Undo [`Journal::accept_proposal_advancing_target`] for a promotion
    /// that failed before it landed: the same proposal back to `pending`
    /// with its decision cleared, the target back to `proposed`, so the
    /// curator's approve can simply be retried. Returns `false`, changing
    /// nothing, when a promotion for the target is `committing` -- a commit
    /// may exist, and recovery owns that case -- or when the pair is no
    /// longer approved + accepted.
    pub fn undo_acceptance(&self, proposal_id: &ProposalId) -> Result<bool, Error> {
        let tx = self.conn.unchecked_transaction()?;
        let target_id: Option<TargetId> = tx
            .query_row(
                "SELECT target_id FROM proposals WHERE id = ?1 AND state = 'approved'",
                params![proposal_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(target_id) = target_id else {
            return Ok(false);
        };
        let committing: i64 = tx.query_row(
            "SELECT COUNT(*) FROM promotions WHERE target_id = ?1 AND state = 'committing'",
            params![&target_id],
            |r| r.get(0),
        )?;
        if committing > 0 {
            return Ok(false);
        }
        let now = now_rfc3339();
        let reverted = tx.execute(
            "UPDATE targets SET state = ?1, updated_at = ?2 WHERE id = ?3 AND state = 'accepted'",
            params![TargetState::Proposed.as_str(), &now, &target_id],
        )?;
        if reverted == 0 {
            return Ok(false);
        }
        tx.execute(
            "UPDATE proposals SET state = ?1, decided_at = NULL, decided_by = NULL, \
                                  decision_note = NULL \
             WHERE id = ?2",
            params![ProposalState::Pending.as_str(), proposal_id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Withdraw every still-`pending` proposal for `target_id` inside
    /// an open transaction, stamping `decided_by`/`note`. Returns the
    /// withdrawn ids. Shared by the two supersede paths below; mirrors
    /// the withdraw `reopen_target` already performs.
    fn withdraw_pending_for_target_tx(
        tx: &rusqlite::Connection,
        target_id: &TargetId,
        now: &str,
        decided_by: &str,
        note: &str,
    ) -> Result<Vec<ProposalId>, Error> {
        let ids: Vec<ProposalId> = {
            let mut stmt =
                tx.prepare("SELECT id FROM proposals WHERE target_id = ?1 AND state = 'pending'")?;
            let rows = stmt.query_map(params![target_id], |r| r.get::<_, ProposalId>(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        if !ids.is_empty() {
            tx.execute(
                "UPDATE proposals SET state = ?1, decided_at = ?2, decided_by = ?3, \
                                      decision_note = ?4 \
                 WHERE target_id = ?5 AND state = 'pending'",
                params![ProposalState::Withdrawn.as_str(), now, decided_by, note, target_id],
            )?;
        }
        Ok(ids)
    }

    /// Promote a target whose candidate NVR already matches canonical,
    /// withdrawing any pending proposal in the same transaction. A
    /// pending proposal is only valid while its target sits in
    /// `proposed`; promoting on the already-landed reconcile path must
    /// supersede it, never strand it (`promoted` + `pending` is never a
    /// legitimate pair). Returns the withdrawn proposal ids so the
    /// caller can log the repair.
    pub fn promote_target_superseding_proposals(
        &self,
        id: &TargetId,
    ) -> Result<Vec<ProposalId>, Error> {
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE targets SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![TargetState::Promoted.as_str(), &now, id],
        )?;
        let withdrawn = Self::withdraw_pending_for_target_tx(
            &tx,
            id,
            &now,
            "system:reconcile",
            "superseded: canonical already ships this NVR",
        )?;
        tx.commit()?;
        Ok(withdrawn)
    }

    /// Auto-abandon a `proposed` target the reconcile found obsolete --
    /// its candidate was reaped, or its N-V-R already ships in canonical
    /// -- withdrawing any pending proposal in the same transaction with
    /// `note`. This NEVER sets `promoted`: only a direct human approval
    /// (`promote::promote_proposal`) may promote a target. Returns the
    /// withdrawn proposal ids so the caller can log the repair.
    pub fn obsolete_target_superseding_proposals(
        &self,
        id: &TargetId,
        note: &str,
    ) -> Result<Vec<ProposalId>, Error> {
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE targets SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![TargetState::Abandoned.as_str(), &now, id],
        )?;
        let withdrawn =
            Self::withdraw_pending_for_target_tx(&tx, id, &now, "system:reconcile", note)?;
        tx.commit()?;
        Ok(withdrawn)
    }

    /// Heal pass: withdraw every `pending` proposal whose target is
    /// already `promoted`. That pairing is never legitimate -- the
    /// only route to a fresh proposal is the runner pushing a target
    /// through `proposed`, and the only route back into the work queue
    /// is `reopen_target`, which withdraws pending proposals as it
    /// goes. A `promoted` target carrying a `pending` proposal is
    /// therefore always a false-promote artifact. Idempotent. Returns
    /// `(proposal_id, target_id, target_name)` per withdrawal so the
    /// startup log can show the repair.
    pub fn supersede_pending_proposals_on_promoted_targets(
        &self,
    ) -> Result<Vec<(ProposalId, TargetId, String)>, Error> {
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        let hits: Vec<(ProposalId, TargetId, String)> = {
            let mut stmt = tx.prepare(
                "SELECT p.id, p.target_id, t.name FROM proposals p \
                      JOIN targets t ON t.id = p.target_id \
                 WHERE p.state = 'pending' AND t.state = 'promoted'",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, ProposalId>(0)?,
                    r.get::<_, TargetId>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        if !hits.is_empty() {
            tx.execute(
                "UPDATE proposals SET state = ?1, decided_at = ?2, decided_by = ?3, \
                                      decision_note = ?4 \
                 WHERE state = 'pending' \
                       AND target_id IN (SELECT id FROM targets WHERE state = 'promoted')",
                params![
                    ProposalState::Withdrawn.as_str(),
                    &now,
                    "system:reconcile",
                    "superseded: target already promoted",
                ],
            )?;
        }
        tx.commit()?;
        Ok(hits)
    }

    // ---- blocks ----

    pub fn open_block(&self, new: &NewBlock) -> Result<BlockId, Error> {
        if new.target_id.is_none() && new.closure_id.is_none() {
            return Err(Error::ConfigInvalid {
                field: "block",
                reason: "either target_id or closure_id must be set".into(),
            });
        }
        let id = BlockId::new();
        let now = now_rfc3339();
        // Cycle guard: a WaitingOnTarget block must not introduce a
        // cycle in the wait-graph. Walk from the target this block
        // would wait on, following each blocked target's
        // waiting_for_target_id, and refuse if we land back at the
        // requesting target.
        if matches!(new.kind, BlockKind::WaitingOnTarget) {
            if let (Some(from), Some(to)) = (new.target_id.as_ref(), new.waiting_for_target_id.as_ref()) {
                if self.wait_graph_has_cycle(from, to)? {
                    return Err(Error::ConfigInvalid {
                        field: "block.waiting_for_target_id",
                        reason: format!(
                            "would create wait-graph cycle: {} -> {} -> ... -> {}",
                            from.as_str(),
                            to.as_str(),
                            from.as_str(),
                        ),
                    });
                }
            }
        }
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO blocks (id, target_id, closure_id, kind, summary, detail, \
                                 attempts_ladder, state, created_at, resolved_at, \
                                 resolved_by, resolution, waiting_for_target_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, NULL, ?10)",
            params![
                &id,
                new.target_id.as_ref(),
                new.closure_id.as_ref(),
                new.kind.as_str(),
                &new.summary,
                &new.detail,
                &new.attempts_ladder,
                BlockState::Open.as_str(),
                &now,
                new.waiting_for_target_id.as_ref(),
            ],
        )?;
        // If the block is on a target, mark that target blocked.
        if let Some(tid) = new.target_id.as_ref() {
            tx.execute(
                "UPDATE targets SET state = ?1, blocked_on = ?2, updated_at = ?3 \
                 WHERE id = ?4",
                params![TargetState::Blocked.as_str(), &id, &now, tid],
            )?;
        }
        tx.commit()?;
        Ok(id)
    }

    pub fn get_block(&self, id: &BlockId) -> Result<Option<Block>, Error> {
        self.conn
            .query_row(
                "SELECT id, target_id, closure_id, kind, summary, detail, attempts_ladder, \
                        state, created_at, resolved_at, resolved_by, resolution, waiting_for_target_id \
                 FROM blocks WHERE id = ?1",
                params![id],
                row_to_block,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn list_blocks_by_state(&self, state: BlockState) -> Result<Vec<Block>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, target_id, closure_id, kind, summary, detail, attempts_ladder, \
                    state, created_at, resolved_at, resolved_by, resolution, waiting_for_target_id \
             FROM blocks WHERE state = ?1 ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map(params![state.as_str()], row_to_block)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Mark a block resolved with `resolution`. If the block was
    /// attached to a target, the target transitions back to
    /// `building` so the design loop picks it up. designer-mcp's
    /// `block_resolve(Retry|TryMutation|ProposeRule)` all go
    /// through here; `Abandon` calls [`abandon_target_for_block`]
    /// instead.
    pub fn resolve_block(
        &self,
        id: &BlockId,
        resolved_by: &str,
        resolution: &str,
    ) -> Result<Block, Error> {
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        let updated = tx.execute(
            "UPDATE blocks SET state = 'resolved', resolved_at = ?1, resolved_by = ?2, \
                               resolution = ?3 \
             WHERE id = ?4 AND state = 'open'",
            params![&now, resolved_by, resolution, id],
        )?;
        if updated == 0 {
            return Err(Error::ConfigInvalid {
                field: "block.id",
                reason: "block not found or already resolved".into(),
            });
        }
        // If the block was attached to a target, transition that
        // target back to Pending. The runner's pick_next_target
        // only sees Pending; setting Building here would strand
        // the target (no in-flight attempt + invisible to the
        // loop). The runner advances Pending -> Building on
        // entry to a new attempt -- that's the right place for
        // Building to originate.
        let block = self.get_block(id)?.ok_or_else(|| {
            Error::NotImplemented("block disappeared between update and read")
        })?;
        if let Some(tid) = &block.target_id {
            tx.execute(
                "UPDATE targets SET state = ?1, blocked_on = NULL, updated_at = ?2 \
                 WHERE id = ?3",
                params![TargetState::Pending.as_str(), &now, tid],
            )?;
        }
        tx.commit()?;
        Ok(block)
    }

    // ---- suggestion override (auto-curation reversal) ----

    /// Accept a suggestion that may already be in `rejected` state,
    /// typically because an auto-curation rule rejected it at insert
    /// time. The override is recorded as a normal accept (the
    /// supplied `decided_by` takes the audit slot, replacing the
    /// previous `auto-curation:<slug>` attribution). The matching
    /// rule itself stays active; callers wanting to disable it
    /// should also call `retire_curation_rule`.
    ///
    /// Strict accept_suggestion remains for the common case so that
    /// callers can't accidentally bypass curation -- they have to
    /// opt in to the override explicitly via this method.
    pub fn accept_suggestion_force(
        &self,
        id: &SuggestionId,
        decided_by: &str,
        note: Option<&str>,
    ) -> Result<SeedSuggestion, Error> {
        let now = now_rfc3339();
        let updated = self.conn.execute(
            "UPDATE seed_suggestions \
             SET state = ?1, decided_at = ?2, decided_by = ?3, decision_note = ?4 \
             WHERE id = ?5 AND state IN ('pending', 'rejected')",
            params![
                SuggestionState::Accepted.as_str(),
                &now,
                decided_by,
                note,
                id,
            ],
        )?;
        if updated == 0 {
            return Err(Error::ConfigInvalid {
                field: "suggestion.id",
                reason: "suggestion not found or already in a terminal-accepted state".into(),
            });
        }
        self.get_suggestion(id)?.ok_or_else(|| {
            Error::NotImplemented("suggestion disappeared between update and read")
        })
    }

    // ---- curation_rules ----

    /// Insert a new curation rule (always `state=active`) and
    /// retroactively apply it to all currently-pending suggestions
    /// in one transaction. Returns `(rule_id, retroactive_reject_count)`.
    ///
    /// Slug must be unique; the table's UNIQUE constraint surfaces
    /// duplicates as a sqlite error.
    pub fn insert_curation_rule(
        &self,
        new: &NewCurationRule,
    ) -> Result<(CurationRuleId, u64), Error> {
        let id = CurationRuleId::new();
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO curation_rules \
                (id, slug, kind, match_type, pattern, reason, state, created_at, created_by) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                &id,
                &new.slug,
                new.kind.as_str(),
                new.match_type.as_str(),
                &new.pattern,
                &new.reason,
                CurationRuleState::Active.as_str(),
                &now,
                &new.created_by,
            ],
        )?;
        // Walk every currently-pending suggestion; reject matches.
        // The match logic is duplicated from `CurationRule::matches`
        // so we don't need to round-trip back through the rule row.
        let pending: Vec<(SuggestionId, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, name FROM seed_suggestions WHERE state = 'pending'",
            )?;
            stmt.query_map([], |row| Ok((row.get::<_, SuggestionId>(0)?, row.get::<_, String>(1)?)))?
                .collect::<Result<Vec<_>, _>>()?
        };
        let decided_by = format!("auto-curation:{}", new.slug);
        let mut rejected: u64 = 0;
        for (sid, name) in pending {
            let does_match = match new.match_type {
                CurationMatchType::Exact => new.pattern == name,
                CurationMatchType::Prefix => name.starts_with(&new.pattern),
                CurationMatchType::Substring => name.contains(&new.pattern),
            };
            if !does_match {
                continue;
            }
            tx.execute(
                "UPDATE seed_suggestions \
                 SET state = 'rejected', decided_at = ?1, decided_by = ?2, decision_note = ?3 \
                 WHERE id = ?4 AND state = 'pending'",
                params![&now, &decided_by, &new.reason, &sid],
            )?;
            rejected += 1;
        }
        tx.commit()?;
        Ok((id, rejected))
    }

    pub fn get_curation_rule(
        &self,
        id: &CurationRuleId,
    ) -> Result<Option<CurationRule>, Error> {
        self.conn
            .query_row(
                "SELECT id, slug, kind, match_type, pattern, reason, state, \
                        created_at, created_by, retired_at, retired_by, retired_note \
                 FROM curation_rules WHERE id = ?1",
                params![id],
                row_to_curation_rule,
            )
            .optional()
            .map_err(Into::into)
    }

    /// List curation rules ordered by `created_at ASC` (insertion
    /// order, ULID-tied). `state=None` returns all rules; otherwise
    /// the filter applies.
    pub fn list_curation_rules(
        &self,
        state: Option<CurationRuleState>,
    ) -> Result<Vec<CurationRule>, Error> {
        let rows = match state {
            Some(s) => {
                let mut stmt = self.conn.prepare(
                    "SELECT id, slug, kind, match_type, pattern, reason, state, \
                            created_at, created_by, retired_at, retired_by, retired_note \
                     FROM curation_rules WHERE state = ?1 ORDER BY created_at ASC",
                )?;
                stmt.query_map(params![s.as_str()], row_to_curation_rule)?
                    .collect::<Result<Vec<_>, _>>()?
            }
            None => {
                let mut stmt = self.conn.prepare(
                    "SELECT id, slug, kind, match_type, pattern, reason, state, \
                            created_at, created_by, retired_at, retired_by, retired_note \
                     FROM curation_rules ORDER BY created_at ASC",
                )?;
                stmt.query_map([], row_to_curation_rule)?
                    .collect::<Result<Vec<_>, _>>()?
            }
        };
        Ok(rows)
    }

    /// Retire an active curation rule. Records retired_at,
    /// retired_by, retired_note. Does not un-reject prior matches;
    /// operators wanting to revisit specific rejected suggestions
    /// should call `accept_suggestion_force` per row.
    pub fn retire_curation_rule(
        &self,
        id: &CurationRuleId,
        retired_by: &str,
        note: &str,
    ) -> Result<CurationRule, Error> {
        let now = now_rfc3339();
        let updated = self.conn.execute(
            "UPDATE curation_rules \
             SET state = ?1, retired_at = ?2, retired_by = ?3, retired_note = ?4 \
             WHERE id = ?5 AND state = 'active'",
            params![
                CurationRuleState::Retired.as_str(),
                &now,
                retired_by,
                note,
                id,
            ],
        )?;
        if updated == 0 {
            return Err(Error::ConfigInvalid {
                field: "curation_rule.id",
                reason: "rule not found or already retired".into(),
            });
        }
        self.get_curation_rule(id)?.ok_or_else(|| {
            Error::NotImplemented("curation_rule disappeared between update and read")
        })
    }

    /// Return the first active curation rule (ordered by
    /// created_at ASC) whose pattern matches `name`, or None. Used
    /// by `insert_suggestion` at the curation gate.
    pub fn find_first_curation_match(
        &self,
        name: &str,
    ) -> Result<Option<CurationRule>, Error> {
        for rule in self.list_curation_rules(Some(CurationRuleState::Active))? {
            if rule.matches(name) {
                return Ok(Some(rule));
            }
        }
        Ok(None)
    }

    /// `block_resolve(Abandon, ...)`: mark the block resolved AND
    /// move its target to abandoned (rather than back to building).
    pub fn abandon_target_for_block(
        &self,
        block_id: &BlockId,
        resolved_by: &str,
        reason: &str,
    ) -> Result<Block, Error> {
        let now = now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        let updated = tx.execute(
            "UPDATE blocks SET state = 'resolved', resolved_at = ?1, resolved_by = ?2, \
                               resolution = ?3 \
             WHERE id = ?4 AND state = 'open'",
            params![&now, resolved_by, reason, block_id],
        )?;
        if updated == 0 {
            return Err(Error::ConfigInvalid {
                field: "block.id",
                reason: "block not found or already resolved".into(),
            });
        }
        let block = self.get_block(block_id)?.ok_or_else(|| {
            Error::NotImplemented("block disappeared between update and read")
        })?;
        if let Some(tid) = &block.target_id {
            tx.execute(
                "UPDATE targets SET state = ?1, blocked_on = NULL, updated_at = ?2 \
                 WHERE id = ?3",
                params![TargetState::Abandoned.as_str(), &now, tid],
            )?;
        }
        tx.commit()?;
        Ok(block)
    }

    /// Record a completed license-mcp scan for a recipe at a given
    /// source sha-set. Refuses a duplicate (recipe_name, sha-set)
    /// pair: the scan record is append-only audit state, and a
    /// changed verdict for the same bytes should be a deliberate,
    /// visible event -- re-scan after a source change instead.
    pub fn insert_license_scan(&self, new: &NewLicenseScan) -> Result<LicenseScanId, Error> {
        let id = LicenseScanId::new();
        let now = now_rfc3339();
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO license_scans \
                (id, recipe_name, source_sha256s, scan_id, aggregate, \
                 unknown_unresolved, attached_by, attached_at, note, \
                 status, review_reason, license_hint) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                &id,
                &new.recipe_name,
                &new.source_sha256s,
                &new.scan_id,
                &new.aggregate,
                new.unknown_unresolved,
                &new.attached_by,
                &now,
                &new.note,
                new.status.as_str(),
                &new.review_reason,
                &new.license_hint,
            ],
        )?;
        if inserted == 0 {
            return Err(Error::ConfigInvalid {
                field: "license_scans",
                reason: format!(
                    "a license scan is already attached for recipe {:?} at this \
                     source sha-set; the record only goes stale when the sources \
                     change",
                    new.recipe_name
                ),
            });
        }
        Ok(id)
    }

    /// The license-scan record for `recipe_name` at exactly
    /// `source_sha256s` (sorted, comma-joined), or None. This is
    /// the promotion gate's query: no row means the candidate's
    /// sources were never scanned, or were scanned at a different
    /// version.
    pub fn license_scan_for(
        &self,
        recipe_name: &str,
        source_sha256s: &str,
    ) -> Result<Option<LicenseScan>, Error> {
        self.conn
            .query_row(
                &format!(
                    "SELECT {LICENSE_SCAN_COLUMNS} FROM license_scans \
                     WHERE recipe_name = ?1 AND source_sha256s = ?2"
                ),
                params![recipe_name, source_sha256s],
                row_to_license_scan,
            )
            .optional()
            .map_err(Into::into)
    }

    /// Every license-scan record for `recipe_name`, newest first.
    /// Stale rows (older sha-sets) are part of the audit trail.
    pub fn list_license_scans_for(
        &self,
        recipe_name: &str,
    ) -> Result<Vec<LicenseScan>, Error> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {LICENSE_SCAN_COLUMNS} FROM license_scans \
             WHERE recipe_name = ?1 ORDER BY attached_at DESC"
        ))?;
        let rows = stmt
            .query_map(params![recipe_name], row_to_license_scan)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Every license-scan record, optionally filtered by status,
    /// newest first. Powers the license review surface.
    pub fn list_license_scans(
        &self,
        status: Option<LicenseScanStatus>,
    ) -> Result<Vec<LicenseScan>, Error> {
        let rows = match status {
            Some(s) => {
                let mut stmt = self.conn.prepare(&format!(
                    "SELECT {LICENSE_SCAN_COLUMNS} FROM license_scans \
                     WHERE status = ?1 ORDER BY attached_at DESC"
                ))?;
                let rows = stmt
                    .query_map(params![s.as_str()], row_to_license_scan)?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            }
            None => {
                let mut stmt = self.conn.prepare(&format!(
                    "SELECT {LICENSE_SCAN_COLUMNS} FROM license_scans \
                     ORDER BY attached_at DESC"
                ))?;
                let rows = stmt
                    .query_map([], row_to_license_scan)?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            }
        };
        Ok(rows)
    }

    /// One license-scan record by id, or None.
    pub fn get_license_scan(&self, id: &LicenseScanId) -> Result<Option<LicenseScan>, Error> {
        self.conn
            .query_row(
                &format!("SELECT {LICENSE_SCAN_COLUMNS} FROM license_scans WHERE id = ?1"),
                params![id],
                row_to_license_scan,
            )
            .optional()
            .map_err(Into::into)
    }

    /// Replace a `needs_review` row's machine verdict with a fresh
    /// daemon re-scan -- the scanner improved, the sources did not
    /// (same sha-set, so the append-only key cannot take a second
    /// row). Only needs_review rows are supersedable: auto rows
    /// don't need it and resolved rows are HUMAN decisions a
    /// machine must never overwrite. The note records what was
    /// replaced; the old scan's full report survives in
    /// license-mcp's journal under the old scan_id.
    pub fn supersede_license_scan(
        &self,
        id: &LicenseScanId,
        new: &SupersedeLicenseScan,
    ) -> Result<LicenseScan, Error> {
        let old = self.get_license_scan(id)?.ok_or_else(|| Error::ConfigInvalid {
            field: "license_scans",
            reason: format!("license scan {:?} not found", id.as_str()),
        })?;
        if old.status != LicenseScanStatus::NeedsReview {
            return Err(Error::ConfigInvalid {
                field: "license_scans",
                reason: format!(
                    "license scan {} is {:?}, not needs_review; only machine \
                     verdicts still awaiting review are supersedable",
                    id.as_str(),
                    old.status.as_str(),
                ),
            });
        }
        let now = now_rfc3339();
        let note = format!(
            "superseded scan {} (was {:?}, reason {})",
            old.scan_id,
            old.aggregate,
            old.review_reason.as_deref().unwrap_or("unspecified"),
        );
        self.conn.execute(
            "UPDATE license_scans \
             SET scan_id = ?2, aggregate = ?3, unknown_unresolved = ?4, \
                 attached_by = ?5, attached_at = ?6, status = ?7, \
                 review_reason = ?8, note = ?9, license_hint = ?10 \
             WHERE id = ?1 AND status = 'needs_review'",
            params![
                id,
                &new.scan_id,
                &new.aggregate,
                new.unknown_unresolved,
                &new.attached_by,
                &now,
                new.status.as_str(),
                &new.review_reason,
                &note,
                &new.license_hint,
            ],
        )?;
        Ok(self
            .get_license_scan(id)?
            .expect("row checked above must exist"))
    }

    /// Curator decision on a `needs_review` scan: record the final
    /// aggregate and flip the row to `resolved`. Only needs_review
    /// rows are resolvable -- auto/attached rows don't need a
    /// human, and re-deciding a resolved row should be a visible
    /// re-scan, not a silent overwrite.
    pub fn resolve_license_scan(
        &self,
        id: &LicenseScanId,
        aggregate: &str,
        decided_by: &str,
        note: Option<&str>,
    ) -> Result<LicenseScan, Error> {
        let now = now_rfc3339();
        let updated = self.conn.execute(
            "UPDATE license_scans \
             SET aggregate = ?2, status = 'resolved', resolved_by = ?3, \
                 resolved_at = ?4, note = COALESCE(?5, note) \
             WHERE id = ?1 AND status = 'needs_review'",
            params![id, aggregate, decided_by, &now, note],
        )?;
        if updated == 0 {
            let reason = match self.get_license_scan(id)? {
                Some(row) => format!(
                    "license scan {id} is {:?}, not needs_review; only \
                     needs_review rows are resolvable",
                    row.status.as_str(),
                    id = id.as_str(),
                ),
                None => format!("license scan {:?} not found", id.as_str()),
            };
            return Err(Error::ConfigInvalid {
                field: "license_scans",
                reason,
            });
        }
        Ok(self
            .get_license_scan(id)?
            .expect("row updated above must exist"))
    }

    /// Ingest a license-scan verdict carried in from another node's
    /// export bundle, keyed by (recipe_name, source_sha256s).
    ///
    /// - No local row: insert it, preserving the bundle's provenance
    ///   (attached_at, resolver identity). A verdict is a portable
    ///   fact about a sha-set, not local history to re-earn.
    /// - Local row still `needs_review` and the carried-in verdict is
    ///   settled (auto/resolved): adopt the remote verdict in place.
    ///   This is the cross-node case the bundle exists for -- node A
    ///   settled what node B still has open.
    /// - Otherwise (local already settled, or the carried-in row is
    ///   itself `needs_review`): leave the local row untouched.
    ///
    /// A local human `resolved` verdict is never overwritten by an
    /// import; a settled row only yields to a deliberate local
    /// re-scan, never to another node's opinion.
    pub fn import_license_scan(
        &self,
        e: &ImportLicenseScan,
    ) -> Result<LicenseImportApplied, Error> {
        match self.license_scan_for(&e.recipe_name, &e.source_sha256s)? {
            None => {
                let id = LicenseScanId::new();
                self.conn.execute(
                    "INSERT INTO license_scans \
                        (id, recipe_name, source_sha256s, scan_id, aggregate, \
                         unknown_unresolved, attached_by, attached_at, note, \
                         status, review_reason, resolved_by, resolved_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    params![
                        &id,
                        &e.recipe_name,
                        &e.source_sha256s,
                        &e.scan_id,
                        &e.aggregate,
                        e.unknown_unresolved,
                        &e.attached_by,
                        &e.attached_at,
                        &e.note,
                        e.status.as_str(),
                        &e.review_reason,
                        &e.resolved_by,
                        &e.resolved_at,
                    ],
                )?;
                Ok(LicenseImportApplied::Inserted)
            }
            Some(local) => {
                if local.status == LicenseScanStatus::NeedsReview
                    && e.status != LicenseScanStatus::NeedsReview
                {
                    let note = format!(
                        "imported {} verdict from {} (was needs_review: {})",
                        e.status.as_str(),
                        e.attached_by,
                        local.review_reason.as_deref().unwrap_or("unspecified"),
                    );
                    self.conn.execute(
                        "UPDATE license_scans \
                         SET scan_id = ?2, aggregate = ?3, unknown_unresolved = ?4, \
                             attached_by = ?5, attached_at = ?6, status = ?7, \
                             review_reason = ?8, resolved_by = ?9, resolved_at = ?10, \
                             note = ?11 \
                         WHERE id = ?1 AND status = 'needs_review'",
                        params![
                            &local.id,
                            &e.scan_id,
                            &e.aggregate,
                            e.unknown_unresolved,
                            &e.attached_by,
                            &e.attached_at,
                            e.status.as_str(),
                            &e.review_reason,
                            &e.resolved_by,
                            &e.resolved_at,
                            &note,
                        ],
                    )?;
                    Ok(LicenseImportApplied::Superseded)
                } else {
                    Ok(LicenseImportApplied::Skipped)
                }
            }
        }
    }
}

// ---- closure state transition ----

/// The `set_closure_state` body, minus transaction management, so the
/// guarded `abandon_closure` can run the same write inside a
/// transaction it already owns.
fn transition_closure(
    tx: &rusqlite::Transaction<'_>,
    name: &str,
    next: ClosureState,
    allowed_from: &[ClosureState],
    note: Option<&str>,
    now: &str,
) -> Result<(), Error> {
    // sqlite doesn't parameterize IN clauses; the enum
    // strings come from a closed Rust enum so concatenating
    // them with single quotes is safe (no operator input).
    let from_list = allowed_from
        .iter()
        .map(|s| format!("'{}'", s.as_str()))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "UPDATE closures SET state = ?1, note = COALESCE(?2, note), updated_at = ?3 \
         WHERE name = ?4 AND state IN ({from_list})"
    );
    let updated = tx.execute(&sql, params![next.as_str(), note, now, name])?;
    if updated == 0 {
        return Err(Error::ConfigInvalid {
            field: "closure",
            reason: format!(
                "closure {name:?} not found or not in {:?}",
                allowed_from.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            ),
        });
    }
    // A closure going terminal (abandoned / completed) leaves its
    // still-pending seed suggestions stranded: nothing will ever
    // expand them, yet they keep blocking re-emission of the same
    // dep name in a future closure via the global-name dedup. Reap
    // them to `rejected`. Deliberately a bare UPDATE, not
    // decide_suggestion: closure abandonment is no evidence about a
    // rule's quality, so rule success/failure counters stay put.
    if matches!(next, ClosureState::Abandoned | ClosureState::Completed) {
        tx.execute(
            "UPDATE seed_suggestions \
             SET state = 'rejected', decided_at = ?1, \
                 decided_by = 'system:closure-terminal', decision_note = ?2 \
             WHERE state = 'pending' \
               AND closure_id = (SELECT id FROM closures WHERE name = ?3)",
            params![now, format!("parent closure {name} {}", next.as_str()), name],
        )?;
        // And its still-pending promotion proposals, for the same reason:
        // no surface can reach them once the closure is terminal, nothing
        // will ever decide them, and they are not even promotable -- reaping
        // the closure's candidate dirs is what the winning attempt's
        // recipe_path pointed at. Left alone they accumulate without bound;
        // on 2026-08-13 the live journal held 233 of them against 19 live
        // ones, and every one was swept by the proposal-gates preview.
        //
        // Withdrawn, not rejected: nobody judged this candidate, its closure
        // went away underneath it. Same reason the suggestion reap above is a
        // bare UPDATE -- closure abandonment is no evidence about the work.
        withdraw_pending_proposals(
            tx,
            "closure_id = (SELECT id FROM closures WHERE name = ?4)",
            name,
            "system:closure-terminal",
            &format!("parent closure {name} {}", next.as_str()),
            now,
        )?;
    }
    Ok(())
}

/// Withdraw every pending proposal whose target matches `target_predicate` --
/// a `targets` predicate free to reference `?4`, bound to `subject`. Shared by
/// the closure-terminal and target-abandoned reaps so the two write one shape.
fn withdraw_pending_proposals(
    tx: &rusqlite::Transaction<'_>,
    target_predicate: &str,
    subject: &str,
    decided_by: &str,
    note: &str,
    now: &str,
) -> Result<usize, Error> {
    let sql = format!(
        "UPDATE proposals SET state = 'withdrawn', decided_at = ?1, \
             decided_by = ?2, decision_note = ?3 \
         WHERE state = 'pending' \
           AND target_id IN (SELECT id FROM targets WHERE {target_predicate})"
    );
    Ok(tx.execute(&sql, params![now, decided_by, note, subject])?)
}

/// Names of a closure's `Accepted` (staged, not yet flushed to
/// canonical) members, by name so the caller can list them back.
fn staged_member_names(
    tx: &rusqlite::Transaction<'_>,
    closure_name: &str,
) -> Result<Vec<String>, Error> {
    let mut stmt = tx.prepare(
        "SELECT t.name FROM targets t JOIN closures c ON t.closure_id = c.id \
         WHERE c.name = ?1 AND t.state = ?2 ORDER BY t.name ASC",
    )?;
    let rows = stmt.query_map(
        params![closure_name, TargetState::Accepted.as_str()],
        |r| r.get::<_, String>(0),
    )?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// Cap a name list for an error message: a 232-member plan set makes
/// an unreadable one-liner, and the count carries the scale anyway.
fn preview_names(names: &[String]) -> String {
    const MAX: usize = 10;
    if names.len() <= MAX {
        return names.join(", ");
    }
    format!("{}, and {} more", names[..MAX].join(", "), names.len() - MAX)
}

/// Column list shared by every license_scans SELECT so the row
/// mapper's indices can't drift between queries.
const LICENSE_SCAN_COLUMNS: &str =
    "id, recipe_name, source_sha256s, scan_id, aggregate, \
     unknown_unresolved, attached_by, attached_at, note, \
     status, review_reason, resolved_by, resolved_at, license_hint";

// ---- row mapping helpers ----

fn row_to_closure(row: &rusqlite::Row<'_>) -> rusqlite::Result<Closure> {
    Ok(Closure {
        id: row.get(0)?,
        name: row.get(1)?,
        spec_path: row.get(2)?,
        state: parse_state_column(row.get::<_, String>(3)?, "closures.state")?,
        created_at: row.get(4)?,
        updated_at: row.get(5)?,
        note: row.get(6)?,
        reaped_at: row.get(7)?,
        registry: row.get(8)?,
        stage_mode: row.get::<_, i64>(9)? != 0,
        created_by: row.get(10)?,
    })
}

fn row_to_target(row: &rusqlite::Row<'_>) -> rusqlite::Result<Target> {
    Ok(Target {
        id: row.get(0)?,
        closure_id: row.get(1)?,
        name: row.get(2)?,
        upstream: row.get(3)?,
        topo_rank: row.get(4)?,
        state: parse_state_column(row.get::<_, String>(5)?, "targets.state")?,
        attempts_used: row.get(6)?,
        blocked_on: row.get(7)?,
        recipe_path: row.get(8)?,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
        origin: parse_state_column(row.get::<_, String>(11)?, "targets.origin")?,
        cause: row.get(12)?,
        plan_id: row.get(13)?,
    })
}

fn row_to_attempt(row: &rusqlite::Row<'_>) -> rusqlite::Result<Attempt> {
    let verdict: Option<String> = row.get(10)?;
    let verdict = match verdict {
        Some(s) => Some(parse_state_column(s, "attempts.verdict")?),
        None => None,
    };
    Ok(Attempt {
        id: row.get(0)?,
        target_id: row.get(1)?,
        parent_id: row.get(2)?,
        recipe_path: row.get(3)?,
        mutation: row.get(4)?,
        rule_id: row.get(5)?,
        run_id: row.get(6)?,
        job_id: row.get(7)?,
        started_at: row.get(8)?,
        finished_at: row.get(9)?,
        verdict,
        error_excerpt: row.get(11)?,
        log_path: row.get(12)?,
        budget_class: row.get(13)?,
        created_at: row.get(14)?,
        recipe_digest: row.get(15)?,
    })
}

fn row_to_proposal(row: &rusqlite::Row<'_>) -> rusqlite::Result<Proposal> {
    Ok(Proposal {
        id: row.get(0)?,
        target_id: row.get(1)?,
        winning_attempt_id: row.get(2)?,
        rationale: row.get(3)?,
        state: parse_state_column(row.get::<_, String>(4)?, "proposals.state")?,
        created_at: row.get(5)?,
        decided_at: row.get(6)?,
        decided_by: row.get(7)?,
        decision_note: row.get(8)?,
    })
}

fn row_to_curation_rule(row: &rusqlite::Row<'_>) -> rusqlite::Result<CurationRule> {
    Ok(CurationRule {
        id: row.get(0)?,
        slug: row.get(1)?,
        kind: parse_state_column(row.get::<_, String>(2)?, "curation_rules.kind")?,
        match_type: parse_state_column(
            row.get::<_, String>(3)?,
            "curation_rules.match_type",
        )?,
        pattern: row.get(4)?,
        reason: row.get(5)?,
        state: parse_state_column(row.get::<_, String>(6)?, "curation_rules.state")?,
        created_at: row.get(7)?,
        created_by: row.get(8)?,
        retired_at: row.get(9)?,
        retired_by: row.get(10)?,
        retired_note: row.get(11)?,
    })
}

fn row_to_license_scan(row: &rusqlite::Row<'_>) -> rusqlite::Result<LicenseScan> {
    Ok(LicenseScan {
        id: row.get(0)?,
        recipe_name: row.get(1)?,
        source_sha256s: row.get(2)?,
        scan_id: row.get(3)?,
        aggregate: row.get(4)?,
        unknown_unresolved: row.get(5)?,
        attached_by: row.get(6)?,
        attached_at: row.get(7)?,
        note: row.get(8)?,
        status: parse_state_column(row.get::<_, String>(9)?, "license_scans.status")?,
        review_reason: row.get(10)?,
        resolved_by: row.get(11)?,
        resolved_at: row.get(12)?,
        license_hint: row.get(13)?,
    })
}

fn row_to_suggestion(row: &rusqlite::Row<'_>) -> rusqlite::Result<SeedSuggestion> {
    Ok(SeedSuggestion {
        id: row.get(0)?,
        name: row.get(1)?,
        detail: row.get(2)?,
        source_kind: parse_state_column(
            row.get::<_, String>(3)?,
            "seed_suggestions.source_kind",
        )?,
        source_attempt_id: row.get(4)?,
        confidence: parse_state_column(
            row.get::<_, String>(5)?,
            "seed_suggestions.confidence",
        )?,
        state: parse_state_column(row.get::<_, String>(6)?, "seed_suggestions.state")?,
        version: row.get(7)?,
        closure_id: row.get(8)?,
        derived_from_rule_id: row.get(9)?,
        created_at: row.get(10)?,
        decided_at: row.get(11)?,
        decided_by: row.get(12)?,
        decision_note: row.get(13)?,
    })
}

fn row_to_rule(row: &rusqlite::Row<'_>) -> rusqlite::Result<KnowledgeRule> {
    Ok(KnowledgeRule {
        id: row.get(0)?,
        slug: row.get(1)?,
        state: parse_state_column(row.get::<_, String>(2)?, "knowledge_rules.state")?,
        kind: parse_state_column(row.get::<_, String>(3)?, "knowledge_rules.kind")?,
        description: row.get(4)?,
        condition: row.get(5)?,
        mutation: row.get(6)?,
        budget_class: row.get(7)?,
        successes: row.get(8)?,
        failures: row.get(9)?,
        derived_from_block_id: row.get(10)?,
        created_at: row.get(11)?,
        promoted_at: row.get(12)?,
        promoted_by: row.get(13)?,
        retired_at: row.get(14)?,
        retired_by: row.get(15)?,
        retire_reason: row.get(16)?,
    })
}

fn row_to_block(row: &rusqlite::Row<'_>) -> rusqlite::Result<Block> {
    Ok(Block {
        id: row.get(0)?,
        target_id: row.get(1)?,
        closure_id: row.get(2)?,
        kind: parse_state_column(row.get::<_, String>(3)?, "blocks.kind")?,
        summary: row.get(4)?,
        detail: row.get(5)?,
        attempts_ladder: row.get(6)?,
        state: parse_state_column(row.get::<_, String>(7)?, "blocks.state")?,
        created_at: row.get(8)?,
        resolved_at: row.get(9)?,
        resolved_by: row.get(10)?,
        resolution: row.get(11)?,
        waiting_for_target_id: row.get(12)?,
    })
}

/// Helper: parse a state-enum column. On failure, surface the column
/// name in the error so a corrupt journal is debuggable. rusqlite's
/// FromSqlError doesn't carry that context.
fn parse_state_column<T: std::str::FromStr<Err = String>>(
    s: String,
    column: &'static str,
) -> rusqlite::Result<T> {
    s.parse::<T>().map_err(|msg| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(StateParseError { column, message: msg }),
        )
    })
}

#[derive(Debug, thiserror::Error)]
#[error("state column {column}: {message}")]
struct StateParseError {
    column: &'static str,
    message: String,
}

/// Whitelist table names so [`Journal::count`] cannot be turned into
/// SQL injection by an upstream caller forwarding user input.
fn validate_table_name(table: &str) -> Result<&'static str, Error> {
    match table {
        "closures" => Ok("closures"),
        "targets" => Ok("targets"),
        "attempts" => Ok("attempts"),
        "proposals" => Ok("proposals"),
        "blocks" => Ok("blocks"),
        "knowledge_rules" => Ok("knowledge_rules"),
        "rule_applications" => Ok("rule_applications"),
        "seed_suggestions" => Ok("seed_suggestions"),
        "schema_version" => Ok("schema_version"),
        other => Err(Error::ConfigInvalid {
            field: "table_name",
            reason: format!("unknown table {other:?}"),
        }),
    }
}

/// Apply every migration whose version is greater than the current
/// `schema_version` row. Migration 0001 uses `IF NOT EXISTS` and
/// runs unconditionally to bring a fresh DB up to baseline; later
/// migrations only run when their version is unseen, and each one
/// records itself in `schema_version` on success.
fn apply_migrations(conn: &Connection) -> Result<(), Error> {
    conn.execute_batch(PRAGMAS)?;
    let initialized: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master \
         WHERE type = 'table' AND name = 'schema_version')",
        [],
        |row| row.get(0),
    )?;
    if !initialized {
        conn.execute_batch(MIGRATIONS[0].1)?;
    }
    let current: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_version",
        [],
        |row| row.get(0),
    )?;
    for (version, sql) in MIGRATIONS.iter().skip(1) {
        if *version <= current {
            continue;
        }
        conn.execute_batch(sql)?;
        conn.execute(
            "INSERT OR REPLACE INTO schema_version (version, applied_at) \
             VALUES (?1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
            rusqlite::params![version],
        )?;
    }
    Ok(())
}

/// Public re-export of the internal timestamp helper. Used by
/// callers that drive raw SQL UPDATEs on journal tables and want
/// the same RFC 3339 millisecond format the typed helpers emit.
#[doc(hidden)]
pub fn now_rfc3339_public() -> String {
    now_rfc3339()
}

pub(crate) fn now_rfc3339() -> String {
    format_rfc3339(time::OffsetDateTime::now_utc())
}

// Byte-for-byte the shape of SQLite's
// `strftime('%Y-%m-%dT%H:%M:%fZ', 'now')`, which the migration uses
// for `schema_version`; matching it keeps the journal's timestamps
// comparable across rows. Infallible by construction (no per-call
// SQLite connection, no format-string parsing).
fn format_rfc3339(t: time::OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn open() -> Journal {
        Journal::open_in_memory().unwrap()
    }

    fn seed_closure(j: &Journal) -> ClosureId {
        j.insert_closure(&NewClosure {
            name: "gnome".into(),
            spec_path: "data/designer/closures/gnome/closure.toml".into(),
        })
        .unwrap()
    }

    fn seed_target(j: &Journal, c: &ClosureId, name: &str) -> TargetId {
        j.insert_target(&NewTarget {
            closure_id: c.clone(),
            name: name.into(),
            upstream: format!("https://example.com/{name}.tar.gz"),
            topo_rank: 0,
            recipe_path: None,
        })
        .unwrap()
    }

    // ---- closures ----

    #[test]
    fn closure_insert_then_read_round_trips() {
        let j = open();
        let id = seed_closure(&j);
        let got = j.get_closure(&id).unwrap().unwrap();
        assert_eq!(got.name, "gnome");
        assert_eq!(got.state, ClosureState::Active);
        assert_eq!(got.registry, None);
    }

    #[test]
    fn a_closure_is_claimed_once_and_keeps_its_first_owner() {
        let j = open();
        let id = seed_closure(&j);
        assert_eq!(j.get_closure(&id).unwrap().unwrap().created_by, None);
        assert!(j.claim_closure("gnome", "agent").unwrap());
        assert!(!j.claim_closure("gnome", "sofar").unwrap());
        assert!(!j.claim_closure("absent", "agent").unwrap());
        let got = j.closure_by_name("gnome").unwrap().unwrap();
        assert_eq!(got.created_by.as_deref(), Some("agent"));
    }

    #[test]
    fn closure_registry_round_trips() {
        let j = open();
        let id = j
            .insert_closure_with_state(
                &NewClosure { name: "edge".into(), spec_path: String::new() },
                ClosureState::Paused,
                None,
                Some("staging"),
            )
            .unwrap();
        let got = j.get_closure(&id).unwrap().unwrap();
        assert_eq!(got.registry.as_deref(), Some("staging"));
        let by_name = j.closure_by_name("edge").unwrap().unwrap();
        assert_eq!(by_name.registry.as_deref(), Some("staging"));
    }

    fn metric(c: &ClosureId, name: &str, passed: i64, failed: i64) -> NewBuildMetric {
        NewBuildMetric {
            closure_id: c.clone(),
            recipe_name: name.into(),
            version: "1.0".into(),
            release: 1,
            arch: "x86_64".into(),
            passed,
            failed,
            skipped: 0,
            errored: 0,
            xfailed: 0,
            status: "ran".into(),
            extra_json: None,
        }
    }

    #[test]
    fn build_metric_round_trips_and_replaces_same_nvr() {
        let j = open();
        let c = seed_closure(&j);
        j.record_build_metric(&metric(&c, "zlib", 10, 0)).unwrap();

        let rows = j.build_metrics_for_closure(&c).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].recipe_name, "zlib");
        assert_eq!(rows[0].passed, 10);

        // Same N-V-R + closure REPLACEs (newest wins), not a second row.
        j.record_build_metric(&metric(&c, "zlib", 8, 2)).unwrap();
        let rows = j.build_metrics_for_closure(&c).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].passed, 8);
        assert_eq!(rows[0].failed, 2);
    }

    #[test]
    fn build_metrics_are_scoped_per_closure() {
        let j = open();
        let a = j
            .insert_closure(&NewClosure {
                name: "base".into(),
                spec_path: "x".into(),
            })
            .unwrap();
        let b = j
            .insert_closure(&NewClosure {
                name: "next".into(),
                spec_path: "y".into(),
            })
            .unwrap();
        j.record_build_metric(&metric(&a, "zlib", 10, 0)).unwrap();
        j.record_build_metric(&metric(&b, "zlib", 9, 1)).unwrap();
        assert_eq!(j.build_metrics_for_closure(&a).unwrap()[0].passed, 10);
        assert_eq!(j.build_metrics_for_closure(&b).unwrap()[0].failed, 1);
    }

    fn new_verdict(t: &TargetId, status: &str, rationale: &str) -> NewTestVerdict {
        NewTestVerdict {
            target_id: t.clone(),
            recipe_name: "zlib".into(),
            version: "1.0".into(),
            release: 2,
            registry: Some("dev".into()),
            status: status.into(),
            rationale: rationale.into(),
            decided_by: "alice".into(),
        }
    }

    #[test]
    fn test_verdict_round_trips_and_newest_wins() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "zlib");
        assert!(j.latest_test_verdict_for_target(&t).unwrap().is_none());

        let v = j.record_test_verdict(&new_verdict(&t, "Waived", "flaky")).unwrap();
        assert_eq!(v.status, "Waived");
        assert_eq!(v.registry.as_deref(), Some("dev"));

        let got = j.latest_test_verdict_for_target(&t).unwrap().unwrap();
        assert_eq!(got.id, v.id);
        assert_eq!(got.rationale, "flaky");

        // Append-only: a second decision adds a row, newest wins.
        let v2 = j
            .record_test_verdict(&new_verdict(&t, "Rejected", "must fix"))
            .unwrap();
        let got = j.latest_test_verdict_for_target(&t).unwrap().unwrap();
        assert_eq!(got.id, v2.id);
        assert_eq!(got.status, "Rejected");
        assert_eq!(got.rationale, "must fix");
    }

    #[test]
    fn test_verdicts_are_scoped_per_target() {
        let j = open();
        let c = seed_closure(&j);
        let t1 = seed_target(&j, &c, "zlib");
        let t2 = seed_target(&j, &c, "bash");
        j.record_test_verdict(&new_verdict(&t1, "Waived", "one")).unwrap();
        assert!(j.latest_test_verdict_for_target(&t2).unwrap().is_none());
        assert_eq!(
            j.latest_test_verdict_for_target(&t1).unwrap().unwrap().rationale,
            "one"
        );
    }

    #[test]
    fn closure_by_name_finds_existing() {
        let j = open();
        let _ = seed_closure(&j);
        let got = j.closure_by_name("gnome").unwrap().unwrap();
        assert_eq!(got.name, "gnome");
    }

    #[test]
    fn closure_by_name_returns_none_when_absent() {
        let j = open();
        assert!(j.closure_by_name("nope").unwrap().is_none());
    }

    // ---- targets ----

    #[test]
    fn target_insert_defaults_to_pending() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let got = j.get_target(&t).unwrap().unwrap();
        assert_eq!(got.state, TargetState::Pending);
        assert_eq!(got.attempts_used, 0);
        assert!(got.blocked_on.is_none());
    }

    #[test]
    fn target_by_name_in_closure_finds_then_none() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "attr");
        let got = j.target_by_name_in_closure(&c, "attr").unwrap().unwrap();
        assert_eq!(got.id, t);
        assert!(j.target_by_name_in_closure(&c, "nope").unwrap().is_none());
    }

    #[test]
    fn reopen_target_advances_promoted_back_to_pending() {
        // The supersede-in-place path: a promoted target re-opens for
        // a bumped N-V-R -- new recipe_path, fresh attempt budget,
        // back to Pending so the runner re-attempts.
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "attr");
        j.advance_target_state(&t, TargetState::Promoted).unwrap();

        let rerow = j
            .reopen_target(&t, "data/designer/candidates/attr/NEWULID", "system:reopen")
            .unwrap();
        assert_eq!(rerow.id, t, "reuses the same row (no UNIQUE collision)");
        assert_eq!(rerow.state, TargetState::Pending);
        assert_eq!(rerow.attempts_used, 0);
        assert!(rerow.blocked_on.is_none());
        assert_eq!(
            rerow.recipe_path.as_deref(),
            Some("data/designer/candidates/attr/NEWULID")
        );
    }

    #[test]
    fn reopen_target_supersedes_pending_proposal() {
        // Re-iterating a recipe must withdraw any pending proposal for
        // the target, so it never carries two live proposals (one of
        // which would point at a now-replaced candidate).
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "attr");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "data/designer/candidates/attr/OLDULID".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let p = j.propose_promotion(&NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a,
            rationale: "old".into(),
        }).unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();

        j.reopen_target(&t, "data/designer/candidates/attr/NEWULID", "system:reopen").unwrap();

        let after = j.get_proposal(&p).unwrap().unwrap();
        assert_eq!(after.state, ProposalState::Withdrawn);
        assert_eq!(after.decided_by.as_deref(), Some("system:reopen"));
        assert_eq!(
            after.decision_note.as_deref(),
            Some("superseded by recipe re-iteration")
        );
        assert!(after.decided_at.is_some());
    }

    #[test]
    fn reopen_target_without_pending_proposal_is_a_noop_on_proposals() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "attr");
        j.advance_target_state(&t, TargetState::Promoted).unwrap();
        // No proposal exists; reopen must still succeed cleanly.
        let rerow = j
            .reopen_target(&t, "data/designer/candidates/attr/NEWULID", "system:reopen")
            .unwrap();
        assert_eq!(rerow.state, TargetState::Pending);
        assert!(j.list_proposals_by_state(ProposalState::Withdrawn).unwrap().is_empty());
    }

    #[test]
    fn promote_target_superseding_proposals_withdraws_pending() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "attr");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "cand".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let p = j.propose_promotion(&NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a,
            rationale: "r".into(),
        }).unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();

        let withdrawn = j.promote_target_superseding_proposals(&t).unwrap();
        assert_eq!(withdrawn, vec![p.clone()]);
        assert_eq!(j.get_target(&t).unwrap().unwrap().state, TargetState::Promoted);

        let after = j.get_proposal(&p).unwrap().unwrap();
        assert_eq!(after.state, ProposalState::Withdrawn);
        assert_eq!(after.decided_by.as_deref(), Some("system:reconcile"));
        assert_eq!(
            after.decision_note.as_deref(),
            Some("superseded: canonical already ships this NVR")
        );
    }

    #[test]
    fn promote_target_superseding_proposals_without_proposal_is_clean() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "attr");
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        let withdrawn = j.promote_target_superseding_proposals(&t).unwrap();
        assert!(withdrawn.is_empty());
        assert_eq!(j.get_target(&t).unwrap().unwrap().state, TargetState::Promoted);
    }

    #[test]
    fn supersede_on_promoted_targets_heals_artifact_and_spares_proposed() {
        let j = open();
        let c = seed_closure(&j);
        // Promoted target with a stranded pending proposal (the artifact).
        let bad = seed_target(&j, &c, "util-linux");
        let a1 = j.insert_attempt(&NewAttempt {
            target_id: bad.clone(),
            parent_id: None,
            recipe_path: "c1".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let p_bad = j.propose_promotion(&NewProposal {
            target_id: bad.clone(),
            winning_attempt_id: a1,
            rationale: "r".into(),
        }).unwrap();
        j.advance_target_state(&bad, TargetState::Promoted).unwrap();
        // Proposed target with a legitimate pending proposal (must survive).
        let ok = seed_target(&j, &c, "m4");
        let a2 = j.insert_attempt(&NewAttempt {
            target_id: ok.clone(),
            parent_id: None,
            recipe_path: "c2".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let p_ok = j.propose_promotion(&NewProposal {
            target_id: ok.clone(),
            winning_attempt_id: a2,
            rationale: "r".into(),
        }).unwrap();
        j.advance_target_state(&ok, TargetState::Proposed).unwrap();

        let hits = j.supersede_pending_proposals_on_promoted_targets().unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, p_bad);
        assert_eq!(hits[0].1, bad);
        assert_eq!(hits[0].2, "util-linux");

        assert_eq!(j.get_proposal(&p_bad).unwrap().unwrap().state, ProposalState::Withdrawn);
        assert_eq!(j.get_proposal(&p_ok).unwrap().unwrap().state, ProposalState::Pending);

        // Idempotent: a second pass finds nothing left to heal.
        assert!(j.supersede_pending_proposals_on_promoted_targets().unwrap().is_empty());
    }

    #[test]
    fn next_pending_target_picks_lowest_rank() {
        let j = open();
        let c = seed_closure(&j);
        let _ = j.insert_target(&NewTarget {
            closure_id: c.clone(),
            name: "high".into(),
            upstream: "u".into(),
            topo_rank: 5,
            recipe_path: None,
        }).unwrap();
        let _ = j.insert_target(&NewTarget {
            closure_id: c.clone(),
            name: "low".into(),
            upstream: "u".into(),
            topo_rank: 1,
            recipe_path: None,
        }).unwrap();
        let next = j.next_pending_target(&c).unwrap().unwrap();
        assert_eq!(next.name, "low");
    }

    #[test]
    fn advance_target_state_transitions() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let after = j.advance_target_state(&t, TargetState::Building).unwrap();
        assert_eq!(after.state, TargetState::Building);
    }

    #[test]
    fn bump_attempts_used_increments() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        assert_eq!(j.bump_attempts_used(&t).unwrap(), 1);
        assert_eq!(j.bump_attempts_used(&t).unwrap(), 2);
    }

    #[test]
    fn list_targets_by_state_filters() {
        let j = open();
        let c = seed_closure(&j);
        let a = seed_target(&j, &c, "a");
        let b = seed_target(&j, &c, "b");
        let _c = seed_target(&j, &c, "c");
        j.advance_target_state(&a, TargetState::Building).unwrap();
        j.advance_target_state(&b, TargetState::Promoted).unwrap();
        let pending = j.list_targets_by_state(&c, TargetState::Pending).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].name, "c");
    }

    // ---- attempts ----

    #[test]
    fn attempt_insert_starts_unfinished() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "data/designer/candidates/m4/01/".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: Some("default".into()),
        }).unwrap();
        let got = j.get_attempt(&a).unwrap().unwrap();
        assert!(got.verdict.is_none());
        assert!(got.finished_at.is_none());
        assert!(got.run_id.is_none());
        assert_eq!(got.budget_class.as_deref(), Some("default"));
    }

    #[test]
    fn attempt_set_dispatch_marks_started_and_records_job_id() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t,
            parent_id: None,
            recipe_path: "p".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        j.attempt_set_dispatch(&a, "01KAB...", Some("01JOBA...")).unwrap();
        let got = j.get_attempt(&a).unwrap().unwrap();
        assert_eq!(got.run_id.as_deref(), Some("01KAB..."));
        assert_eq!(got.job_id.as_deref(), Some("01JOBA..."));
        assert!(got.started_at.is_some());
    }

    #[test]
    fn attempt_set_dispatch_accepts_no_job_id() {
        // Replay path may not know the job_id yet (race vs dispatcher
        // job materialisation); the column stays NULL.
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t,
            parent_id: None,
            recipe_path: "p".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        j.attempt_set_dispatch(&a, "01KAB...", None).unwrap();
        let got = j.get_attempt(&a).unwrap().unwrap();
        assert!(got.job_id.is_none());
    }

    #[test]
    fn attempt_finish_records_verdict() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t,
            parent_id: None,
            recipe_path: "p".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        j.attempt_finish(&a, AttemptVerdict::Pass, Some("ok"), Some("/log")).unwrap();
        let got = j.get_attempt(&a).unwrap().unwrap();
        assert_eq!(got.verdict, Some(AttemptVerdict::Pass));
        assert_eq!(got.error_excerpt.as_deref(), Some("ok"));
        assert_eq!(got.log_path.as_deref(), Some("/log"));
    }

    #[test]
    fn list_attempts_for_target_is_chronological() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let a1 = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "1".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let a2 = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: Some(a1.clone()),
            recipe_path: "2".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let got = j.list_attempts_for_target(&t).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].id, a1);
        assert_eq!(got[1].id, a2);
        assert_eq!(got[1].parent_id.as_ref().unwrap(), &a1);
    }

    // ---- proposals ----

    #[test]
    fn propose_then_decide_approve_flow() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "p".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let p = j.propose_promotion(&NewProposal {
            target_id: t,
            winning_attempt_id: a,
            rationale: "27 attempts; clean".into(),
        }).unwrap();
        let after = j.decide_proposal(&p, ProposalState::Approved, "auke", Some("LGTM")).unwrap();
        assert_eq!(after.state, ProposalState::Approved);
        assert_eq!(after.decided_by.as_deref(), Some("auke"));
        assert_eq!(after.decision_note.as_deref(), Some("LGTM"));
    }

    #[test]
    fn decide_proposal_rejects_setting_pending() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "p".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let p = j.propose_promotion(&NewProposal {
            target_id: t,
            winning_attempt_id: a,
            rationale: "x".into(),
        }).unwrap();
        let err = j.decide_proposal(&p, ProposalState::Pending, "auke", None).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }));
    }

    #[test]
    fn decide_proposal_is_idempotent_on_already_decided() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "p".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let p = j.propose_promotion(&NewProposal {
            target_id: t,
            winning_attempt_id: a,
            rationale: "x".into(),
        }).unwrap();
        j.decide_proposal(&p, ProposalState::Approved, "auke", None).unwrap();
        let err = j.decide_proposal(&p, ProposalState::Rejected, "auke", None).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }), "got {err:?}");
    }

    #[test]
    fn accept_proposal_advancing_target_sets_both_states() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "p".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let p = j.propose_promotion(&NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a,
            rationale: "x".into(),
        }).unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();

        let target = j.accept_proposal_advancing_target(&p, "auke", Some("ship it")).unwrap();
        assert_eq!(target.state, TargetState::Accepted);
        let prop = j.get_proposal(&p).unwrap().unwrap();
        assert_eq!(prop.state, ProposalState::Approved);
        assert_eq!(prop.decided_by.as_deref(), Some("auke"));
        assert_eq!(prop.decision_note.as_deref(), Some("ship it"));
    }

    #[test]
    fn accept_proposal_advancing_target_is_atomic_on_already_decided() {
        // A second accept must error and leave the target untouched --
        // the proposal UPDATE matches no `pending` row, so the whole
        // transaction (including the target advance) rolls back.
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "p".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let p = j.propose_promotion(&NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a,
            rationale: "x".into(),
        }).unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        j.accept_proposal_advancing_target(&p, "auke", None).unwrap();
        // Drive the target onward, then a stale re-accept must not
        // rewrite it back to Accepted.
        j.advance_target_state(&t, TargetState::Promoted).unwrap();

        let err = j.accept_proposal_advancing_target(&p, "auke", None).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }), "got {err:?}");
        assert_eq!(j.get_target(&t).unwrap().unwrap().state, TargetState::Promoted);
    }

    // ---- reverting an acceptance ----

    /// Seed a target through to a staged acceptance, returning the
    /// target and the approved proposal.
    fn seed_accepted(j: &Journal, c: &ClosureId, name: &str) -> (TargetId, ProposalId) {
        let t = seed_target(j, c, name);
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "p".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let p = j.propose_promotion(&NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a,
            rationale: "why this build".into(),
        }).unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        j.accept_proposal_advancing_target(&p, "auke", Some("ship it")).unwrap();
        (t, p)
    }

    #[test]
    fn revert_staged_acceptances_backs_out_every_accepted_member() {
        let j = open();
        let c = seed_closure(&j);
        let (a, _) = seed_accepted(&j, &c, "gnome-shell");
        let (b, _) = seed_accepted(&j, &c, "mutter");
        let untouched = seed_target(&j, &c, "gjs");
        let before = j.get_target(&untouched).unwrap().unwrap().state;

        let reverted = j.revert_staged_acceptances(&c, "sofar", None).unwrap();

        let mut names: Vec<&str> = reverted.iter().map(|(t, _)| t.name.as_str()).collect();
        names.sort();
        assert_eq!(names, ["gnome-shell", "mutter"]);
        for (t, p) in &reverted {
            assert_eq!(t.state, TargetState::Proposed);
            assert_eq!(j.get_proposal(p).unwrap().unwrap().state, ProposalState::Pending);
        }
        for id in [&a, &b] {
            assert_eq!(j.get_target(id).unwrap().unwrap().state, TargetState::Proposed);
        }
        assert_eq!(j.get_target(&untouched).unwrap().unwrap().state, before);
    }

    #[test]
    fn revert_staged_acceptances_is_all_or_none_when_one_is_mid_promotion() {
        let j = open();
        let c = seed_closure(&j);
        let (a, _) = seed_accepted(&j, &c, "gnome-shell");
        let (b, pb) = seed_accepted(&j, &c, "mutter");
        j.begin_promotions(&[(b.clone(), pb)], "common", "abc123").unwrap();

        let err = j.revert_staged_acceptances(&c, "sofar", None).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }), "got {err:?}");
        for id in [&a, &b] {
            assert_eq!(j.get_target(id).unwrap().unwrap().state, TargetState::Accepted);
        }
    }

    #[test]
    fn revert_staged_acceptances_with_nothing_staged_is_empty() {
        let j = open();
        let c = seed_closure(&j);
        seed_target(&j, &c, "gjs");
        assert!(j.revert_staged_acceptances(&c, "sofar", None).unwrap().is_empty());
    }

    #[test]
    fn revert_acceptance_returns_target_to_proposed_and_refiles_the_proposal() {
        let j = open();
        let c = seed_closure(&j);
        let (t, old) = seed_accepted(&j, &c, "gnome-shell");

        let (target, new) = j
            .revert_acceptance(&t, "sofar", Some("built against a withdrawn gcr"))
            .unwrap();

        assert_eq!(target.state, TargetState::Proposed);
        // The old row stays as the durable record that the accept
        // happened and was taken back.
        let prev = j.get_proposal(&old).unwrap().unwrap();
        assert_eq!(prev.state, ProposalState::Withdrawn);
        assert_eq!(prev.decided_by.as_deref(), Some("sofar"));
        assert_eq!(
            prev.decision_note.as_deref(),
            Some("built against a withdrawn gcr")
        );
        // ... and the target re-enters review rather than sitting in
        // `proposed` with nothing to decide.
        let fresh = j.get_proposal(&new).unwrap().unwrap();
        assert_eq!(fresh.state, ProposalState::Pending);
        assert_eq!(fresh.target_id, t);
        assert_eq!(fresh.winning_attempt_id, prev.winning_attempt_id);
        assert_eq!(fresh.rationale, "why this build");
        assert_eq!(
            j.list_proposals_by_state(ProposalState::Pending).unwrap().len(),
            1,
            "exactly one live proposal after a revert"
        );
    }

    #[test]
    fn revert_acceptance_defaults_the_note() {
        let j = open();
        let c = seed_closure(&j);
        let (t, old) = seed_accepted(&j, &c, "m4");
        j.revert_acceptance(&t, "sofar", None).unwrap();
        assert_eq!(
            j.get_proposal(&old).unwrap().unwrap().decision_note.as_deref(),
            Some("acceptance reverted"),
        );
    }

    #[test]
    fn revert_acceptance_refuses_every_state_but_accepted() {
        let j = open();
        let c = seed_closure(&j);
        for state in [
            TargetState::Pending,
            TargetState::Building,
            TargetState::Proposed,
            TargetState::Promoted,
            TargetState::Blocked,
            TargetState::Abandoned,
        ] {
            let (t, _) = seed_accepted(&j, &c, &format!("pkg-{}", state.as_str()));
            j.advance_target_state(&t, state).unwrap();
            let err = j.revert_acceptance(&t, "sofar", None).unwrap_err();
            assert!(
                matches!(err, Error::ConfigInvalid { field: "target.state", .. }),
                "state {state:?} should refuse revert, got {err:?}"
            );
            assert_eq!(j.get_target(&t).unwrap().unwrap().state, state);
        }
    }

    #[test]
    fn revert_acceptance_leaves_the_target_rebuildable() {
        // The point of reverting to Proposed rather than Abandoned:
        // retry_target refuses terminal states, so abandoning a staged
        // target to un-stage it would strand it. See
        // docs/design/staged-promotion.md.
        let j = open();
        let c = seed_closure(&j);
        let (t, _) = seed_accepted(&j, &c, "gnome-shell");
        j.revert_acceptance(&t, "sofar", None).unwrap();

        let retried = j.retry_target(&t, "sofar").unwrap();
        assert_eq!(retried.state, TargetState::Pending);
    }

    #[test]
    fn reverted_proposal_cannot_be_accepted_again() {
        // The withdrawn row must not be a second door into Accepted;
        // the operator re-decides the freshly filed pending one.
        let j = open();
        let c = seed_closure(&j);
        let (t, old) = seed_accepted(&j, &c, "m4");
        j.revert_acceptance(&t, "sofar", None).unwrap();

        let err = j.accept_proposal_advancing_target(&old, "auke", None).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }), "got {err:?}");
        assert_eq!(j.get_target(&t).unwrap().unwrap().state, TargetState::Proposed);
    }

    #[test]
    fn revert_acceptance_errors_on_unknown_target() {
        let j = open();
        let err = j.revert_acceptance(&TargetId::new(), "sofar", None).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { field: "target.id", .. }), "got {err:?}");
    }

    #[test]
    fn live_proposal_tracks_withdrawal() {
        // The predicate the closure overlay reads to decide whether a
        // parked target still vouches for its build. The gcr case:
        // withdrawn by an operator, nothing filed after it.
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "gcr");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "p".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        assert!(!j.target_has_live_proposal(&t).unwrap(), "no proposal yet");

        let p = j.propose_promotion(&NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a,
            rationale: "x".into(),
        }).unwrap();
        assert!(j.target_has_live_proposal(&t).unwrap(), "pending counts");

        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        j.decide_proposal(&p, ProposalState::Withdrawn, "sofar", None).unwrap();
        assert!(
            !j.target_has_live_proposal(&t).unwrap(),
            "withdrawn leaves nothing standing behind the build",
        );

        // An accepted (approved) proposal is live: a staged member
        // still vouches for its build.
        let (staged, _) = seed_accepted(&j, &c, "gtk4");
        assert!(j.target_has_live_proposal(&staged).unwrap(), "approved counts");
    }

    #[test]
    fn live_proposal_is_restored_by_a_revert() {
        // A revert must not look like a dropped option: it files a
        // fresh pending proposal, so the target keeps its pin.
        let j = open();
        let c = seed_closure(&j);
        let (t, _) = seed_accepted(&j, &c, "gnome-shell");
        j.revert_acceptance(&t, "sofar", None).unwrap();
        assert!(j.target_has_live_proposal(&t).unwrap());
    }

    #[test]
    fn live_proposal_ignores_an_approved_row_from_an_earlier_cycle() {
        // A promotion leaves its proposal `approved` for good, and
        // reopen_target withdraws only `pending` rows. Counting history
        // rather than the latest word would report every already-
        // promoted member as vouched-for, silently no-opping the drop on
        // exactly the packages most likely to be bumped.
        let j = open();
        let c = seed_closure(&j);
        let (t, _first) = seed_accepted(&j, &c, "gcr");
        j.promote_targets_atomic(std::slice::from_ref(&t)).unwrap();

        // A bump reopens it and it rebuilds to a fresh proposal.
        j.reopen_target(&t, "p2", "system:reopen").unwrap();
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "p2".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let second = j.propose_promotion(&NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a,
            rationale: "bump".into(),
        }).unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        assert!(j.target_has_live_proposal(&t).unwrap(), "the new proposal stands");

        j.decide_proposal(&second, ProposalState::Withdrawn, "sofar", None).unwrap();
        assert!(
            !j.target_has_live_proposal(&t).unwrap(),
            "the stale approved row from the promoted cycle must not vouch for the bump",
        );
    }

    #[test]
    fn retry_withdraws_the_proposal_a_revert_filed() {
        // revert_acceptance files a fresh pending row to put the member
        // back in review. Retrying instead of re-deciding it must not
        // leave that row approvable: accepting it would re-stage the
        // very build being rebuilt. Same invariant reopen_target keeps.
        let j = open();
        let c = seed_closure(&j);
        let (t, _) = seed_accepted(&j, &c, "gnome-shell");
        let (_, refiled) = j.revert_acceptance(&t, "sofar", None).unwrap();

        j.retry_target(&t, "sofar").unwrap();

        assert_eq!(
            j.get_proposal(&refiled).unwrap().unwrap().state,
            ProposalState::Withdrawn,
        );
        let err = j.accept_proposal_advancing_target(&refiled, "auke", None).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }), "got {err:?}");
        assert_eq!(j.get_target(&t).unwrap().unwrap().state, TargetState::Pending);
    }

    #[test]
    fn flush_refuses_a_member_that_left_accepted_concurrently() {
        // The flush reads its member list, writes the canonical tree,
        // and only then commits the state advance. A revert landing in
        // that window (another process) must not be overwritten -- the
        // target would go Promoted while carrying the pending proposal
        // the revert filed. Failing rolls the whole flush back.
        let j = open();
        let c = seed_closure(&j);
        let (staged, _) = seed_accepted(&j, &c, "m4");
        let (reverted, _) = seed_accepted(&j, &c, "gcr");
        j.revert_acceptance(&reverted, "sofar", None).unwrap();

        let err = j
            .promote_targets_atomic(&[staged.clone(), reverted.clone()])
            .unwrap_err();
        assert!(
            matches!(err, Error::ConfigInvalid { field: "target.state", .. }),
            "got {err:?}"
        );
        assert_eq!(
            j.get_target(&staged).unwrap().unwrap().state,
            TargetState::Accepted,
            "all-or-none: the sibling must not be left promoted",
        );
        assert_eq!(j.get_target(&reverted).unwrap().unwrap().state, TargetState::Proposed);
    }

    // ---- blocks ----

    #[test]
    fn open_block_on_target_transitions_target_to_blocked() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let b = j.open_block(&NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "configure fails".into(),
            detail: "stack of attempts...".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        let after = j.get_target(&t).unwrap().unwrap();
        assert_eq!(after.state, TargetState::Blocked);
        assert_eq!(after.blocked_on, Some(b));
    }

    #[test]
    fn open_block_requires_target_or_closure() {
        let j = open();
        let err = j.open_block(&NewBlock {
            target_id: None,
            closure_id: None,
            kind: BlockKind::UpstreamChoice,
            summary: "x".into(),
            detail: "y".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }));
    }

    #[test]
    fn open_block_rolls_back_block_insert_when_target_update_fails() {
        // Atomicity: open_block inserts the block row and flips the
        // target to Blocked as one transaction. If the second write
        // fails mid-method, the first must roll back -- no orphan
        // block row, target untouched. A temp trigger that aborts the
        // targets UPDATE stands in for a crash between the two writes.
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let before = j.get_target(&t).unwrap().unwrap();
        j.conn
            .execute_batch(
                "CREATE TEMP TRIGGER fail_target_update \
                 BEFORE UPDATE ON targets \
                 BEGIN SELECT RAISE(ABORT, 'boom'); END;",
            )
            .unwrap();
        let err = j
            .open_block(&NewBlock {
                target_id: Some(t.clone()),
                closure_id: None,
                kind: BlockKind::NovelFailure,
                summary: "configure fails".into(),
                detail: "...".into(),
                attempts_ladder: "[]".into(),
                waiting_for_target_id: None,
            })
            .unwrap_err();
        assert!(matches!(err, Error::Sqlite(_)), "got {err:?}");
        j.conn
            .execute_batch("DROP TRIGGER fail_target_update;")
            .unwrap();
        assert_eq!(j.count("blocks").unwrap(), 0, "block insert must roll back");
        let after = j.get_target(&t).unwrap().unwrap();
        assert_eq!(after.state, before.state);
        assert!(after.blocked_on.is_none());
    }

    #[test]
    fn resolve_block_returns_target_to_pending() {
        // After a block resolves, the target must be Pending so
        // the runner's pick_next_target sees it. Setting Building
        // here would strand the target (no in-flight attempt +
        // invisible to the loop) -- see the doc comment on the
        // resolve_block side of the same transition.
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let b = j.open_block(&NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::RustChangeNeeded,
            summary: "probe needs --foo".into(),
            detail: "...".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        let after_block = j.resolve_block(&b, "auke", "fixed in probe").unwrap();
        assert_eq!(after_block.state, BlockState::Resolved);
        assert_eq!(after_block.resolved_by.as_deref(), Some("auke"));
        let after_target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(after_target.state, TargetState::Pending);
        assert!(after_target.blocked_on.is_none());
    }

    #[test]
    fn abandon_target_for_block_marks_target_abandoned() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "kdrive");
        let b = j.open_block(&NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::BudgetExhausted,
            summary: "out of budget".into(),
            detail: "20 attempts, all failed".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        j.abandon_target_for_block(&b, "auke", "deprecated upstream").unwrap();
        let after = j.get_target(&t).unwrap().unwrap();
        assert_eq!(after.state, TargetState::Abandoned);
    }

    #[test]
    fn resolve_block_is_idempotent_on_already_resolved() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "m4");
        let b = j.open_block(&NewBlock {
            target_id: Some(t),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "x".into(),
            detail: "y".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        j.resolve_block(&b, "a", "first").unwrap();
        let err = j.resolve_block(&b, "a", "second").unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }));
    }

    #[test]
    fn list_blocks_by_state_filters_open() {
        let j = open();
        let c = seed_closure(&j);
        let t1 = seed_target(&j, &c, "a");
        let t2 = seed_target(&j, &c, "b");
        let b1 = j.open_block(&NewBlock {
            target_id: Some(t1),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "x".into(),
            detail: "y".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        let _b2 = j.open_block(&NewBlock {
            target_id: Some(t2),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "x".into(),
            detail: "y".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        j.resolve_block(&b1, "a", "fixed").unwrap();
        let open = j.list_blocks_by_state(BlockState::Open).unwrap();
        assert_eq!(open.len(), 1);
        let resolved = j.list_blocks_by_state(BlockState::Resolved).unwrap();
        assert_eq!(resolved.len(), 1);
    }

    // ---- misc ----

    #[test]
    fn open_or_init_persists_across_reopen() {
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("j.sqlite");
        let id = {
            let j = Journal::open_or_init(&p).unwrap();
            seed_closure(&j)
        };
        let j = Journal::open_or_init(&p).unwrap();
        let got = j.get_closure(&id).unwrap().unwrap();
        assert_eq!(got.name, "gnome");
    }

    #[test]
    fn count_rejects_unknown_table() {
        let j = open();
        let err = j.count("sqlite_master").unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }), "got {err:?}");
    }

    #[test]
    fn schema_version_matches_constant() {
        let j = open();
        assert_eq!(j.schema_version().unwrap(), Some(SCHEMA_VERSION));
    }

    // ---- seed_suggestions ----

    fn insert_basic_suggestion(j: &Journal, name: &str) -> SuggestionId {
        j.insert_suggestion(&NewSeedSuggestion {
            name: name.into(),
            detail: "auto-discovered via pkg-meta deps.requires of m4".to_string(),
            source_kind: SuggestionSource::ClosureExpand,
            source_attempt_id: None,
            confidence: SuggestionConfidence::High,
            closure_id: None,
            derived_from_rule_id: None,
            version: None,
        })
        .unwrap()
    }

    #[test]
    fn suggestion_insert_then_read_round_trips() {
        let j = open();
        let id = insert_basic_suggestion(&j, "readline");
        let got = j.get_suggestion(&id).unwrap().unwrap();
        assert_eq!(got.name, "readline");
        assert_eq!(got.state, SuggestionState::Pending);
        assert_eq!(got.source_kind, SuggestionSource::ClosureExpand);
        assert_eq!(got.confidence, SuggestionConfidence::High);
        assert!(got.decided_at.is_none());
    }

    #[test]
    fn accept_suggestion_moves_state_to_accepted() {
        let j = open();
        let id = insert_basic_suggestion(&j, "readline");
        let after = j.accept_suggestion(&id, "auke", Some("looks reasonable")).unwrap();
        assert_eq!(after.state, SuggestionState::Accepted);
        assert_eq!(after.decided_by.as_deref(), Some("auke"));
        assert_eq!(after.decision_note.as_deref(), Some("looks reasonable"));
    }

    #[test]
    fn reject_suggestion_moves_state_to_rejected() {
        let j = open();
        let id = insert_basic_suggestion(&j, "readline");
        let after = j.reject_suggestion(&id, "auke", Some("optional only")).unwrap();
        assert_eq!(after.state, SuggestionState::Rejected);
    }

    fn insert_suggestion_in(
        j: &Journal,
        name: &str,
        closure_id: Option<ClosureId>,
        derived_from_rule_id: Option<RuleId>,
    ) -> SuggestionId {
        j.insert_suggestion(&NewSeedSuggestion {
            name: name.into(),
            detail: "".into(),
            source_kind: SuggestionSource::ClosureExpand,
            source_attempt_id: None,
            confidence: SuggestionConfidence::High,
            version: None,
            closure_id,
            derived_from_rule_id,
        })
        .unwrap()
    }

    /// Drive `name` to a pending proposal in `c` and hand back both ids.
    fn seed_proposed_target(j: &Journal, c: &ClosureId, name: &str) -> (TargetId, ProposalId) {
        let t = seed_target(j, c, name);
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: format!("data/designer/candidates/{name}/ULID"),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: None,
            })
            .unwrap();
        let p = j
            .propose_promotion(&NewProposal {
                target_id: t.clone(),
                winning_attempt_id: a,
                rationale: "clean".into(),
            })
            .unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        (t, p)
    }

    #[test]
    fn closure_going_terminal_withdraws_its_pending_proposals() {
        let j = open();
        let gnome = seed_closure(&j); // "gnome", active
        let other = j
            .insert_closure(&NewClosure {
                name: "other".into(),
                spec_path: "data/designer/closures/other/closure.toml".into(),
            })
            .unwrap();
        let (_t, doomed) = seed_proposed_target(&j, &gnome, "attr");
        let (_ot, sibling) = seed_proposed_target(&j, &other, "acl");

        j.abandon_closure("gnome", "done with it", false).unwrap();

        let after = j.get_proposal(&doomed).unwrap().unwrap();
        assert_eq!(after.state, ProposalState::Withdrawn);
        assert_eq!(after.decided_by.as_deref(), Some("system:closure-terminal"));
        assert_eq!(
            after.decision_note.as_deref(),
            Some("parent closure gnome abandoned")
        );
        assert!(after.decided_at.is_some());
        // A sibling closure's proposal is untouched.
        assert_eq!(
            j.get_proposal(&sibling).unwrap().unwrap().state,
            ProposalState::Pending
        );
    }

    #[test]
    fn completing_a_closure_withdraws_its_pending_proposals_too() {
        // Completed is as unreachable as abandoned -- the suggestion reap
        // has always covered both, and the proposal reap rides with it.
        let j = open();
        let c = seed_closure(&j);
        let (_t, p) = seed_proposed_target(&j, &c, "attr");
        j.set_closure_state("gnome", ClosureState::Completed, &[ClosureState::Active], None)
            .unwrap();
        let after = j.get_proposal(&p).unwrap().unwrap();
        assert_eq!(after.state, ProposalState::Withdrawn);
        assert_eq!(
            after.decision_note.as_deref(),
            Some("parent closure gnome completed")
        );
    }

    #[test]
    fn abandoning_a_target_withdraws_its_pending_proposal() {
        let j = open();
        let c = seed_closure(&j);
        let (doomed_t, doomed) = seed_proposed_target(&j, &c, "attr");
        let (_kt, kept) = seed_proposed_target(&j, &c, "acl");

        j.abandon_target(&doomed_t, "auke", "upstream is dead").unwrap();

        let after = j.get_proposal(&doomed).unwrap().unwrap();
        assert_eq!(after.state, ProposalState::Withdrawn);
        assert_eq!(after.decided_by.as_deref(), Some("auke"));
        assert_eq!(
            after.decision_note.as_deref(),
            Some("target abandoned: upstream is dead")
        );
        // A sibling target in the same closure keeps its proposal: the reap
        // is target-scoped, not a closure-wide sweep in disguise.
        assert_eq!(
            j.get_proposal(&kept).unwrap().unwrap().state,
            ProposalState::Pending
        );
    }

    #[test]
    fn a_decided_proposal_is_not_re_stamped_by_a_later_abandon() {
        // Only `pending` proposals are reaped. An approved one carries a
        // real decision and a real decider; overwriting either would rewrite
        // history to say the system withdrew what a human approved.
        let j = open();
        let c = seed_closure(&j);
        let (_t, p) = seed_proposed_target(&j, &c, "attr");
        j.decide_proposal(&p, ProposalState::Approved, "auke", Some("looks good"))
            .unwrap();

        j.abandon_closure("gnome", "done", true).unwrap();

        let after = j.get_proposal(&p).unwrap().unwrap();
        assert_eq!(after.state, ProposalState::Approved);
        assert_eq!(after.decided_by.as_deref(), Some("auke"));
        assert_eq!(after.decision_note.as_deref(), Some("looks good"));
    }

    /// The 0023 backfill, replayed against rows in the shape every abandon
    /// before this commit left behind. The forward fix only helps abandons
    /// that happen from now on; this is what clears the 234 already on disk.
    #[test]
    fn migration_0023_withdraws_already_stranded_proposals() {
        let j = open();
        let c = seed_closure(&j);
        let (_bt, by_closure) = seed_proposed_target(&j, &c, "attr");
        let (by_target_t, by_target) = seed_proposed_target(&j, &c, "acl");
        j.abandon_target(&by_target_t, "auke", "dead").unwrap();
        j.abandon_closure("gnome", "done", true).unwrap();
        // Re-strand them: put the proposals back to pending with no decision,
        // which is exactly what the pre-fix abandons left behind.
        j.conn
            .execute(
                "UPDATE proposals SET state = 'pending', decided_at = NULL, \
                     decided_by = NULL, decision_note = NULL",
                [],
            )
            .unwrap();

        let (_, sql) = MIGRATIONS.iter().find(|(v, _)| *v == 23).unwrap();
        j.conn.execute_batch(sql).unwrap();

        let a = j.get_proposal(&by_closure).unwrap().unwrap();
        assert_eq!(a.state, ProposalState::Withdrawn);
        assert_eq!(a.decided_by.as_deref(), Some("system:closure-terminal"));
        assert_eq!(
            a.decision_note.as_deref(),
            Some("backfill 0023: parent closure was already terminal")
        );
        assert!(a.decided_at.is_some());
        // The target-abandoned leak is backfilled too, under its own actor.
        // Its closure is terminal as well, so the closure sweep claims it
        // first -- either label is honest; what matters is that no stranded
        // row survives.
        let b = j.get_proposal(&by_target).unwrap().unwrap();
        assert_eq!(b.state, ProposalState::Withdrawn);
        // Re-running is a no-op: nothing is left pending to move.
        j.conn.execute_batch(sql).unwrap();
        assert_eq!(
            j.get_proposal(&by_closure).unwrap().unwrap().decision_note.as_deref(),
            Some("backfill 0023: parent closure was already terminal")
        );
        // Sanity: the migration keys off closure/target state, not "every
        // pending proposal". A live one in a live closure must survive.
        let live_only = open();
        let lc = seed_closure(&live_only);
        let (_, keep) = seed_proposed_target(&live_only, &lc, "zlib");
        live_only.conn.execute_batch(sql).unwrap();
        assert_eq!(
            live_only.get_proposal(&keep).unwrap().unwrap().state,
            ProposalState::Pending
        );
    }

    #[test]
    fn closure_going_terminal_reaps_its_pending_suggestions() {
        let j = open();
        let gnome = seed_closure(&j); // "gnome", active
        let other = j
            .insert_closure(&NewClosure {
                name: "other".into(),
                spec_path: "data/designer/closures/other/closure.toml".into(),
            })
            .unwrap();
        // A rule plus a gnome suggestion derived from it: the reap must
        // not touch the rule's failure counter.
        let rid = j
            .insert_rule(&NewKnowledgeRule {
                slug: "r".into(),
                description: "".into(),
                condition: r#"{"verdict":"fail_link","log_match":"x"}"#.into(),
                mutation: r#"{"emit_suggestion":{"name_template":"x"}}"#.into(),
                budget_class: None,
                kind: Some(RuleKind::Classification),
                derived_from_block_id: None,
            })
            .unwrap();
        let in_gnome = insert_suggestion_in(&j, "a", Some(gnome.clone()), None);
        let derived = insert_suggestion_in(&j, "b", Some(gnome.clone()), Some(rid.clone()));
        let in_other = insert_suggestion_in(&j, "c", Some(other), None);
        let no_closure = insert_suggestion_in(&j, "d", None, None);

        j.set_closure_state(
            "gnome",
            ClosureState::Abandoned,
            &[ClosureState::Active],
            Some("done"),
        )
        .unwrap();

        // gnome's pending suggestions are reaped to rejected, stamped
        // by the system actor with the terminal-closure note.
        let a = j.get_suggestion(&in_gnome).unwrap().unwrap();
        assert_eq!(a.state, SuggestionState::Rejected);
        assert_eq!(a.decided_by.as_deref(), Some("system:closure-terminal"));
        assert_eq!(
            a.decision_note.as_deref(),
            Some("parent closure gnome abandoned")
        );
        assert_eq!(
            j.get_suggestion(&derived).unwrap().unwrap().state,
            SuggestionState::Rejected
        );
        // ...but the derived rule's counters are untouched.
        let rule = j.get_rule(&rid).unwrap().unwrap();
        assert_eq!(rule.failures, 0);
        assert_eq!(rule.successes, 0);
        // A sibling closure and a NULL-closure suggestion are untouched.
        assert_eq!(
            j.get_suggestion(&in_other).unwrap().unwrap().state,
            SuggestionState::Pending
        );
        assert_eq!(
            j.get_suggestion(&no_closure).unwrap().unwrap().state,
            SuggestionState::Pending
        );
    }

    #[test]
    fn closure_pause_does_not_reap_suggestions() {
        let j = open();
        let gnome = seed_closure(&j);
        let sid = insert_suggestion_in(&j, "a", Some(gnome), None);
        j.set_closure_state(
            "gnome",
            ClosureState::Paused,
            &[ClosureState::Active],
            Some("hold"),
        )
        .unwrap();
        assert_eq!(
            j.get_suggestion(&sid).unwrap().unwrap().state,
            SuggestionState::Pending
        );
    }

    /// The flagger regression: a staged member is reviewed, built work
    /// that is NOT in canonical yet, so abandoning must not silently
    /// drop it. The closure stays exactly where it was.
    #[test]
    fn abandon_closure_refuses_while_a_member_is_staged() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "flagger");
        j.advance_target_state(&t, TargetState::Accepted).unwrap();

        let err = j.abandon_closure("gnome", "completed work", false).unwrap_err();
        match err {
            Error::ClosureHasStagedMembers { name, count, names } => {
                assert_eq!(name, "gnome");
                assert_eq!(count, 1);
                assert_eq!(names, "flagger");
            }
            other => panic!("expected ClosureHasStagedMembers, got {other:?}"),
        }
        // The refusal rolled back: still active, note untouched.
        let after = j.closure_by_name("gnome").unwrap().unwrap();
        assert_eq!(after.state, ClosureState::Active);
        assert_eq!(after.note, None);
        assert_eq!(
            j.get_target(&t).unwrap().unwrap().state,
            TargetState::Accepted
        );
    }

    #[test]
    fn abandon_closure_lists_every_staged_member() {
        let j = open();
        let c = seed_closure(&j);
        for n in ["zlib", "m4", "bzip2"] {
            let t = seed_target(&j, &c, n);
            j.advance_target_state(&t, TargetState::Accepted).unwrap();
        }
        let err = j.abandon_closure("gnome", "x", false).unwrap_err();
        match err {
            Error::ClosureHasStagedMembers { count, names, .. } => {
                assert_eq!(count, 3);
                assert_eq!(names, "bzip2, m4, zlib");
            }
            other => panic!("expected ClosureHasStagedMembers, got {other:?}"),
        }
    }

    #[test]
    fn abandon_closure_with_force_discards_the_staged_set() {
        let j = open();
        let c = seed_closure(&j);
        let t = seed_target(&j, &c, "flagger");
        j.advance_target_state(&t, TargetState::Accepted).unwrap();

        let after = j.abandon_closure("gnome", "discarding", true).unwrap();
        assert_eq!(after.state, ClosureState::Abandoned);
        assert_eq!(after.note.as_deref(), Some("discarding"));
        // force abandons the closure, not the member: the target row is
        // left as-is so the journal still shows what was thrown away.
        assert_eq!(
            j.get_target(&t).unwrap().unwrap().state,
            TargetState::Accepted
        );
    }

    /// Only `Accepted` holds an abandon. Every other state -- including
    /// the terminal `Promoted` (already in canonical, nothing to lose)
    /// -- passes straight through.
    #[test]
    fn abandon_closure_ignores_non_staged_states() {
        let j = open();
        let c = seed_closure(&j);
        for (n, s) in [
            ("a", TargetState::Pending),
            ("b", TargetState::Building),
            ("c", TargetState::Proposed),
            ("d", TargetState::Promoted),
            ("e", TargetState::Blocked),
            ("f", TargetState::Abandoned),
        ] {
            let t = seed_target(&j, &c, n);
            j.advance_target_state(&t, s).unwrap();
        }
        let after = j.abandon_closure("gnome", "done", false).unwrap();
        assert_eq!(after.state, ClosureState::Abandoned);
    }

    #[test]
    fn abandon_closure_reaps_pending_suggestions_like_set_closure_state() {
        let j = open();
        let gnome = seed_closure(&j);
        let sid = insert_suggestion_in(&j, "a", Some(gnome), None);
        j.abandon_closure("gnome", "done", false).unwrap();
        let s = j.get_suggestion(&sid).unwrap().unwrap();
        assert_eq!(s.state, SuggestionState::Rejected);
        assert_eq!(s.decided_by.as_deref(), Some("system:closure-terminal"));
    }

    #[test]
    fn abandon_closure_works_from_paused_but_not_from_terminal() {
        let j = open();
        seed_closure(&j);
        j.set_closure_state("gnome", ClosureState::Paused, &[ClosureState::Active], None)
            .unwrap();
        assert_eq!(
            j.abandon_closure("gnome", "done", false).unwrap().state,
            ClosureState::Abandoned
        );
        // Already terminal: the allowed-from list rejects it.
        assert!(j.abandon_closure("gnome", "again", false).is_err());
    }

    #[test]
    fn preview_names_caps_the_list_and_reports_the_remainder() {
        let short: Vec<String> = ["a", "b"].iter().map(|s| s.to_string()).collect();
        assert_eq!(preview_names(&short), "a, b");

        let long: Vec<String> = (0..13).map(|i| format!("c{i:02}")).collect();
        let out = preview_names(&long);
        assert!(out.starts_with("c00, c01,"), "got {out}");
        assert!(out.ends_with("c09, and 3 more"), "got {out}");
    }

    #[test]
    fn revive_closure_resurrects_terminal_and_clears_reaped() {
        let j = open();
        seed_closure(&j); // "gnome", active
        j.set_closure_state(
            "gnome",
            ClosureState::Abandoned,
            &[ClosureState::Active],
            Some("done"),
        )
        .unwrap();
        j.mark_closure_reaped("gnome").unwrap();
        let reaped = j.closure_by_name("gnome").unwrap().unwrap();
        assert_eq!(reaped.state, ClosureState::Abandoned);
        assert!(reaped.reaped_at.is_some());

        let revived = j.revive_closure("gnome").unwrap();
        assert_eq!(revived.state, ClosureState::Active);
        assert!(revived.reaped_at.is_none(), "reaped stamp cleared on revive");
    }

    #[test]
    fn revive_closure_leaves_paused_paused() {
        let j = open();
        seed_closure(&j);
        j.set_closure_state(
            "gnome",
            ClosureState::Paused,
            &[ClosureState::Active],
            Some("hold"),
        )
        .unwrap();
        // An edit clears the reclamation marker but must not silently
        // un-pause a deliberate operator hold.
        let after = j.revive_closure("gnome").unwrap();
        assert_eq!(after.state, ClosureState::Paused);
    }

    #[test]
    fn revive_closure_is_a_noop_on_active_unreaped() {
        let j = open();
        seed_closure(&j);
        let after = j.revive_closure("gnome").unwrap();
        assert_eq!(after.state, ClosureState::Active);
        assert!(after.reaped_at.is_none());
    }

    #[test]
    fn revive_closure_unknown_errors() {
        let j = open();
        let err = j.revive_closure("ghost").unwrap_err();
        assert!(format!("{err}").contains("not found"));
    }

    #[test]
    fn active_suggestion_exists_in_closure_covers_pending_accepted_snoozed() {
        let j = open();
        let c = seed_closure(&j);
        assert!(!j.active_suggestion_exists_in_closure(&c, "readline").unwrap());

        let id = insert_suggestion_in(&j, "readline", Some(c.clone()), None);
        assert!(j.active_suggestion_exists_in_closure(&c, "readline").unwrap());
        assert!(j.pending_suggestion_exists_in_closure(&c, "readline").unwrap());

        // Accepted still counts as active -- the dedupe needs to
        // cover the window where a suggestion is accepted but no
        // target row exists yet.
        j.accept_suggestion(&id, "auke", None).unwrap();
        assert!(j.active_suggestion_exists_in_closure(&c, "readline").unwrap());
        assert!(!j.pending_suggestion_exists_in_closure(&c, "readline").unwrap());
    }

    #[test]
    fn active_suggestion_exists_in_closure_ignores_rejected() {
        let j = open();
        let c = seed_closure(&j);
        let id = insert_suggestion_in(&j, "pcre2", Some(c.clone()), None);
        j.reject_suggestion(&id, "auke", Some("not now")).unwrap();
        // A rejected row must NOT block re-emission -- the operator
        // explicitly said no; designer can ask again later if the
        // signal recurs.
        assert!(!j.active_suggestion_exists_in_closure(&c, "pcre2").unwrap());
        assert!(!j.pending_suggestion_exists_in_closure(&c, "pcre2").unwrap());
    }

    #[test]
    fn suggestion_dedup_is_scoped_per_closure() {
        let j = open();
        let a = seed_closure(&j); // "gnome"
        let b = j
            .insert_closure(&NewClosure {
                name: "other".into(),
                spec_path: "data/designer/closures/other/closure.toml".into(),
            })
            .unwrap();
        insert_suggestion_in(&j, "readline", Some(a.clone()), None);
        // A pending "readline" in closure A must not suppress emission
        // of "readline" in closure B -- each closure expands its own
        // deps independently.
        assert!(j.active_suggestion_exists_in_closure(&a, "readline").unwrap());
        assert!(!j.active_suggestion_exists_in_closure(&b, "readline").unwrap());
        assert!(!j.pending_suggestion_exists_in_closure(&b, "readline").unwrap());
    }

    // ---- list_blocked_targets_with_dep_hints ----
    //
    // Helper: seed a blocked target with a recipe_path + one or
    // more derived suggestions in the given state.
    fn seed_blocked_target_with_hint(
        j: &Journal,
        c: &ClosureId,
        target_name: &str,
        hint_name: &str,
        hint_state: SuggestionState,
    ) -> (TargetId, BlockId, AttemptId) {
        let t = j
            .insert_target(&NewTarget {
                closure_id: c.clone(),
                name: target_name.into(),
                upstream: format!("https://example.com/{target_name}.tar.gz"),
                topo_rank: 0,
                recipe_path: Some(format!("/abs/path/{target_name}")),
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: format!("/abs/path/{target_name}"),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(
            &a,
            AttemptVerdict::FailCompile,
            Some("see log"),
            Some("/tmp/x.log"),
        )
        .unwrap();
        let sid = j
            .insert_suggestion(&NewSeedSuggestion {
                name: hint_name.into(),
                detail: format!("missing {hint_name}"),
                source_kind: SuggestionSource::AttemptDep,
                source_attempt_id: Some(a.clone()),
                confidence: SuggestionConfidence::High,
                version: None,
                closure_id: Some(c.clone()),
                derived_from_rule_id: None,
            })
            .unwrap();
        if !matches!(hint_state, SuggestionState::Pending) {
            // Move to the requested non-pending state via the
            // appropriate decide path.
            match hint_state {
                SuggestionState::Accepted => {
                    j.accept_suggestion(&sid, "test", None).unwrap();
                }
                SuggestionState::Rejected => {
                    j.reject_suggestion(&sid, "test", None).unwrap();
                }
                SuggestionState::Snoozed => {
                    j.decide_suggestion(&sid, SuggestionState::Snoozed, "test", None)
                        .unwrap();
                }
                SuggestionState::Pending => unreachable!(),
            }
        }
        let bid = j
            .open_block(&NewBlock {
                target_id: Some(t.clone()),
                closure_id: None,
                kind: BlockKind::NovelFailure,
                summary: format!("scratch build of {target_name} failed"),
                detail: "...".into(),
                attempts_ladder: format!("[\"{}\"]", a.as_str()),
                waiting_for_target_id: None,
            })
            .unwrap();
        (t, bid, a)
    }

    #[test]
    fn list_blocked_targets_with_dep_hints_returns_one_row_per_target() {
        let j = open();
        let c = seed_closure(&j);
        let (tid, bid, _att) =
            seed_blocked_target_with_hint(&j, &c, "bar", "foo", SuggestionState::Pending);
        let rows = j.list_blocked_targets_with_dep_hints().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].target_id, tid);
        assert_eq!(rows[0].block_id, bid);
        assert_eq!(rows[0].recipe_path, "/abs/path/bar");
        assert_eq!(rows[0].hinted_dep_names, vec!["foo".to_string()]);
    }

    #[test]
    fn list_blocked_targets_with_dep_hints_aggregates_multiple_names_sorted() {
        let j = open();
        let c = seed_closure(&j);
        let (tid, _bid, att) =
            seed_blocked_target_with_hint(&j, &c, "baz", "foo", SuggestionState::Pending);
        // Add a second suggestion linked to the same attempt.
        j.insert_suggestion(&NewSeedSuggestion {
            name: "bar".into(),
            detail: "missing bar".into(),
            source_kind: SuggestionSource::AttemptDep,
            source_attempt_id: Some(att),
            confidence: SuggestionConfidence::High,
            version: None,
            closure_id: None,
            derived_from_rule_id: None,
        })
        .unwrap();
        let rows = j.list_blocked_targets_with_dep_hints().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].target_id, tid);
        // ORDER BY s.name ASC -> alphabetical.
        assert_eq!(
            rows[0].hinted_dep_names,
            vec!["bar".to_string(), "foo".to_string()]
        );
    }

    #[test]
    fn list_blocked_targets_with_dep_hints_excludes_rejected_suggestions() {
        // Operator's explicit "no" must keep the suggestion out of
        // the sweep -- the rinse/repeat loop should never override
        // a human decision.
        let j = open();
        let c = seed_closure(&j);
        let _ =
            seed_blocked_target_with_hint(&j, &c, "bar", "foo", SuggestionState::Rejected);
        let rows = j.list_blocked_targets_with_dep_hints().unwrap();
        assert!(rows.is_empty());
    }

    #[test]
    fn list_blocked_targets_with_dep_hints_includes_pending_accepted_snoozed() {
        let j = open();
        let c = seed_closure(&j);
        let _ =
            seed_blocked_target_with_hint(&j, &c, "bar", "foo", SuggestionState::Pending);
        let _ =
            seed_blocked_target_with_hint(&j, &c, "baz", "qux", SuggestionState::Accepted);
        let _ =
            seed_blocked_target_with_hint(&j, &c, "quux", "wibble", SuggestionState::Snoozed);
        let rows = j.list_blocked_targets_with_dep_hints().unwrap();
        assert_eq!(rows.len(), 3, "got {rows:?}");
    }

    #[test]
    fn list_blocked_targets_with_dep_hints_excludes_non_blocked_targets() {
        // A pending or building target shouldn't appear -- only the
        // blocked rinse/repeat targets are sweep candidates.
        let j = open();
        let c = seed_closure(&j);
        let t = j
            .insert_target(&NewTarget {
                closure_id: c.clone(),
                name: "active".into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some("/abs/active".into()),
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: "/abs/active".into(),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(
            &a,
            AttemptVerdict::FailCompile,
            Some("x"),
            Some("/tmp/x.log"),
        )
        .unwrap();
        j.insert_suggestion(&NewSeedSuggestion {
            name: "needle".into(),
            detail: "x".into(),
            source_kind: SuggestionSource::AttemptDep,
            source_attempt_id: Some(a),
            confidence: SuggestionConfidence::High,
            version: None,
            closure_id: None,
            derived_from_rule_id: None,
        })
        .unwrap();
        // Target stays in default state (Pending) -- no open_block.
        let rows = j.list_blocked_targets_with_dep_hints().unwrap();
        assert!(rows.is_empty());
    }

    #[test]
    fn decide_suggestion_refuses_pending() {
        let j = open();
        let id = insert_basic_suggestion(&j, "readline");
        let err = j.decide_suggestion(&id, SuggestionState::Pending, "auke", None).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }));
    }

    #[test]
    fn decide_suggestion_refuses_re_decide() {
        let j = open();
        let id = insert_basic_suggestion(&j, "readline");
        j.accept_suggestion(&id, "auke", None).unwrap();
        let err = j.reject_suggestion(&id, "auke", None).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }));
    }

    #[test]
    fn suggestion_version_round_trips() {
        let j = open();
        let id = j.insert_suggestion(&NewSeedSuggestion {
            name: "m4".into(),
            detail: "upstream-watcher noticed m4 1.4.20".into(),
            source_kind: SuggestionSource::UpstreamBump,
            source_attempt_id: None,
            confidence: SuggestionConfidence::High,
            closure_id: None,
            derived_from_rule_id: None,
            version: Some("1.4.20".into()),
        }).unwrap();
        let got = j.get_suggestion(&id).unwrap().unwrap();
        assert_eq!(got.source_kind, SuggestionSource::UpstreamBump);
        assert_eq!(got.version.as_deref(), Some("1.4.20"));
        // Listing surfaces the column too.
        let pending = j.list_suggestions_by_state(SuggestionState::Pending).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].version.as_deref(), Some("1.4.20"));
    }

    #[test]
    fn suggestion_without_version_is_none() {
        let j = open();
        let id = insert_basic_suggestion(&j, "readline");
        let got = j.get_suggestion(&id).unwrap().unwrap();
        assert!(got.version.is_none());
    }

    #[test]
    fn a_promotion_intent_finishes_with_the_commit_that_carried_it() {
        let j = open();
        let c = seed_closure(&j);
        let (tid, pid) = seed_accepted(&j, &c, "zlib");
        j.begin_promotions(&[(tid.clone(), pid)], "common", "abc123").unwrap();

        let open_rows = j.committing_promotions().unwrap();
        assert_eq!(open_rows.len(), 1);
        assert_eq!(open_rows[0].registry, "common");
        assert_eq!(open_rows[0].head_before, "abc123");
        assert_eq!(open_rows[0].state, PromotionState::Committing);
        assert!(open_rows[0].commit_sha.is_none());

        j.finish_promotions(&[tid.clone()], Some("deadbeef")).unwrap();
        assert!(j.committing_promotions().unwrap().is_empty());
        let row = j.promotion_for_target(&tid).unwrap().unwrap();
        assert_eq!(row.state, PromotionState::Committed);
        assert_eq!(row.commit_sha.as_deref(), Some("deadbeef"));
        assert_eq!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Promoted
        );
    }

    #[test]
    fn an_aborted_promotion_leaves_the_target_retryable() {
        let j = open();
        let c = seed_closure(&j);
        let (tid, pid) = seed_accepted(&j, &c, "zlib");
        j.begin_promotions(&[(tid.clone(), pid)], "common", "abc123").unwrap();
        j.abort_promotion(&tid).unwrap();

        assert!(j.committing_promotions().unwrap().is_empty());
        assert_eq!(
            j.promotion_for_target(&tid).unwrap().unwrap().state,
            PromotionState::Aborted
        );
        assert_eq!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Accepted,
            "nothing committed, so the acceptance still stands"
        );
    }

    #[test]
    fn a_retried_promotion_starts_from_the_head_it_actually_saw() {
        let j = open();
        let c = seed_closure(&j);
        let (tid, pid) = seed_accepted(&j, &c, "zlib");
        j.begin_promotions(&[(tid.clone(), pid.clone())], "common", "old").unwrap();
        j.abort_promotion(&tid).unwrap();
        j.begin_promotions(&[(tid.clone(), pid)], "common", "new").unwrap();

        let row = j.promotion_for_target(&tid).unwrap().unwrap();
        assert_eq!(row.head_before, "new");
        assert_eq!(row.state, PromotionState::Committing);
    }

    #[test]
    fn a_revert_refuses_while_the_promotion_is_mid_commit() {
        // The target is still `accepted` at this point, so the state
        // check cannot see the hazard: a commit may already exist.
        let j = open();
        let c = seed_closure(&j);
        let (tid, pid) = seed_accepted(&j, &c, "zlib");
        j.begin_promotions(&[(tid.clone(), pid)], "common", "abc123").unwrap();

        let err = j.revert_acceptance(&tid, "auke", None).unwrap_err();
        assert!(format!("{err}").contains("mid-promotion"), "{err}");
        assert_eq!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Accepted
        );

        // Once it is resolved either way, the revert is available again.
        j.abort_promotion(&tid).unwrap();
        j.revert_acceptance(&tid, "auke", None).unwrap();
        assert_eq!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Proposed
        );
    }

    #[test]
    fn reopen_does_not_rerun_the_initial_schema() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("journal.sqlite");
        Journal::open_or_init(&path)
            .unwrap()
            .conn()
            .execute_batch("DROP TABLE rule_applications")
            .unwrap();
        let j = Journal::open_or_init(&path).unwrap();
        let back: bool = j
            .conn()
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'rule_applications')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!back);
        let fk: i64 = j.conn().query_row("PRAGMA foreign_keys", [], |r| r.get(0)).unwrap();
        assert_eq!(fk, 1);
    }

    #[test]
    fn schema_version_is_twenty_six() {
        // Pins the literal current schema number so an
        // accidentally-dropped migration would surface as a test
        // failure rather than silent drift.
        let j = open();
        assert_eq!(j.schema_version().unwrap(), Some(26));
    }

    #[test]
    fn source_attestation_round_trips_and_replaces() {
        let j = open();
        assert!(j.source_attestation("deadbeef", "main").unwrap().is_none());

        j.record_source_attestation(&SourceAttestationRow {
            sha256: "deadbeef".into(),
            source_name: "main".into(),
            verified_by: "gpg".into(),
            key_fpr: "AAAA".into(),
            sig_created: Some("2026-01-04T00:00:00+00:00".into()),
            target_id: Some("t-1".into()),
        })
        .unwrap();

        let got = j.source_attestation("deadbeef", "main").unwrap().unwrap();
        assert_eq!(got.key_fpr, "AAAA");
        assert_eq!(got.verified_by, "gpg");
        assert_eq!(got.target_id.as_deref(), Some("t-1"));

        // Re-verifying the same bytes REPLACEs (newest key/fpr wins),
        // content-keyed by (sha256, source_name) -- no duplicate row.
        j.record_source_attestation(&SourceAttestationRow {
            sha256: "deadbeef".into(),
            source_name: "main".into(),
            verified_by: "gpg".into(),
            key_fpr: "BBBB".into(),
            sig_created: None,
            target_id: None,
        })
        .unwrap();
        let got = j.source_attestation("deadbeef", "main").unwrap().unwrap();
        assert_eq!(got.key_fpr, "BBBB");
        assert!(got.sig_created.is_none());
        let n: i64 = j
            .conn()
            .query_row("SELECT COUNT(*) FROM source_attestations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn attestation_by_sha256_finds_regardless_of_source_name() {
        let j = open();
        assert!(j.attestation_by_sha256("feedface").unwrap().is_none());
        j.record_source_attestation(&SourceAttestationRow {
            sha256: "feedface".into(),
            source_name: "gmp".into(),
            verified_by: "gpg".into(),
            key_fpr: "FPR".into(),
            sig_created: Some("2026-01-04T00:00:00+00:00".into()),
            target_id: None,
        })
        .unwrap();
        // The dispatch path joins by sha256 alone -- source name need not
        // match the caller's.
        let got = j.attestation_by_sha256("feedface").unwrap().unwrap();
        assert_eq!(got.key_fpr, "FPR");
        assert_eq!(got.source_name, "gmp");
    }

    #[test]
    fn list_suggestions_by_state_filters() {
        let j = open();
        let a = insert_basic_suggestion(&j, "a");
        let _b = insert_basic_suggestion(&j, "b");
        j.accept_suggestion(&a, "auke", None).unwrap();
        let pending = j.list_suggestions_by_state(SuggestionState::Pending).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].name, "b");
        let accepted = j.list_suggestions_by_state(SuggestionState::Accepted).unwrap();
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].name, "a");
    }

    #[test]
    fn accept_derived_suggestion_bumps_rule_successes() {
        let j = open();
        // Insert a classification rule.
        let rid = j
            .insert_rule(&NewKnowledgeRule {
                slug: "test-rule".into(),
                description: "".into(),
                condition: r#"{"verdict":"fail_link","log_match":"x"}"#.into(),
                mutation: r#"{"emit_suggestion":{"name_template":"x"}}"#.into(),
                budget_class: None,
                kind: Some(RuleKind::Classification),
                derived_from_block_id: None,
            })
            .unwrap();
        // Emit a suggestion linked to the rule.
        let sid = j
            .insert_suggestion(&NewSeedSuggestion {
                name: "readline".into(),
                detail: "".into(),
                source_kind: SuggestionSource::AttemptDep,
                source_attempt_id: None,
                confidence: SuggestionConfidence::High,
                version: None,
                closure_id: None,
                derived_from_rule_id: Some(rid.clone()),
            })
            .unwrap();
        // Counters start at zero.
        let before = j.get_rule(&rid).unwrap().unwrap();
        assert_eq!(before.successes, 0);
        assert_eq!(before.failures, 0);
        // Accept -> successes++.
        j.accept_suggestion(&sid, "tui", None).unwrap();
        let after = j.get_rule(&rid).unwrap().unwrap();
        assert_eq!(after.successes, 1);
        assert_eq!(after.failures, 0);
    }

    #[test]
    fn reject_derived_suggestion_bumps_rule_failures() {
        let j = open();
        let rid = j
            .insert_rule(&NewKnowledgeRule {
                slug: "test-rule".into(),
                description: "".into(),
                condition: r#"{"verdict":"fail_link","log_match":"x"}"#.into(),
                mutation: r#"{"emit_suggestion":{"name_template":"x"}}"#.into(),
                budget_class: None,
                kind: Some(RuleKind::Classification),
                derived_from_block_id: None,
            })
            .unwrap();
        let sid = j
            .insert_suggestion(&NewSeedSuggestion {
                name: "readline".into(),
                detail: "".into(),
                source_kind: SuggestionSource::AttemptDep,
                source_attempt_id: None,
                confidence: SuggestionConfidence::High,
                version: None,
                closure_id: None,
                derived_from_rule_id: Some(rid.clone()),
            })
            .unwrap();
        j.reject_suggestion(&sid, "tui", Some("not actually missing")).unwrap();
        let after = j.get_rule(&rid).unwrap().unwrap();
        assert_eq!(after.successes, 0);
        assert_eq!(after.failures, 1);
    }

    #[test]
    fn decide_undirived_suggestion_does_not_touch_any_rule() {
        // A suggestion without a derived_from_rule_id must not
        // cause any rule counter to change. (Guard against an
        // accidental UPDATE-all in decide_suggestion.)
        let j = open();
        let rid = j
            .insert_rule(&NewKnowledgeRule {
                slug: "untouched".into(),
                description: "".into(),
                condition: r#"{"verdict":"fail_link","log_match":"x"}"#.into(),
                mutation: r#"{"emit_suggestion":{"name_template":"x"}}"#.into(),
                budget_class: None,
                kind: Some(RuleKind::Classification),
                derived_from_block_id: None,
            })
            .unwrap();
        let sid = insert_basic_suggestion(&j, "ncurses");
        j.accept_suggestion(&sid, "tui", None).unwrap();
        let r = j.get_rule(&rid).unwrap().unwrap();
        assert_eq!(r.successes, 0);
        assert_eq!(r.failures, 0);
    }

    #[test]
    fn list_accepted_suggestions_for_name_filters_by_name_and_state() {
        let j = open();
        let s1 = insert_basic_suggestion(&j, "readline");
        let s2 = insert_basic_suggestion(&j, "readline");
        let s3 = insert_basic_suggestion(&j, "readline");
        let s_other = insert_basic_suggestion(&j, "ncurses");
        j.accept_suggestion(&s1, "auke", None).unwrap();
        j.accept_suggestion(&s2, "auke", None).unwrap();
        // s3 stays pending; s_other accepted but different name.
        let _ = s3;
        j.accept_suggestion(&s_other, "auke", None).unwrap();

        let hits = j.list_accepted_suggestions_for_name("readline").unwrap();
        assert_eq!(hits.len(), 2, "only accepted readline suggestions");
        assert!(hits.iter().all(|s| s.name == "readline"));
        assert!(hits.iter().all(|s| s.state == SuggestionState::Accepted));

        let empty = j.list_accepted_suggestions_for_name("nothing-matches").unwrap();
        assert!(empty.is_empty());
    }

    // ---- curation_rules ----

    fn add_deny_rule(
        j: &Journal,
        slug: &str,
        match_type: CurationMatchType,
        pattern: &str,
    ) -> (CurationRuleId, u64) {
        j.insert_curation_rule(&NewCurationRule {
            slug: slug.into(),
            kind: CurationRuleKind::Deny,
            match_type,
            pattern: pattern.into(),
            reason: format!("test reason for {slug}"),
            created_by: "auke".into(),
        })
        .unwrap()
    }

    #[test]
    fn curation_rule_round_trips() {
        let j = open();
        let (id, retro) = add_deny_rule(&j, "deny-qt", CurationMatchType::Prefix, "qt");
        assert_eq!(retro, 0);
        let got = j.get_curation_rule(&id).unwrap().unwrap();
        assert_eq!(got.slug, "deny-qt");
        assert_eq!(got.kind, CurationRuleKind::Deny);
        assert_eq!(got.match_type, CurationMatchType::Prefix);
        assert_eq!(got.state, CurationRuleState::Active);
        assert_eq!(got.created_by, "auke");
    }

    #[test]
    fn curation_rule_unique_slug_rejects_duplicate() {
        let j = open();
        let _ = add_deny_rule(&j, "deny-qt", CurationMatchType::Prefix, "qt");
        let err = j.insert_curation_rule(&NewCurationRule {
            slug: "deny-qt".into(),
            kind: CurationRuleKind::Deny,
            match_type: CurationMatchType::Prefix,
            pattern: "qt".into(),
            reason: "dup".into(),
            created_by: "auke".into(),
        }).unwrap_err();
        // UNIQUE violation surfaces as the rusqlite error variant.
        assert!(format!("{err:?}").contains("UNIQUE") || format!("{err}").contains("UNIQUE"));
    }

    #[test]
    fn list_curation_rules_orders_by_creation() {
        let j = open();
        let _ = add_deny_rule(&j, "first",  CurationMatchType::Exact, "a");
        let _ = add_deny_rule(&j, "second", CurationMatchType::Exact, "b");
        let all = j.list_curation_rules(None).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].slug, "first");
        assert_eq!(all[1].slug, "second");
    }

    #[test]
    fn list_curation_rules_filters_by_state() {
        let j = open();
        let (id_a, _) = add_deny_rule(&j, "a", CurationMatchType::Exact, "a");
        let _        = add_deny_rule(&j, "b", CurationMatchType::Exact, "b");
        j.retire_curation_rule(&id_a, "auke", "not needed").unwrap();
        let active  = j.list_curation_rules(Some(CurationRuleState::Active)).unwrap();
        let retired = j.list_curation_rules(Some(CurationRuleState::Retired)).unwrap();
        assert_eq!(active.iter().map(|r| r.slug.as_str()).collect::<Vec<_>>(), vec!["b"]);
        assert_eq!(retired.iter().map(|r| r.slug.as_str()).collect::<Vec<_>>(), vec!["a"]);
    }

    #[test]
    fn retire_curation_rule_records_audit() {
        let j = open();
        let (id, _) = add_deny_rule(&j, "x", CurationMatchType::Exact, "y");
        let after = j.retire_curation_rule(&id, "auke", "decided otherwise").unwrap();
        assert_eq!(after.state, CurationRuleState::Retired);
        assert_eq!(after.retired_by.as_deref(), Some("auke"));
        assert_eq!(after.retired_note.as_deref(), Some("decided otherwise"));
        assert!(after.retired_at.is_some());
    }

    #[test]
    fn retire_curation_rule_refuses_re_retire() {
        let j = open();
        let (id, _) = add_deny_rule(&j, "x", CurationMatchType::Exact, "y");
        j.retire_curation_rule(&id, "auke", "once").unwrap();
        let err = j.retire_curation_rule(&id, "auke", "twice").unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }));
    }

    #[test]
    fn curation_rule_matches_for_each_match_type() {
        let exact = CurationRule {
            id: "x".into(),
            slug: "s".into(),
            kind: CurationRuleKind::Deny,
            match_type: CurationMatchType::Exact,
            pattern: "qtbase".into(),
            reason: String::new(),
            state: CurationRuleState::Active,
            created_at: String::new(),
            created_by: String::new(),
            retired_at: None,
            retired_by: None,
            retired_note: None,
        };
        assert!( exact.matches("qtbase"));
        assert!(!exact.matches("qtbase-dev"));
        assert!(!exact.matches("libqtbase"));

        let prefix = CurationRule { match_type: CurationMatchType::Prefix, pattern: "qt".into(), ..exact.clone() };
        assert!( prefix.matches("qtbase"));
        assert!( prefix.matches("qt6"));
        assert!(!prefix.matches("libqt"));

        let sub = CurationRule { match_type: CurationMatchType::Substring, pattern: "-systemd".into(), ..exact };
        assert!( sub.matches("foo-systemd-shim"));
        assert!( sub.matches("-systemd"));
        assert!(!sub.matches("systemd"));      // missing dash, no match
        assert!(!sub.matches("foosystemd"));
    }

    // ---- curation auto-rejection at insert ----

    #[test]
    fn insert_suggestion_auto_rejects_on_deny_match() {
        let j = open();
        let _ = add_deny_rule(&j, "deny-qt", CurationMatchType::Prefix, "qt");
        let id = insert_basic_suggestion(&j, "qtbase");
        let got = j.get_suggestion(&id).unwrap().unwrap();
        assert_eq!(got.state, SuggestionState::Rejected);
        assert_eq!(got.decided_by.as_deref(), Some("auto-curation:deny-qt"));
        assert_eq!(got.decision_note.as_deref(), Some("test reason for deny-qt"));
        assert!(got.decided_at.is_some());
    }

    #[test]
    fn insert_suggestion_no_rule_keeps_pending() {
        let j = open();
        let _ = add_deny_rule(&j, "deny-qt", CurationMatchType::Prefix, "qt");
        let id = insert_basic_suggestion(&j, "readline");
        let got = j.get_suggestion(&id).unwrap().unwrap();
        assert_eq!(got.state, SuggestionState::Pending);
        assert!(got.decided_at.is_none());
        assert!(got.decided_by.is_none());
    }

    #[test]
    fn insert_suggestion_retired_rule_does_not_match() {
        let j = open();
        let (id, _) = add_deny_rule(&j, "deny-qt", CurationMatchType::Prefix, "qt");
        j.retire_curation_rule(&id, "auke", "reconsidered").unwrap();
        let sid = insert_basic_suggestion(&j, "qtbase");
        let got = j.get_suggestion(&sid).unwrap().unwrap();
        assert_eq!(got.state, SuggestionState::Pending,
            "retired rule should not gate insert");
    }

    #[test]
    fn insert_suggestion_first_match_wins() {
        let j = open();
        let _ = add_deny_rule(&j, "first",  CurationMatchType::Substring, "qt");
        let _ = add_deny_rule(&j, "second", CurationMatchType::Prefix,    "qtbase");
        let id = insert_basic_suggestion(&j, "qtbase");
        let got = j.get_suggestion(&id).unwrap().unwrap();
        // "first" was created earlier so it wins -- ordering by
        // created_at ASC is the rule of record.
        assert_eq!(got.decided_by.as_deref(), Some("auto-curation:first"));
    }

    // ---- retroactive application ----

    #[test]
    fn new_rule_retroactively_rejects_existing_pending() {
        let j = open();
        let qtbase = insert_basic_suggestion(&j, "qtbase");
        let readline = insert_basic_suggestion(&j, "readline");
        let qt6 = insert_basic_suggestion(&j, "qt6");
        let (_, retro) = add_deny_rule(&j, "deny-qt", CurationMatchType::Prefix, "qt");
        assert_eq!(retro, 2, "should have rejected qtbase and qt6");
        assert_eq!(j.get_suggestion(&qtbase).unwrap().unwrap().state,   SuggestionState::Rejected);
        assert_eq!(j.get_suggestion(&qt6).unwrap().unwrap().state,      SuggestionState::Rejected);
        assert_eq!(j.get_suggestion(&readline).unwrap().unwrap().state, SuggestionState::Pending);
    }

    #[test]
    fn retroactive_skips_already_decided_rows() {
        let j = open();
        let s = insert_basic_suggestion(&j, "qtbase");
        j.accept_suggestion(&s, "auke", Some("explicit accept")).unwrap();
        let (_, retro) = add_deny_rule(&j, "deny-qt", CurationMatchType::Prefix, "qt");
        assert_eq!(retro, 0);
        let got = j.get_suggestion(&s).unwrap().unwrap();
        assert_eq!(got.state, SuggestionState::Accepted,
            "explicit accept must not be reverted by retroactive curation");
    }

    // ---- force-accept (override of auto-rejection) ----

    #[test]
    fn accept_suggestion_force_overrides_auto_rejection() {
        let j = open();
        let _ = add_deny_rule(&j, "deny-qt", CurationMatchType::Prefix, "qt");
        let id = insert_basic_suggestion(&j, "qtbase");
        // Insert lands as rejected; force flips it to accepted.
        let after = j.accept_suggestion_force(&id, "auke", Some("one-off exception")).unwrap();
        assert_eq!(after.state, SuggestionState::Accepted);
        assert_eq!(after.decided_by.as_deref(), Some("auke"),
            "operator attribution replaces auto-curation:<slug>");
        assert_eq!(after.decision_note.as_deref(), Some("one-off exception"));
    }

    #[test]
    fn accept_suggestion_force_also_works_on_pending() {
        let j = open();
        let id = insert_basic_suggestion(&j, "readline");
        let after = j.accept_suggestion_force(&id, "auke", None).unwrap();
        assert_eq!(after.state, SuggestionState::Accepted);
    }

    #[test]
    fn accept_suggestion_force_refuses_already_accepted() {
        let j = open();
        let id = insert_basic_suggestion(&j, "readline");
        j.accept_suggestion(&id, "auke", None).unwrap();
        let err = j.accept_suggestion_force(&id, "auke", None).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }));
    }

    #[test]
    fn accept_suggestion_strict_refuses_auto_rejected_row() {
        // The non-force accept_suggestion must NOT silently override
        // an auto-curation rejection -- that's the whole point of
        // requiring callers to opt into force.
        let j = open();
        let _ = add_deny_rule(&j, "deny-qt", CurationMatchType::Prefix, "qt");
        let id = insert_basic_suggestion(&j, "qtbase");
        let err = j.accept_suggestion(&id, "auke", None).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }));
    }

    #[test]
    fn find_first_curation_match_no_rules_returns_none() {
        let j = open();
        assert!(j.find_first_curation_match("qtbase").unwrap().is_none());
    }

    // ---- wait-graph ----

    #[test]
    fn waiting_on_target_block_carries_link() {
        let j = open();
        let c = seed_closure(&j);
        let x = seed_target(&j, &c, "x");
        let y = seed_target(&j, &c, "y");
        let b = j.open_block(&NewBlock {
            target_id: Some(x.clone()),
            closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: "x waits on y".into(),
            detail: "auto".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: Some(y.clone()),
        }).unwrap();
        let got = j.get_block(&b).unwrap().unwrap();
        assert_eq!(got.kind, BlockKind::WaitingOnTarget);
        assert_eq!(got.waiting_for_target_id, Some(y));
        let x_after = j.get_target(&x).unwrap().unwrap();
        assert_eq!(x_after.state, TargetState::Blocked);
    }

    #[test]
    fn advance_to_proposed_auto_resolves_waiters() {
        let j = open();
        let c = seed_closure(&j);
        let x = seed_target(&j, &c, "x");
        let y = seed_target(&j, &c, "y");
        let _b = j.open_block(&NewBlock {
            target_id: Some(x.clone()),
            closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: "x waits on y".into(),
            detail: "auto".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: Some(y.clone()),
        }).unwrap();
        // y reaches Proposed -- x should auto-return to Pending
        // so the runner's pick_next_target picks it up on the
        // next iteration.
        j.advance_target_state(&y, TargetState::Proposed).unwrap();
        let x_after = j.get_target(&x).unwrap().unwrap();
        assert_eq!(x_after.state, TargetState::Pending);
        assert!(x_after.blocked_on.is_none());
    }

    #[test]
    fn resolve_satisfied_peer_holds_heals_a_hold_created_after_peer_published() {
        let j = open();
        let c = seed_closure(&j);
        let x = seed_target(&j, &c, "x");
        let y = seed_target(&j, &c, "y");
        // The race: y reaches Proposed FIRST (no waiter yet, so the event is a
        // no-op)...
        j.advance_target_state(&y, TargetState::Proposed).unwrap();
        // ...then x's hold on y is opened -- it missed the event and is stuck.
        j.open_block(&NewBlock {
            target_id: Some(x.clone()),
            closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: "x waits on y".into(),
            detail: "auto".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: Some(y.clone()),
        }).unwrap();
        assert_eq!(j.get_target(&x).unwrap().unwrap().state, TargetState::Blocked);
        assert_eq!(j.resolve_satisfied_peer_holds().unwrap(), 1);
        let x_after = j.get_target(&x).unwrap().unwrap();
        assert_eq!(x_after.state, TargetState::Pending);
        assert!(x_after.blocked_on.is_none());
    }

    #[test]
    fn resolve_satisfied_peer_holds_leaves_holds_whose_peer_is_unpublished() {
        let j = open();
        let c = seed_closure(&j);
        let x = seed_target(&j, &c, "x");
        let y = seed_target(&j, &c, "y"); // y stays unpublished (not Proposed)
        j.open_block(&NewBlock {
            target_id: Some(x.clone()),
            closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: "x waits on y".into(),
            detail: "auto".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: Some(y.clone()),
        }).unwrap();
        assert_eq!(j.resolve_satisfied_peer_holds().unwrap(), 0);
        assert_eq!(j.get_target(&x).unwrap().unwrap().state, TargetState::Blocked);
    }

    #[test]
    fn advance_to_other_state_does_not_resolve_waiters() {
        let j = open();
        let c = seed_closure(&j);
        let x = seed_target(&j, &c, "x");
        let y = seed_target(&j, &c, "y");
        j.open_block(&NewBlock {
            target_id: Some(x.clone()),
            closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: "x waits on y".into(),
            detail: "auto".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: Some(y.clone()),
        }).unwrap();
        j.advance_target_state(&y, TargetState::Building).unwrap();
        let x_after = j.get_target(&x).unwrap().unwrap();
        assert_eq!(x_after.state, TargetState::Blocked); // still blocked
    }

    #[test]
    fn cycle_detection_refuses_direct_cycle() {
        // x waits on y; trying to make y wait on x is a 2-node cycle.
        let j = open();
        let c = seed_closure(&j);
        let x = seed_target(&j, &c, "x");
        let y = seed_target(&j, &c, "y");
        j.open_block(&NewBlock {
            target_id: Some(x.clone()),
            closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: "x waits on y".into(),
            detail: "auto".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: Some(y.clone()),
        }).unwrap();
        let err = j.open_block(&NewBlock {
            target_id: Some(y.clone()),
            closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: "y waits on x".into(),
            detail: "auto".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: Some(x.clone()),
        }).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("cycle"), "{msg}");
    }

    #[test]
    fn cycle_detection_refuses_self_wait() {
        let j = open();
        let c = seed_closure(&j);
        let x = seed_target(&j, &c, "x");
        let err = j.open_block(&NewBlock {
            target_id: Some(x.clone()),
            closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: "x waits on x".into(),
            detail: "auto".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: Some(x),
        }).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("cycle"), "{msg}");
    }

    #[test]
    fn cycle_detection_refuses_indirect_cycle() {
        // x waits on y, y waits on z, z waits on x -> cycle.
        let j = open();
        let c = seed_closure(&j);
        let x = seed_target(&j, &c, "x");
        let y = seed_target(&j, &c, "y");
        let z = seed_target(&j, &c, "z");
        j.open_block(&NewBlock {
            target_id: Some(x.clone()), closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: "".into(), detail: "".into(), attempts_ladder: "[]".into(),
            waiting_for_target_id: Some(y.clone()),
        }).unwrap();
        j.open_block(&NewBlock {
            target_id: Some(y.clone()), closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: "".into(), detail: "".into(), attempts_ladder: "[]".into(),
            waiting_for_target_id: Some(z.clone()),
        }).unwrap();
        let err = j.open_block(&NewBlock {
            target_id: Some(z.clone()), closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: "".into(), detail: "".into(), attempts_ladder: "[]".into(),
            waiting_for_target_id: Some(x),
        }).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }));
    }

    #[test]
    fn non_cycle_waiting_chain_is_allowed() {
        // x waits on y, y waits on z -> ok (no cycle).
        let j = open();
        let c = seed_closure(&j);
        let x = seed_target(&j, &c, "x");
        let y = seed_target(&j, &c, "y");
        let z = seed_target(&j, &c, "z");
        j.open_block(&NewBlock {
            target_id: Some(x), closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: "".into(), detail: "".into(), attempts_ladder: "[]".into(),
            waiting_for_target_id: Some(y.clone()),
        }).unwrap();
        // This must succeed.
        j.open_block(&NewBlock {
            target_id: Some(y), closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: "".into(), detail: "".into(), attempts_ladder: "[]".into(),
            waiting_for_target_id: Some(z),
        }).unwrap();
    }

    // ---- targets.recipe_path ----

    #[test]
    fn insert_target_with_recipe_path_round_trips() {
        let j = open();
        let c = seed_closure(&j);
        let id = j.insert_target(&NewTarget {
            closure_id: c,
            name: "m4".into(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: Some("/abs/recipe".into()),
        }).unwrap();
        let got = j.get_target(&id).unwrap().unwrap();
        assert_eq!(got.recipe_path.as_deref(), Some("/abs/recipe"));
    }

    #[test]
    fn target_attribution_defaults_operator_then_set_round_trips() {
        let j = open();
        let c = seed_closure(&j);
        let id = j.insert_target(&NewTarget {
            closure_id: c,
            name: "m4".into(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: None,
        }).unwrap();
        let row = j.get_target(&id).unwrap().unwrap();
        assert_eq!(row.origin, Origin::Operator);
        assert_eq!(row.cause, None);
        j.set_target_attribution(
            &id,
            &Attribution::new(Origin::CveWatcher, "CVE-2026-0001 [KEV]"),
        )
        .unwrap();
        let row = j.get_target(&id).unwrap().unwrap();
        assert_eq!(row.origin, Origin::CveWatcher);
        assert_eq!(row.cause.as_deref(), Some("CVE-2026-0001 [KEV]"));
    }

    /// A re-file supersedes the whole attribution: an operator redo of
    /// a target a CVE bump once owned must stop claiming the CVE.
    #[test]
    fn set_target_attribution_clears_a_stale_cause() {
        let j = open();
        let c = seed_closure(&j);
        let id = j.insert_target(&NewTarget {
            closure_id: c,
            name: "m4".into(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: None,
        }).unwrap();
        j.set_target_attribution(&id, &Attribution::new(Origin::CveWatcher, "CVE-2026-0001"))
            .unwrap();
        j.set_target_attribution(&id, &Attribution::operator()).unwrap();
        let row = j.get_target(&id).unwrap().unwrap();
        assert_eq!(row.origin, Origin::Operator);
        assert_eq!(row.cause, None);
    }

    #[test]
    fn set_target_attribution_missing_errors() {
        let j = open();
        let err = j
            .set_target_attribution(&TargetId::new(), &Attribution::of(Origin::Converger))
            .unwrap_err();
        assert!(matches!(err, Error::NotImplemented(_)), "got {err:?}");
    }

    // ---- timestamps ----

    #[test]
    fn format_rfc3339_matches_sqlite_strftime_byte_for_byte() {
        let conn = Connection::open_in_memory().unwrap();
        for (secs, nanos) in [
            (1_234_567_890.125_f64, 1_234_567_890_125_000_000_i128),
            (0.0, 0),
            (1_767_225_599.999, 1_767_225_599_999_000_000),
        ] {
            let sqlite: String = conn
                .query_row(
                    "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', ?1, 'unixepoch')",
                    [secs],
                    |row| row.get(0),
                )
                .unwrap();
            let t = time::OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap();
            assert_eq!(format_rfc3339(t), sqlite);
        }
    }

    #[test]
    fn now_rfc3339_shape_is_utc_millis_z() {
        let s = now_rfc3339();
        assert_eq!(s.len(), 24, "got {s:?}");
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[10..11], "T");
        assert_eq!(&s[19..20], ".");
        assert!(s.ends_with('Z'), "got {s:?}");
    }

    // ---- license_scans ----

    fn new_license_scan(recipe: &str, shas: &str) -> NewLicenseScan {
        NewLicenseScan {
            recipe_name: recipe.into(),
            source_sha256s: shas.into(),
            scan_id: "01KTDMPGCJ4BF90K8G4N2EREM7".into(),
            aggregate: "BSD-3-Clause".into(),
            unknown_unresolved: 0,
            attached_by: "auke".into(),
            note: None,
            status: LicenseScanStatus::Attached,
            review_reason: None,
            license_hint: None,
        }
    }

    #[test]
    fn license_scan_roundtrip() {
        let j = open();
        let id = j.insert_license_scan(&new_license_scan("libbsd", "aaa,bbb")).unwrap();
        let got = j.license_scan_for("libbsd", "aaa,bbb").unwrap().unwrap();
        assert_eq!(got.id, id);
        assert_eq!(got.recipe_name, "libbsd");
        assert_eq!(got.source_sha256s, "aaa,bbb");
        assert_eq!(got.scan_id, "01KTDMPGCJ4BF90K8G4N2EREM7");
        assert_eq!(got.aggregate, "BSD-3-Clause");
        assert_eq!(got.unknown_unresolved, 0);
        assert_eq!(got.attached_by, "auke");
        assert!(got.note.is_none());
        assert!(!got.attached_at.is_empty());
    }

    #[test]
    fn license_scan_for_misses_on_different_sha_set() {
        // The staleness mechanism: a version bump changes the
        // sha-set, so the old record stops matching.
        let j = open();
        j.insert_license_scan(&new_license_scan("libbsd", "aaa")).unwrap();
        assert!(j.license_scan_for("libbsd", "bbb").unwrap().is_none());
        assert!(j.license_scan_for("libmd", "aaa").unwrap().is_none());
    }

    #[test]
    fn license_scan_duplicate_pair_refused() {
        let j = open();
        j.insert_license_scan(&new_license_scan("libbsd", "aaa")).unwrap();
        let err = j.insert_license_scan(&new_license_scan("libbsd", "aaa")).unwrap_err();
        assert!(format!("{err}").contains("already attached"), "{err}");
        // A different sha-set for the same recipe is fine.
        j.insert_license_scan(&new_license_scan("libbsd", "bbb")).unwrap();
    }

    #[test]
    fn license_scan_empty_sha_set_allowed() {
        // Sourceless recipes (in-tree baselines) attach over "".
        let j = open();
        j.insert_license_scan(&new_license_scan("filesystem", "")).unwrap();
        assert!(j.license_scan_for("filesystem", "").unwrap().is_some());
    }

    #[test]
    fn list_license_scans_for_returns_audit_trail() {
        let j = open();
        j.insert_license_scan(&new_license_scan("libbsd", "aaa")).unwrap();
        j.insert_license_scan(&new_license_scan("libbsd", "bbb")).unwrap();
        j.insert_license_scan(&new_license_scan("libmd", "ccc")).unwrap();
        let rows = j.list_license_scans_for("libbsd").unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.recipe_name == "libbsd"));
    }

    fn needs_review_scan(recipe: &str, shas: &str) -> NewLicenseScan {
        NewLicenseScan {
            status: LicenseScanStatus::NeedsReview,
            review_reason: Some("noassertion".into()),
            aggregate: "NOASSERTION".into(),
            ..new_license_scan(recipe, shas)
        }
    }

    #[test]
    fn license_hint_is_recorded_and_superseded_with_the_verdict() {
        let j = open();
        let id = j
            .insert_license_scan(&NewLicenseScan {
                license_hint: Some("MIT".into()),
                ..needs_review_scan("tonic-prost", "eee")
            })
            .unwrap();
        assert_eq!(j.get_license_scan(&id).unwrap().unwrap().license_hint.as_deref(), Some("MIT"));
        let row = j
            .supersede_license_scan(&id, &crate::rows::SupersedeLicenseScan {
                scan_id: "01NEWSCAN".into(),
                aggregate: "MIT".into(),
                unknown_unresolved: 0,
                attached_by: "license-gaps --rescan".into(),
                status: LicenseScanStatus::Auto,
                review_reason: None,
                license_hint: Some("MIT OR Apache-2.0".into()),
            })
            .unwrap();
        assert_eq!(row.license_hint.as_deref(), Some("MIT OR Apache-2.0"));
    }

    #[test]
    fn license_scan_status_round_trips() {
        let j = open();
        let id = j.insert_license_scan(&needs_review_scan("zlib", "ddd")).unwrap();
        let got = j.get_license_scan(&id).unwrap().unwrap();
        assert_eq!(got.status, LicenseScanStatus::NeedsReview);
        assert_eq!(got.review_reason.as_deref(), Some("noassertion"));
        assert!(got.resolved_by.is_none());
        assert!(got.resolved_at.is_none());
    }

    #[test]
    fn list_license_scans_filters_by_status() {
        let j = open();
        j.insert_license_scan(&new_license_scan("libbsd", "aaa")).unwrap();
        j.insert_license_scan(&needs_review_scan("zlib", "ddd")).unwrap();
        let all = j.list_license_scans(None).unwrap();
        assert_eq!(all.len(), 2);
        let pending = j
            .list_license_scans(Some(LicenseScanStatus::NeedsReview))
            .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].recipe_name, "zlib");
    }

    #[test]
    fn resolve_license_scan_records_curator_decision() {
        let j = open();
        let id = j.insert_license_scan(&needs_review_scan("zlib", "ddd")).unwrap();
        let resolved = j
            .resolve_license_scan(&id, "Zlib", "sofar", Some("upstream COPYING is Zlib"))
            .unwrap();
        assert_eq!(resolved.status, LicenseScanStatus::Resolved);
        assert_eq!(resolved.aggregate, "Zlib");
        assert_eq!(resolved.resolved_by.as_deref(), Some("sofar"));
        assert!(resolved.resolved_at.is_some());
        assert_eq!(resolved.note.as_deref(), Some("upstream COPYING is Zlib"));
    }

    #[test]
    fn supersede_license_scan_replaces_machine_verdict_in_place() {
        let j = open();
        let id = j.insert_license_scan(&needs_review_scan("zlib", "ddd")).unwrap();
        let updated = j
            .supersede_license_scan(&id, &crate::rows::SupersedeLicenseScan {
                scan_id: "01NEWSCAN0000000000000000".into(),
                aggregate: "Zlib".into(),
                unknown_unresolved: 2,
                attached_by: "license-gaps --rescan".into(),
                status: LicenseScanStatus::Auto,
                review_reason: None,
                license_hint: None,
            })
            .unwrap();
        assert_eq!(updated.status, LicenseScanStatus::Auto);
        assert_eq!(updated.aggregate, "Zlib");
        assert_eq!(updated.scan_id, "01NEWSCAN0000000000000000");
        assert_eq!(updated.attached_by, "license-gaps --rescan");
        // The note records what was replaced.
        let note = updated.note.as_deref().unwrap();
        assert!(note.contains("superseded scan 01KTDMPGCJ4BF90K8G4N2EREM7"), "{note}");
        assert!(note.contains("NOASSERTION"), "{note}");
        // Same (recipe, sha-set) key still resolves to the one row.
        let by_key = j.license_scan_for("zlib", "ddd").unwrap().unwrap();
        assert_eq!(by_key.id, updated.id);
    }

    #[test]
    fn supersede_license_scan_refuses_human_and_auto_rows() {
        let j = open();
        let payload = crate::rows::SupersedeLicenseScan {
            scan_id: "01NEWSCAN0000000000000000".into(),
            aggregate: "MIT".into(),
            unknown_unresolved: 0,
            attached_by: "license-gaps --rescan".into(),
            status: LicenseScanStatus::Auto,
            review_reason: None,
            license_hint: None,
        };
        // Resolved = a curator's decision; the machine must not touch it.
        let id = j.insert_license_scan(&needs_review_scan("zlib", "ddd")).unwrap();
        j.resolve_license_scan(&id, "Zlib", "sofar", None).unwrap();
        let err = j.supersede_license_scan(&id, &payload).unwrap_err();
        assert!(format!("{err}").contains("not needs_review"), "{err}");
        // Auto rows don't need a re-scan.
        let auto_id = j
            .insert_license_scan(&NewLicenseScan {
                status: LicenseScanStatus::Auto,
                ..new_license_scan("libbsd", "aaa")
            })
            .unwrap();
        let err = j.supersede_license_scan(&auto_id, &payload).unwrap_err();
        assert!(format!("{err}").contains("not needs_review"), "{err}");
        // Missing id names itself.
        let err = j
            .supersede_license_scan(&LicenseScanId::new(), &payload)
            .unwrap_err();
        assert!(format!("{err}").contains("not found"), "{err}");
    }

    #[test]
    fn resolve_license_scan_refuses_non_needs_review_rows() {
        let j = open();
        // An auto row doesn't need a human; re-deciding it must be
        // a visible re-scan, not a silent overwrite.
        let auto_id = j
            .insert_license_scan(&NewLicenseScan {
                status: LicenseScanStatus::Auto,
                ..new_license_scan("libbsd", "aaa")
            })
            .unwrap();
        let err = j.resolve_license_scan(&auto_id, "MIT", "sofar", None).unwrap_err();
        assert!(format!("{err}").contains("not needs_review"), "{err}");
        // Resolving twice is refused for the same reason.
        let id = j.insert_license_scan(&needs_review_scan("zlib", "ddd")).unwrap();
        j.resolve_license_scan(&id, "Zlib", "sofar", None).unwrap();
        let err = j.resolve_license_scan(&id, "MIT", "sofar", None).unwrap_err();
        assert!(format!("{err}").contains("not needs_review"), "{err}");
        // And a missing id names itself.
        let ghost = LicenseScanId::new();
        let err = j.resolve_license_scan(&ghost, "MIT", "sofar", None).unwrap_err();
        assert!(format!("{err}").contains("not found"), "{err}");
    }
}
