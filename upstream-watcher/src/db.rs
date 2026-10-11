//! The watch registry + monitoring state, in SQLite.
//!
//! One file (`data/upstream-watcher/upstreams.db`) is the single
//! source of truth, replacing the hand-maintained watch-config TOML
//! and the per-upstream `<name>.toml` / `status/<name>.toml` sprawl.
//! Watch-by-default: a row exists for every registry recipe (the
//! backfill reconcile keeps it so), and coverage is opt-out
//! (`state = disabled | unwatchable`), never opt-in. See
//! `docs/components/upstream-watcher.md`.
//!
//! Mirrors the designer's migration idiom: an embedded
//! `migrations/NNNN_*.sql` array tracked by a `schema_version` table,
//! a single owned [`Connection`], WAL + foreign_keys pragmas.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::Error;

pub const SCHEMA_VERSION: i64 = 9;

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_initial.sql")),
    (2, include_str!("../migrations/0002_events.sql")),
    (3, include_str!("../migrations/0003_regeneration.sql")),
    (4, include_str!("../migrations/0004_base_release.sql")),
    (5, include_str!("../migrations/0005_version_transforms.sql")),
    (6, include_str!("../migrations/0006_rust_managed.sql")),
    (7, include_str!("../migrations/0007_rust_root.sql")),
    (8, include_str!("../migrations/0008_last_success.sql")),
    (9, include_str!("../migrations/0009_rust_member.sql")),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub at: u64,
    pub outcome: String,
    pub detail: String,
}

/// Whether a row is polled, or one of the opt-out / managed states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchState {
    /// Polled on its interval.
    Watched,
    /// No upstream the watcher can infer (source-less synthetic
    /// package); surfaced for a curator to assign a backend or disable.
    Unwatchable,
    /// A curator turned watching off, with a reason; never polls.
    Disabled,
    /// An interior Rust crate library (a `rust-*` recipe): its version is
    /// derived from a consumer root's `Cargo.lock` via `rust_plan`, never
    /// a crates.io "latest". Never polled; covered, not drift. See
    /// `docs/design/rust-packaging.md`.
    RustManaged,
}

impl WatchState {
    pub fn as_str(self) -> &'static str {
        match self {
            WatchState::Watched => "watched",
            WatchState::Unwatchable => "unwatchable",
            WatchState::Disabled => "disabled",
            WatchState::RustManaged => "rustmanaged",
        }
    }

    /// Display only: an unknown value reads as Watched here, but polling
    /// and overwrites select on the exact stored string in SQL.
    fn parse(s: &str) -> WatchState {
        match s {
            "unwatchable" => WatchState::Unwatchable,
            "disabled" => WatchState::Disabled,
            "rustmanaged" => WatchState::RustManaged,
            _ => WatchState::Watched,
        }
    }
}

/// How a row's backend was decided -- the axis `make export` filters on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowSource {
    /// Inferred by the backfill reconcile; rebuilt per machine, not
    /// exported.
    Auto,
    /// Operator-assigned (a backend override, an Anitya remap); carried
    /// by `make export`.
    Manual,
}

impl RowSource {
    pub fn as_str(self) -> &'static str {
        match self {
            RowSource::Auto => "auto",
            RowSource::Manual => "manual",
        }
    }

    fn parse(s: &str) -> RowSource {
        match s {
            "manual" => RowSource::Manual,
            _ => RowSource::Auto,
        }
    }
}

/// One registry recipe's complete watch + monitoring state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamRow {
    pub name: String,
    pub state: WatchState,
    /// `github` | `anitya` | `index` | `cratesio` | `metacpan` | `none`.
    pub backend: String,
    pub backend_param: Option<String>,
    pub backend_extra: Option<String>,
    pub track: Option<String>,
    pub closure: Option<String>,
    pub poll_interval: Option<u64>,
    pub api_base: Option<String>,
    pub source: RowSource,
    pub disable_reason: Option<String>,
    pub recipe_dir: String,
    pub added_at: String,
    pub last_seen: Option<String>,
    pub last_poll: Option<u64>,
    /// Unix secs of the last poll that actually reached the upstream and
    /// determined a version. Unlike `last_poll` it does not advance on a
    /// hard error, so it is the staleness signal curation ranks on.
    pub last_success: Option<u64>,
    pub outcome: Option<String>,
    pub detail: Option<String>,
    pub flagged: bool,
    pub consecutive_failures: u32,
    pub available: Option<String>,
    pub behind_since: Option<u64>,
    pub target: Option<String>,
    /// Canonical recipe-body hash at the last successful candidate
    /// generation; null when no candidate is in flight. A mismatch with
    /// the current canonical body marks the in-flight candidate stale.
    pub base_recipe_hash: Option<String>,
    /// Curator's manual "re-emit this candidate" flag; honored and
    /// cleared by the watcher on its next poll.
    pub regenerate_requested: bool,
    /// Release the in-flight candidate was stamped with; a regenerate
    /// re-submits at `base_release + 1`. None when none is in flight.
    pub base_release: Option<u32>,
    /// Optional per-recipe Lua snippet packing a dotted version into the
    /// url's form (sqlite `3.53.2` -> `3530200`); feeds the bump deriver.
    pub pack: Option<String>,
    /// Optional per-recipe Lua snippet unpacking the url's form back to
    /// dotted; the reverse of `pack`, for an upstream reporting packed.
    pub unpack: Option<String>,
    /// A Rust *root* application (builds with the rustcrate probe, not a
    /// `rust-*` interior crate): on a new release its whole crate closure
    /// is regenerated from its Cargo.lock via rust_plan, rather than a
    /// version-bump candidate. Populated at reconcile from the recipe's
    /// `[probes] preferred`.
    pub rust_root: bool,
    /// Which workspace member of the release tarball to plan, for a
    /// `rust_root` whose root manifest is a virtual workspace (or whose
    /// member name does not follow from the recipe name). Null derives it.
    pub rust_member: Option<String>,
}

impl UpstreamRow {
    /// A freshly discovered row: identity + backend + state, everything
    /// else at its empty default. The backfill inserts these; an
    /// existing row is never overwritten by one (see
    /// [`Db::insert_if_absent`]).
    pub fn discovered(
        name: impl Into<String>,
        recipe_dir: impl Into<String>,
        state: WatchState,
        backend: impl Into<String>,
        backend_param: Option<String>,
        backend_extra: Option<String>,
        added_at: impl Into<String>,
    ) -> UpstreamRow {
        UpstreamRow {
            name: name.into(),
            state,
            backend: backend.into(),
            backend_param,
            backend_extra,
            track: None,
            closure: None,
            poll_interval: None,
            api_base: None,
            source: RowSource::Auto,
            disable_reason: None,
            recipe_dir: recipe_dir.into(),
            added_at: added_at.into(),
            last_seen: None,
            last_poll: None,
            last_success: None,
            outcome: None,
            detail: None,
            flagged: false,
            consecutive_failures: 0,
            available: None,
            behind_since: None,
            target: None,
            base_recipe_hash: None,
            regenerate_requested: false,
            base_release: None,
            pack: None,
            unpack: None,
            rust_root: false,
            rust_member: None,
        }
    }
}

/// The per-poll monitoring write: the last poll's result plus the
/// recipe-behind-upstream signal. Written after every poll, never
/// touching the idempotency-critical `last_seen`.
#[derive(Debug, Clone)]
pub struct StatusUpdate<'a> {
    pub last_poll: u64,
    pub outcome: &'a str,
    pub detail: &'a str,
    pub flagged: bool,
    pub consecutive_failures: u32,
    pub available: Option<&'a str>,
    pub behind_since: Option<u64>,
    pub target: Option<&'a str>,
}

pub struct Db {
    conn: Connection,
}

const COLS: &str = "name, state, backend, backend_param, backend_extra, track, closure, \
     poll_interval, api_base, source, disable_reason, recipe_dir, added_at, last_seen, \
     last_poll, outcome, detail, flagged, consecutive_failures, available, behind_since, target, \
     base_recipe_hash, regenerate_requested, base_release, pack, unpack, rust_root, last_success, rust_member";

impl Db {
    pub fn open_or_init(path: &Path) -> Result<Self, Error> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|source| Error::Write {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        let conn = Connection::open(path)?;
        apply_migrations(&conn)?;
        Ok(Self { conn })
    }

    pub fn open_in_memory() -> Result<Self, Error> {
        let conn = Connection::open_in_memory()?;
        apply_migrations(&conn)?;
        Ok(Self { conn })
    }

    /// Run `f` in one transaction: committed on Ok, rolled back on Err.
    pub fn transaction<T>(&self, f: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        let tx = self.conn.unchecked_transaction()?;
        let out = f()?;
        tx.commit()?;
        Ok(out)
    }

    /// An ISO-8601 `now` stamp from SQLite's own clock (for `added_at`),
    /// so the crate needs no date dependency.
    pub fn now_iso(&self) -> Result<String, Error> {
        Ok(self
            .conn
            .query_row("SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')", [], |r| r.get(0))?)
    }

    pub fn get(&self, name: &str) -> Result<Option<UpstreamRow>, Error> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {COLS} FROM upstreams WHERE name = ?1"),
                params![name],
                row_from,
            )
            .optional()?)
    }

    pub fn list(&self) -> Result<Vec<UpstreamRow>, Error> {
        self.select("SELECT {COLS} FROM upstreams ORDER BY name")
    }

    pub fn list_watched(&self) -> Result<Vec<UpstreamRow>, Error> {
        self.select("SELECT {COLS} FROM upstreams WHERE state = 'watched' ORDER BY name")
    }

    fn select(&self, sql_with_cols: &str) -> Result<Vec<UpstreamRow>, Error> {
        let sql = sql_with_cols.replace("{COLS}", COLS);
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], row_from)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Insert a discovered row only if its name is not already present.
    /// Returns `true` when a row was created. An existing row -- with
    /// its last_seen, monitoring trail, manual overrides, and disable
    /// decision -- is left entirely untouched. This is the backfill's
    /// only write to identity columns, so reconcile is non-destructive.
    pub fn insert_if_absent(&self, row: &UpstreamRow) -> Result<bool, Error> {
        let n = self.conn.execute(
            &format!(
                "INSERT OR IGNORE INTO upstreams ({COLS}) VALUES \
                 (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,\
                  ?23,?24,?25,?26,?27,?28,?29,?30)"
            ),
            // Positional: each entry binds the COLS column at its index.
            params![
                row.name,
                row.state.as_str(),
                row.backend,
                row.backend_param,
                row.backend_extra,
                row.track,
                row.closure,
                row.poll_interval.map(|v| v as i64),
                row.api_base,
                row.source.as_str(),
                row.disable_reason,
                row.recipe_dir,
                row.added_at,
                row.last_seen,
                row.last_poll.map(|v| v as i64),
                row.outcome,
                row.detail,
                row.flagged as i64,
                row.consecutive_failures as i64,
                row.available,
                row.behind_since.map(|v| v as i64),
                row.target,
                row.base_recipe_hash,
                row.regenerate_requested as i64,
                row.base_release.map(|v| v as i64),
                row.pack,
                row.unpack,
                row.rust_root as i64,
                row.last_success.map(|v| v as i64),
                row.rust_member,
            ],
        )?;
        Ok(n > 0)
    }

    /// Repoint a tracked row at a moved recipe dir (e.g. a recipe
    /// migrated base -> common). Leaves last_seen, the monitoring trail,
    /// and every curation column alone -- so a repo move never triggers a
    /// re-submission. Caller guarantees the row exists.
    pub fn set_recipe_dir(&self, name: &str, recipe_dir: &str) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE upstreams SET recipe_dir = ?2 WHERE name = ?1",
            params![name, recipe_dir],
        )?;
        Ok(())
    }

    /// Set (or clear) a row's rust-root classification. Reconcile calls
    /// this to backfill a recipe that gained the rustcrate probe after its
    /// row was first inserted; the identity/state columns are untouched.
    pub fn set_rust_root(&self, name: &str, rust_root: bool) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE upstreams SET rust_root = ?2 WHERE name = ?1",
            params![name, rust_root as i64],
        )?;
        Ok(())
    }

    /// Name the workspace member a Rust root plans from, or clear it back
    /// to derivation. A curation column: `assign` sets it and reconcile
    /// leaves it alone.
    pub fn set_rust_member(&self, name: &str, member: Option<&str>) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE upstreams SET rust_member = ?2 WHERE name = ?1",
            params![name, member],
        )?;
        Ok(())
    }

    /// Advance the idempotency-critical last-seen version. Caller
    /// guarantees the row exists (it was discovered by backfill first).
    pub fn set_last_seen(&self, name: &str, last_seen: &str) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE upstreams SET last_seen = ?2 WHERE name = ?1",
            params![name, last_seen],
        )?;
        Ok(())
    }

    /// Record one poll's monitoring result + behind-tracking. Leaves
    /// last_seen and the identity/backend columns alone.
    pub fn record_status(&self, name: &str, s: &StatusUpdate) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE upstreams SET last_poll = ?2, outcome = ?3, detail = ?4, flagged = ?5, \
             consecutive_failures = ?6, available = ?7, behind_since = ?8, target = ?9, \
             last_success = CASE WHEN ?10 THEN ?2 ELSE last_success END \
             WHERE name = ?1",
            params![
                name,
                s.last_poll as i64,
                s.outcome,
                s.detail,
                s.flagged as i64,
                s.consecutive_failures as i64,
                s.available,
                s.behind_since.map(|v| v as i64),
                s.target,
                crate::state::is_successful_check(s.outcome) as i64,
            ],
        )?;
        Ok(())
    }

    /// Append a poll-history event for `name`, unless it repeats the last
    /// recorded (outcome, detail) -- so a recipe sitting `unchanged` for
    /// months is one event, not thousands.
    pub fn append_event(&self, name: &str, at: u64, outcome: &str, detail: &str) -> Result<(), Error> {
        let last: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT outcome, detail FROM upstream_events WHERE name = ?1 ORDER BY id DESC LIMIT 1",
                params![name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if last
            .as_ref()
            .map(|(o, d)| o == outcome && d == detail)
            .unwrap_or(false)
        {
            return Ok(());
        }
        self.conn.execute(
            "INSERT INTO upstream_events (name, at, outcome, detail) VALUES (?1, ?2, ?3, ?4)",
            params![name, at as i64, outcome, detail],
        )?;
        Ok(())
    }

    /// The most recent `limit` events for `name`, newest first.
    pub fn events(&self, name: &str, limit: usize) -> Result<Vec<Event>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT at, outcome, detail FROM upstream_events WHERE name = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![name, limit as i64], |r| {
            Ok(Event {
                at: r.get::<_, i64>(0)? as u64,
                outcome: r.get(1)?,
                detail: r.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Set just the version-track template (keeping the inferred
    /// backend), marking the row `manual` so `make export` carries it.
    pub fn set_track(&self, name: &str, track: &str) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE upstreams SET track = ?2, source = 'manual' WHERE name = ?1",
            params![name, track],
        )?;
        Ok(())
    }

    /// Set the per-recipe version pack/unpack snippets (either may be
    /// `None` to clear it), marking the row `manual` so `make export`
    /// carries them.
    pub fn set_transforms(
        &self,
        name: &str,
        pack: Option<&str>,
        unpack: Option<&str>,
    ) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE upstreams SET pack = ?2, unpack = ?3, source = 'manual' WHERE name = ?1",
            params![name, pack, unpack],
        )?;
        Ok(())
    }

    /// Curator opt-out: stop watching `name`, recording why. The row
    /// stays (so backfill will not re-add it as fresh) but never polls.
    pub fn disable(&self, name: &str, reason: &str) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE upstreams SET state = 'disabled', disable_reason = ?2 WHERE name = ?1",
            params![name, reason],
        )?;
        Ok(())
    }

    /// Undo an auto-retire: restore `state` and clear the reason, only
    /// while the row still carries exactly `reason`.
    pub fn restore_retired(&self, name: &str, state: WatchState, reason: &str) -> Result<bool, Error> {
        let n = self.conn.execute(
            "UPDATE upstreams SET state = ?2, disable_reason = NULL \
             WHERE name = ?1 AND state = 'disabled' AND disable_reason = ?3",
            params![name, state.as_str(), reason],
        )?;
        Ok(n > 0)
    }

    /// Curator assignment: give a row (typically an `unwatchable` one) a
    /// backend and start watching it. Marks the row `manual` so
    /// `make export` carries the decision.
    pub fn set_backend(
        &self,
        name: &str,
        backend: &str,
        backend_param: Option<&str>,
        backend_extra: Option<&str>,
        track: Option<&str>,
    ) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE upstreams SET backend = ?2, backend_param = ?3, backend_extra = ?4, \
             track = ?5, state = 'watched', source = 'manual', disable_reason = NULL \
             WHERE name = ?1",
            params![name, backend, backend_param, backend_extra, track],
        )?;
        Ok(())
    }

    /// Re-inference: replace an AUTO row's backend with a freshly inferred
    /// one, leaving `source = 'auto'` and the row's state alone.
    ///
    /// Deliberately not [`set_backend`](Self::set_backend): that is the
    /// curator verb -- it marks the row `manual` (so `make export` carries
    /// the decision) and forces `watched`. A re-inferred backend is not a
    /// human decision and must not become exported curation, or every
    /// machine would inherit one machine's inference as if it were policy.
    pub fn set_backend_auto(
        &self,
        name: &str,
        backend: &str,
        backend_param: Option<&str>,
        backend_extra: Option<&str>,
    ) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE upstreams SET backend = ?2, backend_param = ?3, backend_extra = ?4 \
             WHERE name = ?1 AND source = 'auto'",
            params![name, backend, backend_param, backend_extra],
        )?;
        Ok(())
    }

    /// Record the fork point of the just-submitted candidate: the
    /// canonical body hash it was forked from and the release it was
    /// stamped with. Read back on later polls to detect staleness and to
    /// compute the next regenerate's release. Leaves last_seen and the
    /// monitoring trail alone.
    pub fn record_candidate_base(
        &self,
        name: &str,
        hash: &str,
        release: u32,
    ) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE upstreams SET base_recipe_hash = ?2, base_release = ?3 WHERE name = ?1",
            params![name, hash, release as i64],
        )?;
        Ok(())
    }

    /// Curator-initiated regenerate: set the manual flag dispatch-web
    /// writes. The watcher clears it after honoring on its next poll.
    pub fn request_regenerate(&self, name: &str) -> Result<bool, Error> {
        let n = self.conn.execute(
            "UPDATE upstreams SET regenerate_requested = 1 WHERE name = ?1",
            params![name],
        )?;
        Ok(n > 0)
    }

    /// Drop a candidate fork point whose target has left review, so the
    /// row stops taking the regenerate branch and goes back to polling.
    pub fn clear_candidate_base(&self, name: &str) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE upstreams SET base_recipe_hash = NULL, base_release = NULL WHERE name = ?1",
            params![name],
        )?;
        Ok(())
    }

    /// Clear the manual regenerate flag once the request has been
    /// honored (or found moot).
    pub fn clear_regenerate_requested(&self, name: &str) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE upstreams SET regenerate_requested = 0 WHERE name = ?1",
            params![name],
        )?;
        Ok(())
    }
}

pub struct DbStore<'a> {
    db: &'a Db,
}

impl<'a> DbStore<'a> {
    pub fn new(db: &'a Db) -> Self {
        Self { db }
    }
}

impl crate::state::LastSeenStore for DbStore<'_> {
    fn last_seen(&self, name: &str) -> Result<Option<String>, Error> {
        Ok(self.db.get(name)?.and_then(|r| r.last_seen))
    }

    fn set_last_seen(&self, name: &str, last_seen: &str) -> Result<(), Error> {
        self.db.set_last_seen(name, last_seen)
    }

    fn prior_status(&self, name: &str) -> crate::state::PriorStatus {
        match self.db.get(name) {
            Ok(Some(r)) => crate::state::PriorStatus {
                available: r.available,
                behind_since: r.behind_since,
                target: r.target,
                base_recipe_hash: r.base_recipe_hash,
                regenerate_requested: r.regenerate_requested,
                base_release: r.base_release,
            },
            _ => crate::state::PriorStatus::default(),
        }
    }

    fn write_status(&self, name: &str, w: &crate::state::StatusWrite) -> Result<(), Error> {
        self.db.record_status(
            name,
            &StatusUpdate {
                last_poll: w.last_poll,
                outcome: w.outcome,
                detail: w.detail,
                flagged: w.flagged,
                consecutive_failures: w.consecutive_failures,
                available: w.available,
                behind_since: w.behind_since,
                target: w.target,
            },
        )?;
        // Best-effort timeline append: a failure here must not fail the
        // poll (the latest status is already recorded).
        let _ = self.db.append_event(name, w.last_poll, w.outcome, w.detail);
        Ok(())
    }

    fn record_candidate_base(&self, name: &str, hash: &str, release: u32) -> Result<(), Error> {
        self.db.record_candidate_base(name, hash, release)
    }

    fn clear_regenerate_requested(&self, name: &str) -> Result<(), Error> {
        self.db.clear_regenerate_requested(name)
    }

    fn clear_candidate_base(&self, name: &str) -> Result<(), Error> {
        self.db.clear_candidate_base(name)
    }
}

fn row_from(r: &rusqlite::Row) -> rusqlite::Result<UpstreamRow> {
    let poll_interval: Option<i64> = r.get(7)?;
    let last_poll: Option<i64> = r.get(14)?;
    let behind_since: Option<i64> = r.get(20)?;
    let regenerate_requested: i64 = r.get(23)?;
    let base_release: Option<i64> = r.get(24)?;
    let rust_root: i64 = r.get(27)?;
    let last_success: Option<i64> = r.get(28)?;
    Ok(UpstreamRow {
        name: r.get(0)?,
        state: WatchState::parse(&r.get::<_, String>(1)?),
        backend: r.get(2)?,
        backend_param: r.get(3)?,
        backend_extra: r.get(4)?,
        track: r.get(5)?,
        closure: r.get(6)?,
        poll_interval: poll_interval.map(|v| v as u64),
        api_base: r.get(8)?,
        source: RowSource::parse(&r.get::<_, String>(9)?),
        disable_reason: r.get(10)?,
        recipe_dir: r.get(11)?,
        added_at: r.get(12)?,
        last_seen: r.get(13)?,
        last_poll: last_poll.map(|v| v as u64),
        last_success: last_success.map(|v| v as u64),
        outcome: r.get(15)?,
        detail: r.get(16)?,
        flagged: r.get::<_, i64>(17)? != 0,
        consecutive_failures: r.get::<_, i64>(18)? as u32,
        available: r.get(19)?,
        behind_since: behind_since.map(|v| v as u64),
        target: r.get(21)?,
        base_recipe_hash: r.get(22)?,
        regenerate_requested: regenerate_requested != 0,
        base_release: base_release.map(|v| v as u32),
        pack: r.get(25)?,
        unpack: r.get(26)?,
        rust_root: rust_root != 0,
        rust_member: r.get(29)?,
    })
}

fn apply_migrations(conn: &Connection) -> Result<(), Error> {
    apply(conn, MIGRATIONS)
}

fn apply(conn: &Connection, migrations: &[(i64, &str)]) -> Result<(), Error> {
    conn.execute_batch(migrations[0].1)?;
    let current: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_version",
        [],
        |row| row.get(0),
    )?;
    let supported = migrations.len() as i64;
    if current > supported {
        return Err(Error::SchemaTooNew { found: current, supported });
    }
    for (version, sql) in migrations.iter().skip(1) {
        if *version <= current {
            continue;
        }
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(sql)?;
        tx.execute(
            "INSERT OR REPLACE INTO schema_version (version, applied_at) \
             VALUES (?1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
            params![version],
        )?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn discovered(name: &str) -> UpstreamRow {
        UpstreamRow::discovered(
            name,
            format!("/r/{name}"),
            WatchState::Watched,
            "github",
            Some(format!("owner/{name}")),
            None,
            "2026-06-17T00:00:00.000Z",
        )
    }

    /// A hand-edited typo must not start polling or let auto-inference
    /// overwrite the row; the SQL filters on the exact strings decide.
    #[test]
    fn an_unknown_state_or_source_is_neither_polled_nor_overwritten() {
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&discovered("foo")).unwrap();
        db.conn
            .execute("UPDATE upstreams SET state = 'disable', source = 'manul' WHERE name = 'foo'", [])
            .unwrap();
        assert!(db.list_watched().unwrap().is_empty());
        db.set_backend_auto("foo", "anitya", Some("foo"), None).unwrap();
        assert_eq!(db.get("foo").unwrap().unwrap().backend, "github");
    }

    #[test]
    fn open_in_memory_is_migrated_to_head() {
        let db = Db::open_in_memory().unwrap();
        let v: i64 = db
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, SCHEMA_VERSION);
    }

    #[test]
    fn a_db_from_a_newer_binary_is_refused() {
        let db = Db::open_in_memory().unwrap();
        db.conn
            .execute("INSERT INTO schema_version (version, applied_at) VALUES (?1, 'x')", params![SCHEMA_VERSION + 1])
            .unwrap();
        let err = apply_migrations(&db.conn).unwrap_err();
        assert!(matches!(err, Error::SchemaTooNew { found, supported } if found == SCHEMA_VERSION + 1 && supported == SCHEMA_VERSION), "{err:?}");
    }

    #[test]
    fn a_failing_migration_leaves_no_partial_schema() {
        let conn = Connection::open_in_memory().unwrap();
        let bad = [
            MIGRATIONS[0],
            (2, "ALTER TABLE upstreams ADD COLUMN probe TEXT; SELECT no_such_fn();"),
        ];
        assert!(apply(&conn, &bad).is_err());
        let v: i64 = conn.query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0)).unwrap();
        assert_eq!(v, 1);
        let fixed = [MIGRATIONS[0], (2, "ALTER TABLE upstreams ADD COLUMN probe TEXT;")];
        apply(&conn, &fixed).unwrap();
    }

    #[test]
    fn migrations_are_dense_and_indexed_by_version() {
        // apply_migrations assumes MIGRATIONS[0] is version 1, and the
        // 0006 backlog test reaches for MIGRATIONS[5] by position.
        for (i, (version, _)) in MIGRATIONS.iter().enumerate() {
            assert_eq!(*version, i as i64 + 1);
        }
        assert_eq!(MIGRATIONS.len() as i64, SCHEMA_VERSION);
    }

    #[test]
    fn open_or_init_creates_the_file_and_parent_dir() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/upstreams.db");
        let _ = Db::open_or_init(&path).unwrap();
        assert!(path.exists());
        // Reopening an existing file migrates cleanly (idempotent).
        let _ = Db::open_or_init(&path).unwrap();
    }

    #[test]
    fn insert_if_absent_is_a_one_time_create() {
        let db = Db::open_in_memory().unwrap();
        assert!(db.insert_if_absent(&discovered("zlib")).unwrap());
        // Second discovery of the same name is a no-op.
        assert!(!db.insert_if_absent(&discovered("zlib")).unwrap());
        assert_eq!(db.list().unwrap().len(), 1);
    }

    #[test]
    fn discovered_row_round_trips() {
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&discovered("zlib")).unwrap();
        let got = db.get("zlib").unwrap().unwrap();
        assert_eq!(got, discovered("zlib"));
        assert!(db.get("absent").unwrap().is_none());
    }

    #[test]
    fn discovered_row_has_no_regeneration_state() {
        let row = discovered("zlib");
        assert_eq!(row.base_recipe_hash, None);
        assert!(!row.regenerate_requested);
    }

    #[test]
    fn candidate_base_round_trips_without_touching_last_seen() {
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&discovered("zlib")).unwrap();
        db.set_last_seen("zlib", "1.3.1").unwrap();
        db.record_candidate_base("zlib", "deadbeef", 1).unwrap();
        let got = db.get("zlib").unwrap().unwrap();
        assert_eq!(got.base_recipe_hash.as_deref(), Some("deadbeef"));
        assert_eq!(got.base_release, Some(1));
        assert_eq!(got.last_seen.as_deref(), Some("1.3.1"));
        // Overwriting replaces, never appends.
        db.record_candidate_base("zlib", "cafef00d", 2).unwrap();
        let got = db.get("zlib").unwrap().unwrap();
        assert_eq!(got.base_recipe_hash.as_deref(), Some("cafef00d"));
        assert_eq!(got.base_release, Some(2));
    }

    #[test]
    fn request_and_clear_regenerate_flag() {
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&discovered("zlib")).unwrap();
        assert!(!db.get("zlib").unwrap().unwrap().regenerate_requested);
        // Request on a present row reports the hit; an absent name does not.
        assert!(db.request_regenerate("zlib").unwrap());
        assert!(!db.request_regenerate("absent").unwrap());
        assert!(db.get("zlib").unwrap().unwrap().regenerate_requested);
        db.clear_regenerate_requested("zlib").unwrap();
        assert!(!db.get("zlib").unwrap().unwrap().regenerate_requested);
    }

    #[test]
    fn record_status_preserves_regeneration_columns() {
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&discovered("zlib")).unwrap();
        db.record_candidate_base("zlib", "deadbeef", 1).unwrap();
        db.request_regenerate("zlib").unwrap();
        db.record_status(
            "zlib",
            &StatusUpdate {
                last_poll: 100,
                outcome: "unchanged",
                detail: "",
                flagged: false,
                consecutive_failures: 0,
                available: None,
                behind_since: None,
                target: None,
            },
        )
        .unwrap();
        let got = db.get("zlib").unwrap().unwrap();
        assert_eq!(got.base_recipe_hash.as_deref(), Some("deadbeef"));
        assert!(got.regenerate_requested);
    }

    #[test]
    fn backfill_never_clobbers_last_seen_or_status() {
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&discovered("zlib")).unwrap();
        db.set_last_seen("zlib", "1.3.1").unwrap();
        db.record_status(
            "zlib",
            &StatusUpdate {
                last_poll: 1000,
                outcome: "submitted",
                detail: "1.3.0 -> 1.3.1",
                flagged: false,
                consecutive_failures: 0,
                available: Some("1.3.1"),
                behind_since: Some(900),
                target: Some("01TGT"),
            },
        )
        .unwrap();
        // A later backfill rediscovers the same name -> no-op, state kept.
        assert!(!db.insert_if_absent(&discovered("zlib")).unwrap());
        let r = db.get("zlib").unwrap().unwrap();
        assert_eq!(r.last_seen.as_deref(), Some("1.3.1"));
        assert_eq!(r.outcome.as_deref(), Some("submitted"));
        assert_eq!(r.available.as_deref(), Some("1.3.1"));
        assert_eq!(r.behind_since, Some(900));
        assert_eq!(r.target.as_deref(), Some("01TGT"));
        assert_eq!(r.last_poll, Some(1000));
    }

    #[test]
    fn last_success_advances_only_on_a_successful_check() {
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&discovered("acl")).unwrap();
        fn up(at: u64, outcome: &str) -> StatusUpdate<'_> {
            StatusUpdate {
                last_poll: at,
                outcome,
                detail: "",
                flagged: false,
                consecutive_failures: 0,
                available: None,
                behind_since: None,
                target: None,
            }
        }

        db.record_status("acl", &up(100, "unchanged")).unwrap();
        assert_eq!(db.get("acl").unwrap().unwrap().last_success, Some(100));

        // A hard error stamps last_poll but must not touch last_success.
        db.record_status("acl", &up(200, "error")).unwrap();
        let r = db.get("acl").unwrap().unwrap();
        assert_eq!(r.last_poll, Some(200));
        assert_eq!(r.last_success, Some(100));

        db.record_status("acl", &up(300, "submitted")).unwrap();
        assert_eq!(db.get("acl").unwrap().unwrap().last_success, Some(300));
    }

    #[test]
    fn a_row_that_has_only_ever_errored_has_no_last_success() {
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&discovered("kio")).unwrap();
        db.record_status(
            "kio",
            &StatusUpdate {
                last_poll: 500,
                outcome: "error",
                detail: "bad response",
                flagged: false,
                consecutive_failures: 3,
                available: None,
                behind_since: None,
                target: None,
            },
        )
        .unwrap();
        assert_eq!(db.get("kio").unwrap().unwrap().last_success, None);
    }

    #[test]
    fn rust_managed_skip_is_not_a_successful_check() {
        assert!(!crate::state::is_successful_check("rust-managed"));
        assert!(!crate::state::is_successful_check("error"));
        for ok in ["unchanged", "already-current", "submitted", "off-track", "planned", "plan-skipped"] {
            assert!(crate::state::is_successful_check(ok), "{ok}");
        }
    }

    #[test]
    fn append_event_dedups_and_lists_newest_first() {
        let db = Db::open_in_memory().unwrap();
        db.append_event("acl", 100, "unchanged", "unchanged").unwrap();
        db.append_event("acl", 200, "unchanged", "unchanged").unwrap(); // dedup
        db.append_event("acl", 300, "submitted", "2.3.1 -> 2.3.2").unwrap();
        db.append_event("acl", 400, "unchanged", "unchanged").unwrap(); // back to unchanged
        db.append_event("bash", 100, "error", "boom").unwrap(); // separate name
        let acl = db.events("acl", 10).unwrap();
        assert_eq!(acl.len(), 3, "two consecutive unchanged collapse to one");
        assert_eq!(acl[0].at, 400); // newest first
        assert_eq!(acl[1].outcome, "submitted");
        assert_eq!(acl[2].at, 100);
        assert_eq!(db.events("bash", 10).unwrap().len(), 1);
        assert!(db.events("zlib", 10).unwrap().is_empty());
    }

    #[test]
    fn append_event_keeps_a_changed_detail_under_the_same_outcome() {
        let db = Db::open_in_memory().unwrap();
        db.append_event("acl", 100, "error", "HTTP 503").unwrap();
        db.append_event("acl", 200, "error", "HTTP 404").unwrap();
        db.append_event("acl", 300, "off-track", "HTTP 404").unwrap();
        let acl = db.events("acl", 10).unwrap();
        let seen: Vec<(u64, &str, &str)> =
            acl.iter().map(|e| (e.at, e.outcome.as_str(), e.detail.as_str())).collect();
        assert_eq!(
            seen,
            vec![(300, "off-track", "HTTP 404"), (200, "error", "HTTP 404"), (100, "error", "HTTP 503")]
        );
    }

    #[test]
    fn now_iso_is_a_utc_millisecond_stamp() {
        let db = Db::open_in_memory().unwrap();
        let now = db.now_iso().unwrap();
        let shape: String = now
            .chars()
            .map(|c| if c.is_ascii_digit() { 'D' } else { c })
            .collect();
        assert_eq!(shape, "DDDD-DD-DDTDD:DD:DD.DDDZ", "{now}");
        assert!(now.as_str() > "2026-01-01", "{now}");
    }

    #[test]
    fn set_track_keeps_the_backend_and_marks_the_row_manual() {
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&discovered("gnupg")).unwrap();
        db.set_track("gnupg", "return v.minor % 2 == 0").unwrap();
        let row = db.get("gnupg").unwrap().unwrap();
        assert_eq!(row.track.as_deref(), Some("return v.minor % 2 == 0"));
        assert_eq!(row.source, RowSource::Manual);
        assert_eq!(row.backend, "github");
    }

    #[test]
    fn restore_retired_says_false_when_nothing_was_retired() {
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&discovered("zlib")).unwrap();
        assert!(!db.restore_retired("zlib", WatchState::Watched, "gone").unwrap());
        assert!(!db.restore_retired("absent", WatchState::Watched, "gone").unwrap());
        db.disable("zlib", "gone").unwrap();
        assert!(!db.restore_retired("zlib", WatchState::Watched, "other").unwrap());
        assert!(db.restore_retired("zlib", WatchState::Watched, "gone").unwrap());
        assert_eq!(db.get("zlib").unwrap().unwrap().state, WatchState::Watched);
    }

    #[test]
    fn list_watched_excludes_disabled_and_unwatchable() {
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&discovered("zlib")).unwrap();
        db.insert_if_absent(&discovered("bash")).unwrap();
        db.insert_if_absent(&UpstreamRow::discovered(
            "filesystem",
            "/r/filesystem",
            WatchState::Unwatchable,
            "none",
            None,
            None,
            "2026-06-17T00:00:00.000Z",
        ))
        .unwrap();
        db.disable("bash", "tracking a fork by hand").unwrap();
        let watched: Vec<String> = db.list_watched().unwrap().into_iter().map(|r| r.name).collect();
        assert_eq!(watched, vec!["zlib"]);
        // disable recorded its reason and flipped state.
        let bash = db.get("bash").unwrap().unwrap();
        assert_eq!(bash.state, WatchState::Disabled);
        assert_eq!(bash.disable_reason.as_deref(), Some("tracking a fork by hand"));
    }

    #[test]
    fn migration_0006_reclassifies_interior_crate_rows() {
        let db = Db::open_in_memory().unwrap();
        // Simulate pre-migration rows: an interior crate marked watched, an
        // operator-disabled interior crate, and a non-crate watched row.
        db.insert_if_absent(&UpstreamRow::discovered(
            "rust-serde",
            "/r/rust-serde",
            WatchState::Watched,
            "cratesio",
            Some("serde".into()),
            None,
            "now",
        ))
        .unwrap();
        db.insert_if_absent(&UpstreamRow::discovered(
            "rust-openssl",
            "/r/rust-openssl",
            WatchState::Disabled,
            "cratesio",
            Some("openssl".into()),
            None,
            "now",
        ))
        .unwrap();
        db.insert_if_absent(&discovered("zlib")).unwrap();
        // Re-apply the backlog migration (idempotent data UPDATE).
        db.conn.execute_batch(MIGRATIONS[5].1).unwrap();
        assert_eq!(
            db.get("rust-serde").unwrap().unwrap().state,
            WatchState::RustManaged
        );
        // A disabled interior row keeps its operator decision.
        assert_eq!(
            db.get("rust-openssl").unwrap().unwrap().state,
            WatchState::Disabled
        );
        // A non-crate row is untouched.
        assert_eq!(db.get("zlib").unwrap().unwrap().state, WatchState::Watched);
    }

    #[test]
    fn set_backend_makes_an_unwatchable_row_watched_and_manual() {
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&UpstreamRow::discovered(
            "openssl",
            "/r/openssl",
            WatchState::Unwatchable,
            "none",
            None,
            None,
            "2026-06-17T00:00:00.000Z",
        ))
        .unwrap();
        db.set_backend("openssl", "anitya", Some("openssl"), Some("Fedora"), Some("return v.major == 3"))
            .unwrap();
        let r = db.get("openssl").unwrap().unwrap();
        assert_eq!(r.state, WatchState::Watched);
        assert_eq!(r.source, RowSource::Manual);
        assert_eq!(r.backend, "anitya");
        assert_eq!(r.backend_param.as_deref(), Some("openssl"));
        assert_eq!(r.backend_extra.as_deref(), Some("Fedora"));
        assert_eq!(r.track.as_deref(), Some("return v.major == 3"));
    }

    /// Every nullable column distinct and populated, so any positional
    /// transposition in the insert shows up as a changed value.
    fn fully_populated(name: &str) -> UpstreamRow {
        UpstreamRow {
            name: name.to_string(),
            state: WatchState::Watched,
            backend: "github".into(),
            backend_param: Some("gnome/librsvg".into()),
            backend_extra: Some("Fedora".into()),
            track: Some("return v.major == 2".into()),
            closure: Some("desktop".into()),
            poll_interval: Some(3600),
            api_base: Some("https://api.example/".into()),
            source: RowSource::Manual,
            disable_reason: Some("held by hand".into()),
            recipe_dir: format!("/r/{name}"),
            added_at: "2026-06-17T00:00:00.000Z".into(),
            last_seen: Some("2.59.2".into()),
            last_poll: Some(1_700_000_000),
            last_success: Some(1_699_999_000),
            outcome: Some("submitted".into()),
            detail: Some("2.59.2 -> 2.60.0".into()),
            flagged: true,
            consecutive_failures: 4,
            available: Some("2.60.0".into()),
            behind_since: Some(1_690_000_000),
            target: Some("01TGT".into()),
            base_recipe_hash: Some("deadbeef".into()),
            regenerate_requested: true,
            base_release: Some(3),
            pack: Some("return v.major".into()),
            unpack: Some("return v".into()),
            rust_root: true,
            rust_member: Some("rsvg-convert".into()),
        }
    }

    #[test]
    fn a_fully_populated_row_round_trips_through_insert_if_absent() {
        let db = Db::open_in_memory().unwrap();
        let row = fully_populated("librsvg");
        assert!(db.insert_if_absent(&row).unwrap());
        assert_eq!(db.get("librsvg").unwrap().unwrap(), row);
    }

    #[test]
    fn list_and_list_watched_survive_a_fully_populated_row() {
        let db = Db::open_in_memory().unwrap();
        let row = fully_populated("librsvg");
        db.insert_if_absent(&row).unwrap();
        assert_eq!(db.list().unwrap(), vec![row.clone()]);
        assert_eq!(db.list_watched().unwrap(), vec![row]);
    }
}
