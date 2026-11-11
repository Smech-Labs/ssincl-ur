//! SQLite-backed [`StateStore`] implementation.
//!
//! Embeds SQLite via `rusqlite` with the `bundled` feature, so there
//! is no host-side libsqlite3 dependency. WAL mode + foreign-key
//! enforcement are enabled on every open; a single [`rusqlite::Connection`]
//! is held behind a [`Mutex`] (SQLite serialises writes internally,
//! and the orchestrator's per-machine throughput does not justify a
//! pool).
//!
//! Schema versioning is via `PRAGMA user_version`. Version 0 is a
//! fresh DB; bootstrap creates every table and bumps to 1. Future
//! migrations append to [`MIGRATIONS`] in order.
//!
//! Composite wire types (`Trigger`, `JobEvent`, `Vec<ArtifactRef>`)
//! are stored as JSON TEXT columns. Simple enums (`BuildMode`,
//! `JobState`) are stored as their lowercase wire strings via
//! [`enum_str`] helpers, not JSON, so SQL queries can filter on them
//! without parsing.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use autobuilder_api::{
    ArtifactRef, BuildMode, CheckCounts, Job, JobEvent, JobFailureKind, JobId, JobKind, JobState,
    RecipeName, RegistryName, Run, RunId, RunSummary, StageRepoName, Trigger,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::Error;
use crate::clock::now_rfc3339;
use crate::state::{AuditEntry, BackoffRow, CheckResultRow, JobFilter, LayoutAuditEntry, StateStore};

/// SQLite-backed state store.
pub struct SqliteStateStore {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl std::fmt::Debug for SqliteStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStateStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// Each step bootstraps `user_version` from N-1 to N. Index in the
/// array is `version - 1`; element 0 takes a fresh DB to version 1.
///
/// New schema changes append a new entry; existing entries are frozen.
const MIGRATIONS: &[&str] = &[
    // v1: initial schema.
    "CREATE TABLE runs (
        id              TEXT    PRIMARY KEY NOT NULL,
        trigger_kind    TEXT    NOT NULL,
        trigger_payload TEXT    NOT NULL,
        mode            TEXT    NOT NULL,
        registry        TEXT    NOT NULL,
        registry_sha    TEXT    NOT NULL,
        stage_repo      TEXT    NOT NULL,
        started_at      TEXT    NOT NULL,
        finished_at     TEXT,
        layers_total    INTEGER NOT NULL,
        layers_done     INTEGER NOT NULL,
        recipes_total   INTEGER NOT NULL,
        recipes_ok      INTEGER NOT NULL,
        recipes_fail    INTEGER NOT NULL,
        recipes_skip    INTEGER NOT NULL
    );
    CREATE INDEX idx_runs_stage_repo ON runs(stage_repo);
    CREATE INDEX idx_runs_registry   ON runs(registry);

    CREATE TABLE jobs (
        id          TEXT    PRIMARY KEY NOT NULL,
        run_id      TEXT    NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
        recipe      TEXT    NOT NULL,
        layer       INTEGER NOT NULL,
        state       TEXT    NOT NULL,
        started_at  TEXT,
        finished_at TEXT,
        duration_s  INTEGER,
        artifacts   TEXT    NOT NULL DEFAULT '[]'
    );
    CREATE INDEX idx_jobs_run   ON jobs(run_id);
    CREATE INDEX idx_jobs_state ON jobs(state);

    CREATE TABLE job_events (
        id     INTEGER PRIMARY KEY AUTOINCREMENT,
        job_id TEXT    NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
        ts     TEXT    NOT NULL,
        event  TEXT    NOT NULL
    );
    CREATE INDEX idx_job_events_job ON job_events(job_id);

    CREATE TABLE audit (
        id                INTEGER PRIMARY KEY AUTOINCREMENT,
        ts                TEXT    NOT NULL,
        subject           TEXT    NOT NULL,
        action            TEXT    NOT NULL,
        target            TEXT    NOT NULL,
        token_claims_hash TEXT    NOT NULL
    );
    CREATE INDEX idx_audit_ts ON audit(ts);
    ",
    // v2: scratch-dispatch support. Runs gain an optional
    // recipe_path column; populated for scratch dispatches, NULL for
    // registry dispatches.
    "ALTER TABLE runs ADD COLUMN recipe_path TEXT;",
    // v3: job failure sub-classification. Populated when a job
    // transitions to Failed; NULL on every other state and on
    // pre-v3 rows. Designer reads this to pick the right
    // AttemptVerdict (`FailRepro` vs `FailCompile`).
    "ALTER TABLE jobs ADD COLUMN failure_kind TEXT;",
    // v4: restart recovery. Counts how many times a job was found
    // interrupted (daemon died mid-Running) and resumed. Startup
    // reconciliation stops resuming once it exceeds
    // Config.interrupt_retry_cap. NOT NULL DEFAULT 0 backfills
    // pre-v4 rows. See docs/components/dispatcher.md.
    "ALTER TABLE jobs ADD COLUMN interrupt_count INTEGER NOT NULL DEFAULT 0;",
    // v5: N-V-R the job built, captured at dispatch from the recipe.
    // Lets convergence key its failure backoff on N-V-R (a recipe
    // fixed via a new release is no longer suppressed by the old
    // release's failure). Empty/0 backfills pre-v5 rows -- they never
    // match a current N-V-R, so they never suppress. See
    // docs/design/rebuilds.md "Convergence failure backoff".
    "ALTER TABLE jobs ADD COLUMN version TEXT NOT NULL DEFAULT '';",
    "ALTER TABLE jobs ADD COLUMN release INTEGER NOT NULL DEFAULT 0;",
    // v6: dependency-closure fingerprint, captured at dispatch. A hash
    // over the pkg-meta of every package in the job's transitive
    // build-dep closure. Lets convergence lift its failure backoff when
    // a dependency is rebuilt with different content (including a
    // metadata-only manifest fix a payload hash would miss) even though
    // the recipe's own N-V-R is unchanged. Empty backfills pre-v6 rows
    // -- empty never equals a current fingerprint, so they never
    // suppress (the safe direction: retry, don't freeze). See
    // docs/design/rebuilds.md "Failure backoff".
    "ALTER TABLE jobs ADD COLUMN dep_fingerprint TEXT NOT NULL DEFAULT '';",
    // v7: per-closure store path for scratch dispatches. Populated
    // when designer builds a closure member against a shared store so
    // the worker resolves build_deps from it and publishes into it;
    // NULL for ordinary scratch and registry runs. Kept off the
    // public Run wire type (run-manifest format) on purpose. See
    // docs/components/dispatcher.md "Closure store".
    "ALTER TABLE runs ADD COLUMN closure_store TEXT;",
    // v8: package-check (test-suite) result, written by the worker after
    // the reproducibility gate. All NULL when no check ran (recipe
    // disabled it, the probe has no suite, or the row predates this) --
    // advisory data, never gates the job. check_status is the snake_case
    // token (ran / no_suite / parse_error / failed_to_run); check_extra
    // is a JSON object of per-probe numbers. See
    // docs/design/package-testing.md.
    "ALTER TABLE jobs ADD COLUMN check_passed  INTEGER;
     ALTER TABLE jobs ADD COLUMN check_failed  INTEGER;
     ALTER TABLE jobs ADD COLUMN check_skipped INTEGER;
     ALTER TABLE jobs ADD COLUMN check_errored INTEGER;
     ALTER TABLE jobs ADD COLUMN check_xfailed INTEGER;
     ALTER TABLE jobs ADD COLUMN check_status  TEXT;
     ALTER TABLE jobs ADD COLUMN check_extra   TEXT;",
    // v10: pin-time upstream signature attestations for a run, as a JSON
    // blob on the run. Superseded by v11's content-addressed store (a
    // per-run blob could not reach a production round-driver build of the
    // same source); the column is left in place but unused.
    "ALTER TABLE runs ADD COLUMN attestations TEXT;",
    // v11: content-addressed upstream signature attestation store, keyed
    // by upstream source sha256. Seeded when a build job carries the fact
    // (designer scratch builds); read by every later build of that source
    // -- including production round-driver builds with no journal -- to
    // stamp the signed provenance record. See
    // docs/design/upstream-signature-attestation.md.
    "CREATE TABLE source_attestations (
        sha256      TEXT PRIMARY KEY,
        verified_by TEXT NOT NULL,
        key_fpr     TEXT NOT NULL,
        sig_created TEXT,
        recorded_at TEXT NOT NULL
    );",
    // v12: the registry/repo topology store (docs/design/topology-store.md).
    // Becomes the persistent source of truth for the layout the daemon
    // resolves against; on first run it is seeded from dispatch.toml, and
    // thereafter the layout API mutates these rows (and regenerates the
    // worker-facing config file). `ord` preserves config order
    // (first-primary). `layout_audit` records every mutation
    // with a before/after topology snapshot for the editor's history.
    "CREATE TABLE topology_registries (
        name           TEXT PRIMARY KEY,
        git_url        TEXT NOT NULL,
        local_path     TEXT NOT NULL,
        default_mode   TEXT NOT NULL,
        buildroot_repo TEXT,
        consumes       TEXT NOT NULL DEFAULT '[]',
        ord            INTEGER NOT NULL
    );
    CREATE TABLE topology_repos (
        name                 TEXT PRIMARY KEY,
        root                 TEXT NOT NULL,
        url                  TEXT,
        trust_root_path      TEXT NOT NULL,
        retention_days       INTEGER NOT NULL,
        kind                 TEXT NOT NULL,
        signing_key_seed_hex TEXT,
        realizes             TEXT,
        is_primary           INTEGER NOT NULL,
        buildroot_repo       TEXT,
        watch_upstream       INTEGER NOT NULL,
        watch_cve            INTEGER NOT NULL,
        watch_bump           INTEGER NOT NULL,
        ord                  INTEGER NOT NULL
    );
    CREATE TABLE layout_audit (
        rev         INTEGER PRIMARY KEY AUTOINCREMENT,
        at          TEXT NOT NULL,
        actor       TEXT NOT NULL,
        action      TEXT NOT NULL,
        target      TEXT NOT NULL,
        before_json TEXT,
        after_json  TEXT
    );",
    // v13: drop the registry-level floor. It was only ever a default for a
    // registry's realizers, and validation now requires every realizing repo
    // to name its own floor, so nothing can inherit. See
    // docs/design/topology-store.md, "collapse the inherited floor".
    "ALTER TABLE topology_registries DROP COLUMN buildroot_repo;",
    // v14: per-registry closure -- the designer closure watcher-filed
    // candidates (upstream/cve/abi bumps) for this registry route into. NULL
    // means the default `<name>-bumps`. See docs/design/topology-store.md.
    "ALTER TABLE topology_registries ADD COLUMN closure TEXT;",
    // v15: drop the registry consume graph. The overlay/floor closure is now
    // the transitive floor chain (repo `buildroot_repo` edges), so the
    // registry-level `consumes` edge is dead. See docs/design/topology-store.md.
    "ALTER TABLE topology_registries DROP COLUMN consumes;",
    // v16: the scratch floor as a repo flag. At most one repo carries it -- the
    // floor for scratch/designer builds that name no target repo -- replacing
    // the top-level `scratch_buildroot_repo` scalar so a rollover repoints it
    // live in the graph editor. See docs/design/topology-store.md.
    "ALTER TABLE topology_repos ADD COLUMN scratch_floor INTEGER NOT NULL DEFAULT 0;",
    // v17: per-repo malware-scan opt-out (the fourth ingest criterion).
    // Defaults to 1 so every existing repo stays covered -- an opt-out that
    // silently applied itself on upgrade would be the wrong direction for a
    // security gate. See docs/design/malware.md.
    "ALTER TABLE topology_repos ADD COLUMN watch_malware INTEGER NOT NULL DEFAULT 1;",
    // v18: the product line a repo belongs to. Nullable, defaulting to NULL,
    // because every repo that exists today predates streams and belongs to
    // none -- and a stream-less repo is neutral, never in conflict with one
    // that has a stream. An operator names the stream deliberately.
    "ALTER TABLE topology_repos ADD COLUMN stream TEXT;",
    // v19: the composition pipeline. Runs and jobs gain the build-vs-compose
    // discriminant docs/components/dispatcher.md has always said they carry,
    // defaulting to 'build' so every existing row reads back as what it is.
    //
    // Compose rows reuse the run/job columns rather than getting their own
    // tables: the log path, the SSE event stream, cancel, the restart
    // reconciler and the work-dir reaper are all keyed on a job id in `jobs`,
    // and a parallel table would need every one of them again. `jobs.recipe`
    // holds the composition's directory name -- the unit of work's name, which
    // is what everything downstream actually wants -- and `runs.registry`
    // takes the sentinel `_composition`, the same shape scratch dispatch has
    // used with `_scratch` since v2.
    //
    // composition_builds is the drift-check and hold-off index: the last
    // published build per composition, with the two hashes a drift check
    // compares against. Deliberately no foreign key to jobs: the GC reaps job
    // rows on a retention clock of its own, and a cascade from that would
    // silently delete the history the drift check reads, turning a reaped job
    // into a spurious recompose.
    "ALTER TABLE runs ADD COLUMN kind TEXT NOT NULL DEFAULT 'build';
     ALTER TABLE jobs ADD COLUMN kind TEXT NOT NULL DEFAULT 'build';

     CREATE TABLE composition_builds (
        build_id            TEXT PRIMARY KEY NOT NULL,
        composition         TEXT NOT NULL,
        run_id              TEXT NOT NULL,
        descriptor_sha256   TEXT NOT NULL,
        closure_fingerprint TEXT NOT NULL,
        published_at        TEXT NOT NULL,
        artifact_sha256     TEXT NOT NULL
     );
     CREATE INDEX idx_composition_builds_name
        ON composition_builds(composition, published_at);
     ",
    // v20: image test results (docs/design/image-testing.md). A run belongs to
    // (build, host, environment); its checks and artifact rows cascade with it,
    // so reaping a build is one DELETE. No foreign key to composition_builds:
    // a report is validated against the image store's own manifest, and that
    // index row is dropped by the same reap that drops these.
    "CREATE TABLE image_test_runs (
        run_id             TEXT PRIMARY KEY NOT NULL,
        host               TEXT NOT NULL,
        composition        TEXT NOT NULL,
        build_id           TEXT NOT NULL,
        environment        TEXT NOT NULL,
        environment_kind   TEXT NOT NULL,
        started_at         TEXT NOT NULL,
        finished_at        TEXT NOT NULL,
        received_at        TEXT NOT NULL,
        signature_verified INTEGER NOT NULL,
        pass_count         INTEGER NOT NULL,
        fail_count         INTEGER NOT NULL,
        skip_count         INTEGER NOT NULL,
        error_count        INTEGER NOT NULL,
        report_sha256      TEXT NOT NULL,
        report             TEXT NOT NULL
     );
     CREATE INDEX idx_image_test_runs_build
        ON image_test_runs(composition, build_id, finished_at);
     CREATE TABLE image_test_checks (
        run_id      TEXT NOT NULL REFERENCES image_test_runs(run_id) ON DELETE CASCADE,
        ord         INTEGER NOT NULL,
        check_id    TEXT NOT NULL,
        family      TEXT NOT NULL,
        title       TEXT NOT NULL,
        status      TEXT NOT NULL,
        duration_ms INTEGER NOT NULL,
        PRIMARY KEY (run_id, check_id)
     );
     CREATE TABLE image_test_artifacts (
        run_id     TEXT NOT NULL REFERENCES image_test_runs(run_id) ON DELETE CASCADE,
        name       TEXT NOT NULL,
        sha256     TEXT NOT NULL,
        size       INTEGER NOT NULL,
        media_type TEXT NOT NULL,
        PRIMARY KEY (run_id, name)
     );
     CREATE INDEX idx_image_test_artifacts_sha256 ON image_test_artifacts(sha256);
     ",
    // v21: how much of a federated repo base-sync copies. Defaults to
    // 'mirror' so every existing federated repo keeps syncing exactly as it
    // did; 'on-demand' leaves payloads to the builds that install them. See
    // docs/design/deployment-layout.md.
    "ALTER TABLE topology_repos ADD COLUMN payloads TEXT NOT NULL DEFAULT 'mirror';",
    // v22: run/job build layers removed; every run was one job in layer 0.
    // NOT NULL with no default, so the columns cannot just go unwritten.
    "ALTER TABLE runs DROP COLUMN layers_total;
     ALTER TABLE runs DROP COLUMN layers_done;
     ALTER TABLE jobs DROP COLUMN layer;",
    // v23: N-V-R lookups (latest_check_result) and compose-attempt lookups
    // (recent_compose_attempts) no longer scan the append-only jobs table.
    "CREATE INDEX idx_jobs_nvr ON jobs(recipe, version, release);
     CREATE INDEX idx_jobs_kind_recipe ON jobs(kind, recipe, id);",
    // v24: reproducibility test results (docs/design/repro-testing.md). A run
    // is one harness invocation; each result is one package build, keyed by
    // its provenance record and kept whole as JSON beside the columns the
    // reads filter on. Results and artifacts cascade with their run.
    "CREATE TABLE repro_test_runs (
        run_id           TEXT PRIMARY KEY NOT NULL,
        host             TEXT NOT NULL,
        environment      TEXT NOT NULL,
        environment_kind TEXT NOT NULL,
        started_at       TEXT NOT NULL,
        finished_at      TEXT NOT NULL,
        received_at      TEXT NOT NULL,
        reproduced_count INTEGER NOT NULL,
        diverged_count   INTEGER NOT NULL,
        incomplete_count INTEGER NOT NULL,
        error_count      INTEGER NOT NULL,
        report_sha256    TEXT NOT NULL,
        report           TEXT NOT NULL
     );
     CREATE INDEX idx_repro_test_runs_finished ON repro_test_runs(finished_at);
     CREATE TABLE repro_test_results (
        run_id  TEXT NOT NULL REFERENCES repro_test_runs(run_id) ON DELETE CASCADE,
        ord     INTEGER NOT NULL,
        record  TEXT NOT NULL,
        name    TEXT NOT NULL,
        verdict TEXT NOT NULL,
        result  TEXT NOT NULL,
        PRIMARY KEY (run_id, record)
     );
     CREATE INDEX idx_repro_test_results_record ON repro_test_results(record);
     CREATE TABLE repro_test_artifacts (
        run_id     TEXT NOT NULL REFERENCES repro_test_runs(run_id) ON DELETE CASCADE,
        name       TEXT NOT NULL,
        sha256     TEXT NOT NULL,
        size       INTEGER NOT NULL,
        media_type TEXT NOT NULL,
        PRIMARY KEY (run_id, name)
     );
     CREATE INDEX idx_repro_test_artifacts_sha256 ON repro_test_artifacts(sha256);
     ",
    // A closure compose's package patch, verbatim; NULL for every other run.
    // See docs/components/dispatcher.md.
    "ALTER TABLE runs ADD COLUMN closure_patch TEXT;",
    // v26: the closure an image test run's build was found under, NULL for
    // the main store (docs/design/image-testing.md, "Closure images"). Every
    // run recorded before this was against the main store.
    "ALTER TABLE image_test_runs ADD COLUMN closure TEXT;",
    // v27: reproducibility findings (docs/design/repro-testing.md,
    // "Findings"): one row per build that failed to reproduce, never reaped
    // with the results. The cleared_* columns are written once; a
    // cleared_at with no cleared_record is a removal from pins.
    "CREATE TABLE repro_findings (
        record           TEXT PRIMARY KEY NOT NULL,
        name             TEXT NOT NULL,
        version          TEXT NOT NULL,
        release          INTEGER NOT NULL,
        arch             TEXT NOT NULL,
        verdict          TEXT NOT NULL,
        found_at         TEXT NOT NULL,
        found_run_id     TEXT NOT NULL,
        rebuilds         INTEGER NOT NULL,
        failures         INTEGER NOT NULL,
        cleared_at       TEXT,
        cleared_record   TEXT,
        cleared_version  TEXT,
        cleared_release  INTEGER,
        cleared_run_id   TEXT,
        cleared_rebuilds INTEGER,
        cleared_reproduced INTEGER
     );
     CREATE INDEX idx_repro_findings_name ON repro_findings(name);",
    // v28: package test results (docs/design/package-test-results.md). One
    // run is one result about one build; its installed set and artifact rows
    // cascade with it.
    "CREATE TABLE package_test_runs (
        run_id           TEXT PRIMARY KEY NOT NULL,
        host             TEXT NOT NULL,
        record           TEXT NOT NULL,
        name             TEXT NOT NULL,
        version          TEXT NOT NULL,
        release          INTEGER NOT NULL,
        arch             TEXT NOT NULL,
        closure          TEXT,
        reason           TEXT NOT NULL,
        tests_digest     TEXT NOT NULL,
        library_revision TEXT NOT NULL,
        index_sha256     TEXT NOT NULL,
        base_composition TEXT NOT NULL,
        base_build_id    TEXT NOT NULL,
        environment      TEXT NOT NULL,
        environment_kind TEXT NOT NULL,
        started_at       TEXT NOT NULL,
        finished_at      TEXT NOT NULL,
        received_at      TEXT NOT NULL,
        pass_count       INTEGER NOT NULL,
        fail_count       INTEGER NOT NULL,
        skip_count       INTEGER NOT NULL,
        error_count      INTEGER NOT NULL,
        report_sha256    TEXT NOT NULL,
        report           TEXT NOT NULL
     );
     CREATE INDEX idx_package_test_runs_record ON package_test_runs(record);
     CREATE INDEX idx_package_test_runs_received ON package_test_runs(received_at);
     CREATE TABLE package_test_inputs (
        run_id  TEXT NOT NULL REFERENCES package_test_runs(run_id) ON DELETE CASCADE,
        ord     INTEGER NOT NULL,
        name    TEXT NOT NULL,
        subpkg  TEXT NOT NULL,
        version TEXT NOT NULL,
        release INTEGER NOT NULL,
        digest  TEXT,
        PRIMARY KEY (run_id, ord)
     );
     CREATE TABLE package_test_artifacts (
        run_id     TEXT NOT NULL REFERENCES package_test_runs(run_id) ON DELETE CASCADE,
        name       TEXT NOT NULL,
        sha256     TEXT NOT NULL,
        size       INTEGER NOT NULL,
        media_type TEXT NOT NULL,
        PRIMARY KEY (run_id, name)
     );
     CREATE INDEX idx_package_test_artifacts_sha256 ON package_test_artifacts(sha256);
     ",
    // An image test run outlives the build it tested: when retention reaps
    // the build, its runs keep their counts, checks and report and lose their
    // artifacts, and reaped_at says when. docs/design/image-testing.md,
    // "Retention".
    "ALTER TABLE image_test_runs ADD COLUMN reaped_at TEXT;",
];

impl SqliteStateStore {
    /// Open the store rooted at `state_dir`. The database file lives
    /// at `<state_dir>/orchestrator.db`; the directory must already
    /// exist. PRAGMAs (`journal_mode = WAL`, `foreign_keys = ON`,
    /// `synchronous = NORMAL`) are applied on every open. Schema is
    /// migrated up to the latest version automatically.
    pub fn open(state_dir: &Path) -> Result<Self, Error> {
        let path = state_dir.join("orchestrator.db");
        let conn = Connection::open(&path)?;
        Self::apply_pragmas(&conn)?;
        Self::migrate(&conn)?;
        Ok(SqliteStateStore {
            conn: Mutex::new(conn),
            path,
        })
    }

    /// Open an in-memory store. Tests use this; the orchestrator
    /// never does.
    pub fn open_in_memory() -> Result<Self, Error> {
        let conn = Connection::open_in_memory()?;
        Self::apply_pragmas(&conn)?;
        Self::migrate(&conn)?;
        Ok(SqliteStateStore {
            conn: Mutex::new(conn),
            path: PathBuf::from(":memory:"),
        })
    }

    /// Path the store backs to. `":memory:"` for in-memory stores.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn apply_pragmas(conn: &Connection) -> Result<(), Error> {
        // WAL mode returns a row ("wal") on success; use query_row to
        // consume it. Foreign keys + synchronous are silent.
        conn.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))?;
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA synchronous = NORMAL;")?;
        Ok(())
    }

    fn migrate(conn: &Connection) -> Result<(), Error> {
        let target = MIGRATIONS.len() as i64;
        let seen: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if seen == target {
            return Ok(());
        }
        loop {
            // IMMEDIATE so concurrent openers serialize and each re-reads the version it migrates from.
            let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
            let current: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
            if current > target {
                return Err(Error::State {
                    message: format!(
                        "database schema version {current} is newer than this build's max {target}; \
                         refusing to downgrade"
                    ),
                });
            }
            if current == target {
                return Ok(());
            }
            tx.execute_batch(MIGRATIONS[current as usize])?;
            // Cannot bind parameters in a PRAGMA; build the SQL inline.
            // `current` is bounded by a fixed array length, not user input.
            tx.execute_batch(&format!("PRAGMA user_version = {};", current + 1))?;
            tx.commit()?;
        }
    }

    /// Current schema version, as recorded in `PRAGMA user_version`.
    /// Useful for operator diagnostics and for tests that want to
    /// verify migrations ran.
    pub fn schema_version(&self) -> Result<i64, Error> {
        let conn = self.lock_conn()?;
        let v: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        Ok(v)
    }

    /// Builds of one composition, newest first, optionally capped.
    ///
    /// Sorted by `julianday`, not lexically: RFC3339 trims trailing fraction
    /// zeros, so `05Z` sorts after `05.5Z` as text. `build_id` breaks ties.
    fn composition_build_rows(
        &self,
        composition: &str,
        limit: Option<usize>,
    ) -> Result<Vec<crate::state::CompositionBuild>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT build_id, composition, run_id, descriptor_sha256, closure_fingerprint,
                    published_at, artifact_sha256
             FROM composition_builds WHERE composition = ?1
             ORDER BY julianday(published_at) DESC, build_id DESC",
        )?;
        let rows = stmt.query_map(params![composition], |row| {
            Ok(crate::state::CompositionBuild {
                build_id: row.get(0)?,
                composition: row.get(1)?,
                run_id: row.get(2)?,
                descriptor_sha256: row.get(3)?,
                closure_fingerprint: row.get(4)?,
                published_at: row.get(5)?,
                artifact_sha256: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
            if limit.is_some_and(|n| out.len() >= n) {
                break;
            }
        }
        Ok(out)
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, Error> {
        self.conn.lock().map_err(|e| Error::State {
            message: format!("state store mutex poisoned: {e}"),
        })
    }
}

// -- Enum <-> string conversions for SQL TEXT columns. ---------------

fn build_mode_str(m: BuildMode) -> &'static str {
    match m {
        BuildMode::Bootstrap => "bootstrap",
        BuildMode::Release => "release",
    }
}

fn parse_build_mode(s: &str) -> Result<BuildMode, Error> {
    match s {
        "bootstrap" => Ok(BuildMode::Bootstrap),
        "release" => Ok(BuildMode::Release),
        other => Err(Error::State {
            message: format!("invalid build_mode in db: {other}"),
        }),
    }
}

fn job_state_str(s: JobState) -> &'static str {
    match s {
        JobState::Pending => "pending",
        JobState::Running => "running",
        JobState::Succeeded => "succeeded",
        JobState::Failed => "failed",
        JobState::Skipped => "skipped",
        JobState::Cancelled => "cancelled",
        JobState::Interrupted => "interrupted",
    }
}

fn parse_job_state(s: &str) -> Result<JobState, Error> {
    match s {
        "pending" => Ok(JobState::Pending),
        "running" => Ok(JobState::Running),
        "succeeded" => Ok(JobState::Succeeded),
        "failed" => Ok(JobState::Failed),
        "skipped" => Ok(JobState::Skipped),
        "cancelled" => Ok(JobState::Cancelled),
        "interrupted" => Ok(JobState::Interrupted),
        other => Err(Error::State {
            message: format!("invalid job_state in db: {other}"),
        }),
    }
}

fn parse_job_kind(s: &str) -> Result<JobKind, Error> {
    match s {
        "build" => Ok(JobKind::Build),
        "compose" => Ok(JobKind::Compose),
        other => Err(Error::State {
            message: format!("invalid job kind in db: {other}"),
        }),
    }
}

fn trigger_kind_str(t: &Trigger) -> &'static str {
    match t {
        Trigger::RegistryPush { .. } => "registry-push",
        Trigger::Scheduled => "scheduled",
        Trigger::Manual { .. } => "manual",
    }
}

// -- Row mappers. ----------------------------------------------------

fn row_to_run(row: &Row<'_>) -> rusqlite::Result<Result<Run, Error>> {
    let id: String = row.get("id")?;
    let trigger_payload: String = row.get("trigger_payload")?;
    let mode_str: String = row.get("mode")?;
    let registry: String = row.get("registry")?;
    let registry_sha: String = row.get("registry_sha")?;
    let stage_repo: String = row.get("stage_repo")?;
    let started_at: String = row.get("started_at")?;
    let finished_at: Option<String> = row.get("finished_at")?;
    let recipes_total: u32 = row.get("recipes_total")?;
    let recipes_ok: u32 = row.get("recipes_ok")?;
    let recipes_fail: u32 = row.get("recipes_fail")?;
    let recipes_skip: u32 = row.get("recipes_skip")?;
    let recipe_path: Option<String> = row.get("recipe_path")?;
    let kind_str: String = row.get("kind")?;

    Ok((|| -> Result<Run, Error> {
        let trigger: Trigger = serde_json::from_str(&trigger_payload)?;
        let mode = parse_build_mode(&mode_str)?;
        Ok(Run {
            id: RunId(id),
            trigger,
            mode,
            kind: parse_job_kind(&kind_str)?,
            registry: RegistryName(registry),
            registry_sha,
            stage_repo: StageRepoName(stage_repo),
            started_at,
            finished_at,
            summary: RunSummary {
                recipes_total,
                recipes_ok,
                recipes_fail,
                recipes_skip,
            },
            recipe_path,
        })
    })())
}

fn row_to_job(row: &Row<'_>) -> rusqlite::Result<Result<Job, Error>> {
    let id: String = row.get("id")?;
    let run_id: String = row.get("run_id")?;
    let recipe: String = row.get("recipe")?;
    let state_str: String = row.get("state")?;
    let started_at: Option<String> = row.get("started_at")?;
    let finished_at: Option<String> = row.get("finished_at")?;
    // rusqlite's FromSql has no blanket u64 impl (u64 can't losslessly
    // round-trip every i64); SQLite's INTEGER affinity is i64, so read that
    // and cast -- these columns are never negative in practice.
    let duration_s: Option<u64> = row.get::<_, Option<i64>>("duration_s")?.map(|v| v as u64);
    let artifacts_json: String = row.get("artifacts")?;
    let failure_kind_str: Option<String> = row.get("failure_kind")?;
    let version: String = row.get("version")?;
    let release: u64 = row.get::<_, i64>("release")? as u64;
    let check_status: Option<String> = row.get("check_status")?;
    let check_passed: Option<i64> = row.get("check_passed")?;
    let check_failed: Option<i64> = row.get("check_failed")?;
    let check_skipped: Option<i64> = row.get("check_skipped")?;
    let check_errored: Option<i64> = row.get("check_errored")?;
    let check_xfailed: Option<i64> = row.get("check_xfailed")?;
    let check_extra_json: Option<String> = row.get("check_extra")?;
    let kind_str: String = row.get("kind")?;

    Ok((|| -> Result<Job, Error> {
        let state = parse_job_state(&state_str)?;
        let kind = parse_job_kind(&kind_str)?;
        let artifacts: Vec<ArtifactRef> = serde_json::from_str(&artifacts_json)?;
        let failure_kind = match failure_kind_str.as_deref() {
            Some(s) => Some(parse_failure_kind(s)?),
            None => None,
        };
        // A check ran iff check_status is set; the count columns then
        // carry data (NULL -> 0). check_extra is a JSON object map.
        let check = match check_status {
            Some(status) => {
                let extra = match check_extra_json.as_deref() {
                    Some(j) => serde_json::from_str(j)?,
                    None => std::collections::BTreeMap::new(),
                };
                Some(CheckCounts {
                    passed: check_passed.unwrap_or(0) as u32,
                    failed: check_failed.unwrap_or(0) as u32,
                    skipped: check_skipped.unwrap_or(0) as u32,
                    errored: check_errored.unwrap_or(0) as u32,
                    xfailed: check_xfailed.unwrap_or(0) as u32,
                    status,
                    extra,
                })
            }
            None => None,
        };
        Ok(Job {
            id: JobId(id),
            run_id: RunId(run_id),
            recipe: RecipeName(recipe),
            kind,
            state,
            started_at,
            finished_at,
            duration_s,
            artifacts,
            // Populated by the API handler from <state_dir>; the
            // store layer doesn't know its own state_dir.
            log_path: None,
            failure_kind,
            version,
            release,
            check,
        })
    })())
}

fn failure_kind_str(k: JobFailureKind) -> &'static str {
    match k {
        JobFailureKind::Compile => "compile",
        JobFailureKind::Repro => "repro",
        JobFailureKind::Sandbox => "sandbox",
        JobFailureKind::Interrupted => "interrupted",
        JobFailureKind::PostPublish => "post_publish",
        JobFailureKind::Other => "other",
    }
}

fn parse_failure_kind(s: &str) -> Result<JobFailureKind, Error> {
    match s {
        "compile" => Ok(JobFailureKind::Compile),
        "repro" => Ok(JobFailureKind::Repro),
        "sandbox" => Ok(JobFailureKind::Sandbox),
        "interrupted" => Ok(JobFailureKind::Interrupted),
        "post_publish" => Ok(JobFailureKind::PostPublish),
        "other" => Ok(JobFailureKind::Other),
        other => Err(Error::State {
            message: format!("invalid failure_kind in db: {other}"),
        }),
    }
}

fn row_to_audit(row: &Row<'_>) -> rusqlite::Result<AuditEntry> {
    Ok(AuditEntry {
        ts: row.get("ts")?,
        subject: row.get("subject")?,
        action: row.get("action")?,
        target: row.get("target")?,
        token_claims_hash: row.get("token_claims_hash")?,
    })
}

// -- StateStore impl. ------------------------------------------------

/// The column order every `image_test_runs` read selects, for
/// [`image_test_run_row`].
const IMAGE_TEST_RUN_COLUMNS: &str = "run_id, host, composition, build_id, environment, \
     environment_kind, started_at, finished_at, received_at, signature_verified, pass_count, \
     fail_count, skip_count, error_count, report_sha256, closure, reaped_at";

/// Every test kind's run table: run ids are one namespace across them
/// (docs/design/package-test-results.md, "Uploads: one endpoint").
const TEST_RUN_TABLES: &[(&str, &str)] = &[
    ("image", "image_test_runs"),
    ("repro", "repro_test_runs"),
    ("package", "package_test_runs"),
];

/// The other kind a run id is already recorded under, if any.
fn run_id_kind_elsewhere(conn: &Connection, run_id: &str, own: &str) -> rusqlite::Result<Option<&'static str>> {
    for (kind, table) in TEST_RUN_TABLES {
        if *table == own {
            continue;
        }
        let hit: Option<i64> = conn
            .query_row(&format!("SELECT 1 FROM {table} WHERE run_id = ?1"), params![run_id], |r| r.get(0))
            .optional()?;
        if hit.is_some() {
            return Ok(Some(kind));
        }
    }
    Ok(None)
}

fn taken_elsewhere(run_id: &str, kind: &str) -> crate::state::ImageTestInsert {
    crate::state::ImageTestInsert::Conflict(format!(
        "run {run_id} is already recorded as a {kind} test run; run ids are one namespace across kinds"
    ))
}

fn unknown_token(col: usize, what: &str, value: &str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        col,
        rusqlite::types::Type::Text,
        format!("unknown {what} '{value}'").into(),
    )
}

/// The blobs the runs of one build cite.
fn cited_image_test_blobs(
    tx: &rusqlite::Transaction,
    composition: &str,
    build_id: &str,
) -> rusqlite::Result<Vec<String>> {
    let mut stmt = tx.prepare(
        "SELECT DISTINCT a.sha256
         FROM image_test_artifacts a JOIN image_test_runs r ON r.run_id = a.run_id
         WHERE r.composition = ?1 AND r.build_id = ?2",
    )?;
    let rows = stmt.query_map(params![composition, build_id], |r| r.get(0))?;
    rows.collect()
}

/// Those of `cited` that no run cites any more.
fn uncited_image_test_blobs(
    tx: &rusqlite::Transaction,
    cited: Vec<String>,
) -> rusqlite::Result<Vec<String>> {
    let mut orphaned = Vec::new();
    for sha in cited {
        let still: i64 = tx.query_row(
            "SELECT COUNT(*) FROM image_test_artifacts WHERE sha256 = ?1",
            params![sha],
            |r| r.get(0),
        )?;
        if still == 0 {
            orphaned.push(sha);
        }
    }
    Ok(orphaned)
}

fn image_test_run_row(row: &Row) -> rusqlite::Result<crate::state::ImageTestRunRecord> {
    let kind: String = row.get(5)?;
    Ok(crate::state::ImageTestRunRecord {
        run_id: row.get(0)?,
        host: row.get(1)?,
        composition: row.get(2)?,
        build_id: row.get(3)?,
        environment: row.get(4)?,
        environment_kind: crate::image_tests::parse_kind(&kind)
            .ok_or_else(|| unknown_token(5, "environment kind", &kind))?,
        started_at: row.get(6)?,
        finished_at: row.get(7)?,
        received_at: row.get(8)?,
        signature_verified: row.get(9)?,
        counts: autobuilder_api::ImageTestCounts {
            pass: row.get(10)?,
            fail: row.get(11)?,
            skip: row.get(12)?,
            error: row.get(13)?,
        },
        report_sha256: row.get(14)?,
        closure: row.get(15)?,
        reaped_at: row.get(16)?,
    })
}

const REPRO_TEST_RUN_COLUMNS: &str = "run_id, host, environment, environment_kind, started_at, \
     finished_at, received_at, reproduced_count, diverged_count, incomplete_count, error_count, \
     report_sha256";

fn repro_test_run_row(row: &Row) -> rusqlite::Result<crate::state::ReproTestRunRecord> {
    let kind: String = row.get(3)?;
    Ok(crate::state::ReproTestRunRecord {
        run_id: row.get(0)?,
        host: row.get(1)?,
        environment: row.get(2)?,
        environment_kind: crate::image_tests::parse_kind(&kind)
            .ok_or_else(|| unknown_token(3, "environment kind", &kind))?,
        started_at: row.get(4)?,
        finished_at: row.get(5)?,
        received_at: row.get(6)?,
        counts: autobuilder_api::ReproTestCounts {
            reproduced: row.get(7)?,
            diverged: row.get(8)?,
            incomplete: row.get(9)?,
            error: row.get(10)?,
        },
        report_sha256: row.get(11)?,
    })
}

const PACKAGE_TEST_RUN_COLUMNS: &str = "run_id, host, record, name, version, release, arch, closure, \
     reason, tests_digest, library_revision, index_sha256, base_composition, base_build_id, \
     environment, environment_kind, started_at, finished_at, received_at, pass_count, fail_count, \
     skip_count, error_count, report_sha256";

fn package_test_run_row(row: &Row) -> rusqlite::Result<crate::state::PackageTestRunRecord> {
    let reason: String = row.get(8)?;
    let kind: String = row.get(15)?;
    Ok(crate::state::PackageTestRunRecord {
        run_id: row.get(0)?,
        host: row.get(1)?,
        record: row.get(2)?,
        name: row.get(3)?,
        version: row.get(4)?,
        release: row.get(5)?,
        arch: row.get(6)?,
        closure: row.get(7)?,
        reason: crate::package_tests::parse_reason(&reason)
            .ok_or_else(|| unknown_token(8, "package test reason", &reason))?,
        tests_digest: row.get(9)?,
        library_revision: row.get(10)?,
        index_sha256: row.get(11)?,
        base_composition: row.get(12)?,
        base_build_id: row.get(13)?,
        environment: row.get(14)?,
        environment_kind: crate::image_tests::parse_kind(&kind)
            .ok_or_else(|| unknown_token(15, "environment kind", &kind))?,
        started_at: row.get(16)?,
        finished_at: row.get(17)?,
        received_at: row.get(18)?,
        counts: autobuilder_api::ImageTestCounts {
            pass: row.get(19)?,
            fail: row.get(20)?,
            skip: row.get(21)?,
            error: row.get(22)?,
        },
        report_sha256: row.get(23)?,
    })
}

fn artifact_row(row: &Row) -> rusqlite::Result<crate::state::ImageTestArtifactRow> {
    Ok(crate::state::ImageTestArtifactRow {
        run_id: row.get(0)?,
        name: row.get(1)?,
        sha256: row.get(2)?,
        size: row.get::<_, i64>(3)? as u64,
        media_type: row.get(4)?,
    })
}

fn transition_job(
    conn: &Connection,
    id: &JobId,
    from: Option<JobState>,
    new: JobState,
) -> Result<bool, Error> {
    let from = from.map(job_state_str);
    // Single wall-clock sample so the same value lands on both
    // finished_at and duration_s (and so the test surface can
    // assert duration_s = 0 when started_at and finished_at are
    // stamped from the same call).
    let now = now_rfc3339();
    // pending -> running: stamp started_at (COALESCE so a
    // pathological re-entry never overwrites the original).
    // running -> terminal: stamp finished_at and compute
    // duration_s from started_at. SQLite's strftime('%s', text)
    // accepts RFC3339 strings; if started_at is somehow NULL
    // (job that skipped Running -- e.g., aborted pending ->
    // skipped) duration_s stays NULL. The terminal-guard NOT IN
    // clause keeps the historical invariant that a terminal job
    // is immutable.
    let n = match new {
        JobState::Running => conn.execute(
            "UPDATE jobs SET
                state = ?1,
                started_at = COALESCE(started_at, ?2)
             WHERE id = ?3
               AND state NOT IN ('succeeded', 'failed', 'cancelled', 'skipped')
               AND (?4 IS NULL OR state = ?4)",
            params![job_state_str(new), now, id.as_str(), from],
        )?,
        JobState::Succeeded | JobState::Failed | JobState::Cancelled | JobState::Skipped => {
            conn.execute(
                "UPDATE jobs SET
                    state = ?1,
                    finished_at = ?2,
                    duration_s = CASE
                        WHEN started_at IS NOT NULL THEN
                            CAST(strftime('%s', ?2) AS INTEGER)
                            - CAST(strftime('%s', started_at) AS INTEGER)
                        ELSE NULL
                    END
                 WHERE id = ?3
                   AND state NOT IN ('succeeded', 'failed', 'cancelled', 'skipped')
                   AND (?4 IS NULL OR state = ?4)",
                params![job_state_str(new), now, id.as_str(), from],
            )?
        }
        JobState::Pending => conn.execute(
            "UPDATE jobs SET state = ?1
             WHERE id = ?3
               AND state NOT IN ('succeeded', 'failed', 'cancelled', 'skipped')
               AND (?4 IS NULL OR state = ?4)",
            params![job_state_str(new), now, id.as_str(), from],
        )?,
        // running -> interrupted: not terminal. Clear started_at
        // so the resumed run (interrupted -> pending -> running)
        // re-stamps a fresh start and duration_s reflects the
        // attempt that actually finishes, not the wall-clock that
        // spans the daemon's downtime.
        JobState::Interrupted => conn.execute(
            "UPDATE jobs SET state = ?1, started_at = NULL
             WHERE id = ?3
               AND state NOT IN ('succeeded', 'failed', 'cancelled', 'skipped')
               AND (?4 IS NULL OR state = ?4)",
            params![job_state_str(new), now, id.as_str(), from],
        )?,
    };
    if n == 1 {
        return Ok(true);
    }
    // Rowcount 0: either the job is in a terminal state, or it
    // doesn't exist at all. Distinguish via a follow-up SELECT.
    let exists: Option<String> = conn
        .query_row(
            "SELECT id FROM jobs WHERE id = ?1",
            params![id.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    match exists {
        Some(_) => Ok(false),
        None => Err(Error::JobNotFound(id.as_str().to_string())),
    }
}

fn insert_run(conn: &Connection, run: &Run) -> Result<(), Error> {
    let trigger_payload = serde_json::to_string(&run.trigger)?;
    conn.execute(
        "INSERT INTO runs (id, trigger_kind, trigger_payload, mode, registry, registry_sha,
            stage_repo, started_at, finished_at, recipes_total, recipes_ok, recipes_fail,
            recipes_skip, recipe_path, kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            run.id.as_str(),
            trigger_kind_str(&run.trigger),
            trigger_payload,
            build_mode_str(run.mode),
            run.registry.as_str(),
            run.registry_sha,
            run.stage_repo.as_str(),
            run.started_at,
            run.finished_at,
            run.summary.recipes_total,
            run.summary.recipes_ok,
            run.summary.recipes_fail,
            run.summary.recipes_skip,
            run.recipe_path,
            run.kind.as_str(),
        ],
    )?;
    Ok(())
}

fn insert_job(conn: &Connection, job: &Job) -> Result<(), Error> {
    let artifacts_json = serde_json::to_string(&job.artifacts)?;
    conn.execute(
        "INSERT INTO jobs (id, run_id, recipe, state, started_at, finished_at,
            duration_s, artifacts, version, release, kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            job.id.as_str(),
            job.run_id.as_str(),
            job.recipe.as_str(),
            job_state_str(job.state),
            job.started_at,
            job.finished_at,
            job.duration_s.map(|v| v as i64),
            artifacts_json,
            job.version,
            job.release as i64,
            job.kind.as_str(),
        ],
    )?;
    Ok(())
}

impl StateStore for SqliteStateStore {
    fn create_run(&self, run: &Run) -> Result<(), Error> {
        insert_run(&*self.lock_conn()?, run)
    }

    fn create_run_with_jobs(
        &self,
        run: &Run,
        jobs: &[Job],
        closure_store: Option<&str>,
        closure_patch: Option<&str>,
    ) -> Result<(), Error> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        insert_run(&tx, run)?;
        if let Some(store) = closure_store {
            tx.execute(
                "UPDATE runs SET closure_store = ?1 WHERE id = ?2",
                params![store, run.id.as_str()],
            )?;
        }
        if let Some(patch) = closure_patch {
            tx.execute(
                "UPDATE runs SET closure_patch = ?1 WHERE id = ?2",
                params![patch, run.id.as_str()],
            )?;
        }
        for job in jobs {
            insert_job(&tx, job)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn run_closure_store(&self, id: &RunId) -> Result<Option<String>, Error> {
        let conn = self.lock_conn()?;
        let v: Option<String> = conn
            .query_row(
                "SELECT closure_store FROM runs WHERE id = ?1",
                params![id.as_str()],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        Ok(v)
    }

    fn run_closure_patch(&self, id: &RunId) -> Result<Option<String>, Error> {
        let conn = self.lock_conn()?;
        let v: Option<String> = conn
            .query_row(
                "SELECT closure_patch FROM runs WHERE id = ?1",
                params![id.as_str()],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        Ok(v)
    }

    fn set_run_closure_store(&self, id: &RunId, store: &str) -> Result<(), Error> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE runs SET closure_store = ?1 WHERE id = ?2",
            params![store, id.as_str()],
        )?;
        Ok(())
    }

    fn upsert_source_attestation(
        &self,
        att: &autobuilder_api::SourceAttestationInput,
    ) -> Result<(), Error> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT OR REPLACE INTO source_attestations \
             (sha256, verified_by, key_fpr, sig_created, recorded_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                att.sha256,
                att.verified_by,
                att.key_fpr,
                att.sig_created,
                now_rfc3339(),
            ],
        )?;
        Ok(())
    }

    fn source_attestation(
        &self,
        sha256: &str,
    ) -> Result<Option<autobuilder_api::SourceAttestationInput>, Error> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT sha256, verified_by, key_fpr, sig_created \
                 FROM source_attestations WHERE sha256 = ?1",
                params![sha256],
                |row| {
                    Ok(autobuilder_api::SourceAttestationInput {
                        sha256: row.get(0)?,
                        verified_by: row.get(1)?,
                        key_fpr: row.get(2)?,
                        sig_created: row.get(3)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    fn create_job(&self, job: &Job) -> Result<(), Error> {
        insert_job(&*self.lock_conn()?, job)
    }

    fn update_job_state(&self, id: &JobId, new: JobState) -> Result<bool, Error> {
        transition_job(&*self.lock_conn()?, id, None, new)
    }

    fn update_job_state_if(&self, id: &JobId, from: JobState, to: JobState) -> Result<bool, Error> {
        transition_job(&*self.lock_conn()?, id, Some(from), to)
    }

    fn set_job_failure_kind(
        &self,
        id: &JobId,
        kind: JobFailureKind,
    ) -> Result<(), Error> {
        let conn = self.lock_conn()?;
        // Idempotent: writes regardless of state. The worker
        // subprocess sets this right before exiting; if the
        // executor hasn't yet flipped the row to Failed, the
        // value lands now and the subsequent state transition
        // doesn't clear it. A non-existent job id is silently
        // a no-op (worker / executor races during cleanup).
        let _ = conn.execute(
            "UPDATE jobs SET failure_kind = ?1 WHERE id = ?2",
            params![failure_kind_str(kind), id.as_str()],
        )?;
        Ok(())
    }

    fn set_job_check_result(&self, id: &JobId, check: &CheckCounts) -> Result<(), Error> {
        let conn = self.lock_conn()?;
        let extra = serde_json::to_string(&check.extra)?;
        // Idempotent, state-agnostic, no-op on unknown id -- same
        // contract as set_job_failure_kind. Advisory data; never gates
        // the job. check_status being non-NULL is what marks "a check
        // ran" when the row is read back.
        let _ = conn.execute(
            "UPDATE jobs SET check_passed = ?1, check_failed = ?2, check_skipped = ?3, \
             check_errored = ?4, check_xfailed = ?5, check_status = ?6, check_extra = ?7 \
             WHERE id = ?8",
            params![
                check.passed as i64,
                check.failed as i64,
                check.skipped as i64,
                check.errored as i64,
                check.xfailed as i64,
                check.status,
                extra,
                id.as_str(),
            ],
        )?;
        Ok(())
    }

    fn set_dep_fingerprint(&self, id: &JobId, fingerprint: &str) -> Result<(), Error> {
        let conn = self.lock_conn()?;
        // Idempotent, state-agnostic, no-op on unknown id -- same
        // contract as set_job_failure_kind. Stamped once at dispatch
        // while the job is still Pending.
        let _ = conn.execute(
            "UPDATE jobs SET dep_fingerprint = ?1 WHERE id = ?2",
            params![fingerprint, id.as_str()],
        )?;
        Ok(())
    }

    fn bump_interrupt_count(&self, id: &JobId) -> Result<u32, Error> {
        let conn = self.lock_conn()?;
        let n = conn.execute(
            "UPDATE jobs SET interrupt_count = interrupt_count + 1 WHERE id = ?1",
            params![id.as_str()],
        )?;
        if n == 0 {
            return Err(Error::JobNotFound(id.as_str().to_string()));
        }
        let count: i64 = conn.query_row(
            "SELECT interrupt_count FROM jobs WHERE id = ?1",
            params![id.as_str()],
            |row| row.get(0),
        )?;
        Ok(count as u32)
    }

    fn update_job_artifacts(
        &self,
        id: &JobId,
        artifacts: &[ArtifactRef],
    ) -> Result<(), Error> {
        let conn = self.lock_conn()?;
        let payload = serde_json::to_string(artifacts)?;
        let n = conn.execute(
            "UPDATE jobs SET artifacts = ?1 WHERE id = ?2",
            params![payload, id.as_str()],
        )?;
        if n == 1 {
            return Ok(());
        }
        Err(Error::JobNotFound(id.as_str().to_string()))
    }

    fn append_event(&self, id: &JobId, event: &JobEvent) -> Result<i64, Error> {
        let conn = self.lock_conn()?;
        let payload = serde_json::to_string(event)?;
        let ts = event_ts(event);
        conn.execute(
            "INSERT INTO job_events (job_id, ts, event) VALUES (?1, ?2, ?3)",
            params![id.as_str(), ts, payload],
        )?;
        Ok(conn.last_insert_rowid())
    }

    fn list_jobs(&self, filter: &JobFilter) -> Result<Vec<Job>, Error> {
        let conn = self.lock_conn()?;
        let mut clauses: Vec<&str> = Vec::new();
        if filter.run_id.is_some() {
            clauses.push("run_id = :run_id");
        }
        if filter.state.is_some() {
            clauses.push("state = :state");
        }
        if filter.registry.is_some() {
            clauses.push("run_id IN (SELECT id FROM runs WHERE registry = :registry)");
        }
        let mut inner = String::from("SELECT * FROM jobs");
        if !clauses.is_empty() {
            inner.push_str(" WHERE ");
            inner.push_str(&clauses.join(" AND "));
        }
        let sql = if filter.limit.is_some() {
            format!("SELECT * FROM ({inner} ORDER BY id DESC LIMIT :limit) ORDER BY recipe ASC, id ASC")
        } else {
            format!("{inner} ORDER BY recipe ASC, id ASC")
        };

        let mut stmt = conn.prepare(&sql)?;

        let run_id_str = filter.run_id.as_ref().map(|r| r.as_str().to_string());
        let state_str = filter.state.map(job_state_str);
        let registry_str = filter.registry.as_ref().map(|r| r.as_str().to_string());
        let limit_i = filter.limit.map(|n| i64::try_from(n).unwrap_or(i64::MAX));

        let mut params_vec: Vec<(&str, &dyn rusqlite::ToSql)> = Vec::new();
        if let Some(ref s) = run_id_str {
            params_vec.push((":run_id", s));
        }
        if let Some(ref s) = state_str {
            params_vec.push((":state", s));
        }
        if let Some(ref s) = registry_str {
            params_vec.push((":registry", s));
        }
        if let Some(ref n) = limit_i {
            params_vec.push((":limit", n));
        }

        let rows = stmt.query_map(&params_vec[..], row_to_job)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r??);
        }
        Ok(out)
    }

    fn latest_check_result(
        &self,
        recipe: &str,
        version: &str,
        release: u64,
        registry: Option<&str>,
    ) -> Result<Option<CheckResultRow>, Error> {
        let conn = self.lock_conn()?;
        // check_status IS NOT NULL is the "a check ran" marker (mirrors
        // the writer in set_job_check_result); it also excludes pre-v6
        // rows that predate the check_* columns. id is a ULID, so
        // ORDER BY id DESC LIMIT 1 is latest-wins without a timestamp.
        let sql = "SELECT j.id, j.check_passed, j.check_failed, j.check_skipped, \
                          j.check_errored, j.check_xfailed, j.check_status, j.check_extra \
                   FROM jobs j JOIN runs r ON r.id = j.run_id \
                   WHERE j.recipe = :recipe AND j.version = :version AND j.release = :release \
                     AND j.check_status IS NOT NULL \
                     AND (:registry IS NULL OR r.registry = :registry) \
                   ORDER BY j.id DESC LIMIT 1";
        let mut stmt = conn.prepare(sql)?;
        let release_i = release as i64;
        let row = stmt
            .query_row(
                rusqlite::named_params! {
                    ":recipe": recipe,
                    ":version": version,
                    ":release": release_i,
                    ":registry": registry,
                },
                |row| {
                    let job_id: String = row.get("id")?;
                    let status: String = row.get("check_status")?;
                    let passed: Option<i64> = row.get("check_passed")?;
                    let failed: Option<i64> = row.get("check_failed")?;
                    let skipped: Option<i64> = row.get("check_skipped")?;
                    let errored: Option<i64> = row.get("check_errored")?;
                    let xfailed: Option<i64> = row.get("check_xfailed")?;
                    let extra_json: Option<String> = row.get("check_extra")?;
                    Ok((job_id, status, passed, failed, skipped, errored, xfailed, extra_json))
                },
            )
            .optional()?;
        let Some((job_id, status, passed, failed, skipped, errored, xfailed, extra_json)) = row
        else {
            return Ok(None);
        };
        let extra = match extra_json.as_deref() {
            Some(j) => serde_json::from_str(j)?,
            None => std::collections::BTreeMap::new(),
        };
        Ok(Some(CheckResultRow {
            job_id,
            check: CheckCounts {
                passed: passed.unwrap_or(0) as u32,
                failed: failed.unwrap_or(0) as u32,
                skipped: skipped.unwrap_or(0) as u32,
                errored: errored.unwrap_or(0) as u32,
                xfailed: xfailed.unwrap_or(0) as u32,
                status,
                extra,
            },
        }))
    }

    fn list_backoff_rows(&self) -> Result<Vec<BackoffRow>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT j.run_id, COALESCE(r.registry, '') AS registry, j.recipe, j.version, j.release,
                    j.state, j.finished_at, j.dep_fingerprint
             FROM jobs j LEFT JOIN runs r ON r.id = j.run_id",
        )?;
        let rows = stmt.query_map([], |row| {
            let state_str: String = row.get("state")?;
            Ok((
                row.get::<_, String>("run_id")?,
                row.get::<_, String>("registry")?,
                row.get::<_, String>("recipe")?,
                row.get::<_, String>("version")?,
                row.get::<_, i64>("release")? as u64,
                state_str,
                row.get::<_, Option<String>>("finished_at")?,
                row.get::<_, String>("dep_fingerprint")?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (run_id, registry, recipe, version, release, state_str, finished_at, dep_fingerprint) = r?;
            out.push(BackoffRow {
                run_id,
                registry,
                recipe,
                version,
                release,
                state: parse_job_state(&state_str)?,
                finished_at,
                dep_fingerprint,
            });
        }
        Ok(out)
    }

    fn get_job(&self, id: &JobId) -> Result<Option<Job>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare("SELECT * FROM jobs WHERE id = ?1")?;
        let row = stmt
            .query_row(params![id.as_str()], row_to_job)
            .optional()?;
        match row {
            Some(Ok(j)) => Ok(Some(j)),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }

    fn list_runs(&self, stage_repo: &StageRepoName) -> Result<Vec<Run>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt =
            conn.prepare("SELECT * FROM runs WHERE stage_repo = ?1 ORDER BY julianday(started_at) DESC, id DESC")?;
        let rows = stmt.query_map(params![stage_repo.as_str()], row_to_run)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r??);
        }
        Ok(out)
    }

    fn list_all_runs(&self) -> Result<Vec<Run>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare("SELECT * FROM runs ORDER BY julianday(started_at) DESC, id DESC")?;
        let rows = stmt.query_map([], row_to_run)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r??);
        }
        Ok(out)
    }

    fn get_run(&self, id: &RunId) -> Result<Option<Run>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare("SELECT * FROM runs WHERE id = ?1")?;
        let row = stmt
            .query_row(params![id.as_str()], row_to_run)
            .optional()?;
        match row {
            Some(Ok(r)) => Ok(Some(r)),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }

    fn update_run_summary(&self, id: &RunId, summary: &RunSummary) -> Result<(), Error> {
        let conn = self.lock_conn()?;
        let n = conn.execute(
            "UPDATE runs SET recipes_total = ?1, recipes_ok = ?2, recipes_fail = ?3,
                recipes_skip = ?4 WHERE id = ?5",
            params![
                summary.recipes_total,
                summary.recipes_ok,
                summary.recipes_fail,
                summary.recipes_skip,
                id.as_str(),
            ],
        )?;
        if n == 0 {
            return Err(Error::RunNotFound(id.as_str().to_string()));
        }
        Ok(())
    }

    fn add_run_summary(&self, id: &RunId, delta: &RunSummary) -> Result<(), Error> {
        let conn = self.lock_conn()?;
        let n = conn.execute(
            "UPDATE runs SET recipes_total = recipes_total + ?1, recipes_ok = recipes_ok + ?2,
                recipes_fail = recipes_fail + ?3, recipes_skip = recipes_skip + ?4 WHERE id = ?5",
            params![
                delta.recipes_total,
                delta.recipes_ok,
                delta.recipes_fail,
                delta.recipes_skip,
                id.as_str(),
            ],
        )?;
        if n == 0 {
            return Err(Error::RunNotFound(id.as_str().to_string()));
        }
        Ok(())
    }

    fn set_run_finished_at(&self, id: &RunId, finished_at: &str) -> Result<(), Error> {
        let conn = self.lock_conn()?;
        let n = conn.execute(
            "UPDATE runs SET finished_at = ?1 WHERE id = ?2",
            params![finished_at, id.as_str()],
        )?;
        if n == 0 {
            return Err(Error::RunNotFound(id.as_str().to_string()));
        }
        Ok(())
    }

    fn reopen_run(&self, id: &RunId) -> Result<(), Error> {
        let conn = self.lock_conn()?;
        let n = conn.execute(
            "UPDATE runs SET finished_at = NULL WHERE id = ?1",
            params![id.as_str()],
        )?;
        if n == 0 {
            return Err(Error::RunNotFound(id.as_str().to_string()));
        }
        Ok(())
    }

    fn list_events(
        &self,
        job_id: &JobId,
        after_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<(i64, JobEvent)>, Error> {
        let conn = self.lock_conn()?;
        // The COALESCE turns a NULL `after_id` parameter into a sentinel
        // -1 so the comparison `id > -1` matches every row. Avoids
        // having to branch the SQL.
        let mut stmt = conn.prepare(
            "SELECT id, event FROM job_events
             WHERE job_id = ?1 AND id > COALESCE(?2, -1)
             ORDER BY id ASC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(
            params![job_id.as_str(), after_id, limit as i64],
            |row| {
                let id: i64 = row.get(0)?;
                let payload: String = row.get(1)?;
                Ok((id, payload))
            },
        )?;
        let mut out = Vec::new();
        for r in rows {
            let (id, payload) = r?;
            let event: JobEvent = serde_json::from_str(&payload)?;
            out.push((id, event));
        }
        Ok(out)
    }

    fn events_after_global(
        &self,
        after_id: i64,
        limit: usize,
    ) -> Result<Vec<(JobId, i64, JobEvent)>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT job_id, id, event FROM job_events
             WHERE id > ?1
             ORDER BY id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_id, limit as i64], |row| {
            let job_id: String = row.get(0)?;
            let id: i64 = row.get(1)?;
            let payload: String = row.get(2)?;
            Ok((job_id, id, payload))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (job_id, id, payload) = r?;
            let event: JobEvent = serde_json::from_str(&payload)?;
            out.push((JobId::from(job_id.as_str()), id, event));
        }
        Ok(out)
    }

    fn max_event_id(&self) -> Result<i64, Error> {
        let conn = self.lock_conn()?;
        let max: i64 = conn.query_row(
            "SELECT COALESCE(MAX(id), 0) FROM job_events",
            [],
            |row| row.get(0),
        )?;
        Ok(max)
    }

    fn audit_append(&self, entry: &AuditEntry) -> Result<(), Error> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO audit (ts, subject, action, target, token_claims_hash)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                entry.ts,
                entry.subject,
                entry.action,
                entry.target,
                entry.token_claims_hash,
            ],
        )?;
        Ok(())
    }

    fn audit_tail(&self, limit: usize) -> Result<Vec<AuditEntry>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt =
            conn.prepare("SELECT * FROM audit ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit as i64], row_to_audit)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -- Composition builds. docs/design/image-store.md. --

    fn record_composition_build(
        &self,
        b: &crate::state::CompositionBuild,
    ) -> Result<(), Error> {
        let conn = self.lock_conn()?;
        // REPLACE rather than INSERT: a build id is a job id, so a second
        // row for one can only be a republish over a partial publish -- the
        // same case the image publisher clears the build directory for.
        conn.execute(
            "INSERT OR REPLACE INTO composition_builds
                (build_id, composition, run_id, descriptor_sha256, closure_fingerprint,
                 published_at, artifact_sha256)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                b.build_id,
                b.composition,
                b.run_id,
                b.descriptor_sha256,
                b.closure_fingerprint,
                b.published_at,
                b.artifact_sha256,
            ],
        )?;
        Ok(())
    }

    fn latest_composition_build(
        &self,
        composition: &str,
    ) -> Result<Option<crate::state::CompositionBuild>, Error> {
        Ok(self.composition_build_rows(composition, Some(1))?.into_iter().next())
    }

    fn composition_builds(
        &self,
        composition: &str,
    ) -> Result<Vec<crate::state::CompositionBuild>, Error> {
        self.composition_build_rows(composition, None)
    }

    fn recent_compose_attempts(
        &self,
        composition: &str,
        limit: usize,
    ) -> Result<Vec<crate::state::ComposeAttempt>, Error> {
        let conn = self.lock_conn()?;
        // The descriptor hash lives on the run; the composition name and the
        // outcome live on the job. Job ids are ULIDs, so id DESC is newest
        // first without needing a timestamp that may be NULL. A closure
        // compose is not an attempt at the composition: its failure must not
        // back the sweep off, nor its queue hold the sweep as in-flight.
        let mut stmt = conn.prepare(
            "SELECT j.id, j.recipe, r.registry_sha, j.state, j.finished_at
             FROM jobs j JOIN runs r ON r.id = j.run_id
             WHERE j.kind = 'compose' AND j.recipe = ?1
               AND r.registry != '_closure-composition'
             ORDER BY j.id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![composition, limit as i64], |row| {
            let state: String = row.get(3)?;
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                state,
                row.get::<_, Option<String>>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (job_id, composition, descriptor_sha256, state, finished_at) = r?;
            out.push(crate::state::ComposeAttempt {
                job_id,
                composition,
                descriptor_sha256,
                state: parse_job_state(&state)?,
                finished_at,
            });
        }
        Ok(out)
    }

    fn forget_composition_build(&self, build_id: &str) -> Result<(), Error> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM composition_builds WHERE build_id = ?1",
            params![build_id],
        )?;
        Ok(())
    }

    // -- Image test results. docs/design/image-testing.md. --

    fn insert_image_test_run(
        &self,
        run: &crate::state::ImageTestRunRecord,
        report_json: &str,
        checks: &[crate::state::ImageTestCheckRecord],
        artifacts: &[crate::state::ImageTestArtifactRow],
    ) -> Result<crate::state::ImageTestInsert, Error> {
        use crate::state::ImageTestInsert;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT host, report_sha256 FROM image_test_runs WHERE run_id = ?1",
                params![run.run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((host, digest)) = existing {
            return Ok(if host != run.host {
                ImageTestInsert::Conflict(format!(
                    "run {} was published by another host",
                    run.run_id
                ))
            } else if digest != run.report_sha256 {
                ImageTestInsert::Conflict(format!(
                    "run {} exists with a different report; a re-test is a new run id",
                    run.run_id
                ))
            } else {
                ImageTestInsert::Identical
            });
        }

        if let Some(kind) = run_id_kind_elsewhere(&tx, &run.run_id, "image_test_runs")? {
            return Ok(taken_elsewhere(&run.run_id, kind));
        }
        tx.execute(
            "INSERT INTO image_test_runs
                (run_id, host, composition, build_id, environment, environment_kind,
                 started_at, finished_at, received_at, signature_verified,
                 pass_count, fail_count, skip_count, error_count, report_sha256, report, closure)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                run.run_id,
                run.host,
                run.composition,
                run.build_id,
                run.environment,
                crate::image_tests::kind_token(run.environment_kind),
                run.started_at,
                run.finished_at,
                run.received_at,
                run.signature_verified,
                run.counts.pass,
                run.counts.fail,
                run.counts.skip,
                run.counts.error,
                run.report_sha256,
                report_json,
                run.closure,
            ],
        )?;
        for c in checks {
            tx.execute(
                "INSERT INTO image_test_checks
                    (run_id, ord, check_id, family, title, status, duration_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    c.run_id,
                    c.ord,
                    c.check_id,
                    c.family,
                    c.title,
                    crate::image_tests::status_token(c.status),
                    c.duration_ms as i64,
                ],
            )?;
        }
        for a in artifacts {
            tx.execute(
                "INSERT INTO image_test_artifacts (run_id, name, sha256, size, media_type)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![a.run_id, a.name, a.sha256, a.size as i64, a.media_type],
            )?;
        }
        tx.commit()?;
        Ok(ImageTestInsert::Inserted)
    }

    fn image_test_run(
        &self,
        run_id: &str,
    ) -> Result<Option<crate::state::ImageTestRunRecord>, Error> {
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row(
                &format!("SELECT {IMAGE_TEST_RUN_COLUMNS} FROM image_test_runs WHERE run_id = ?1"),
                params![run_id],
                image_test_run_row,
            )
            .optional()?)
    }

    fn image_test_report(&self, run_id: &str) -> Result<Option<String>, Error> {
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row(
                "SELECT report FROM image_test_runs WHERE run_id = ?1",
                params![run_id],
                |r| r.get(0),
            )
            .optional()?)
    }

    fn image_test_runs(
        &self,
        filter: &crate::state::ImageTestRunFilter,
    ) -> Result<Vec<crate::state::ImageTestRunRecord>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {IMAGE_TEST_RUN_COLUMNS} FROM image_test_runs
             WHERE (?1 IS NULL OR composition = ?1)
               AND (?2 IS NULL OR build_id = ?2)
               AND (?3 IS NULL OR host = ?3)
               AND (?5 = 'any'
                    OR (?5 = 'main' AND closure IS NULL)
                    OR (?5 = 'closure' AND closure = ?6))
             ORDER BY finished_at DESC, run_id DESC
             LIMIT ?4"
        ))?;
        let (scope, closure) = match &filter.closure {
            crate::state::ClosureScope::Any => ("any", None),
            crate::state::ClosureScope::MainStore => ("main", None),
            crate::state::ClosureScope::Closure(c) => ("closure", Some(c.as_str())),
        };
        let rows = stmt.query_map(
            params![
                filter.composition,
                filter.build_id,
                filter.host,
                filter.limit as i64,
                scope,
                closure
            ],
            image_test_run_row,
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn image_test_checks(
        &self,
        run_id: &str,
    ) -> Result<Vec<crate::state::ImageTestCheckRecord>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT run_id, ord, check_id, family, title, status, duration_ms
             FROM image_test_checks WHERE run_id = ?1 ORDER BY ord",
        )?;
        let rows = stmt.query_map(params![run_id], |row| {
            let status: String = row.get(5)?;
            Ok(crate::state::ImageTestCheckRecord {
                run_id: row.get(0)?,
                ord: row.get(1)?,
                check_id: row.get(2)?,
                family: row.get(3)?,
                title: row.get(4)?,
                status: crate::image_tests::parse_status(&status)
                    .ok_or_else(|| unknown_token(5, "check status", &status))?,
                duration_ms: row.get::<_, i64>(6)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn image_test_artifacts(
        &self,
        run_id: &str,
    ) -> Result<Vec<crate::state::ImageTestArtifactRow>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT run_id, name, sha256, size, media_type
             FROM image_test_artifacts WHERE run_id = ?1 ORDER BY name",
        )?;
        let rows = stmt.query_map(params![run_id], |row| {
            Ok(crate::state::ImageTestArtifactRow {
                run_id: row.get(0)?,
                name: row.get(1)?,
                sha256: row.get(2)?,
                size: row.get::<_, i64>(3)? as u64,
                media_type: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn image_test_blob_declarations(&self, sha256: &str) -> Result<Vec<(String, u64)>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT r.host, a.size
             FROM image_test_artifacts a JOIN image_test_runs r ON r.run_id = a.run_id
             WHERE a.sha256 = ?1",
        )?;
        let rows = stmt.query_map(params![sha256], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn forget_image_test_build(
        &self,
        composition: &str,
        build_id: &str,
    ) -> Result<Vec<String>, Error> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let cited = cited_image_test_blobs(&tx, composition, build_id)?;
        tx.execute(
            "DELETE FROM image_test_runs WHERE composition = ?1 AND build_id = ?2",
            params![composition, build_id],
        )?;
        let orphaned = uncited_image_test_blobs(&tx, cited)?;
        tx.commit()?;
        Ok(orphaned)
    }

    fn retire_image_test_build(
        &self,
        composition: &str,
        build_id: &str,
        reaped_at: &str,
    ) -> Result<Vec<String>, Error> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let cited = cited_image_test_blobs(&tx, composition, build_id)?;
        tx.execute(
            "DELETE FROM image_test_artifacts WHERE run_id IN
                (SELECT run_id FROM image_test_runs WHERE composition = ?1 AND build_id = ?2)",
            params![composition, build_id],
        )?;
        tx.execute(
            "UPDATE image_test_runs SET reaped_at = ?3
             WHERE composition = ?1 AND build_id = ?2 AND reaped_at IS NULL",
            params![composition, build_id, reaped_at],
        )?;
        let orphaned = uncited_image_test_blobs(&tx, cited)?;
        tx.commit()?;
        Ok(orphaned)
    }

    fn trim_image_test_history(&self, composition: &str, keep: usize) -> Result<Vec<String>, Error> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let old: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT build_id FROM image_test_runs
                 WHERE composition = ?1 AND closure IS NULL
                 ORDER BY build_id DESC LIMIT -1 OFFSET ?2",
            )?;
            let rows = stmt.query_map(params![composition, keep as i64], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<Vec<String>>>()?
        };
        let mut cited = Vec::new();
        for build_id in &old {
            cited.extend(cited_image_test_blobs(&tx, composition, build_id)?);
            tx.execute(
                "DELETE FROM image_test_runs
                 WHERE composition = ?1 AND build_id = ?2 AND closure IS NULL",
                params![composition, build_id],
            )?;
        }
        cited.sort();
        cited.dedup();
        let orphaned = uncited_image_test_blobs(&tx, cited)?;
        tx.commit()?;
        Ok(orphaned)
    }

    fn image_test_closure_builds(&self) -> Result<Vec<(String, String)>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT DISTINCT composition, build_id FROM image_test_runs
             WHERE closure IS NOT NULL ORDER BY build_id",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn closure_compose_stores(&self) -> Result<Vec<String>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT DISTINCT closure_store FROM runs
             WHERE registry = ?1 AND closure_store IS NOT NULL ORDER BY closure_store",
        )?;
        let rows = stmt.query_map(
            params![crate::scheduler_local::CLOSURE_COMPOSITION_RUN_REGISTRY],
            |r| r.get(0),
        )?;
        Ok(rows.collect::<rusqlite::Result<Vec<String>>>()?)
    }

    // -- Reproducibility test results. docs/design/repro-testing.md. --

    fn insert_repro_test_run(
        &self,
        run: &crate::state::ReproTestRunRecord,
        report_json: &str,
        results: &[crate::state::ReproTestResultRecord],
        artifacts: &[crate::state::ImageTestArtifactRow],
    ) -> Result<crate::state::ImageTestInsert, Error> {
        use crate::state::ImageTestInsert;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT host, report_sha256 FROM repro_test_runs WHERE run_id = ?1",
                params![run.run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((host, digest)) = existing {
            return Ok(if host != run.host {
                ImageTestInsert::Conflict(format!(
                    "run {} was published by another host",
                    run.run_id
                ))
            } else if digest != run.report_sha256 {
                ImageTestInsert::Conflict(format!(
                    "run {} exists with a different report; a re-test is a new run id",
                    run.run_id
                ))
            } else {
                ImageTestInsert::Identical
            });
        }

        if let Some(kind) = run_id_kind_elsewhere(&tx, &run.run_id, "repro_test_runs")? {
            return Ok(taken_elsewhere(&run.run_id, kind));
        }
        tx.execute(
            &format!(
                "INSERT INTO repro_test_runs ({REPRO_TEST_RUN_COLUMNS}, report)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"
            ),
            params![
                run.run_id,
                run.host,
                run.environment,
                crate::image_tests::kind_token(run.environment_kind),
                run.started_at,
                run.finished_at,
                run.received_at,
                run.counts.reproduced,
                run.counts.diverged,
                run.counts.incomplete,
                run.counts.error,
                run.report_sha256,
                report_json,
            ],
        )?;
        for r in results {
            let json = serde_json::to_string(&r.result).map_err(|e| Error::State {
                message: format!("serialize result {}: {e}", r.result.record),
            })?;
            tx.execute(
                "INSERT INTO repro_test_results (run_id, ord, record, name, verdict, result)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    r.run_id,
                    r.ord,
                    r.result.record,
                    r.result.name,
                    crate::repro_tests::verdict_token(r.result.verdict),
                    json,
                ],
            )?;
        }
        for a in artifacts {
            tx.execute(
                "INSERT INTO repro_test_artifacts (run_id, name, sha256, size, media_type)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![a.run_id, a.name, a.sha256, a.size as i64, a.media_type],
            )?;
        }
        tx.commit()?;
        Ok(ImageTestInsert::Inserted)
    }

    fn repro_test_run(
        &self,
        run_id: &str,
    ) -> Result<Option<crate::state::ReproTestRunRecord>, Error> {
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row(
                &format!("SELECT {REPRO_TEST_RUN_COLUMNS} FROM repro_test_runs WHERE run_id = ?1"),
                params![run_id],
                repro_test_run_row,
            )
            .optional()?)
    }

    fn repro_test_report(&self, run_id: &str) -> Result<Option<String>, Error> {
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row(
                "SELECT report FROM repro_test_runs WHERE run_id = ?1",
                params![run_id],
                |r| r.get(0),
            )
            .optional()?)
    }

    fn repro_test_runs(
        &self,
        host: Option<&str>,
        limit: usize,
    ) -> Result<Vec<crate::state::ReproTestRunRecord>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {REPRO_TEST_RUN_COLUMNS} FROM repro_test_runs
             WHERE (?1 IS NULL OR host = ?1)
             ORDER BY finished_at DESC, run_id DESC
             LIMIT ?2"
        ))?;
        let rows = stmt.query_map(params![host, limit as i64], repro_test_run_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn repro_test_artifacts(
        &self,
        run_id: &str,
    ) -> Result<Vec<crate::state::ImageTestArtifactRow>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT run_id, name, sha256, size, media_type
             FROM repro_test_artifacts WHERE run_id = ?1 ORDER BY name",
        )?;
        let rows = stmt.query_map(params![run_id], artifact_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn repro_test_blob_declarations(&self, sha256: &str) -> Result<Vec<(String, u64)>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT r.host, a.size
             FROM repro_test_artifacts a JOIN repro_test_runs r ON r.run_id = a.run_id
             WHERE a.sha256 = ?1",
        )?;
        let rows = stmt.query_map(params![sha256], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn repro_test_results(
        &self,
        record: Option<&str>,
        limit: usize,
    ) -> Result<Vec<autobuilder_api::ReproTestBuildResult>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT r.run_id, r.host, r.environment, r.finished_at, x.result
             FROM repro_test_results x JOIN repro_test_runs r ON r.run_id = x.run_id
             WHERE (?1 IS NULL OR x.record = ?1)
             ORDER BY r.received_at DESC, r.run_id DESC, x.ord
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![record, limit as i64], |row| {
            let json: String = row.get(4)?;
            let result = serde_json::from_str(&json).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    4,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?;
            Ok(autobuilder_api::ReproTestBuildResult {
                run_id: row.get(0)?,
                host: row.get(1)?,
                environment: row.get(2)?,
                finished_at: row.get(3)?,
                result,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn repro_test_lines(&self) -> Result<Vec<crate::state::ReproTestLine>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT x.rowid, x.record, x.name, x.verdict, r.run_id, r.host, r.environment,
                    r.finished_at, r.received_at,
                    CASE WHEN x.verdict = 'diverged' AND json_valid(x.result) THEN
                        coalesce(json_extract(x.result, '$.outputs.diverged'), 0) = 0
                        AND coalesce(json_extract(x.result, '$.outputs.missing'), 0) = 0
                        AND coalesce(json_extract(x.result, '$.outputs.extra'), 0) = 0
                        AND coalesce(json_extract(x.result, '$.outputs.unverified'), 0) > 0
                    WHEN x.verdict = 'incomplete' AND json_valid(x.result) THEN EXISTS (
                        SELECT 1 FROM json_each(x.result, '$.messages') m
                        WHERE m.value LIKE '%(os error 5)%' OR m.value LIKE '%(os error 28)%'
                           OR m.value LIKE '%(os error 30)%' OR m.value LIKE '%(os error 122)%'
                           OR m.value LIKE '%cache write%')
                    ELSE 0 END
             FROM repro_test_results x JOIN repro_test_runs r ON r.run_id = x.run_id
             ORDER BY r.received_at DESC, r.run_id DESC, x.ord",
        )?;
        let rows = stmt.query_map([], |row| {
            let verdict: String = row.get(3)?;
            let verdict = crate::repro_tests::parse_verdict(&verdict).ok_or_else(|| {
                rusqlite::Error::FromSqlConversionFailure(
                    3,
                    rusqlite::types::Type::Text,
                    format!("verdict '{verdict}'").into(),
                )
            })?;
            Ok((
                row.get::<_, i64>(0)?,
                crate::state::ReproTestLine {
                    record: row.get(1)?,
                    name: row.get(2)?,
                    verdict,
                    run_id: row.get(4)?,
                    host: row.get(5)?,
                    environment: row.get(6)?,
                    finished_at: row.get(7)?,
                    received_at: row.get(8)?,
                    shown: None,
                    harness_miss: row.get(9)?,
                },
            ))
        })?;
        let rows = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        let mut shown = conn.prepare(
            "SELECT json_extract(result, '$.version'), json_extract(result, '$.release'),
                    json_extract(result, '$.arch')
             FROM repro_test_results WHERE rowid = ?1",
        )?;
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::with_capacity(rows.len());
        for (rowid, mut line) in rows {
            if seen.insert(line.record.clone()) {
                line.shown = shown
                    .query_row(params![rowid], |r| {
                        Ok((
                            r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                            r.get::<_, Option<i64>>(1)?.unwrap_or_default() as u32,
                            r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        ))
                    })
                    .optional()?;
            }
            out.push(line);
        }
        Ok(out)
    }

    fn repro_test_records(&self) -> Result<Vec<String>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare("SELECT DISTINCT record FROM repro_test_results ORDER BY record")?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<String>>>()?)
    }

    fn forget_repro_test_records(&self, records: &[String]) -> Result<Vec<String>, Error> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        for record in records {
            tx.execute("DELETE FROM repro_test_results WHERE record = ?1", params![record])?;
        }
        let cited: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT a.sha256 FROM repro_test_artifacts a
                 WHERE NOT EXISTS (SELECT 1 FROM repro_test_results x WHERE x.run_id = a.run_id)",
            )?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<Vec<String>>>()?
        };
        tx.execute(
            "DELETE FROM repro_test_runs
             WHERE NOT EXISTS (SELECT 1 FROM repro_test_results x WHERE x.run_id = repro_test_runs.run_id)",
            [],
        )?;
        let mut orphaned = Vec::new();
        for sha in cited {
            let still: i64 = tx.query_row(
                "SELECT COUNT(*) FROM repro_test_artifacts WHERE sha256 = ?1",
                params![sha],
                |r| r.get(0),
            )?;
            if still == 0 {
                orphaned.push(sha);
            }
        }
        tx.commit()?;
        Ok(orphaned)
    }

    fn repro_test_findings(&self) -> Result<Vec<autobuilder_api::ReproTestFinding>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT record, name, version, release, arch, verdict, found_at, found_run_id,
                    rebuilds, failures, cleared_at, cleared_record, cleared_version,
                    cleared_release, cleared_run_id, cleared_rebuilds, cleared_reproduced
             FROM repro_findings",
        )?;
        let rows = stmt.query_map([], |row| {
            let verdict: String = row.get(5)?;
            let verdict = crate::repro_tests::parse_verdict(&verdict).ok_or_else(|| {
                rusqlite::Error::FromSqlConversionFailure(
                    5,
                    rusqlite::types::Type::Text,
                    format!("verdict '{verdict}'").into(),
                )
            })?;
            let cleared = match row.get::<_, Option<String>>(10)? {
                None => None,
                Some(at) => Some(autobuilder_api::ReproTestClearing {
                    at,
                    superseded_by: match row.get::<_, Option<String>>(11)? {
                        None => None,
                        Some(record) => Some(autobuilder_api::ReproTestSupersede {
                            record,
                            version: row.get(12)?,
                            release: row.get(13)?,
                            run_id: row.get(14)?,
                            rebuilds: row.get(15)?,
                            reproduced: row.get(16)?,
                        }),
                    },
                }),
            };
            Ok(autobuilder_api::ReproTestFinding {
                record: row.get(0)?,
                name: row.get(1)?,
                version: row.get(2)?,
                release: row.get(3)?,
                arch: row.get(4)?,
                verdict,
                found_at: row.get(6)?,
                found_run_id: row.get(7)?,
                rebuilds: row.get(8)?,
                failures: row.get(9)?,
                cleared,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn put_repro_test_findings(
        &self,
        findings: &[autobuilder_api::ReproTestFinding],
    ) -> Result<(), Error> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        for f in findings {
            let at = f.cleared.as_ref().map(|c| &c.at);
            let c = f.cleared.as_ref().and_then(|c| c.superseded_by.as_ref());
            // cleared_* are taken only while the row has no clearing, and
            // every count keeps the larger of the stored and the new.
            tx.execute(
                "INSERT INTO repro_findings (record, name, version, release, arch, verdict,
                    found_at, found_run_id, rebuilds, failures, cleared_at, cleared_record,
                    cleared_version, cleared_release, cleared_run_id, cleared_rebuilds,
                    cleared_reproduced)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
                 ON CONFLICT(record) DO UPDATE SET
                    rebuilds = max(rebuilds, excluded.rebuilds),
                    failures = max(failures, excluded.failures),
                    cleared_record = CASE WHEN cleared_at IS NULL
                        THEN excluded.cleared_record ELSE cleared_record END,
                    cleared_version = CASE WHEN cleared_at IS NULL
                        THEN excluded.cleared_version ELSE cleared_version END,
                    cleared_release = CASE WHEN cleared_at IS NULL
                        THEN excluded.cleared_release ELSE cleared_release END,
                    cleared_run_id = CASE WHEN cleared_at IS NULL
                        THEN excluded.cleared_run_id ELSE cleared_run_id END,
                    cleared_rebuilds = CASE WHEN cleared_at IS NULL
                        THEN excluded.cleared_rebuilds
                        ELSE max(cleared_rebuilds, coalesce(excluded.cleared_rebuilds, 0)) END,
                    cleared_reproduced = CASE WHEN cleared_at IS NULL
                        THEN excluded.cleared_reproduced
                        ELSE max(cleared_reproduced, coalesce(excluded.cleared_reproduced, 0)) END,
                    cleared_at = coalesce(cleared_at, excluded.cleared_at)",
                params![
                    f.record,
                    f.name,
                    f.version,
                    f.release,
                    f.arch,
                    crate::repro_tests::verdict_token(f.verdict),
                    f.found_at,
                    f.found_run_id,
                    f.rebuilds,
                    f.failures,
                    at,
                    c.map(|c| &c.record),
                    c.map(|c| &c.version),
                    c.map(|c| c.release),
                    c.map(|c| &c.run_id),
                    c.map(|c| c.rebuilds),
                    c.map(|c| c.reproduced),
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    // -- Package test results. docs/design/package-test-results.md. --

    fn insert_package_test_run(
        &self,
        run: &crate::state::PackageTestRunRecord,
        report_json: &str,
        inputs: &[autobuilder_api::PackageTestInput],
        artifacts: &[crate::state::ImageTestArtifactRow],
    ) -> Result<crate::state::ImageTestInsert, Error> {
        use crate::state::ImageTestInsert;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT host, report_sha256 FROM package_test_runs WHERE run_id = ?1",
                params![run.run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((host, digest)) = existing {
            return Ok(if host != run.host {
                ImageTestInsert::Conflict(format!("run {} was published by another host", run.run_id))
            } else if digest != run.report_sha256 {
                ImageTestInsert::Conflict(format!(
                    "run {} exists with a different report; a re-test is a new run id",
                    run.run_id
                ))
            } else {
                ImageTestInsert::Identical
            });
        }
        if let Some(kind) = run_id_kind_elsewhere(&tx, &run.run_id, "package_test_runs")? {
            return Ok(taken_elsewhere(&run.run_id, kind));
        }
        tx.execute(
            &format!(
                "INSERT INTO package_test_runs ({PACKAGE_TEST_RUN_COLUMNS}, report)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                         ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)"
            ),
            params![
                run.run_id,
                run.host,
                run.record,
                run.name,
                run.version,
                run.release,
                run.arch,
                run.closure,
                crate::package_tests::reason_token(run.reason),
                run.tests_digest,
                run.library_revision,
                run.index_sha256,
                run.base_composition,
                run.base_build_id,
                run.environment,
                crate::image_tests::kind_token(run.environment_kind),
                run.started_at,
                run.finished_at,
                run.received_at,
                run.counts.pass,
                run.counts.fail,
                run.counts.skip,
                run.counts.error,
                run.report_sha256,
                report_json,
            ],
        )?;
        for (ord, i) in inputs.iter().enumerate() {
            tx.execute(
                "INSERT INTO package_test_inputs (run_id, ord, name, subpkg, version, release, digest)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![run.run_id, ord as i64, i.name, i.subpkg, i.version, i.release, i.digest],
            )?;
        }
        for a in artifacts {
            tx.execute(
                "INSERT INTO package_test_artifacts (run_id, name, sha256, size, media_type)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![a.run_id, a.name, a.sha256, a.size as i64, a.media_type],
            )?;
        }
        tx.commit()?;
        Ok(ImageTestInsert::Inserted)
    }

    fn package_test_run(&self, run_id: &str) -> Result<Option<crate::state::PackageTestRunRecord>, Error> {
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row(
                &format!("SELECT {PACKAGE_TEST_RUN_COLUMNS} FROM package_test_runs WHERE run_id = ?1"),
                params![run_id],
                package_test_run_row,
            )
            .optional()?)
    }

    fn package_test_report(&self, run_id: &str) -> Result<Option<String>, Error> {
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row("SELECT report FROM package_test_runs WHERE run_id = ?1", params![run_id], |r| r.get(0))
            .optional()?)
    }

    fn package_test_runs(&self, limit: Option<usize>) -> Result<Vec<crate::state::PackageTestRunRecord>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {PACKAGE_TEST_RUN_COLUMNS} FROM package_test_runs
             ORDER BY received_at DESC, run_id DESC
             LIMIT ?1"
        ))?;
        let limit = limit.map_or(-1, |l| l.min(i64::MAX as usize) as i64);
        let rows = stmt.query_map(params![limit], package_test_run_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn package_test_inputs(&self, run_id: &str) -> Result<Vec<autobuilder_api::PackageTestInput>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT name, subpkg, version, release, digest FROM package_test_inputs
             WHERE run_id = ?1 ORDER BY ord",
        )?;
        let rows = stmt.query_map(params![run_id], |r| {
            Ok(autobuilder_api::PackageTestInput {
                name: r.get(0)?,
                subpkg: r.get(1)?,
                version: r.get(2)?,
                release: r.get(3)?,
                digest: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn package_test_artifacts(&self, run_id: &str) -> Result<Vec<crate::state::ImageTestArtifactRow>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT run_id, name, sha256, size, media_type
             FROM package_test_artifacts WHERE run_id = ?1 ORDER BY name",
        )?;
        let rows = stmt.query_map(params![run_id], artifact_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn package_test_blob_declarations(&self, sha256: &str) -> Result<Vec<(String, u64)>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT r.host, a.size
             FROM package_test_artifacts a JOIN package_test_runs r ON r.run_id = a.run_id
             WHERE a.sha256 = ?1",
        )?;
        let rows = stmt.query_map(params![sha256], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn forget_package_test_runs(&self, run_ids: &[String]) -> Result<Vec<String>, Error> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let mut cited = std::collections::BTreeSet::new();
        for id in run_ids {
            let mut stmt = tx.prepare("SELECT sha256 FROM package_test_artifacts WHERE run_id = ?1")?;
            for sha in stmt.query_map(params![id], |r| r.get::<_, String>(0))? {
                cited.insert(sha?);
            }
            drop(stmt);
            tx.execute("DELETE FROM package_test_runs WHERE run_id = ?1", params![id])?;
        }
        let mut orphaned = Vec::new();
        for sha in cited {
            let still: i64 = tx.query_row(
                "SELECT COUNT(*) FROM package_test_artifacts WHERE sha256 = ?1",
                params![sha],
                |r| r.get(0),
            )?;
            if still == 0 {
                orphaned.push(sha);
            }
        }
        tx.commit()?;
        Ok(orphaned)
    }

    fn load_topology(&self) -> Result<Option<crate::config::Topology>, Error> {
        use crate::config::{RegistryConfig, StageRepoConfig, Topology};
        let conn = self.lock_conn()?;
        let mut rstmt = conn.prepare(
            "SELECT name, git_url, local_path, default_mode, closure \
             FROM topology_registries ORDER BY ord",
        )?;
        let registries: Vec<(RegistryConfig, String)> = rstmt
            .query_map([], |row| {
                Ok((
                    RegistryConfig {
                        name: row.get(0)?,
                        git_url: row.get(1)?,
                        local_path: std::path::PathBuf::from(row.get::<_, String>(2)?),
                        default_mode: BuildMode::Release,
                        closure: row.get(4)?,
                    },
                    row.get::<_, String>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let registries = registries
            .into_iter()
            .map(|(r, mode)| Ok(RegistryConfig { default_mode: parse_build_mode(&mode)?, ..r }))
            .collect::<Result<Vec<_>, Error>>()?;
        let mut sstmt = conn.prepare(
            "SELECT name, root, url, trust_root_path, retention_days, kind, signing_key_seed_hex, \
             realizes, is_primary, buildroot_repo, watch_upstream, watch_cve, watch_bump, scratch_floor, watch_malware, \
             stream, payloads \
             FROM topology_repos ORDER BY ord",
        )?;
        let stage_repos: Vec<(StageRepoConfig, String, String)> = sstmt
            .query_map([], |row| {
                let repo = StageRepoConfig {
                    name: row.get(0)?,
                    root: std::path::PathBuf::from(row.get::<_, String>(1)?),
                    url: row.get(2)?,
                    trust_root_path: std::path::PathBuf::from(row.get::<_, String>(3)?),
                    retention_days: row.get::<_, i64>(4)? as u32,
                    kind: crate::config::StageRepoKind::Native,
                    signing_key_seed_hex: row.get(6)?,
                    realizes: row.get(7)?,
                    primary: row.get::<_, i64>(8)? != 0,
                    buildroot_repo: row.get(9)?,
                    watch_upstream: row.get::<_, i64>(10)? != 0,
                    watch_cve: row.get::<_, i64>(11)? != 0,
                    watch_bump: row.get::<_, i64>(12)? != 0,
                    scratch_floor: row.get::<_, i64>(13)? != 0,
                    watch_malware: row.get::<_, i64>(14)? != 0,
                    stream: row.get(15)?,
                    payloads: crate::config::PayloadSync::Mirror,
                };
                Ok((repo, row.get::<_, String>(5)?, row.get::<_, String>(16)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let stage_repos = stage_repos
            .into_iter()
            .map(|(s, kind, payloads)| {
                Ok(StageRepoConfig {
                    kind: parse_stage_repo_kind(&kind)?,
                    payloads: parse_payload_sync(&payloads)?,
                    ..s
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        if registries.is_empty() && stage_repos.is_empty() {
            return Ok(None);
        }
        Ok(Some(Topology { registries, stage_repos }))
    }

    fn save_topology(&self, topology: &crate::config::Topology) -> Result<(), Error> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM topology_registries", [])?;
        tx.execute("DELETE FROM topology_repos", [])?;
        for (i, r) in topology.registries.iter().enumerate() {
            tx.execute(
                "INSERT INTO topology_registries \
                 (name, git_url, local_path, default_mode, closure, ord) \
                 VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    r.name,
                    r.git_url,
                    r.local_path.to_string_lossy(),
                    build_mode_str(r.default_mode),
                    r.closure,
                    i as i64,
                ],
            )?;
        }
        for (i, s) in topology.stage_repos.iter().enumerate() {
            tx.execute(
                "INSERT INTO topology_repos \
                 (name, root, url, trust_root_path, retention_days, kind, signing_key_seed_hex, \
                  realizes, is_primary, buildroot_repo, watch_upstream, watch_cve, watch_bump, watch_malware, \
                  scratch_floor, stream, payloads, ord) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
                params![
                    s.name,
                    s.root.to_string_lossy(),
                    s.url,
                    s.trust_root_path.to_string_lossy(),
                    s.retention_days as i64,
                    stage_repo_kind_str(s.kind),
                    s.signing_key_seed_hex,
                    s.realizes,
                    s.primary as i64,
                    s.buildroot_repo,
                    s.watch_upstream as i64,
                    s.watch_cve as i64,
                    s.watch_bump as i64,
                    s.watch_malware as i64,
                    s.scratch_floor as i64,
                    s.stream,
                    payload_sync_str(s.payloads),
                    i as i64,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    fn append_layout_audit(&self, entry: &LayoutAuditEntry) -> Result<(), Error> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO layout_audit (at, actor, action, target, before_json, after_json) \
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                entry.at,
                entry.actor,
                entry.action,
                entry.target,
                entry.before_json,
                entry.after_json,
            ],
        )?;
        Ok(())
    }

    fn layout_audit_tail(&self, limit: usize) -> Result<Vec<LayoutAuditEntry>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT rev, at, actor, action, target, before_json, after_json \
             FROM layout_audit ORDER BY rev DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(LayoutAuditEntry {
                rev: row.get(0)?,
                at: row.get(1)?,
                actor: row.get(2)?,
                action: row.get(3)?,
                target: row.get(4)?,
                before_json: row.get(5)?,
                after_json: row.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

fn stage_repo_kind_str(k: crate::config::StageRepoKind) -> &'static str {
    match k {
        crate::config::StageRepoKind::Seed => "seed",
        crate::config::StageRepoKind::Native => "native",
    }
}

fn parse_stage_repo_kind(s: &str) -> Result<crate::config::StageRepoKind, Error> {
    match s {
        "seed" => Ok(crate::config::StageRepoKind::Seed),
        "native" => Ok(crate::config::StageRepoKind::Native),
        other => Err(Error::State {
            message: format!("invalid stage repo kind in db: {other}"),
        }),
    }
}

fn payload_sync_str(p: crate::config::PayloadSync) -> &'static str {
    match p {
        crate::config::PayloadSync::Mirror => "mirror",
        crate::config::PayloadSync::OnDemand => "on-demand",
    }
}

fn parse_payload_sync(s: &str) -> Result<crate::config::PayloadSync, Error> {
    match s {
        "on-demand" => Ok(crate::config::PayloadSync::OnDemand),
        "mirror" => Ok(crate::config::PayloadSync::Mirror),
        other => Err(Error::State {
            message: format!("invalid payloads in db: {other}"),
        }),
    }
}


fn event_ts(event: &JobEvent) -> &str {
    match event {
        JobEvent::StateChange { ts, .. }
        | JobEvent::PhaseStart { ts, .. }
        | JobEvent::PhaseEnd { ts, .. }
        | JobEvent::ArtifactPublished { ts, .. }
        | JobEvent::ReproduceFail { ts, .. }
        | JobEvent::Diagnostic { ts, .. } => ts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_failure_kind_round_trips_through_its_db_string() {
        for k in [
            JobFailureKind::Compile,
            JobFailureKind::Repro,
            JobFailureKind::Sandbox,
            JobFailureKind::Interrupted,
            JobFailureKind::PostPublish,
            JobFailureKind::Other,
        ] {
            assert_eq!(parse_failure_kind(failure_kind_str(k)).unwrap(), k);
        }
    }

    #[test]
    fn topology_save_load_round_trips_and_fresh_db_is_none() {
        use crate::config::{RegistryConfig, StageRepoConfig, StageRepoKind, Topology};
        let store = SqliteStateStore::open_in_memory().unwrap();
        assert!(store.load_topology().unwrap().is_none(), "fresh DB -> None");

        let topo = Topology {
            registries: vec![RegistryConfig {
                name: "common".into(),
                git_url: "file:///c".into(),
                local_path: "/r/c".into(),
                default_mode: BuildMode::Release,
                closure: None,
            }],
            stage_repos: vec![StageRepoConfig {
                name: "Common".into(),
                root: "/repo/Common".into(),
                url: None,
                payloads: crate::config::PayloadSync::Mirror,
                trust_root_path: "/t/Common.root.json".into(),
                retention_days: 30,
                kind: StageRepoKind::Native,
                signing_key_seed_hex: Some("ab".repeat(32)),
                realizes: Some("common".into()),
                primary: true,
                buildroot_repo: None,
                stream: Some("Sandcastle".into()),
                watch_upstream: true,
                watch_cve: false,
                watch_bump: true,
                watch_malware: true,
                scratch_floor: false,
            }],
        };
        store.save_topology(&topo).unwrap();
        assert_eq!(store.load_topology().unwrap().unwrap(), topo);

        // save_topology is replace-all: a second save fully overwrites.
        let topo2 = Topology { registries: Vec::new(), stage_repos: topo.stage_repos.clone() };
        store.save_topology(&topo2).unwrap();
        let loaded = store.load_topology().unwrap().unwrap();
        assert!(loaded.registries.is_empty());
        assert_eq!(loaded.stage_repos, topo.stage_repos);
    }

    // Dropping `payloads` on a save would turn a remote floor back into a full
    // mirror at the next restart, silently.
    #[test]
    fn an_on_demand_federated_repo_keeps_its_payload_mode() {
        use crate::config::{PayloadSync, StageRepoConfig, Topology};
        let store = SqliteStateStore::open_in_memory().unwrap();
        let topo = Topology {
            registries: Vec::new(),
            stage_repos: vec![StageRepoConfig {
                name: "Sandcastle-Common".into(),
                root: "/repos/Sandcastle/Common".into(),
                url: Some("http://ur-build.lan/Sandcastle/Common".into()),
                payloads: PayloadSync::OnDemand,
                trust_root_path: "/t/Sandcastle-Common.root.json".into(),
                ..Default::default()
            }],
        };
        store.save_topology(&topo).unwrap();
        assert_eq!(store.load_topology().unwrap().unwrap(), topo);
    }

    // Every row written before the v18 migration has stream NULL, and must
    // load as a stream-less repo rather than failing the column read. That is
    // also the correct semantic: a repo predating streams belongs to none.
    #[test]
    fn a_row_predating_streams_loads_as_stream_less() {
        use crate::config::{StageRepoConfig, Topology};
        let store = SqliteStateStore::open_in_memory().unwrap();
        let topo = Topology {
            registries: Vec::new(),
            stage_repos: vec![StageRepoConfig {
                name: "Base".into(),
                root: "/repo/Base".into(),
                ..Default::default()
            }],
        };
        store.save_topology(&topo).unwrap();
        {
            let conn = store.lock_conn().unwrap();
            conn.execute("UPDATE topology_repos SET stream = NULL", [])
                .unwrap();
        }
        let loaded = store.load_topology().unwrap().unwrap();
        assert!(loaded.stage_repos[0].stream.is_none());
    }

    #[test]
    fn an_unknown_topology_enum_value_is_refused_not_coerced() {
        use crate::config::{RegistryConfig, StageRepoConfig, Topology};
        for (table, column, value, needle) in [
            ("topology_repos", "kind", "scratch", "stage repo kind"),
            ("topology_repos", "payloads", "lazy", "payloads"),
            ("topology_registries", "default_mode", "debug", "build_mode"),
        ] {
            let store = SqliteStateStore::open_in_memory().unwrap();
            let topo = Topology {
                registries: vec![RegistryConfig {
                    name: "common".into(),
                    git_url: "file:///c".into(),
                    local_path: "/r/c".into(),
                    default_mode: BuildMode::Release,
                    closure: None,
                }],
                stage_repos: vec![StageRepoConfig {
                    name: "Base".into(),
                    root: "/repo/Base".into(),
                    ..Default::default()
                }],
            };
            store.save_topology(&topo).unwrap();
            store
                .lock_conn()
                .unwrap()
                .execute(&format!("UPDATE {table} SET {column} = ?1"), [value])
                .unwrap();
            match store.load_topology() {
                Err(Error::State { message }) => {
                    assert!(message.contains(needle) && message.contains(value), "{message}")
                }
                other => panic!("{column}={value}: {other:?}"),
            }
        }
    }

    #[test]
    fn layout_audit_append_and_tail_newest_first() {
        let store = SqliteStateStore::open_in_memory().unwrap();
        let mk = |at: &str, action: &str, before: Option<&str>| LayoutAuditEntry {
            rev: 0,
            at: at.into(),
            actor: "tester".into(),
            action: action.into(),
            target: "repo/Base".into(),
            before_json: before.map(str::to_string),
            after_json: Some("{}".into()),
        };
        store.append_layout_audit(&mk("t1", "layout-patch-repo", Some("{\"a\":1}"))).unwrap();
        store.append_layout_audit(&mk("t2", "layout-create-registry", None)).unwrap();
        let tail = store.layout_audit_tail(10).unwrap();
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].action, "layout-create-registry");
        assert_eq!(tail[0].rev, 2);
        assert_eq!(tail[1].rev, 1);
        assert_eq!(tail[1].before_json.as_deref(), Some("{\"a\":1}"));
    }

    /// Round-trip a fresh DB's schema_version, exercising the migration
    /// logic without writing rows.
    #[test]
    fn fresh_db_migrates_to_latest_version() {
        let store = SqliteStateStore::open_in_memory().expect("open");
        let v = store.schema_version().expect("version");
        assert_eq!(v as usize, MIGRATIONS.len());
    }

    #[test]
    fn nvr_and_compose_attempt_lookups_use_the_v23_indexes() {
        let store = SqliteStateStore::open_in_memory().expect("open");
        let conn = store.lock_conn().unwrap();
        let plan = |sql: &str| -> String {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let rows = stmt.query_map([], |r| r.get::<_, String>(3)).unwrap();
            rows.map(|r| r.unwrap()).collect::<Vec<_>>().join("\n")
        };
        let nvr = plan(
            "SELECT j.id FROM jobs j JOIN runs r ON r.id = j.run_id \
             WHERE j.recipe = 'a' AND j.version = '1' AND j.release = 1 \
               AND j.check_status IS NOT NULL ORDER BY j.id DESC LIMIT 1",
        );
        assert!(nvr.contains("idx_jobs_nvr"), "{nvr}");
        let compose = plan(
            "SELECT j.id FROM jobs j JOIN runs r ON r.id = j.run_id \
             WHERE j.kind = 'compose' AND j.recipe = 'a' ORDER BY j.id DESC LIMIT 5",
        );
        assert!(compose.contains("idx_jobs_kind_recipe"), "{compose}");
        assert!(!compose.contains("TEMP B-TREE"), "{compose}");
    }

    #[test]
    fn migration_is_idempotent_across_opens() {
        // Open against a real temp directory; close; reopen; expect
        // no migration to run a second time.
        let dir = tempfile::tempdir().expect("tempdir");
        {
            let _ = SqliteStateStore::open(dir.path()).expect("first open");
        }
        let store = SqliteStateStore::open(dir.path()).expect("reopen");
        assert_eq!(store.schema_version().unwrap() as usize, MIGRATIONS.len());
    }

    #[test]
    fn v22_drops_layer_columns_and_keeps_rows() {
        let dir = tempfile::tempdir().expect("tempdir");
        {
            let conn = Connection::open(dir.path().join("orchestrator.db")).unwrap();
            SqliteStateStore::apply_pragmas(&conn).unwrap();
            for sql in &MIGRATIONS[..21] {
                conn.execute_batch(sql).unwrap();
            }
            conn.execute_batch("PRAGMA user_version = 21;").unwrap();
            conn.execute(
                "INSERT INTO runs (id, trigger_kind, trigger_payload, mode, registry, registry_sha,
                    stage_repo, started_at, layers_total, layers_done, recipes_total, recipes_ok,
                    recipes_fail, recipes_skip)
                 VALUES ('r21', 'manual', '{\"kind\":\"manual\",\"operator\":\"op\"}', 'release',
                    'native', '', 'native', '2026-01-01T00:00:00Z', 1, 1, 1, 1, 0, 0)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO jobs (id, run_id, recipe, layer, state, artifacts, version, release)
                 VALUES ('j21', 'r21', 'zlib', 0, 'succeeded', '[]', '1.3', 1)",
                [],
            )
            .unwrap();
        }
        let store = SqliteStateStore::open(dir.path()).expect("migrate");
        assert_eq!(store.schema_version().unwrap() as usize, MIGRATIONS.len());
        let run = store.get_run(&RunId::from("r21")).unwrap().unwrap();
        assert_eq!(run.summary.recipes_ok, 1);
        let job = store.get_job(&JobId::from("j21")).unwrap().unwrap();
        assert_eq!(job.state, JobState::Succeeded);
        let conn = store.lock_conn().unwrap();
        let cols: i64 = conn
            .query_row(
                "SELECT count(*) FROM pragma_table_info('runs') WHERE name LIKE 'layer%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cols, 0);
        let cols: i64 = conn
            .query_row(
                "SELECT count(*) FROM pragma_table_info('jobs') WHERE name = 'layer'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cols, 0);
    }

    #[test]
    fn a_migration_step_that_fails_midway_rolls_back_whole() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("orchestrator.db");
        {
            let conn = Connection::open(&db).unwrap();
            SqliteStateStore::apply_pragmas(&conn).unwrap();
            for sql in &MIGRATIONS[..21] {
                conn.execute_batch(sql).unwrap();
            }
            conn.execute_batch("PRAGMA user_version = 21; ALTER TABLE jobs DROP COLUMN layer;")
                .unwrap();
        }
        assert!(SqliteStateStore::open(dir.path()).is_err());
        {
            let conn = Connection::open(&db).unwrap();
            let v: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
            assert_eq!(v, 21);
            let cols: i64 = conn
                .query_row(
                    "SELECT count(*) FROM pragma_table_info('runs') WHERE name LIKE 'layers_%'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(cols, 2, "the step's first statements must roll back with the failing one");
            conn.execute_batch("ALTER TABLE jobs ADD COLUMN layer INTEGER;").unwrap();
        }
        let store = SqliteStateStore::open(dir.path()).expect("retry migrates");
        assert_eq!(store.schema_version().unwrap() as usize, MIGRATIONS.len());
    }

    #[test]
    fn concurrent_opens_of_a_db_one_step_behind_all_migrate() {
        let dir = tempfile::tempdir().expect("tempdir");
        {
            let conn = Connection::open(dir.path().join("orchestrator.db")).unwrap();
            SqliteStateStore::apply_pragmas(&conn).unwrap();
            for sql in &MIGRATIONS[..21] {
                conn.execute_batch(sql).unwrap();
            }
            conn.execute_batch("PRAGMA user_version = 21;").unwrap();
        }
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let p = dir.path().to_path_buf();
                std::thread::spawn(move || SqliteStateStore::open(&p).map(|s| s.schema_version().unwrap()))
            })
            .collect();
        for h in handles {
            assert_eq!(h.join().unwrap().expect("open") as usize, MIGRATIONS.len());
        }
    }

    fn seed_job(store: &SqliteStateStore, run_id: &str, job_id: &str, recipe: &str) {
        let run = Run {
            id: RunId(run_id.to_string()),
            trigger: Trigger::Scheduled,
            mode: BuildMode::Release,
            kind: JobKind::Build,
            registry: RegistryName::from("dev"),
            registry_sha: String::new(),
            stage_repo: StageRepoName::from("stage-dev"),
            started_at: "2026-06-02T00:00:00Z".to_string(),
            finished_at: None,
            summary: RunSummary {
                recipes_total: 1,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: None,
        };
        store.create_run(&run).expect("create_run");
        let job = Job {
            id: JobId(job_id.to_string()),
            run_id: RunId(run_id.to_string()),
            recipe: RecipeName::from(recipe),
            kind: JobKind::Build,
            state: JobState::Pending,
            started_at: None,
            finished_at: None,
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: "1.0".to_string(),
            release: 1,
            check: None,
        };
        store.create_job(&job).expect("create_job");
    }

    #[test]
    fn dep_fingerprint_roundtrips_through_backoff_rows() {
        let store = SqliteStateStore::open_in_memory().expect("open");
        seed_job(&store, "run1", "job1", "gcc");

        // Fresh row: v6 default is empty, not NULL.
        let rows = store.list_backoff_rows().expect("rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].dep_fingerprint, "");
        assert_eq!(rows[0].recipe, "gcc");
        assert_eq!(rows[0].run_id, "run1");
        assert_eq!(rows[0].registry, "dev");
        assert_eq!(rows[0].version, "1.0");
        assert_eq!(rows[0].release, 1);

        store
            .set_dep_fingerprint(&JobId("job1".to_string()), "deadbeef")
            .expect("set fp");
        let rows = store.list_backoff_rows().expect("rows");
        assert_eq!(rows[0].dep_fingerprint, "deadbeef");
    }

    #[test]
    fn events_after_global_tails_all_jobs_in_cursor_order() {
        let store = SqliteStateStore::open_in_memory().expect("open");
        seed_job(&store, "run1", "job1", "gcc");
        seed_job(&store, "run2", "job2", "glibc");

        // Empty log: no rows, max cursor is the 0 sentinel.
        assert_eq!(store.max_event_id().expect("max"), 0);
        assert!(store.events_after_global(0, 10).expect("tail").is_empty());

        let c1 = store
            .append_event(
                &JobId("job1".into()),
                &JobEvent::PhaseStart { ts: "t".into(), phase: "sysroot".into() },
            )
            .expect("c1");
        let c2 = store
            .append_event(
                &JobId("job2".into()),
                &JobEvent::PhaseStart { ts: "t".into(), phase: "configure1".into() },
            )
            .expect("c2");
        let c3 = store
            .append_event(
                &JobId("job1".into()),
                &JobEvent::PhaseEnd { ts: "t".into(), phase: "sysroot".into(), duration_s: 2 },
            )
            .expect("c3");

        // Interleaved across jobs, returned oldest-first with job ids.
        let all = store.events_after_global(0, 10).expect("tail");
        let ids: Vec<(String, i64)> =
            all.iter().map(|(j, c, _)| (j.as_str().to_string(), *c)).collect();
        assert_eq!(
            ids,
            vec![("job1".into(), c1), ("job2".into(), c2), ("job1".into(), c3)],
        );
        assert_eq!(store.max_event_id().expect("max"), c3);

        // after_id excludes everything at or below the high-water mark.
        let tail = store.events_after_global(c2, 10).expect("tail");
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].1, c3);

        // limit caps the batch from the oldest end.
        let capped = store.events_after_global(0, 2).expect("tail");
        assert_eq!(capped.len(), 2);
        assert_eq!(capped[1].1, c2);
    }

    #[test]
    fn set_dep_fingerprint_on_unknown_job_is_a_noop() {
        let store = SqliteStateStore::open_in_memory().expect("open");
        // Mirrors set_job_failure_kind: unknown id is silently Ok, not
        // an error -- the convergence stamp races job cleanup.
        store
            .set_dep_fingerprint(&JobId("ghost".to_string()), "x")
            .expect("noop ok");
    }

    #[test]
    fn check_result_roundtrips_and_absent_reads_none() {
        let store = SqliteStateStore::open_in_memory().expect("open");
        seed_job(&store, "run1", "job1", "gcc");

        // No check recorded yet -> Job.check is None.
        let job = store.get_job(&JobId("job1".to_string())).unwrap().unwrap();
        assert!(job.check.is_none());

        let mut extra = std::collections::BTreeMap::new();
        extra.insert("xpass".to_string(), 2i64);
        store
            .set_job_check_result(
                &JobId("job1".to_string()),
                &CheckCounts {
                    passed: 40,
                    failed: 1,
                    skipped: 3,
                    errored: 0,
                    xfailed: 0,
                    status: "ran".to_string(),
                    extra: extra.clone(),
                },
            )
            .expect("set check");

        let job = store.get_job(&JobId("job1".to_string())).unwrap().unwrap();
        let c = job.check.expect("check recorded");
        assert_eq!(c.passed, 40);
        assert_eq!(c.failed, 1);
        assert_eq!(c.skipped, 3);
        assert_eq!(c.status, "ran");
        assert_eq!(c.extra, extra);
    }

    #[test]
    fn set_job_check_result_on_unknown_job_is_a_noop() {
        let store = SqliteStateStore::open_in_memory().expect("open");
        store
            .set_job_check_result(
                &JobId("ghost".to_string()),
                &CheckCounts {
                    passed: 1,
                    failed: 0,
                    skipped: 0,
                    errored: 0,
                    xfailed: 0,
                    status: "ran".to_string(),
                    extra: Default::default(),
                },
            )
            .expect("noop ok");
    }

    fn seed_run_with_registry(store: &SqliteStateStore, run_id: &str, registry: &str) {
        let run = Run {
            id: RunId(run_id.to_string()),
            trigger: Trigger::Scheduled,
            mode: BuildMode::Release,
            kind: JobKind::Build,
            registry: RegistryName::from(registry),
            registry_sha: String::new(),
            stage_repo: StageRepoName::from("stage-dev"),
            started_at: "2026-06-02T00:00:00Z".to_string(),
            finished_at: None,
            summary: RunSummary {
                recipes_total: 1,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: None,
        };
        store.create_run(&run).expect("create_run");
    }

    fn seed_check_job(
        store: &SqliteStateStore,
        run_id: &str,
        job_id: &str,
        recipe: &str,
        version: &str,
        release: u64,
        check: Option<CheckCounts>,
    ) {
        let job = Job {
            id: JobId(job_id.to_string()),
            run_id: RunId(run_id.to_string()),
            recipe: RecipeName::from(recipe),
            kind: JobKind::Build,
            state: JobState::Succeeded,
            started_at: None,
            finished_at: None,
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: version.to_string(),
            release,
            check: None,
        };
        store.create_job(&job).expect("create_job");
        if let Some(c) = check {
            store
                .set_job_check_result(&JobId(job_id.to_string()), &c)
                .expect("set check");
        }
    }

    fn ran(passed: u32, failed: u32) -> CheckCounts {
        CheckCounts {
            passed,
            failed,
            skipped: 0,
            errored: 0,
            xfailed: 0,
            status: "ran".to_string(),
            extra: Default::default(),
        }
    }

    #[test]
    fn latest_check_result_returns_newest_by_id_for_an_nvr() {
        let store = SqliteStateStore::open_in_memory().expect("open");
        seed_run_with_registry(&store, "run1", "dev");
        // Two builds of the same N-V-R; newer ULID wins.
        seed_check_job(&store, "run1", "01AAA", "bash", "5.2", 7, Some(ran(10, 3)));
        seed_check_job(&store, "run1", "01BBB", "bash", "5.2", 7, Some(ran(13, 0)));

        let row = store
            .latest_check_result("bash", "5.2", 7, None)
            .expect("query")
            .expect("some");
        assert_eq!(row.job_id, "01BBB");
        assert_eq!(row.check.passed, 13);
        assert_eq!(row.check.failed, 0);
    }

    #[test]
    fn latest_check_result_filters_by_registry() {
        let store = SqliteStateStore::open_in_memory().expect("open");
        seed_run_with_registry(&store, "run-dev", "dev");
        seed_run_with_registry(&store, "run-main", "main");
        seed_check_job(&store, "run-dev", "01AAA", "bash", "5.2", 7, Some(ran(1, 9)));
        seed_check_job(&store, "run-main", "01BBB", "bash", "5.2", 7, Some(ran(12, 0)));

        let main = store
            .latest_check_result("bash", "5.2", 7, Some("main"))
            .expect("query")
            .expect("some");
        assert_eq!(main.job_id, "01BBB");
        assert_eq!(main.check.failed, 0);

        let dev = store
            .latest_check_result("bash", "5.2", 7, Some("dev"))
            .expect("query")
            .expect("some");
        assert_eq!(dev.job_id, "01AAA");
        assert_eq!(dev.check.failed, 9);

        assert!(
            store
                .latest_check_result("bash", "5.2", 7, Some("nope"))
                .expect("query")
                .is_none()
        );
    }

    #[test]
    fn latest_check_result_excludes_jobs_without_a_recorded_check() {
        let store = SqliteStateStore::open_in_memory().expect("open");
        seed_run_with_registry(&store, "run1", "dev");
        // A build that never recorded a check (NULL check_status).
        seed_check_job(&store, "run1", "01AAA", "bash", "5.2", 7, None);
        assert!(
            store
                .latest_check_result("bash", "5.2", 7, None)
                .expect("query")
                .is_none()
        );
    }

    #[test]
    fn latest_check_result_no_match_is_none() {
        let store = SqliteStateStore::open_in_memory().expect("open");
        seed_run_with_registry(&store, "run1", "dev");
        seed_check_job(&store, "run1", "01AAA", "bash", "5.2", 7, Some(ran(10, 0)));
        // Wrong release.
        assert!(
            store
                .latest_check_result("bash", "5.2", 8, None)
                .expect("query")
                .is_none()
        );
        // Wrong recipe.
        assert!(
            store
                .latest_check_result("zsh", "5.2", 7, None)
                .expect("query")
                .is_none()
        );
    }

    #[test]
    fn debug_names_the_store() {
        let store = SqliteStateStore::open_in_memory().unwrap();
        assert!(format!("{store:?}").contains("SqliteStateStore"));
    }

    #[test]
    fn trigger_kind_str_maps_each_variant() {
        assert_eq!(
            trigger_kind_str(&Trigger::RegistryPush { git_sha: "x".into() }),
            "registry-push"
        );
        assert_eq!(trigger_kind_str(&Trigger::Scheduled), "scheduled");
        assert_eq!(
            trigger_kind_str(&Trigger::Manual { operator: "op".into() }),
            "manual"
        );
    }

    #[test]
    fn event_ts_extracts_the_timestamp() {
        let e = JobEvent::StateChange {
            ts: "2026-06-13T00:00:00Z".into(),
            from: JobState::Pending,
            to: JobState::Running,
        };
        assert_eq!(event_ts(&e), "2026-06-13T00:00:00Z");
    }
}

#[cfg(test)]
mod v19_tests {
    use super::*;

    /// A row written before v19 existed carries no `kind`. The column
    /// default is what makes every one of them read back as what it is --
    /// a build -- rather than failing `parse_job_kind` on an empty string
    /// and taking the whole listing down with it.
    #[test]
    fn rows_inserted_without_a_kind_read_back_as_build() {
        let store = SqliteStateStore::open_in_memory().unwrap();
        let conn = store.lock_conn().unwrap();

        // Deliberately raw, and deliberately omitting `kind`: this is the
        // shape every pre-v19 INSERT had (less the v22-dropped layer
        // columns), and the only way to reproduce it
        // once create_run/create_job always name the column.
        conn.execute(
            "INSERT INTO runs (id, trigger_kind, trigger_payload, mode, registry, registry_sha,
                stage_repo, started_at, recipes_total, recipes_ok, recipes_fail, recipes_skip)
             VALUES ('r-old', 'manual', '{\"kind\":\"manual\",\"operator\":\"op\"}', 'release',
                'native', 'deadbeef', 'native', '2026-01-01T00:00:00Z', 1, 0, 0, 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO jobs (id, run_id, recipe, state, artifacts, version, release)
             VALUES ('j-old', 'r-old', 'zlib', 'pending', '[]', '1.3', 1)",
            [],
        )
        .unwrap();

        let kind: String = conn
            .query_row("SELECT kind FROM runs WHERE id = 'r-old'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kind, "build");
        let kind: String = conn
            .query_row("SELECT kind FROM jobs WHERE id = 'j-old'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kind, "build");

        drop(conn);
        assert_eq!(store.get_run(&RunId::from("r-old")).unwrap().unwrap().kind, JobKind::Build);
        assert_eq!(store.get_job(&JobId::from("j-old")).unwrap().unwrap().kind, JobKind::Build);
    }

    #[test]
    fn a_kind_the_build_does_not_know_is_an_error_not_a_silent_build() {
        // The alternative -- defaulting an unrecognised string to Build --
        // would have a downgraded daemon run a compose job's descriptor
        // through the recipe pipeline. Refusing the row is the safe read.
        let store = SqliteStateStore::open_in_memory().unwrap();
        let conn = store.lock_conn().unwrap();
        conn.execute(
            "INSERT INTO runs (id, trigger_kind, trigger_payload, mode, registry, registry_sha,
                stage_repo, started_at, recipes_total, recipes_ok, recipes_fail, recipes_skip)
             VALUES ('r', 'manual', '{\"kind\":\"manual\",\"operator\":\"op\"}', 'release',
                'native', '', 'native', '2026-01-01T00:00:00Z', 1, 0, 0, 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO jobs (id, run_id, recipe, state, artifacts, version, release, kind)
             VALUES ('j', 'r', 'zlib', 'pending', '[]', '1.3', 1, 'teleport')",
            [],
        )
        .unwrap();
        drop(conn);

        let err = store.get_job(&JobId::from("j")).unwrap_err();
        assert!(format!("{err}").contains("teleport"), "{err}");
    }

    #[test]
    fn composition_builds_survives_a_reaped_job() {
        // No foreign key to jobs, on purpose: the GC reaps job rows on its
        // own retention clock, and a cascade from that would delete the
        // history the drift check reads -- turning a reaped job into a
        // spurious recompose of an image that has not changed.
        let store = SqliteStateStore::open_in_memory().unwrap();
        let conn = store.lock_conn().unwrap();
        conn.execute(
            "INSERT INTO composition_builds (build_id, composition, run_id, descriptor_sha256,
                closure_fingerprint, published_at, artifact_sha256)
             VALUES ('j-1', 'container-base', 'r-1', 'aa', 'bb', '2026-09-06T00:00:00Z', 'cc')",
            [],
        )
        .unwrap();
        conn.execute("DELETE FROM jobs WHERE id = 'j-1'", []).unwrap();

        let n: i64 = conn
            .query_row("SELECT count(*) FROM composition_builds", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
    }

    fn itest_rows(
        run_id: &str,
        host: &str,
        build_id: &str,
        finished_at: &str,
        blobs: &[(&str, &str)],
    ) -> (
        crate::state::ImageTestRunRecord,
        Vec<crate::state::ImageTestCheckRecord>,
        Vec<crate::state::ImageTestArtifactRow>,
    ) {
        let run = crate::state::ImageTestRunRecord {
            run_id: run_id.into(),
            host: host.into(),
            composition: "generic-cloud".into(),
            build_id: build_id.into(),
            closure: None,
            environment: "vm".into(),
            environment_kind: autobuilder_api::ImageTestEnvironmentKind::Hardware,
            started_at: "2026-09-13T09:00:00Z".into(),
            finished_at: finished_at.into(),
            received_at: finished_at.into(),
            signature_verified: false,
            counts: autobuilder_api::ImageTestCounts { pass: 1, fail: 1, skip: 0, error: 2 },
            report_sha256: format!("digest-{run_id}"),
            reaped_at: None,
        };
        let checks = vec![crate::state::ImageTestCheckRecord {
            run_id: run_id.into(),
            ord: 0,
            check_id: "boot.system-running".into(),
            family: "boot".into(),
            title: "t".into(),
            status: autobuilder_api::ImageTestStatus::Error,
            duration_ms: 7,
        }];
        let artifacts = blobs
            .iter()
            .map(|(name, sha)| crate::state::ImageTestArtifactRow {
                run_id: run_id.into(),
                name: (*name).into(),
                sha256: (*sha).into(),
                size: 3,
                media_type: "image/png".into(),
            })
            .collect();
        (run, checks, artifacts)
    }

    #[test]
    fn image_test_runs_are_immutable_and_round_trip() {
        use crate::state::ImageTestInsert;
        let store = SqliteStateStore::open_in_memory().unwrap();
        let (run, checks, artifacts) =
            itest_rows("R1", "lab-1", "b1", "2026-09-13T10:00:00Z", &[("shot.png", "s1")]);
        let insert = |r: &crate::state::ImageTestRunRecord| {
            store.insert_image_test_run(r, "{}", &checks, &artifacts).unwrap()
        };
        assert_eq!(insert(&run), ImageTestInsert::Inserted);
        assert_eq!(insert(&run), ImageTestInsert::Identical);

        let mut retold = run.clone();
        retold.report_sha256 = "other".into();
        assert!(matches!(insert(&retold), ImageTestInsert::Conflict(m) if m.contains("different report")));
        let mut claimed = run.clone();
        claimed.host = "lab-2".into();
        assert!(matches!(insert(&claimed), ImageTestInsert::Conflict(m) if m.contains("another host")));

        assert_eq!(store.image_test_run("R1").unwrap().unwrap(), run);
        assert_eq!(store.image_test_report("R1").unwrap().as_deref(), Some("{}"));
        assert_eq!(store.image_test_checks("R1").unwrap(), checks);
        assert_eq!(store.image_test_artifacts("R1").unwrap(), artifacts);
        assert!(store.image_test_run("nope").unwrap().is_none());
    }

    #[test]
    fn image_test_runs_filter_newest_first_and_declare_blobs_per_host() {
        use crate::state::ImageTestRunFilter;
        let store = SqliteStateStore::open_in_memory().unwrap();
        for (id, host, build, finished) in [
            ("R1", "lab-1", "b1", "2026-09-13T10:00:00Z"),
            ("R2", "lab-2", "b1", "2026-09-13T12:00:00Z"),
            ("R3", "lab-1", "b2", "2026-09-13T11:00:00Z"),
        ] {
            let (run, checks, artifacts) = itest_rows(id, host, build, finished, &[("log", "shared")]);
            store.insert_image_test_run(&run, "{}", &checks, &artifacts).unwrap();
        }
        let ids = |f: ImageTestRunFilter| {
            store
                .image_test_runs(&f)
                .unwrap()
                .into_iter()
                .map(|r| r.run_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(ImageTestRunFilter { limit: 10, ..Default::default() }), ["R2", "R3", "R1"]);
        assert_eq!(
            ids(ImageTestRunFilter { build_id: Some("b1".into()), limit: 10, ..Default::default() }),
            ["R2", "R1"]
        );
        assert_eq!(
            ids(ImageTestRunFilter { host: Some("lab-1".into()), limit: 1, ..Default::default() }),
            ["R3"]
        );

        let mut hosts = store.image_test_blob_declarations("shared").unwrap();
        hosts.sort();
        assert_eq!(
            hosts,
            vec![("lab-1".to_string(), 3), ("lab-1".to_string(), 3), ("lab-2".to_string(), 3)]
        );
    }

    #[test]
    fn forgetting_a_build_orphans_only_the_blobs_nothing_else_cites() {
        let store = SqliteStateStore::open_in_memory().unwrap();
        for (id, build, blobs) in [
            ("R1", "b1", vec![("log", "shared"), ("shot.png", "only-b1")]),
            ("R2", "b2", vec![("log", "shared")]),
        ] {
            let (run, checks, artifacts) = itest_rows(id, "lab-1", build, "2026-09-13T10:00:00Z", &blobs);
            store.insert_image_test_run(&run, "{}", &checks, &artifacts).unwrap();
        }
        assert_eq!(store.forget_image_test_build("generic-cloud", "b1").unwrap(), ["only-b1"]);
        assert!(store.image_test_run("R1").unwrap().is_none());
        assert!(store.image_test_checks("R1").unwrap().is_empty(), "checks cascade");
        assert!(store.image_test_artifacts("R1").unwrap().is_empty(), "artifact rows cascade");
        assert!(store.image_test_run("R2").unwrap().is_some());
        assert!(store.forget_image_test_build("generic-cloud", "b1").unwrap().is_empty());
    }

    #[test]
    fn a_retired_build_keeps_its_runs_and_checks_but_not_its_artifacts() {
        let store = SqliteStateStore::open_in_memory().unwrap();
        for (id, build, blobs) in [
            ("R1", "b1", vec![("log", "shared"), ("shot.png", "only-b1")]),
            ("R2", "b2", vec![("log", "shared")]),
        ] {
            let (run, checks, artifacts) = itest_rows(id, "lab-1", build, "2026-09-13T10:00:00Z", &blobs);
            store.insert_image_test_run(&run, "{}", &checks, &artifacts).unwrap();
        }
        let at = "2026-09-14T00:00:00Z";
        assert_eq!(store.retire_image_test_build("generic-cloud", "b1", at).unwrap(), ["only-b1"]);
        let run = store.image_test_run("R1").unwrap().expect("the run is kept");
        assert_eq!(run.reaped_at.as_deref(), Some(at));
        assert_eq!(store.image_test_checks("R1").unwrap().len(), 1, "checks are kept");
        assert_eq!(store.image_test_report("R1").unwrap().as_deref(), Some("{}"), "so is the report");
        assert!(store.image_test_artifacts("R1").unwrap().is_empty(), "artifacts are not");
        assert!(store.image_test_run("R2").unwrap().unwrap().reaped_at.is_none());
        assert_eq!(store.image_test_artifacts("R2").unwrap().len(), 1);

        // Retiring again changes nothing, and keeps the first reaped_at.
        assert!(store.retire_image_test_build("generic-cloud", "b1", "later").unwrap().is_empty());
        assert_eq!(store.image_test_run("R1").unwrap().unwrap().reaped_at.as_deref(), Some(at));
    }

    #[test]
    fn trimming_keeps_the_newest_builds_and_leaves_closures_alone() {
        let store = SqliteStateStore::open_in_memory().unwrap();
        for (id, build) in [("R1", "b1"), ("R2", "b2"), ("R3", "b3"), ("R4", "b3")] {
            let blob = format!("blob-{build}");
            let (run, checks, artifacts) =
                itest_rows(id, "lab-1", build, "2026-09-13T10:00:00Z", &[("log", blob.as_str())]);
            store.insert_image_test_run(&run, "{}", &checks, &artifacts).unwrap();
        }
        let (mut run, checks, artifacts) = itest_rows("C1", "lab-1", "b0", "2026-09-13T10:00:00Z", &[]);
        run.closure = Some("gnome".into());
        store.insert_image_test_run(&run, "{}", &checks, &artifacts).unwrap();

        assert_eq!(store.trim_image_test_history("generic-cloud", 2).unwrap(), ["blob-b1"]);
        assert!(store.image_test_run("R1").unwrap().is_none());
        for kept in ["R2", "R3", "R4", "C1"] {
            assert!(store.image_test_run(kept).unwrap().is_some(), "{kept}");
        }
        assert!(store.trim_image_test_history("generic-cloud", 2).unwrap().is_empty());
        assert!(store.trim_image_test_history("other", 0).unwrap().is_empty());
    }

    #[test]
    fn image_test_runs_filter_by_closure_scope() {
        use crate::state::{ClosureScope, ImageTestRunFilter};
        let store = SqliteStateStore::open_in_memory().unwrap();
        for (id, build, closure) in [("R1", "b1", None), ("R2", "b2", Some("gnome")), ("R3", "b3", Some("kde"))] {
            let (mut run, checks, artifacts) = itest_rows(id, "lab-1", build, "2026-09-13T10:00:00Z", &[]);
            run.closure = closure.map(str::to_string);
            store.insert_image_test_run(&run, "{}", &checks, &artifacts).unwrap();
        }
        let ids = |closure: ClosureScope| {
            let mut ids: Vec<String> = store
                .image_test_runs(&ImageTestRunFilter { closure, limit: 10, ..Default::default() })
                .unwrap()
                .into_iter()
                .map(|r| r.run_id)
                .collect();
            ids.sort();
            ids
        };
        assert_eq!(ids(ClosureScope::Any), ["R1", "R2", "R3"]);
        assert_eq!(ids(ClosureScope::MainStore), ["R1"]);
        assert_eq!(ids(ClosureScope::Closure("gnome".into())), ["R2"]);
        assert_eq!(store.image_test_run("R2").unwrap().unwrap().closure.as_deref(), Some("gnome"));
        assert_eq!(
            store.image_test_closure_builds().unwrap(),
            [("generic-cloud".to_string(), "b2".to_string()), ("generic-cloud".to_string(), "b3".to_string())]
        );
    }

    fn rtest_rows(
        id: &str,
        host: &str,
        finished: &str,
        results: &[(&str, autobuilder_api::ReproTestVerdict)],
        blobs: &[(&str, &str)],
    ) -> (
        crate::state::ReproTestRunRecord,
        Vec<crate::state::ReproTestResultRecord>,
        Vec<crate::state::ImageTestArtifactRow>,
    ) {
        let run = crate::state::ReproTestRunRecord {
            run_id: id.into(),
            host: host.into(),
            environment: "podman".into(),
            environment_kind: autobuilder_api::ImageTestEnvironmentKind::Container,
            started_at: finished.into(),
            finished_at: finished.into(),
            received_at: finished.into(),
            counts: autobuilder_api::ReproTestCounts { reproduced: 1, ..Default::default() },
            report_sha256: format!("digest-{id}"),
        };
        let results = results
            .iter()
            .enumerate()
            .map(|(ord, (record, verdict))| crate::state::ReproTestResultRecord {
                run_id: id.into(),
                ord: ord as u32,
                result: autobuilder_api::ReproTestResult {
                    record: (*record).into(),
                    name: format!("pkg-{record}"),
                    version: "1".into(),
                    release: 1,
                    arch: "x86_64".into(),
                    buildroot_repo: String::new(),
                    verdict: *verdict,
                    duration_ms: 1,
                    outputs: Default::default(),
                    messages: vec!["m".into()],
                    artifacts: Vec::new(),
                },
            })
            .collect();
        let artifacts = blobs
            .iter()
            .map(|(name, sha)| crate::state::ImageTestArtifactRow {
                run_id: id.into(),
                name: (*name).into(),
                sha256: (*sha).into(),
                size: 3,
                media_type: "text/plain".into(),
            })
            .collect();
        (run, results, artifacts)
    }

    #[test]
    fn repro_test_runs_are_immutable_and_round_trip() {
        use autobuilder_api::ReproTestVerdict::*;
        use crate::state::ImageTestInsert;
        let store = SqliteStateStore::open_in_memory().unwrap();
        let (run, results, artifacts) =
            rtest_rows("R1", "lab-1", "2026-10-06T10:00:00Z", &[("a", Reproduced), ("b", Diverged)], &[("b.log", "s1")]);
        let insert = |r: &crate::state::ReproTestRunRecord| {
            store.insert_repro_test_run(r, "{}", &results, &artifacts).unwrap()
        };
        assert_eq!(insert(&run), ImageTestInsert::Inserted);
        assert_eq!(insert(&run), ImageTestInsert::Identical);
        let mut retold = run.clone();
        retold.report_sha256 = "other".into();
        assert!(matches!(insert(&retold), ImageTestInsert::Conflict(m) if m.contains("different report")));
        let mut claimed = run.clone();
        claimed.host = "lab-2".into();
        assert!(matches!(insert(&claimed), ImageTestInsert::Conflict(m) if m.contains("another host")));

        assert_eq!(store.repro_test_run("R1").unwrap().unwrap(), run);
        assert_eq!(store.repro_test_report("R1").unwrap().as_deref(), Some("{}"));
        assert_eq!(store.repro_test_artifacts("R1").unwrap(), artifacts);
        assert_eq!(store.repro_test_blob_declarations("s1").unwrap(), [("lab-1".to_string(), 3)]);
        let got = store.repro_test_results(None, 10).unwrap();
        assert_eq!(got.iter().map(|r| r.result.clone()).collect::<Vec<_>>(),
            results.iter().map(|r| r.result.clone()).collect::<Vec<_>>());
        assert_eq!(got[0].host, "lab-1");
        assert_eq!(store.repro_test_results(Some("b"), 10).unwrap().len(), 1);
        assert_eq!(store.repro_test_records().unwrap(), ["a", "b"]);
    }

    #[test]
    fn repro_test_runs_list_newest_first_by_host() {
        use autobuilder_api::ReproTestVerdict::*;
        let store = SqliteStateStore::open_in_memory().unwrap();
        for (id, host, finished) in [
            ("R1", "lab-1", "2026-10-06T10:00:00Z"),
            ("R2", "lab-2", "2026-10-06T12:00:00Z"),
            ("R3", "lab-1", "2026-10-06T11:00:00Z"),
        ] {
            let (run, results, artifacts) = rtest_rows(id, host, finished, &[("a", Reproduced)], &[]);
            store.insert_repro_test_run(&run, "{}", &results, &artifacts).unwrap();
        }
        let ids = |host: Option<&str>, limit| {
            store.repro_test_runs(host, limit).unwrap().into_iter().map(|r| r.run_id).collect::<Vec<_>>()
        };
        assert_eq!(ids(None, 10), ["R2", "R3", "R1"]);
        assert_eq!(ids(Some("lab-1"), 1), ["R3"]);
        let newest: Vec<String> =
            store.repro_test_results(Some("a"), 10).unwrap().into_iter().map(|r| r.run_id).collect();
        assert_eq!(newest, ["R2", "R3", "R1"]);
    }

    #[test]
    fn forgetting_records_drops_emptied_runs_and_orphans_their_blobs() {
        use autobuilder_api::ReproTestVerdict::*;
        let store = SqliteStateStore::open_in_memory().unwrap();
        for (id, results, blobs) in [
            ("R1", vec![("gone", Diverged)], vec![("g.log", "only-r1"), ("x.log", "shared")]),
            ("R2", vec![("gone", Error), ("kept", Reproduced)], vec![("y.log", "shared")]),
        ] {
            let (run, results, artifacts) = rtest_rows(id, "lab-1", "2026-10-06T10:00:00Z", &results, &blobs);
            store.insert_repro_test_run(&run, "{}", &results, &artifacts).unwrap();
        }
        assert_eq!(store.forget_repro_test_records(&["gone".into()]).unwrap(), ["only-r1"]);
        assert!(store.repro_test_run("R1").unwrap().is_none());
        assert!(store.repro_test_artifacts("R1").unwrap().is_empty(), "artifact rows cascade");
        assert!(store.repro_test_run("R2").unwrap().is_some(), "a run with a result left stays");
        assert_eq!(store.repro_test_records().unwrap(), ["kept"]);
    }

    #[test]
    fn a_diverged_result_with_only_unverified_outputs_is_a_harness_miss() {
        use autobuilder_api::ReproTestVerdict::*;
        let store = SqliteStateStore::open_in_memory().unwrap();
        let (run, mut results, artifacts) = rtest_rows(
            "R1",
            "lab-1",
            "2026-10-06T10:00:00Z",
            &[("miss", Diverged), ("real", Diverged), ("pass", Reproduced)],
            &[],
        );
        let outputs = |diverged, unverified| autobuilder_api::ReproTestOutputs {
            total: 3,
            matched: 3 - diverged - unverified,
            diverged,
            unverified,
            ..Default::default()
        };
        results[0].result.outputs = outputs(0, 2);
        results[1].result.outputs = outputs(1, 1);
        results[2].result.outputs = outputs(0, 0);
        store.insert_repro_test_run(&run, "{}", &results, &artifacts).unwrap();
        let miss: Vec<_> = store.repro_test_lines().unwrap().into_iter().map(|l| (l.record, l.harness_miss)).collect();
        assert_eq!(miss, [("miss".into(), true), ("real".into(), false), ("pass".into(), false)]);
    }

    #[test]
    fn an_incomplete_result_from_a_full_host_disk_is_a_harness_miss() {
        use autobuilder_api::ReproTestVerdict::*;
        let store = SqliteStateStore::open_in_memory().unwrap();
        let (run, mut results, artifacts) =
            rtest_rows("R1", "lab-1", "2026-10-06T10:00:00Z", &[("full", Incomplete), ("gone", Incomplete)], &[]);
        results[0].result.messages = vec![
            "provenance: source 4d75 MISSING from sources/ (/c/4d): provenance: cache write /c/4d.partial: \
             No space left on device (os error 28)"
                .into(),
        ];
        results[1].result.messages = vec!["provenance: source 4d75 MISSING from sources/ (/c/4d): not on repo server".into()];
        store.insert_repro_test_run(&run, "{}", &results, &artifacts).unwrap();
        let miss: Vec<_> = store.repro_test_lines().unwrap().into_iter().map(|l| (l.record, l.harness_miss)).collect();
        assert_eq!(miss, [("full".into(), true), ("gone".into(), false)]);
    }

    #[test]
    fn repro_test_lines_cover_every_result_without_parsing_the_old_ones() {
        use autobuilder_api::ReproTestVerdict::*;
        let store = SqliteStateStore::open_in_memory().unwrap();
        let (run, results, artifacts) =
            rtest_rows("R0000", "lab-1", "2026-01-01T00:00:00Z", &[("old", Diverged)], &[]);
        store.insert_repro_test_run(&run, "{}", &results, &artifacts).unwrap();
        for i in 1..=300 {
            let (mut run, results, artifacts) =
                rtest_rows(&format!("R{i:04}"), "lab-1", "2026-10-06T10:00:00Z", &[("hot", Reproduced)], &[]);
            run.received_at = format!("2026-10-06T10:{:02}:{:02}Z", i / 60, i % 60);
            store.insert_repro_test_run(&run, "{}", &results, &artifacts).unwrap();
        }
        store
            .lock_conn()
            .unwrap()
            .execute("UPDATE repro_test_results SET result = 'not json' WHERE run_id NOT IN ('R0000', 'R0300')", [])
            .unwrap();
        let lines = store.repro_test_lines().unwrap();
        assert_eq!(lines.len(), 301);
        assert_eq!(lines[0].run_id, "R0300", "newest received first");
        assert_eq!(lines[0].shown, Some(("1".into(), 1, "x86_64".into())));
        assert!(lines[1..300].iter().all(|l| l.shown.is_none()));
        let old = lines.last().unwrap();
        assert_eq!((old.record.as_str(), old.verdict), ("old", Diverged), "the oldest build is still there");
        assert!(old.shown.is_some());
        let builds = crate::repro_tests::build_summaries(&lines);
        assert_eq!(builds.len(), 2);
        assert_eq!(builds[1].record, "old");
        let universe = [crate::repro_tests::Published {
            record: "old".into(),
            name: "pkg-old".into(),
            version: "1".into(),
            release: 1,
            arch: "x86_64".into(),
            build_id: "b".into(),
            cost_secs: Some(1),
        }];
        let ask = crate::repro_tests::NextAsk {
            host: "lab-1",
            now: crate::compose_converge::parse_rfc3339_epoch("2026-10-07T00:00:00Z").unwrap(),
            count: 1,
            max_build_secs: u64::MAX,
            seed: 1,
        };
        let policy = crate::repro_tests::NextPolicy::from_config(&Default::default());
        let next = crate::repro_tests::pick_next(&universe, &lines, &ask, &policy);
        assert_eq!(next[0].reason, autobuilder_api::ReproTestNextReason::Retest, "not untested again");
    }
}
