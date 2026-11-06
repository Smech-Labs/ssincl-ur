use autobuilder_api::{
    ArtifactRef, CheckCounts, Job, JobEvent, JobFailureKind, JobId, JobState, RegistryName, Run,
    RunId, RunSummary, SourceAttestationInput, StageRepoName,
};
use serde::{Deserialize, Serialize};

use crate::Error;

/// Filter for [`StateStore::list_jobs`].
#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct JobFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<RunId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<JobState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegistryName>,
    /// Keep only the newest `limit` matching jobs (by id); the result is
    /// still ordered by (recipe, id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// One row of the audit log. Persisted append-only.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: String,
    pub subject: String,
    pub action: String,
    pub target: String,
    pub token_claims_hash: String,
}

/// One layout-mutation audit row (docs/design/topology-store.md). Unlike
/// [`AuditEntry`], it carries the before/after topology snapshot (JSON) so
/// the editor can show a diff-able history of layout changes. `rev` is
/// assigned by the store (monotonic).
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct LayoutAuditEntry {
    pub rev: i64,
    pub at: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub before_json: Option<String>,
    pub after_json: Option<String>,
}

/// The convergence-backoff projection of a job row: only the columns
/// the failure-backoff guard reads, fetched in one query so the daemon
/// doesn't pay for full [`Job`] hydration (event log path, artifacts
/// JSON) on every pass. `run_id` scopes the row to a registry's runs;
/// `dep_fingerprint` is the v6 dependency-closure hash. See
/// [`crate::convergence::partition_jobs`] and
/// `docs/design/rebuilds.md` "Failure backoff".
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct BackoffRow {
    pub run_id: String,
    /// The owning run's registry; `_scratch` and `_composition` are not convergence.
    pub registry: String,
    pub recipe: String,
    pub version: String,
    pub release: u64,
    pub state: JobState,
    pub finished_at: Option<String>,
    pub dep_fingerprint: String,
}

/// One published image build, as `composition_builds` records it: the drift
/// check's index over the image store's manifests, so a sweep walks no build dirs.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct CompositionBuild {
    /// The dispatcher job id that produced it.
    pub build_id: String,
    pub composition: String,
    pub run_id: String,
    pub descriptor_sha256: String,
    pub closure_fingerprint: String,
    pub published_at: String,
    pub artifact_sha256: String,
}

/// One image test run, as `image_test_runs` records it
/// (docs/design/image-testing.md). The report itself is stored beside it and
/// read separately: lists never need it.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ImageTestRunRecord {
    pub run_id: String,
    /// The publishing token's `sub`.
    pub host: String,
    pub composition: String,
    pub build_id: String,
    /// Where ingest found the build: a closure's name, or `None` for the
    /// main store. Never taken from the report.
    pub closure: Option<String>,
    pub environment: String,
    pub environment_kind: autobuilder_api::ImageTestEnvironmentKind,
    pub started_at: String,
    pub finished_at: String,
    pub received_at: String,
    pub signature_verified: bool,
    pub counts: autobuilder_api::ImageTestCounts,
    pub report_sha256: String,
    /// When retention reaped the build; its artifacts went with it.
    pub reaped_at: Option<String>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ImageTestCheckRecord {
    pub run_id: String,
    pub ord: u32,
    pub check_id: String,
    pub family: String,
    pub title: String,
    pub status: autobuilder_api::ImageTestStatus,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ImageTestArtifactRow {
    pub run_id: String,
    pub name: String,
    pub sha256: String,
    pub size: u64,
    pub media_type: String,
}

/// Which store's builds an image test read covers.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub enum ClosureScope {
    #[default]
    Any,
    MainStore,
    Closure(String),
}

#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct ImageTestRunFilter {
    pub composition: Option<String>,
    pub build_id: Option<String>,
    pub host: Option<String>,
    pub closure: ClosureScope,
    pub limit: usize,
}

/// What recording a run did. A run is immutable: the same host replaying the
/// same report is `Identical`; anything else under its id is a conflict.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ImageTestInsert {
    Inserted,
    Identical,
    Conflict(String),
}

/// One reproducibility test run, as `repro_test_runs` records it
/// (docs/design/repro-testing.md). Its results are rows of their own.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ReproTestRunRecord {
    pub run_id: String,
    /// The publishing token's `sub`.
    pub host: String,
    pub environment: String,
    pub environment_kind: autobuilder_api::ImageTestEnvironmentKind,
    pub started_at: String,
    pub finished_at: String,
    pub received_at: String,
    pub counts: autobuilder_api::ReproTestCounts,
    pub report_sha256: String,
}

/// One result as the aggregates read it: the columns, never the stored
/// JSON, so a summary does not parse every message ever reported.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ReproTestLine {
    pub record: String,
    pub name: String,
    pub verdict: autobuilder_api::ReproTestVerdict,
    pub run_id: String,
    pub host: String,
    pub environment: String,
    /// The test host's clock: shown, never ordered by.
    pub finished_at: String,
    /// The dispatcher's clock: what "newest" means.
    pub received_at: String,
    /// `(version, release, arch)`, on each record's newest line only.
    pub shown: Option<(String, u32, String)>,
    /// `diverged` with only unverified outputs: nothing rebuilt differed.
    pub harness_miss: bool,
}

/// One package build's result within a run, in report order.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ReproTestResultRecord {
    pub run_id: String,
    pub ord: u32,
    pub result: autobuilder_api::ReproTestResult,
}

/// One package test run, as `package_test_runs` records it
/// (docs/design/package-test-results.md). A run is one result: one build
/// tested once. The report and its inputs are read separately.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PackageTestRunRecord {
    pub run_id: String,
    /// The publishing token's `sub`.
    pub host: String,
    pub record: String,
    pub name: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub closure: Option<String>,
    pub reason: autobuilder_api::PackageTestReason,
    pub tests_digest: String,
    pub library_revision: String,
    pub index_sha256: String,
    pub base_composition: String,
    pub base_build_id: String,
    pub environment: String,
    pub environment_kind: autobuilder_api::ImageTestEnvironmentKind,
    pub started_at: String,
    pub finished_at: String,
    pub received_at: String,
    pub counts: autobuilder_api::ImageTestCounts,
    pub report_sha256: String,
}

/// One past compose attempt, for the failure backoff. `descriptor_sha256` is
/// the run's input hash, so editing the descriptor stops old failures counting.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ComposeAttempt {
    pub job_id: String,
    pub composition: String,
    pub descriptor_sha256: String,
    pub state: JobState,
    pub finished_at: Option<String>,
}

/// The latest recorded package-check result for one N-V-R, the narrow
/// projection [`StateStore::latest_check_result`] returns. Powers the
/// designer review surface's baseline lookup (the repo build the
/// candidate would replace); see `docs/design/package-testing.md`
/// "Review-line diff". Test results are never stored in artifacts -- the
/// dispatcher `jobs` row is the source of truth.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct CheckResultRow {
    pub job_id: String,
    pub check: CheckCounts,
}

/// A run record persisted to disk and copied into the stage repo's
/// `runs/<run-id>/manifest.toml`.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RunRecord {
    pub run: Run,
    pub jobs: Vec<Job>,
}

/// State store trait. Backed by SQLite in the daemon; tests use an
/// in-memory or stub implementation.
///
/// Live implementation: `SqliteStateStore` (`state_sqlite`).
pub trait StateStore: Send + Sync {
    fn create_run(&self, run: &Run) -> Result<(), Error>;
    fn create_job(&self, job: &Job) -> Result<(), Error>;
    /// Persist a dispatched run, its closure store and its jobs together.
    /// The SQLite store does it in one transaction, so a failure leaves no
    /// run without its jobs; the default calls the single-row methods.
    fn create_run_with_jobs(
        &self,
        run: &Run,
        jobs: &[Job],
        closure_store: Option<&str>,
        closure_patch: Option<&str>,
    ) -> Result<(), Error> {
        if closure_patch.is_some() {
            return Err(Error::ConfigInvalid {
                message: "this state store cannot record a closure patch".to_string(),
            });
        }
        self.create_run(run)?;
        if let Some(store) = closure_store {
            self.set_run_closure_store(&run.id, store)?;
        }
        for job in jobs {
            self.create_job(job)?;
        }
        Ok(())
    }
    /// Transition a job to a new state. Refuses transitions out of
    /// terminal states (Succeeded, Failed, Cancelled, Skipped) and
    /// returns `Ok(false)`; a successful transition returns
    /// `Ok(true)`. Unknown job ids return [`Error::JobNotFound`].
    fn update_job_state(&self, id: &JobId, new: JobState) -> Result<bool, Error>;
    /// Compare-and-set form of [`Self::update_job_state`]: applies only
    /// while the job is still in `from`. `Ok(false)` when it has moved on.
    /// The default is a non-atomic read-then-write for stub stores.
    fn update_job_state_if(&self, id: &JobId, from: JobState, to: JobState) -> Result<bool, Error> {
        match self.get_job(id)? {
            Some(job) if job.state == from => self.update_job_state(id, to),
            Some(_) => Ok(false),
            None => Err(Error::JobNotFound(id.as_str().to_string())),
        }
    }
    /// Record the sub-classification of a failed job. Called by
    /// the worker subprocess right before exit so the executor's
    /// transition to `JobState::Failed` is followed by a row
    /// that carries the `failure_kind`. Idempotent: re-calling
    /// with a different kind overwrites; calling on a non-failed
    /// job or unknown id is a no-op rather than an error so the
    /// worker doesn't have to coordinate with the executor's
    /// terminal-state guard.
    fn set_job_failure_kind(
        &self,
        id: &JobId,
        kind: JobFailureKind,
    ) -> Result<(), Error>;
    /// Record the package-check (test-suite) result for a job. Called by
    /// the worker after the reproducibility gate, against the retained
    /// build tree. Unconditional, idempotent, and a no-op on an unknown
    /// id -- same contract as [`Self::set_job_failure_kind`]. Advisory
    /// data: it never affects the job's state. See
    /// docs/design/package-testing.md.
    fn set_job_check_result(&self, id: &JobId, check: &CheckCounts) -> Result<(), Error>;
    /// Increment a job's interrupt counter (incremented once each
    /// time startup reconciliation finds the job interrupted by a
    /// daemon death) and return the new value. The caller compares it
    /// against `Config.interrupt_retry_cap` to decide resume vs. give
    /// up. Unknown job ids return [`Error::JobNotFound`].
    fn bump_interrupt_count(&self, id: &JobId) -> Result<u32, Error>;
    /// Record the dependency-closure fingerprint a convergence dispatch
    /// computed for this job, captured right after the job row is
    /// created. The failure backoff later compares this recorded value
    /// (on the latest failed job) against the recipe's *current*
    /// fingerprint to decide whether a dependency changed since the
    /// failure. Unconditional and idempotent; an unknown job id is a
    /// no-op (mirrors [`Self::set_job_failure_kind`]). Builds dispatched
    /// outside convergence (operator `rebuild`, scratch) leave it empty
    /// -- empty never matches a current fingerprint, so it never
    /// suppresses. See `docs/design/rebuilds.md` "Failure backoff".
    fn set_dep_fingerprint(&self, id: &JobId, fingerprint: &str) -> Result<(), Error>;
    /// Replace the job's persisted artifacts list. Called by the
    /// worker once a publish completes so consumers of `get_job` /
    /// `list_jobs` (notably dispatch-web) can see the n-v-r the
    /// build actually produced. Unknown job ids return
    /// [`Error::JobNotFound`]. Idempotent: re-calling with the same
    /// slice is a no-op.
    fn update_job_artifacts(
        &self,
        id: &JobId,
        artifacts: &[ArtifactRef],
    ) -> Result<(), Error>;
    /// Persist an event to the job's event log. Returns the
    /// autoincrement cursor assigned to the new row. Consumers use
    /// the cursor for SSE event ids and as the resume key on
    /// reconnect.
    fn append_event(&self, id: &JobId, event: &JobEvent) -> Result<i64, Error>;
    fn list_jobs(&self, filter: &JobFilter) -> Result<Vec<Job>, Error>;
    /// The newest job's recorded check result for an exact N-V-R,
    /// optionally scoped to a registry (`registry -> repo` is 1:1).
    /// Latest-wins by job id (ULID = creation order). `None` when no
    /// matching job recorded a check. Default `Ok(None)` so stub stores
    /// need not implement it. See `docs/design/package-testing.md`.
    fn latest_check_result(
        &self,
        _recipe: &str,
        _version: &str,
        _release: u64,
        _registry: Option<&str>,
    ) -> Result<Option<CheckResultRow>, Error> {
        Ok(None)
    }
    /// Fetch every job's [`BackoffRow`] projection (all runs,
    /// store-wide). The convergence driver filters these by
    /// registry-scoped run ids to build the per-registry failure
    /// backoff. One narrow query per pass instead of hydrating full
    /// [`Job`] rows.
    fn list_backoff_rows(&self) -> Result<Vec<BackoffRow>, Error>;
    fn get_job(&self, id: &JobId) -> Result<Option<Job>, Error>;
    fn list_runs(&self, stage_repo: &StageRepoName) -> Result<Vec<Run>, Error>;
    /// Every run across all stage repos, newest first. Powers the
    /// API run-index (`GET /api/v1/runs`) that dispatch-web joins onto
    /// the jobs list to label each build's target. Default returns
    /// empty so stub stores need not implement it.
    fn list_all_runs(&self) -> Result<Vec<Run>, Error> {
        Ok(Vec::new())
    }
    fn get_run(&self, id: &RunId) -> Result<Option<Run>, Error>;
    /// Per-closure store path for a scratch run, or `None` for an
    /// ordinary scratch / registry run. Kept off the public [`Run`]
    /// wire type (which is persisted into run-manifests) as a
    /// dispatcher-internal column. Default `Ok(None)` so stub stores
    /// need not implement it.
    fn run_closure_store(&self, _id: &RunId) -> Result<Option<String>, Error> {
        Ok(None)
    }
    /// A closure compose's package patch text, or `None`.
    fn run_closure_patch(&self, _id: &RunId) -> Result<Option<String>, Error> {
        Ok(None)
    }
    /// Set the per-closure store path for a run. Default no-op so stub
    /// stores need not implement it.
    fn set_run_closure_store(&self, _id: &RunId, _store: &str) -> Result<(), Error> {
        Ok(())
    }
    /// Record a pin-time upstream signature attestation in the
    /// content-addressed store, keyed by upstream source `sha256`. Any
    /// later build of that source -- including a production round-driver
    /// build with no journal -- looks it up by sha256 and stamps it into
    /// the signed provenance record. Seeded by designer's scratch builds
    /// (which carry the fact on the job) and idempotent by sha256, so a
    /// re-verify overwrites. Default no-op so stub stores need not
    /// implement it. See docs/design/upstream-signature-attestation.md.
    fn upsert_source_attestation(&self, _att: &SourceAttestationInput) -> Result<(), Error> {
        Ok(())
    }
    /// Look up the stored attestation for an upstream source `sha256`, or
    /// `None`. Default `Ok(None)` so stub stores need not implement it.
    fn source_attestation(&self, _sha256: &str) -> Result<Option<SourceAttestationInput>, Error> {
        Ok(None)
    }
    fn update_run_summary(&self, id: &RunId, summary: &RunSummary) -> Result<(), Error>;
    /// Add `delta` to each of the run's summary counters. Concurrent
    /// writers (executor, cancel, reconcile) each add their own counts
    /// instead of overwriting one another's snapshot. The default is a
    /// non-atomic read-modify-write for stub stores.
    fn add_run_summary(&self, id: &RunId, delta: &RunSummary) -> Result<(), Error> {
        let run = self
            .get_run(id)?
            .ok_or_else(|| Error::RunNotFound(id.as_str().to_string()))?;
        let s = run.summary;
        self.update_run_summary(
            id,
            &RunSummary {
                recipes_total: s.recipes_total.saturating_add(delta.recipes_total),
                recipes_ok: s.recipes_ok.saturating_add(delta.recipes_ok),
                recipes_fail: s.recipes_fail.saturating_add(delta.recipes_fail),
                recipes_skip: s.recipes_skip.saturating_add(delta.recipes_skip),
            },
        )
    }
    fn set_run_finished_at(&self, id: &RunId, finished_at: &str) -> Result<(), Error>;
    /// Clear `finished_at` so a run the startup reconcile resumes is live
    /// (cancellable) again.
    fn reopen_run(&self, id: &RunId) -> Result<(), Error>;
    /// Replay a job's persisted event log starting after `after_id`
    /// (inclusive of all id > after_id; `None` means from the
    /// beginning). Up to `limit` entries are returned, oldest first.
    /// Each returned tuple is `(cursor, event)`; the cursor is the
    /// autoincrement id consumers pass back as `after_id` to resume.
    fn list_events(
        &self,
        job_id: &JobId,
        after_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<(i64, JobEvent)>, Error>;
    /// Global event tail across every job: each `(job_id, cursor,
    /// event)` row whose autoincrement cursor is `> after_id`, oldest
    /// first, capped at `limit`. The daemon's republish loop polls this
    /// to lift events written out-of-process (the build worker
    /// subprocess's PhaseStart/PhaseEnd) onto the in-process EventBus,
    /// which only the daemon itself can publish to directly.
    fn events_after_global(
        &self,
        after_id: i64,
        limit: usize,
    ) -> Result<Vec<(JobId, i64, JobEvent)>, Error>;
    /// Largest event cursor currently persisted, or 0 when the log is
    /// empty. The republish loop seeds its high-water mark from this at
    /// startup so it tails only events appended from then on rather than
    /// replaying the whole history onto the bus.
    fn max_event_id(&self) -> Result<i64, Error>;
    fn audit_append(&self, entry: &AuditEntry) -> Result<(), Error>;
    fn audit_tail(&self, limit: usize) -> Result<Vec<AuditEntry>, Error>;

    // -- Composition builds (docs/design/image-store.md). Defaulted so
    // in-memory mocks need not implement them; SqliteStateStore overrides. --

    /// Record a published image build.
    fn record_composition_build(&self, _build: &CompositionBuild) -> Result<(), Error> {
        Ok(())
    }
    /// The most recently published build of one composition, or `None` if
    /// it has never been composed.
    fn latest_composition_build(
        &self,
        _composition: &str,
    ) -> Result<Option<CompositionBuild>, Error> {
        Ok(None)
    }
    /// Every recorded build of one composition, newest first.
    fn composition_builds(&self, _composition: &str) -> Result<Vec<CompositionBuild>, Error> {
        Ok(Vec::new())
    }
    /// Drop a build's row. Called when retention reaps its directory, so
    /// the index does not outlive what it indexes.
    fn forget_composition_build(&self, _build_id: &str) -> Result<(), Error> {
        Ok(())
    }

    // -- Image test results (docs/design/image-testing.md). Defaulted so
    // in-memory mocks need not implement them; SqliteStateStore overrides. --

    /// Record one run with its checks and artifact rows, atomically.
    fn insert_image_test_run(
        &self,
        _run: &ImageTestRunRecord,
        _report_json: &str,
        _checks: &[ImageTestCheckRecord],
        _artifacts: &[ImageTestArtifactRow],
    ) -> Result<ImageTestInsert, Error> {
        Err(Error::NotImplemented)
    }
    fn image_test_run(&self, _run_id: &str) -> Result<Option<ImageTestRunRecord>, Error> {
        Ok(None)
    }
    /// The report as it was published, re-serialized.
    fn image_test_report(&self, _run_id: &str) -> Result<Option<String>, Error> {
        Ok(None)
    }
    /// Newest first by `finished_at`, then run id.
    fn image_test_runs(&self, _filter: &ImageTestRunFilter) -> Result<Vec<ImageTestRunRecord>, Error> {
        Ok(Vec::new())
    }
    /// In report order.
    fn image_test_checks(&self, _run_id: &str) -> Result<Vec<ImageTestCheckRecord>, Error> {
        Ok(Vec::new())
    }
    fn image_test_artifacts(&self, _run_id: &str) -> Result<Vec<ImageTestArtifactRow>, Error> {
        Ok(Vec::new())
    }
    /// `(host, declared size)` for every run that declares this blob.
    fn image_test_blob_declarations(&self, _sha256: &str) -> Result<Vec<(String, u64)>, Error> {
        Ok(Vec::new())
    }
    /// Keep the runs of a build retention has reaped as history: drop their
    /// artifacts, mark them reaped, and return the blobs no run cites any
    /// more.
    fn retire_image_test_build(
        &self,
        _composition: &str,
        _build_id: &str,
        _reaped_at: &str,
    ) -> Result<Vec<String>, Error> {
        Ok(Vec::new())
    }
    /// Delete the main-store runs of every build of `composition` but the
    /// newest `keep` with results, and return the blobs no run cites any
    /// more.
    fn trim_image_test_history(&self, _composition: &str, _keep: usize) -> Result<Vec<String>, Error> {
        Ok(Vec::new())
    }
    /// Delete every run of one build, and return the blobs no remaining run
    /// cites. Called when a build's results go with it: a closure's.
    fn forget_image_test_build(
        &self,
        _composition: &str,
        _build_id: &str,
    ) -> Result<Vec<String>, Error> {
        Ok(Vec::new())
    }
    /// `(composition, build_id)` of every build with results recorded under
    /// a closure.
    fn image_test_closure_builds(&self) -> Result<Vec<(String, String)>, Error> {
        Ok(Vec::new())
    }
    /// Every distinct closure store a closure compose run recorded.
    fn closure_compose_stores(&self) -> Result<Vec<String>, Error> {
        Ok(Vec::new())
    }

    // -- Reproducibility test results (docs/design/repro-testing.md).
    // Defaulted like the image test ones. --

    /// Record one run with its results and artifact rows, atomically.
    fn insert_repro_test_run(
        &self,
        _run: &ReproTestRunRecord,
        _report_json: &str,
        _results: &[ReproTestResultRecord],
        _artifacts: &[ImageTestArtifactRow],
    ) -> Result<ImageTestInsert, Error> {
        Err(Error::NotImplemented)
    }
    fn repro_test_run(&self, _run_id: &str) -> Result<Option<ReproTestRunRecord>, Error> {
        Ok(None)
    }
    fn repro_test_report(&self, _run_id: &str) -> Result<Option<String>, Error> {
        Ok(None)
    }
    /// Newest first by `finished_at`, then run id.
    fn repro_test_runs(
        &self,
        _host: Option<&str>,
        _limit: usize,
    ) -> Result<Vec<ReproTestRunRecord>, Error> {
        Ok(Vec::new())
    }
    fn repro_test_artifacts(&self, _run_id: &str) -> Result<Vec<ImageTestArtifactRow>, Error> {
        Ok(Vec::new())
    }
    /// `(host, declared size)` for every run that declares this blob.
    fn repro_test_blob_declarations(&self, _sha256: &str) -> Result<Vec<(String, u64)>, Error> {
        Ok(Vec::new())
    }
    /// Results with where they ran, newest received first; one record's
    /// when `record` is given.
    fn repro_test_results(
        &self,
        _record: Option<&str>,
        _limit: usize,
    ) -> Result<Vec<autobuilder_api::ReproTestBuildResult>, Error> {
        Ok(Vec::new())
    }
    /// Every result as a [`ReproTestLine`], newest received first.
    fn repro_test_lines(&self) -> Result<Vec<ReproTestLine>, Error> {
        Ok(Vec::new())
    }
    /// Every record some result names.
    fn repro_test_records(&self) -> Result<Vec<String>, Error> {
        Ok(Vec::new())
    }
    /// Delete every result naming one of `records`, then every run left with
    /// none, and return the blobs no remaining run cites.
    fn forget_repro_test_records(&self, _records: &[String]) -> Result<Vec<String>, Error> {
        Ok(Vec::new())
    }
    /// Every finding, in no particular order. Never reaped.
    fn repro_test_findings(&self) -> Result<Vec<autobuilder_api::ReproTestFinding>, Error> {
        Ok(Vec::new())
    }
    /// Insert or update findings. A stored clearing is never replaced and
    /// no count goes down, whatever `findings` says.
    fn put_repro_test_findings(
        &self,
        _findings: &[autobuilder_api::ReproTestFinding],
    ) -> Result<(), Error> {
        Ok(())
    }

    // -- Package test results (docs/design/package-test-results.md).
    // Defaulted like the image test ones. --

    /// Record one run with its inputs and artifact rows, atomically.
    fn insert_package_test_run(
        &self,
        _run: &PackageTestRunRecord,
        _report_json: &str,
        _inputs: &[autobuilder_api::PackageTestInput],
        _artifacts: &[ImageTestArtifactRow],
    ) -> Result<ImageTestInsert, Error> {
        Err(Error::NotImplemented)
    }
    fn package_test_run(&self, _run_id: &str) -> Result<Option<PackageTestRunRecord>, Error> {
        Ok(None)
    }
    fn package_test_report(&self, _run_id: &str) -> Result<Option<String>, Error> {
        Ok(None)
    }
    /// Newest received first; every run when `limit` is `None`.
    fn package_test_runs(&self, _limit: Option<usize>) -> Result<Vec<PackageTestRunRecord>, Error> {
        Ok(Vec::new())
    }
    /// In report order.
    fn package_test_inputs(&self, _run_id: &str) -> Result<Vec<autobuilder_api::PackageTestInput>, Error> {
        Ok(Vec::new())
    }
    fn package_test_artifacts(&self, _run_id: &str) -> Result<Vec<ImageTestArtifactRow>, Error> {
        Ok(Vec::new())
    }
    /// `(host, declared size)` for every run that declares this blob.
    fn package_test_blob_declarations(&self, _sha256: &str) -> Result<Vec<(String, u64)>, Error> {
        Ok(Vec::new())
    }
    /// Delete these runs, and return the blobs no remaining run cites.
    fn forget_package_test_runs(&self, _run_ids: &[String]) -> Result<Vec<String>, Error> {
        Ok(Vec::new())
    }

    /// Recent compose attempts for one composition, newest first.
    ///
    /// Distinct from `composition_builds`, which only records what was
    /// *published*: a failed compose leaves no build row at all, so without
    /// this the sweep cannot tell "never composed" from "composed and
    /// failed forty times", and re-dispatches forever.
    fn recent_compose_attempts(
        &self,
        _composition: &str,
        _limit: usize,
    ) -> Result<Vec<ComposeAttempt>, Error> {
        Ok(Vec::new())
    }

    // -- Topology store (docs/design/topology-store.md). Default no-op/empty
    // so in-memory mocks need not implement it; SqliteStateStore overrides. --

    /// The persisted topology, or `None` when never seeded (a fresh DB).
    /// The daemon seeds it from dispatch.toml on first run.
    fn load_topology(&self) -> Result<Option<crate::config::Topology>, Error> {
        Ok(None)
    }
    /// Replace the persisted topology atomically (delete-then-insert in one
    /// transaction). Row order is preserved.
    fn save_topology(&self, _topology: &crate::config::Topology) -> Result<(), Error> {
        Ok(())
    }
    /// Append a layout-mutation audit row; the store assigns `rev`.
    fn append_layout_audit(&self, _entry: &LayoutAuditEntry) -> Result<(), Error> {
        Ok(())
    }
    /// Most-recent layout-mutation audit rows, newest first.
    fn layout_audit_tail(&self, _limit: usize) -> Result<Vec<LayoutAuditEntry>, Error> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_sqlite::SqliteStateStore;
    use autobuilder_api::{BuildMode, JobKind, Trigger};

    /// Delegates only the required methods, so every defaulted one runs
    /// its own body against a real store.
    struct Thin(SqliteStateStore);

    impl StateStore for Thin {
        fn create_run(&self, run: &Run) -> Result<(), Error> {
            self.0.create_run(run)
        }
        fn create_job(&self, job: &Job) -> Result<(), Error> {
            self.0.create_job(job)
        }
        fn update_job_state(&self, id: &JobId, new: JobState) -> Result<bool, Error> {
            self.0.update_job_state(id, new)
        }
        fn set_job_failure_kind(&self, id: &JobId, kind: JobFailureKind) -> Result<(), Error> {
            self.0.set_job_failure_kind(id, kind)
        }
        fn set_job_check_result(&self, id: &JobId, check: &CheckCounts) -> Result<(), Error> {
            self.0.set_job_check_result(id, check)
        }
        fn bump_interrupt_count(&self, id: &JobId) -> Result<u32, Error> {
            self.0.bump_interrupt_count(id)
        }
        fn set_dep_fingerprint(&self, id: &JobId, fingerprint: &str) -> Result<(), Error> {
            self.0.set_dep_fingerprint(id, fingerprint)
        }
        fn update_job_artifacts(&self, id: &JobId, artifacts: &[ArtifactRef]) -> Result<(), Error> {
            self.0.update_job_artifacts(id, artifacts)
        }
        fn append_event(&self, id: &JobId, event: &JobEvent) -> Result<i64, Error> {
            self.0.append_event(id, event)
        }
        fn list_jobs(&self, filter: &JobFilter) -> Result<Vec<Job>, Error> {
            self.0.list_jobs(filter)
        }
        fn list_backoff_rows(&self) -> Result<Vec<BackoffRow>, Error> {
            self.0.list_backoff_rows()
        }
        fn get_job(&self, id: &JobId) -> Result<Option<Job>, Error> {
            self.0.get_job(id)
        }
        fn list_runs(&self, stage_repo: &StageRepoName) -> Result<Vec<Run>, Error> {
            self.0.list_runs(stage_repo)
        }
        fn get_run(&self, id: &RunId) -> Result<Option<Run>, Error> {
            self.0.get_run(id)
        }
        fn update_run_summary(&self, id: &RunId, summary: &RunSummary) -> Result<(), Error> {
            self.0.update_run_summary(id, summary)
        }
        fn set_run_finished_at(&self, id: &RunId, finished_at: &str) -> Result<(), Error> {
            self.0.set_run_finished_at(id, finished_at)
        }
        fn reopen_run(&self, id: &RunId) -> Result<(), Error> {
            self.0.reopen_run(id)
        }
        fn list_events(&self, job_id: &JobId, after_id: Option<i64>, limit: usize) -> Result<Vec<(i64, JobEvent)>, Error> {
            self.0.list_events(job_id, after_id, limit)
        }
        fn events_after_global(&self, after_id: i64, limit: usize) -> Result<Vec<(JobId, i64, JobEvent)>, Error> {
            self.0.events_after_global(after_id, limit)
        }
        fn max_event_id(&self) -> Result<i64, Error> {
            self.0.max_event_id()
        }
        fn audit_append(&self, entry: &AuditEntry) -> Result<(), Error> {
            self.0.audit_append(entry)
        }
        fn audit_tail(&self, limit: usize) -> Result<Vec<AuditEntry>, Error> {
            self.0.audit_tail(limit)
        }
    }

    fn thin() -> Thin {
        Thin(SqliteStateStore::open_in_memory().unwrap())
    }

    fn run(id: &str) -> Run {
        Run {
            id: RunId::from(id),
            trigger: Trigger::Scheduled,
            mode: BuildMode::Release,
            kind: JobKind::Build,
            registry: RegistryName::from("base"),
            registry_sha: "deadbeef".into(),
            stage_repo: StageRepoName::from("Base"),
            started_at: "2026-10-05T00:00:00Z".into(),
            finished_at: None,
            summary: RunSummary { recipes_total: 2, recipes_ok: 1, recipes_fail: 0, recipes_skip: 0 },
            recipe_path: None,
        }
    }

    fn job(id: &str, run_id: &str, state: JobState) -> Job {
        Job {
            id: JobId::from(id),
            run_id: RunId::from(run_id),
            recipe: "m4".into(),
            kind: JobKind::Build,
            state,
            started_at: None,
            finished_at: None,
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: String::new(),
            release: 0,
            check: None,
        }
    }

    #[test]
    fn default_create_run_with_jobs_writes_the_run_and_every_job() {
        let s = thin();
        s.create_run_with_jobs(&run("R"), &[job("J1", "R", JobState::Pending), job("J2", "R", JobState::Pending)], Some("store"), None)
            .unwrap();
        assert!(s.get_run(&RunId::from("R")).unwrap().is_some());
        assert!(s.get_job(&JobId::from("J1")).unwrap().is_some());
        assert!(s.get_job(&JobId::from("J2")).unwrap().is_some());

        let err = s.create_run_with_jobs(&run("R"), &[], None, None).unwrap_err();
        assert!(!matches!(err, Error::NotImplemented), "{err:?}");
    }

    #[test]
    fn default_update_job_state_if_moves_only_from_the_expected_state() {
        let s = thin();
        s.create_run(&run("R")).unwrap();
        s.create_job(&job("J", "R", JobState::Pending)).unwrap();
        let id = JobId::from("J");
        assert!(!s.update_job_state_if(&id, JobState::Running, JobState::Cancelled).unwrap());
        assert!(s.update_job_state_if(&id, JobState::Pending, JobState::Running).unwrap());
        assert_eq!(s.get_job(&id).unwrap().unwrap().state, JobState::Running);
        assert!(matches!(
            s.update_job_state_if(&JobId::from("nope"), JobState::Pending, JobState::Running),
            Err(Error::JobNotFound(j)) if j == "nope"
        ));
    }

    #[test]
    fn default_add_run_summary_adds_saturating_and_needs_the_run() {
        let s = thin();
        s.create_run(&run("R")).unwrap();
        let id = RunId::from("R");
        s.add_run_summary(&id, &RunSummary { recipes_total: u32::MAX, recipes_ok: 1, recipes_fail: 2, recipes_skip: 3 })
            .unwrap();
        let got = s.get_run(&id).unwrap().unwrap().summary;
        assert_eq!(
            got,
            RunSummary { recipes_total: u32::MAX, recipes_ok: 2, recipes_fail: 2, recipes_skip: 3 }
        );
        assert!(matches!(
            s.add_run_summary(&RunId::from("nope"), &RunSummary { recipes_total: 0, recipes_ok: 0, recipes_fail: 0, recipes_skip: 0 }),
            Err(Error::RunNotFound(r)) if r == "nope"
        ));
    }

    #[test]
    fn defaulted_writers_are_inert() {
        let s = thin();
        s.upsert_source_attestation(&SourceAttestationInput {
            sha256: "aa".into(),
            verified_by: "gpg".into(),
            key_fpr: "f".into(),
            sig_created: None,
        })
        .unwrap();
        assert!(s.source_attestation("aa").unwrap().is_none());
        s.record_composition_build(&CompositionBuild {
            build_id: "b".into(),
            composition: "c".into(),
            run_id: "r".into(),
            descriptor_sha256: "d".into(),
            closure_fingerprint: "f".into(),
            published_at: "t".into(),
            artifact_sha256: "a".into(),
        })
        .unwrap();
        assert!(s.composition_builds("c").unwrap().is_empty());
        let record = ImageTestRunRecord {
            run_id: "r".into(),
            host: "h".into(),
            composition: "c".into(),
            build_id: "b".into(),
            closure: None,
            environment: "vm".into(),
            environment_kind: autobuilder_api::ImageTestEnvironmentKind::Hardware,
            started_at: "t".into(),
            finished_at: "t".into(),
            received_at: "t".into(),
            signature_verified: false,
            counts: autobuilder_api::ImageTestCounts { pass: 0, fail: 0, skip: 0, error: 0 },
            report_sha256: "d".into(),
            reaped_at: None,
        };
        assert!(matches!(s.insert_image_test_run(&record, "{}", &[], &[]), Err(Error::NotImplemented)));
        assert!(s.image_test_runs(&ImageTestRunFilter::default()).unwrap().is_empty());
        assert!(s.image_test_closure_builds().unwrap().is_empty());
        assert!(s.closure_compose_stores().unwrap().is_empty());
        s.append_layout_audit(&LayoutAuditEntry {
            rev: 1,
            at: "t".into(),
            actor: "a".into(),
            action: "x".into(),
            target: "y".into(),
            before_json: None,
            after_json: None,
        })
        .unwrap();
        assert!(s.layout_audit_tail(5).unwrap().is_empty());
    }
}
