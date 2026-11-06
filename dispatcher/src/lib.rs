#![forbid(unsafe_code)]
//! The autobuilder pipeline's orchestrator daemon.
//!
//! This crate owns:
//!
//! - The HTTP+SSE API server (wire types in [`autobuilder_api`]).
//! - The DAG scheduler (graph from [`autobuilder_deps`]).
//! - Worker subprocess supervision.
//! - Stage-repo publishing.
//! - PASETO-backed authn and audit.
//! - The signing service interface (hot key in v0; airgap-retrofittable).
//!
//! ## Status
//!
//! Implemented. [`Daemon::run`] (and [`Daemon::run_async`]) drive the
//! live async runtime, HTTP+SSE server, DAG scheduler, worker
//! supervision, stage-repo publishing, PASETO authn, and hot signing.
//! Each trait seam has a real backend: [`TokenVerifier`] ->
//! [`PasetoTokenVerifier`], `Scheduler` -> `LocalScheduler`,
//! `SigningService` -> `HotSigningService`, `StateStore` ->
//! `SqliteStateStore`, `WorkerHarness` -> `SubprocessWorkerHarness`.
//! [`Error::NotImplemented`] survives as a mapped API status, not as a
//! universal stub return.
//!
//! Authoritative spec: `docs/components/dispatcher.md`.
//! Orchestration design: `docs/design/autobuilder-pipeline.md`.

mod alerts;
mod api;
mod attestation;
mod auth;
mod auth_paseto;
mod base_sync;
mod buildroot_config;
mod clock;
mod closed_check;
mod compose_converge;
pub mod compose_patch;
mod compositions;
mod config;
mod converge_gate;
mod convergence;
mod daemon;
mod error;
mod event_bus;
mod executor;
mod federation_gc;
mod first_run;
mod floor_cache;
mod floor_fetch;
mod gc;
mod heartbeat;
mod image_tests;
mod repro_keep;
mod repro_tests;
mod retention;
mod package_tests;
mod layout;
mod pin_reconcile;
mod publisher;
mod publisher_fs;
mod publisher_images;
mod round;
mod scheduler;
mod scheduler_local;
mod search_index;
mod sets_reconcile;
mod signing;
mod signing_hot;
mod source_diff;
mod source_store;
mod state;
mod state_sqlite;
mod worker;
mod worker_compose;
mod worker_pipeline;
mod worker_subprocess;

pub use api::{ApiErr, AppState, routes};
pub use image_tests::is_host_name as is_image_test_host_name;
pub use auth::{AuthorizationDecision, TokenVerifier};
pub use auth_paseto::PasetoTokenVerifier;
pub use attestation::{AttestationInput, emit as emit_attestation};
pub use base_sync::{RepoSyncFailure, RepoSyncReport, SyncReport, cache_root_for, sync_all};
pub use federation_gc::{CacheSweepReport, sweep_cache};
pub use first_run::{
    DEV_REPO, PkgRepo, default_topology, pkg_root_for, read_pkg_repos, registry_dir, trust_dir,
};
pub use closed_check::{ClosedReport, check_native_closed, check_round_closed, report_round_closed};
pub use compose_converge::{
    Assessment, ClosureResolver, DispatchedCompose, FailureRun, PkgResolver,
    Report as ComposeReport, Verdict, assess as assess_composition, consecutive_failures,
    converge_once as compose_converge_once, parse_rfc3339_epoch,
};
pub use compositions::{
    CompositionProblem, CompositionRef, Kind as CompositionKind, RepoRef, Scan as CompositionScan,
    scan as scan_compositions,
};
pub use fixed_point::{Coord, Divergence, FixedPoint, compare, files_root};
pub use round::{DispatcherRoundEnv, RoundEnv, RoundOutcome, StageProgress, run_round};
pub use config::{
    ComposeConfig, Config, GcConfig, IMAGE_SIGNING_KEY, PackageTestsConfig, RegistryConfig, RetentionConfig,
    RetentionRepoConfig, SharedTopology, StageRepoConfig, StageRepoKind, Topology, WorkerMode, image_signing_seed, load_config,
    overlay_trust_keys, signing_key_path,
};
pub use pin_reconcile::{
    CheckReport, NameDrift, ReconcileStats, RepoDrift, check_all, reconcile_all,
};
pub use sets_reconcile::{SetsReconcileStats, reconcile_all as reconcile_sets_all};
pub use gc::{
    GcPlan, GcReport, JobMeta, apply_plan, build_sweep_plan, estimate_bytes, fmt_bytes, plan_sweep,
    reap_work_dir_now, run_sweep,
};
pub use daemon::Daemon;
pub use retention::{due as retention_due, run_pass as run_retention_pass};
pub use package_tests::{Library, PackageTestsState};
pub use error::Error;
pub use layout::{LayoutControl, LayoutWriter};
pub use event_bus::{EventBus, EventMessage};
pub use publisher::{PublishItem, PublishOutcome, StageRepoPublisher};
pub use publisher_fs::{
    FilesystemPublisher, LiveRunRecordSink, RetractOutcome, retract_package_nvra,
    signer_from_seed_hex,
};
pub use publisher_images::{
    ArtifactFile, ClosureEntry, ImageManifest, ImagePublisher, Index, IndexEntry, PublishRequest,
    PublishedImage, closure_fingerprint,
};
pub use scheduler::{DispatchKind, DispatchRequest, Scheduler};
pub use scheduler_local::LocalScheduler;
pub use signing::{Signature, SigningKeyRole, SigningService};
pub use signing_hot::HotSigningService;
pub use source_diff::SourceDiffCache;
pub use state::{
    AuditEntry, BackoffRow, ComposeAttempt, CompositionBuild, JobFilter, RunRecord, StateStore,
};
pub use state_sqlite::SqliteStateStore;
pub use executor::RunExecutor;
pub use worker::{NoopWorkerHarness, WorkerExit, WorkerHandle, WorkerHarness};
pub use worker_compose::{
    compose_descriptor, composer_version, remove_tree, resolve_closure, run_compose_job,
};
pub use worker_pipeline::{DemoWorkerArgs, default_probes, run_demo_worker};
pub use worker_subprocess::{SubprocessWorkerHarness, log_path_for_job};

// Re-export wire types so consumers of this crate's lib API can speak
// the daemon's vocabulary without taking an explicit dep on
// autobuilder-api. The contract is one-source-of-truth: these are
// re-exports, not redefinitions.
pub use autobuilder_api::{
    ArtifactRef, BuildMode, CheckCounts, Job, JobEvent, JobId, JobKind, JobState, JobSubmitRequest,
    LogEvent, LogStream,
    RecipeDetail, RecipeName, RecipeSummary, RegistryName, RegistrySummary, Role,
    Run, RunId, RunSummary, Scope, SourceDiffEntry, SourceDiffFile, SourceDiffStat,
    SourceDiffStatus, StageRepoIndex, StageRepoName, TOKEN_AUDIENCE, TokenClaims,
    Trigger,
};
