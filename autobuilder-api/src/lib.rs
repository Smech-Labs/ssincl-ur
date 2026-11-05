#![forbid(unsafe_code)]
//! Wire protocol types, paths, and auth claims for the autobuilder
//! pipeline HTTP+SSE API.
//!
//! This crate is types and constants only. It contains no HTTP server,
//! no HTTP client, no token signing, and no business logic. Three
//! design rules hold across every public item here:
//!
//! - Every public type is `Serialize + Deserialize + Debug + Clone +
//!   PartialEq + Eq` (or deliberately excludes the equality pair when
//!   it would be meaningless).
//! - No path-dependency on any other workspace crate. The daemon
//!   converts between domain types (autobuilder-deps, pkg-format) and
//!   these wire types at the API boundary.
//! - Wire stability: once an endpoint's request/response shape ships,
//!   removing or renaming a field requires an `API_VERSION` major bump.
//!   Optional additions are allowed.
//!
//! Authoritative spec: `docs/components/autobuilder-api.md`.
//! Wire contract: `docs/design/autobuilder-pipeline.md`.

mod auth;
mod errors;
mod events;
mod paths;
mod types;

pub use auth::{Role, Scope, TokenClaims, TOKEN_AUDIENCE};
pub use errors::{
    ApiError, ERR_BAD_REQUEST, ERR_CONFLICT, ERR_FORBIDDEN, ERR_INTERNAL, ERR_NOT_FOUND,
    ERR_NOT_IMPLEMENTED, ERR_SOURCE_NOT_CACHED, ERR_UNAUTHORIZED,
};
pub use events::{JobEvent, LogEvent, LogStream};
pub use paths::{
    API_V1, audit, job, job_events, job_log, jobs, registries, registry_recipe, registry_recipes,
    registry_refresh, source_diff_file, source_diff_stat,
};
pub use types::{
    ArtifactRef, AuditEntry, BuildMode, CheckCounts, ClosureImagesGcRequest,
    ClosureImagesGcResponse, ComposeRequest, CompositionDetail,
    CompositionSummary, IMAGE_TEST_REPORT_SCHEMA, ImageBuildSummary, ImageTestArtifact,
    ImageTestBuildSummary,
    ImageTestBuildView, ImageTestCheck, ImageTestCheckRow, ImageTestClosure,
    ImageTestClosureComposition, ImageTestClosureImages, ImageTestCounts, ImageTestEnvironment,
    ImageTestEnvironmentKind, ImageTestFile, ImageTestImage, ImageTestIngestResponse,
    ImageTestReport, ImageTestRun, ImageTestRunSummary, ImageTestStatus, ImageTestTool, Job,
    JobFailureKind, JobId, JobKind, JobState, JobSubmitRequest, PACKAGE_TEST_REPORT_SCHEMA,
    PackageTestBase, PackageTestHostResult, PackageTestInput, PackageTestLibrary, PackageTestNext,
    PackageTestNextLibrary, PackageTestNextSubject, PackageTestPackageResults, PackageTestReason,
    PackageTestVerdict,
    PackageTestReport, PackageTestRun, PackageTestRunSummary, PackageTestSubject, PackageTestSummary,
    RecipeDetail, RecipeFile,
    RecipeName, RecipeSummary, REPRO_TEST_REPORT_SCHEMA, RegistryName, RegistrySummary,
    RemovedImage,
    ReproTestBuildResult, ReproTestBuildSummary, ReproTestClearing, ReproTestFinding, ReproTestSupersede, ReproTestCounts,
    ReproTestIngestResponse, ReproTestNext, ReproTestNextBuild, ReproTestNextReason, ReproTestOutputs,
    ReproTestRejected,
    ReproTestPairVerdict, ReproTestReport, ReproTestResult, ReproTestRun, ReproTestRunSummary,
    ReproTestSummary, ReproTestVerdict, Run, RunId, RunSummary,
    SourceAttestationInput, SourceDiffEntry, SourceDiffFile, SourceDiffStat, SourceDiffStatus,
    StageRepoIndex, StageRepoName, Trigger,
};

/// Wire protocol version. Major-bump on removed or renamed fields;
/// minor additions (new optional fields, new event variants) do not
/// require a bump. The daemon SHOULD include this in responses via the
/// `X-Autobuilder-Api-Version` header.
pub const API_VERSION: &str = "1";
