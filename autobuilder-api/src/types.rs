use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Declare a transparent `String` newtype with the standard wire-id
/// surface: the full derive set, `#[serde(transparent)]`, `as_str`, and
/// `From<String>` / `From<&str>`. One invocation defines several.
macro_rules! str_newtype {
    ($( $(#[$meta:meta])* $name:ident ),+ $(,)?) => {$(
        $(#[$meta])*
        #[derive(Debug, Clone, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl From<String> for $name {
            fn from(s: String) -> Self {
                $name(s)
            }
        }

        impl From<&str> for $name {
            fn from(s: &str) -> Self {
                $name(s.to_string())
            }
        }
    )+};
}

str_newtype! {
    /// Job identifier (ULID, ASCII).
    JobId,
    /// Orchestrator run identifier (ULID, ASCII).
    RunId,
    /// Recipe name (wire newtype; mirrors but does not depend on
    /// `autobuilder_deps::RecipeName`).
    RecipeName,
    /// Recipe registry name.
    RegistryName,
    /// Stage repo name.
    StageRepoName,
}

/// Which pipeline a run and its jobs belong to.
///
/// The two are first-class peers sharing the scheduler, worker, state,
/// log and API machinery; only the planner, the worker subprocess and
/// the output destination differ. See `docs/design/orchestration.md`.
///
/// `Build` is the default so every row and every JSON body predating the
/// discriminant reads back as what it is.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobKind {
    /// One recipe -> `pkg-meta` + `pkg-data` in a stage repo.
    #[default]
    Build,
    /// One composition descriptor -> an artifact in the image store.
    Compose,
}

impl JobKind {
    pub fn as_str(self) -> &'static str {
        match self {
            JobKind::Build => "build",
            JobKind::Compose => "compose",
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobState {
    Pending,
    Running,
    Succeeded,
    Failed,
    Skipped,
    Cancelled,
    /// The daemon died (restart, crash, SIGKILL, reboot) while the
    /// job was `Running`. Recorded but not terminal: startup
    /// reconciliation returns it to `Pending` for a re-run, or
    /// `Failed` once the per-job restart cap is exceeded. See
    /// `docs/components/dispatcher.md`, "Job lifecycle and restart
    /// recovery".
    Interrupted,
}

/// Sub-classification of a failed `Job`. Populated by the
/// dispatcher when it transitions a job into `JobState::Failed`;
/// `None` for non-failed jobs. Designer reads this to pick the
/// right `AttemptVerdict` (so a reproducibility-gate trip
/// distinguishes from a compile failure).
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobFailureKind {
    /// Configure / build / install phase exited nonzero.
    Compile,
    /// `assert_reproducible` returned Err -- the gate detected
    /// build-1 != build-2.
    Repro,
    /// pkg-sandbox launch or setup error.
    Sandbox,
    /// The job was interrupted (daemon died mid-`Running`) more times
    /// than the restart cap allows; reconciliation gave up and moved
    /// it to `Failed` instead of resuming again.
    Interrupted,
    /// The packages published, then a later write (sources, provenance)
    /// failed. They are live; a retry republishes the same bytes and
    /// completes the job without a release bump.
    #[serde(rename = "post_publish")]
    PostPublish,
    Other,
}

/// Dispatch mode for an orchestrator run.
///
/// - `Bootstrap`: per-recipe failures do not halt the run; report at end.
/// - `Release`: first failure aborts the run; nothing is published.
///
/// See `docs/design/autobuilder-pipeline.md#failure-semantics`.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BuildMode {
    Bootstrap,
    Release,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Trigger {
    RegistryPush { git_sha: String },
    Scheduled,
    Manual { operator: String },
}

/// Reference to a published artifact in the stage repo. Mirrors but
/// does not depend on `autobuilder_deps::ManifestRef`.
#[derive(Debug, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u64,
    pub arch: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct Job {
    pub id: JobId,
    pub run_id: RunId,
    /// The unit of work's name. A recipe for `kind = Build`; the
    /// composition's directory name for `kind = Compose`. One column
    /// rather than two because everything downstream -- the log path, the
    /// job listing, the work-dir reaper -- wants "what is this job for"
    /// and not "which pipeline spelled it".
    pub recipe: RecipeName,
    #[serde(default)]
    pub kind: JobKind,
    pub state: JobState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_s: Option<u64>,
    #[serde(default)]
    pub artifacts: Vec<ArtifactRef>,
    /// Absolute path to the worker subprocess's combined
    /// stdout+stderr log on the dispatcher host -- the file the
    /// `GET /api/v1/jobs/{id}/log` SSE stream tails. Populated
    /// by the dispatcher on every Job it returns; consumers
    /// (e.g. designer's runner storing it as `attempt.log_path`)
    /// resolve it directly on disk when they share a filesystem.
    /// `None` only when the dispatcher hasn't allocated a log
    /// path yet -- not expected on jobs that have ever run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,
    /// Sub-classification of `state = Failed`. None on
    /// non-failed jobs (and on Failed jobs the dispatcher never
    /// got a chance to classify, e.g. a crash before mark_failed).
    /// Designer's verdict mapping uses this to distinguish
    /// `FailRepro` from `FailCompile`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_kind: Option<JobFailureKind>,
    /// N-V-R the job built (version + release from the recipe at
    /// dispatch time). Lets convergence key its failure backoff on
    /// N-V-R: a recipe fixed via a new release is no longer
    /// suppressed by the old release's failure. Empty/0 on rows
    /// predating the column (they never match a current N-V-R, so
    /// they never suppress).
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub release: u64,
    /// Package-check (test-suite) result for this build, when one ran.
    /// Local-only advisory data -- never gates the job. None when the
    /// recipe disables checks, the probe has no suite, or the row
    /// predates the column. See docs/design/package-testing.md.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<CheckCounts>,
}

/// Wire shape of a package check result (the dispatcher->designer
/// boundary form of `autobuilder_core::CheckResult`). `status` is the
/// snake_case token `ran` / `no_suite` / `parse_error` / `failed_to_run` /
/// `timed_out` / `no_tests`.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct CheckCounts {
    pub passed: u32,
    pub failed: u32,
    pub skipped: u32,
    pub errored: u32,
    pub xfailed: u32,
    pub status: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, i64>,
}

/// One row of the append-only audit log served by `GET /api/v1/audit`.
///
/// The shape the dispatcher already writes -- who did what to which
/// target, when, and the SHA-256 of the token claims that authorized it
/// (see docs/design/autobuilder-pipeline.md). Typed here because this
/// crate is the contract every consumer compiles against; an endpoint
/// whose response is a bare object is a hole in that.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: String,
    pub subject: String,
    pub action: String,
    pub target: String,
    pub token_claims_hash: String,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
pub struct RunSummary {
    pub recipes_total: u32,
    pub recipes_ok: u32,
    pub recipes_fail: u32,
    pub recipes_skip: u32,
}

/// Top-level orchestrator run.
///
/// For registry dispatch (the production path), `registry` names
/// the registry walked to produce the build set. For scratch
/// dispatch (the dev iteration path; see docs/design/recipes.md
/// "Scratch builds"), `recipe_path` is the directory the daemon
/// reads `recipe.toml` from, and `registry` carries a synthetic
/// sentinel name (`_scratch`) to preserve the schema.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct Run {
    pub id: RunId,
    pub trigger: Trigger,
    pub mode: BuildMode,
    #[serde(default)]
    pub kind: JobKind,
    /// The run's input. A recipe registry for `kind = Build`; the
    /// sentinel `_composition` for `kind = Compose`, whose actual input
    /// is the single job's `recipe`. Same shape scratch dispatch already
    /// uses with `_scratch`.
    pub registry: RegistryName,
    /// sha of the run's input definition: the registry's git sha for a
    /// build, the descriptor's content hash for a compose.
    pub registry_sha: String,
    /// Where the run publishes. A stage repo for `kind = Build`; the
    /// sentinel `_images` for `kind = Compose`, which publishes to the
    /// image store instead. See `docs/design/image-store.md`.
    pub stage_repo: StageRepoName,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    pub summary: RunSummary,
    /// Scratch-build recipe directory. `None` for registry dispatch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe_path: Option<String>,
}

/// Manual-dispatch request body.
///
/// Two modes, distinguished by which fields are populated:
///
/// - **Registry dispatch:** `registry` is set; `recipe` optionally
///   narrows to one recipe (otherwise the registry's full closure).
///   `stage_repo` is optional (derived from the registry's
///   default_stage_repo).
/// - **Scratch dispatch:** `recipe_path` is set to a directory the
///   daemon can read; `stage_repo` is required (no registry to
///   derive it from). `registry` and `recipe` must both be absent.
///
/// The daemon rejects requests that mix the two modes or omit
/// required fields with HTTP 400.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct JobSubmitRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegistryName>,
    /// The one recipe a registry dispatch builds; required with
    /// `registry`, absent for a scratch dispatch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe: Option<RecipeName>,
    /// Scratch-build recipe directory (absolute path on the daemon
    /// host). When set, `registry` and `recipe` must be `None` and
    /// `stage_repo` must be `Some`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe_path: Option<String>,
    /// Required for scratch dispatch; optional for registry dispatch
    /// (defaulted from the registry's `default_stage_repo`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_repo: Option<StageRepoName>,
    /// Per-closure package store (absolute path on the daemon host).
    /// Scratch dispatch only. When set, the build resolves its
    /// `build_deps` from this store first (ahead of `stage-dev`), so
    /// a closure member can link against an earlier member that is
    /// not yet in the canonical registry, and publishes its own
    /// output into the same store. `None` is the normal scratch case
    /// (per-job-id scratch dir, no cross-member visibility).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_store: Option<String>,
    pub mode: BuildMode,
    /// Pin-time upstream signature attestations, one per verified
    /// source, out of designer's journal. Empty for submitters without
    /// a journal (web/operator/round-driver). The dispatcher stamps each
    /// onto the matching source (joined by `sha256`) in the build's
    /// signed provenance record; the build never re-verifies. See
    /// docs/design/upstream-signature-attestation.md.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attestations: Vec<SourceAttestationInput>,
}

/// One pin-time upstream signature attestation carried on a build job.
/// `sha256` is the upstream source hash it covers -- the key the
/// dispatcher joins on to stamp the fact onto the right source in the
/// signed provenance record. See
/// docs/design/upstream-signature-attestation.md.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct SourceAttestationInput {
    pub sha256: String,
    pub verified_by: String,
    pub key_fpr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_created: Option<String>,
}

/// One composition descriptor, as the compositions listing reports it.
///
/// The composition-side peer of [`RegistrySummary`]. Identity comes from
/// the descriptor; `last_build` and `drift` come from the daemon, which is
/// why compositions are a daemon endpoint rather than a local file read:
/// whether an image is stale is live state, not a property of the file.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompositionSummary {
    /// The directory name, which is the composition's identity everywhere:
    /// the job, the store subtree, this endpoint's path.
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// `slice` | `disk` | `oci` | `pkgtar` | `fhs`.
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// sha256 of the `composition.toml` as it stands now.
    pub composition_sha256: String,
    /// False when `[composition].name` disagrees with the directory name.
    /// Cosmetic -- the directory name wins -- but exactly the kind of
    /// surprise that sends someone looking for an image under the wrong
    /// name, so it is reported.
    #[serde(default = "default_true")]
    pub name_matches_dir: bool,
    /// The last published build, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_build: Option<ImageBuildSummary>,
    /// Why the sweep would or would not compose this now: `never-built`,
    /// `descriptor-changed`, `closure-changed`, `held-off`, `up-to-date`,
    /// or `unresolvable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift: Option<String>,
    /// Populated when `drift` is `held-off`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_off_remaining_secs: Option<u64>,
    /// Why this descriptor could not be read, when it could not be. A
    /// listed-with-its-error row rather than a silent omission: a directory
    /// that vanishes from a listing is a worse diagnostic than one that
    /// appears broken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn default_true() -> bool {
    true
}

/// One published image build.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageBuildSummary {
    /// The dispatcher job id that produced it.
    pub build_id: String,
    pub run_id: String,
    pub published_at: String,
    /// sha256 of the descriptor this was composed from. Differs from a
    /// composition's current `composition_sha256` exactly when the
    /// descriptor has been edited since.
    pub composition_sha256: String,
    pub closure_fingerprint: String,
}

/// A composition's descriptor, verbatim, plus its build history.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompositionDetail {
    #[serde(flatten)]
    pub summary: CompositionSummary,
    /// The `composition.toml` as written, for display. Verbatim rather than
    /// re-serialized: the file is hand-maintained and its comments carry
    /// most of the reasoning.
    pub composition_toml: String,
    /// Every recorded build, newest first.
    #[serde(default)]
    pub builds: Vec<ImageBuildSummary>,
}

/// Body of `POST /api/v1/compositions/{name}/compose`. Empty is a stock
/// compose; all three set is a closure compose (docs/design/image-store.md,
/// "Closure images"), which designer-api submits.
#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ComposeRequest {
    /// The designer closure, for the audit trail and the job log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure: Option<String>,
    /// Absolute path of the closure's store on the daemon host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_store: Option<String>,
    /// The stage repo whose seed signed the store's builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_repo: Option<StageRepoName>,
    /// A package patch's TOML text; closure composes only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<String>,
}

/// Body of `POST /api/v1/closure-images/gc`: retention over one closure's
/// image store, the sibling `images/` of `closure_store`.
///
/// `build_id` (with `composition`) removes that one build, `latest`
/// included. Otherwise `keep` builds per composition survive (all
/// compositions, or just `composition`); `keep = 0` removes them whole, and
/// no `keep` applies the dispatcher's own `[compose] keep_builds`.
#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClosureImagesGcRequest {
    pub closure_store: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep: Option<u32>,
}

/// One build a closure-images GC removed.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RemovedImage {
    pub composition: String,
    pub build_id: String,
}

#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClosureImagesGcResponse {
    pub removed: Vec<RemovedImage>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegistrySummary {
    pub name: RegistryName,
    pub stage_repo: StageRepoName,
    pub recipes_total: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_sha: Option<String>,
}

/// Compact summary of one recipe in a registry. Used by the
/// `GET /api/v1/registries/{name}/recipes` listing.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecipeSummary {
    pub name: RecipeName,
    pub version: String,
    pub release: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_hint: Option<String>,
    pub build_deps_count: u32,
    pub has_patches: bool,
}

/// One file inside a recipe directory, projected for inline
/// display. `text` carries the content when the file is UTF-8 and
/// within the server's per-file cap; otherwise `text` is None and
/// `note` says why (too large, or binary).
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecipeFile {
    /// Path relative to the recipe directory, forward-slash
    /// separated, e.g. `patches/0001-foo.patch` or `source/Makefile`.
    pub name: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Detailed view of one recipe.
///
/// In the single-file recipe format, `recipe_toml` carries the
/// entire declarative shape: identity, the `[[source]]` and
/// `[[patch]]` arrays-of-tables, and the stable tables. `patches`
/// lists patch filenames in apply order, derived from the recipe's
/// `[[patch]]` blocks; `files` carries every other file under the
/// recipe directory (patch blobs, in-tree sources, upstream keys)
/// with content, so a reviewer can read a recipe in full without a
/// second round-trip.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecipeDetail {
    pub name: RecipeName,
    pub version: String,
    pub release: u32,
    pub recipe_toml: String,
    /// Patch filenames in apply order (the recipe.toml `[[patch]]`
    /// array, projected to bare filenames). Empty when the recipe
    /// carries no patches.
    #[serde(default)]
    pub patches: Vec<String>,
    /// Every file under the recipe directory except recipe.toml
    /// (rendered verbatim above), with content. Sorted by relative
    /// path. Includes patch blobs, in-tree source dirs, and
    /// sidecars like `upstream-key.asc`.
    #[serde(default)]
    pub files: Vec<RecipeFile>,
}

/// Per-path classification in a source-diff between two release
/// tarballs.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceDiffStatus {
    /// Present in the new tree, absent from the old.
    Added,
    /// Present in the old tree, absent from the new.
    Removed,
    /// Present in both with differing content.
    Modified,
    /// Content carried over from a path that no longer exists; the
    /// prior path is in `old_path`. Surfaced when add/remove pairs
    /// clear the rename-similarity threshold so a move does not read
    /// as delete+add noise.
    Renamed,
}

/// One path's entry in a [`SourceDiffStat`].
///
/// `added_lines` / `removed_lines` are the unified-diff insert/delete
/// counts and are `0` for `binary` paths (line counting is
/// meaningless there; the size delta carries the signal instead).
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct SourceDiffEntry {
    /// Path relative to the unpacked tree root, forward-slash
    /// separated. For `Removed` this is the old path; otherwise the
    /// new path.
    pub path: String,
    pub status: SourceDiffStatus,
    /// Set only for `Renamed`: the path the content moved from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    pub added_lines: u64,
    pub removed_lines: u64,
    pub old_bytes: u64,
    pub new_bytes: u64,
    /// One side is binary (or undecodable as UTF-8); line counts are
    /// zero and only the byte sizes are meaningful.
    pub binary: bool,
}

/// Cheap, always-rendered summary of a source diff between two
/// content-addressed tarballs, keyed by their shas. An identical pair
/// succeeds with an empty `entries` and zero totals (an explicit
/// zero, never an error).
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct SourceDiffStat {
    pub old_sha: String,
    pub new_sha: String,
    pub entries: Vec<SourceDiffEntry>,
    pub files_changed: u64,
    pub added_lines: u64,
    pub removed_lines: u64,
    /// True when rename detection was skipped because the add/remove
    /// candidate set exceeded the server's pairing bound; moves in
    /// this diff read as delete+add. Consumers may surface the
    /// caveat.
    #[serde(default)]
    pub renames_truncated: bool,
}

/// Expensive, on-demand unified diff for exactly one path. `diff`
/// carries the unified-diff text when both sides are UTF-8 and within
/// the server's per-file cap; otherwise `diff` is `None` and `note`
/// says why (binary, or too large -- sizes only).
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct SourceDiffFile {
    pub path: String,
    pub status: SourceDiffStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    pub old_bytes: u64,
    pub new_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct StageRepoIndex {
    pub name: StageRepoName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_signed_at: Option<String>,
    pub targets_count: u64,
    pub data_blob_count: u64,
    pub runs_count: u64,
}

// -- Image test results. docs/design/image-testing.md. --

/// The report schema this crate describes. A report carrying any other value
/// is refused rather than misread.
pub const IMAGE_TEST_REPORT_SCHEMA: u32 = 1;

/// `Fail` means the image is wrong; `Error` means the check could not reach a
/// verdict. Both fail the run.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageTestStatus {
    Pass,
    Fail,
    Skip,
    Error,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageTestEnvironmentKind {
    Vm,
    Container,
    Hardware,
}

/// One file of the build under test, as its `image.json` lists it.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestFile {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestImage {
    pub composition: String,
    pub build_id: String,
    /// The closure whose image store the build was fetched from, asserted
    /// against where the daemon finds it. Absent asserts nothing, and is
    /// left off the wire so older reports keep their replay digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure: Option<String>,
    /// Whether the harness verified `image.json.sig` before testing.
    /// Recorded and shown, not enforced.
    pub signature_verified: bool,
    pub files: Vec<ImageTestFile>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestTool {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
}

/// One named configuration on one host. `name` is what makes two runs
/// comparable; `profile` records what was actually used and is never
/// interpreted.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestEnvironment {
    pub name: String,
    pub kind: ImageTestEnvironmentKind,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub profile: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestCheck {
    pub id: String,
    pub family: String,
    pub title: String,
    pub status: ImageTestStatus,
    pub duration_ms: u64,
    #[serde(default)]
    pub messages: Vec<String>,
    /// Names from the run's `artifacts` that are this check's evidence.
    #[serde(default)]
    pub artifacts: Vec<String>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestArtifact {
    pub name: String,
    pub sha256: String,
    pub size: u64,
    pub media_type: String,
}

/// What a test host publishes for one run. Counts and the verdict are not
/// here: the daemon derives them from `checks`, so a report cannot disagree
/// with itself.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestReport {
    pub schema: u32,
    pub run_id: String,
    pub started_at: String,
    pub finished_at: String,
    pub image: ImageTestImage,
    pub tool: ImageTestTool,
    pub environment: ImageTestEnvironment,
    pub checks: Vec<ImageTestCheck>,
    #[serde(default)]
    pub artifacts: Vec<ImageTestArtifact>,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestCounts {
    pub pass: u32,
    pub fail: u32,
    pub skip: u32,
    pub error: u32,
}

/// The answer to publishing a report: which declared blobs still need
/// uploading.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestIngestResponse {
    pub run_id: String,
    pub complete: bool,
    pub missing: Vec<String>,
}

/// One run as the lists show it. `host` is the publishing token's `sub`.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestRunSummary {
    pub run_id: String,
    pub host: String,
    pub composition: String,
    pub build_id: String,
    /// The closure the build was found under; `None` for the main store.
    #[serde(default)]
    pub closure: Option<String>,
    pub environment: String,
    pub environment_kind: ImageTestEnvironmentKind,
    pub started_at: String,
    pub finished_at: String,
    pub received_at: String,
    pub signature_verified: bool,
    pub counts: ImageTestCounts,
    /// No `fail` and no `error` check.
    pub passed: bool,
    /// Every declared artifact is present.
    pub complete: bool,
    /// Retention has removed the build from the image store: the run's
    /// counts, checks and report are kept, its artifacts are not.
    #[serde(default)]
    pub reaped: bool,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestRun {
    pub summary: ImageTestRunSummary,
    pub report: ImageTestReport,
    pub artifacts_present: Vec<String>,
}

/// One build's headline. Counts are over `(host, environment)` pairs, each
/// represented by its newest run; a build is never reduced to one pass.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestBuildSummary {
    pub composition: String,
    pub build_id: String,
    #[serde(default)]
    pub closure: Option<String>,
    pub reporting: u32,
    pub passing: u32,
    pub failing: u32,
    pub incomplete: u32,
    pub unverified: u32,
    pub latest_report_at: String,
    /// Retention has removed the build from the image store; its results
    /// are history, without their artifacts.
    #[serde(default)]
    pub reaped: bool,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestCheckRow {
    pub id: String,
    pub family: String,
    pub title: String,
    /// One entry per run of the enclosing build view, in its order; `None`
    /// where that run has no such check.
    pub statuses: Vec<Option<ImageTestStatus>>,
}

/// One build's matrix: the newest run of every `(host, environment)` pair,
/// and each check's status across them.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestBuildView {
    pub composition: String,
    pub build_id: String,
    #[serde(default)]
    pub closure: Option<String>,
    pub runs: Vec<ImageTestRunSummary>,
    pub checks: Vec<ImageTestCheckRow>,
    /// Retention has removed the build from the image store.
    #[serde(default)]
    pub reaped: bool,
}

/// `GET /api/v1/image-tests/closure-images`: every closure with images on
/// disk, newest first.
#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestClosureImages {
    pub closures: Vec<ImageTestClosure>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestClosure {
    pub name: String,
    pub compositions: Vec<ImageTestClosureComposition>,
}

/// One composition under a closure's `images/`: the build its `latest`
/// points at, and whether that build was composed with a package patch.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageTestClosureComposition {
    pub name: String,
    pub latest: String,
    pub patched: bool,
}

// -- Reproducibility test results. docs/design/repro-testing.md. --

pub const REPRO_TEST_REPORT_SCHEMA: u32 = 1;

/// `Diverged` and `Incomplete` are findings about what was published;
/// `Error` is the harness failing to reach a verdict.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReproTestVerdict {
    Reproduced,
    Diverged,
    Incomplete,
    Error,
}

/// Output counts as `pkg provenance rebuild --json` reports them; all zero
/// when no rebuild ran.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestOutputs {
    pub total: u32,
    pub matched: u32,
    pub diverged: u32,
    pub missing: u32,
    pub extra: u32,
    pub unverified: u32,
}

/// One package build rebuilt from its provenance record.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestResult {
    /// sha256 of the signed provenance record.
    pub record: String,
    pub name: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    #[serde(default)]
    pub buildroot_repo: String,
    pub verdict: ReproTestVerdict,
    pub duration_ms: u64,
    #[serde(default)]
    pub outputs: ReproTestOutputs,
    #[serde(default)]
    pub messages: Vec<String>,
    #[serde(default)]
    pub artifacts: Vec<String>,
}

/// What a test host publishes for one run: a sample of builds rebuilt one
/// after another.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestReport {
    pub schema: u32,
    pub run_id: String,
    pub started_at: String,
    pub finished_at: String,
    pub tool: ImageTestTool,
    pub environment: ImageTestEnvironment,
    /// How the builds were chosen. Shown, never interpreted.
    #[serde(default)]
    pub sample: BTreeMap<String, String>,
    pub results: Vec<ReproTestResult>,
    #[serde(default)]
    pub artifacts: Vec<ImageTestArtifact>,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestCounts {
    pub reproduced: u32,
    pub diverged: u32,
    pub incomplete: u32,
    pub error: u32,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestRunSummary {
    pub run_id: String,
    pub host: String,
    pub environment: String,
    pub environment_kind: ImageTestEnvironmentKind,
    pub started_at: String,
    pub finished_at: String,
    pub received_at: String,
    pub counts: ReproTestCounts,
    /// Every declared artifact is present.
    pub complete: bool,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestRun {
    pub summary: ReproTestRunSummary,
    pub report: ReproTestReport,
    pub artifacts_present: Vec<String>,
}

/// One result as a build's history shows it: where and when it ran.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestBuildResult {
    pub run_id: String,
    pub host: String,
    pub environment: String,
    pub finished_at: String,
    pub result: ReproTestResult,
}

/// The newest verdict of one `(host, environment)` pair for a build.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestPairVerdict {
    pub host: String,
    pub environment: String,
    pub verdict: ReproTestVerdict,
    pub run_id: String,
    pub finished_at: String,
}

/// One build's headline: each pair's newest verdict.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestBuildSummary {
    pub record: String,
    pub name: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub pairs: Vec<ReproTestPairVerdict>,
    pub latest_result_at: String,
}

/// The answer to publishing a reproducibility report: as for image tests,
/// plus the results left out because no repo here publishes their record
/// any more.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestIngestResponse {
    pub run_id: String,
    pub complete: bool,
    pub missing: Vec<String>,
    #[serde(default)]
    pub rejected: Vec<ReproTestRejected>,
}

/// One result a published run did not record, and why.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestRejected {
    pub record: String,
    pub name: String,
    pub why: String,
}

/// A build that did not reproduce, kept after its results are reaped.
/// docs/design/repro-testing.md, "Findings".
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestFinding {
    pub record: String,
    pub name: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    /// `diverged` or `incomplete`: the verdict that opened it.
    pub verdict: ReproTestVerdict,
    pub found_at: String,
    pub found_run_id: String,
    pub rebuilds: u32,
    pub failures: u32,
    pub cleared: Option<ReproTestClearing>,
}

/// When a finding cleared, and by which superseding build; `None` when its
/// package was removed from pins. Set once; only the counts grow afterwards.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestClearing {
    pub at: String,
    pub superseded_by: Option<ReproTestSupersede>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestSupersede {
    pub record: String,
    pub version: String,
    pub release: u32,
    pub run_id: String,
    pub rebuilds: u32,
    pub reproduced: u32,
}

/// Over every build: how many have a pair whose newest result is each
/// verdict, so one build can count under two verdicts.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestSummary {
    pub builds: u32,
    pub counts: ReproTestCounts,
    pub hosts: u32,
    pub latest_report_at: String,
}

/// Why `next` handed out a build.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReproTestNextReason {
    Retest,
    Untested,
    Recheck,
}

/// One published build `next` suggests a test host rebuild.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestNextBuild {
    pub record: String,
    pub name: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub reason: ReproTestNextReason,
    pub estimated_secs: u64,
}

/// `GET /api/v1/repro-tests/next`.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestNext {
    pub builds: Vec<ReproTestNextBuild>,
}

// -- Package test results. docs/design/package-test-results.md. --

pub const PACKAGE_TEST_REPORT_SCHEMA: u32 = 1;

/// Why `next` handed out a subject; `Manual` is a report's own, for a run an
/// operator chose. Recorded and shown, never trusted for scheduling.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackageTestReason {
    Closure,
    Baseline,
    Rdep,
    Promoted,
    Confirm,
    TestsChanged,
    InputsChanged,
    Recheck,
    Manual,
}

/// One package installed in the target once the subject was: the base
/// image's packages and the subject's closure. `inputs-changed` compares
/// `(name, version, release)`; the digest is shown when the harness has one.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTestInput {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

/// The build under test, by its provenance record.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTestSubject {
    pub record: String,
    pub name: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    /// The closure whose store the build was installed from; absent for a
    /// realizing repo's build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure: Option<String>,
    pub reason: PackageTestReason,
    #[serde(default)]
    pub inputs: Vec<PackageTestInput>,
}

/// The published image the target started from.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTestBase {
    pub composition: String,
    pub build_id: String,
    pub signature_verified: bool,
}

/// Which test library ran, and the tests digest that keys whether the
/// result is current.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTestLibrary {
    pub revision: String,
    pub index_sha256: String,
    pub tests_digest: String,
    pub verified: bool,
}

/// What a test host publishes for one package test run. `kind` is always
/// `"package"`; counts and the verdict are derived from `checks`.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTestReport {
    pub kind: String,
    pub schema: u32,
    pub run_id: String,
    pub started_at: String,
    pub finished_at: String,
    pub package: PackageTestSubject,
    pub base: PackageTestBase,
    pub library: PackageTestLibrary,
    pub tool: ImageTestTool,
    pub environment: ImageTestEnvironment,
    pub checks: Vec<ImageTestCheck>,
    #[serde(default)]
    pub artifacts: Vec<ImageTestArtifact>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTestRunSummary {
    pub run_id: String,
    pub host: String,
    pub record: String,
    pub name: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    #[serde(default)]
    pub closure: Option<String>,
    pub reason: PackageTestReason,
    pub tests_digest: String,
    pub library_revision: String,
    pub base_composition: String,
    pub base_build_id: String,
    pub environment: String,
    pub environment_kind: ImageTestEnvironmentKind,
    pub started_at: String,
    pub finished_at: String,
    pub received_at: String,
    pub counts: ImageTestCounts,
    /// No `fail` and no `error` check.
    pub passed: bool,
    /// Every declared artifact is present.
    pub complete: bool,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTestRun {
    pub summary: PackageTestRunSummary,
    pub report: PackageTestReport,
    pub artifacts_present: Vec<String>,
}

/// What the hosts' current results for one build come to, taken together
/// (docs/design/package-test-results.md, "Verdicts"). A failure counts once
/// a second host has it too, and a result with only `error` checks says
/// nothing about the package.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackageTestVerdict {
    /// A host passed it, and none failed it.
    Pass,
    /// Two hosts or more failed it, and none passed it.
    Fail,
    /// One host failed it, none passed it, and no second host has a result.
    Unconfirmed,
    /// Hosts failed it and hosts passed it.
    Disputed,
    /// Every current result ended with `error` checks and no `fail` one.
    Inconclusive,
    /// No current result.
    Untested,
}

/// One host's result for a package's realizing-repo build: its newest
/// current one, or its newest at all when none is current.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTestHostResult {
    pub host: String,
    pub environment: String,
    pub environment_kind: ImageTestEnvironmentKind,
    pub run_id: String,
    pub finished_at: String,
    pub tests_digest: String,
    pub counts: ImageTestCounts,
    pub passed: bool,
    /// Under the current index's tests digest and the package's target.
    pub current: bool,
}

/// `GET /api/v1/package-tests/packages`: one package name's realizing-repo
/// build and each host's result for it.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTestPackageResults {
    pub name: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub record: String,
    /// The registry the pinning repo realizes.
    pub registry: String,
    /// The target class the library names for it, `container` by default.
    pub target: String,
    /// The tests digest the current index gives; `None` with no index.
    pub tests_digest: Option<String>,
    pub results: Vec<PackageTestHostResult>,
    /// The current results taken together.
    #[serde(default = "untested")]
    pub verdict: PackageTestVerdict,
}

fn untested() -> PackageTestVerdict {
    PackageTestVerdict::Untested
}

/// `GET /api/v1/package-tests/summary`, over the realizing repos' builds.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTestSummary {
    /// Builds with any result.
    pub tested: u32,
    /// Builds with a current result.
    pub current: u32,
    /// Builds whose verdict is `fail`: failed on two hosts or more, passed
    /// on none.
    pub failing: u32,
    /// Builds whose verdict is `unconfirmed`, `disputed` or `inconclusive`.
    #[serde(default)]
    pub unconfirmed: u32,
    #[serde(default)]
    pub disputed: u32,
    #[serde(default)]
    pub inconclusive: u32,
    pub untested: u32,
    /// The verified library index in use; `None` before one verified.
    pub library_revision: Option<String>,
    pub library_index_sha256: Option<String>,
}

/// The library `next` scheduled from.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTestNextLibrary {
    pub revision: String,
    pub index_sha256: String,
}

/// One subject `next` hands a test host, held for it until `hold_until`.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTestNextSubject {
    pub record: String,
    pub name: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub closure: Option<String>,
    /// Where the host installs the build from.
    pub repo: String,
    pub reason: PackageTestReason,
    pub target: String,
    pub tests_digest: String,
    pub estimated_secs: u64,
    pub hold_until: String,
}

/// `GET /api/v1/package-tests/next`.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTestNext {
    pub library: PackageTestNextLibrary,
    pub subjects: Vec<PackageTestNextSubject>,
}
