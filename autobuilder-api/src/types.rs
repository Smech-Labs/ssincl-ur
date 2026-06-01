use serde::{Deserialize, Serialize};

/// Job identifier (ULID, ASCII).
#[derive(Debug, Clone, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct JobId(pub String);

impl JobId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for JobId {
    fn from(s: String) -> Self {
        JobId(s)
    }
}

impl From<&str> for JobId {
    fn from(s: &str) -> Self {
        JobId(s.to_string())
    }
}

/// Orchestrator run identifier (ULID, ASCII).
#[derive(Debug, Clone, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RunId(pub String);

impl RunId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for RunId {
    fn from(s: String) -> Self {
        RunId(s)
    }
}

impl From<&str> for RunId {
    fn from(s: &str) -> Self {
        RunId(s.to_string())
    }
}

/// Recipe name (wire newtype; mirrors but does not depend on
/// `autobuilder_deps::RecipeName`).
#[derive(Debug, Clone, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RecipeName(pub String);

impl RecipeName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for RecipeName {
    fn from(s: String) -> Self {
        RecipeName(s)
    }
}

impl From<&str> for RecipeName {
    fn from(s: &str) -> Self {
        RecipeName(s.to_string())
    }
}

/// Recipe registry name.
#[derive(Debug, Clone, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RegistryName(pub String);

impl RegistryName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for RegistryName {
    fn from(s: String) -> Self {
        RegistryName(s)
    }
}

impl From<&str> for RegistryName {
    fn from(s: &str) -> Self {
        RegistryName(s.to_string())
    }
}

/// Stage repo name.
#[derive(Debug, Clone, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StageRepoName(pub String);

impl StageRepoName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for StageRepoName {
    fn from(s: String) -> Self {
        StageRepoName(s)
    }
}

impl From<&str> for StageRepoName {
    fn from(s: &str) -> Self {
        StageRepoName(s.to_string())
    }
}

/// Lifecycle state of a single per-recipe build job.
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
    /// Catch-all for any other dispatcher / worker error.
    Other,
}

/// Dispatch mode for an orchestrator run.
///
/// - `Bootstrap`: per-recipe failures do not halt the layer; report at end.
/// - `Release`: first failure aborts the run; nothing is published.
///
/// See `docs/design/autobuilder-pipeline.md#failure-semantics`.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BuildMode {
    Bootstrap,
    Release,
}

/// Provenance of an orchestrator run.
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

/// One per-recipe build job within a run.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct Job {
    pub id: JobId,
    pub run_id: RunId,
    pub recipe: RecipeName,
    pub layer: u32,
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
}

/// Aggregate counts for a run.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
pub struct RunSummary {
    pub layers_total: u32,
    pub layers_done: u32,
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
    pub registry: RegistryName,
    pub registry_sha: String,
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
    /// If `None`, dispatch the registry's full closure. If `Some`,
    /// dispatch the closure rooted at this single recipe.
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
    pub mode: BuildMode,
}

/// One-line summary of a registry as seen by the daemon.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegistrySummary {
    pub name: RegistryName,
    pub seed: String,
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
    /// Verbatim recipe.toml.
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

/// Topologically ordered partition of a registry's recipes.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegistryOrder {
    pub registry: RegistryName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_sha: Option<String>,
    pub layers: Vec<Vec<RecipeName>>,
}

/// Lightweight summary of a stage repo's current TUF state.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct StageRepoIndex {
    pub name: StageRepoName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_signed_at: Option<String>,
    pub targets_count: u64,
    pub data_blob_count: u64,
    pub runs_count: u64,
}
