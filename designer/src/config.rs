//! `/var/lib/dispatcher/designer/config.toml` -- per-deployment tunables.
//!
//! Kept TOML-only (no env-var overrides) so reproducibility is
//! always traceable to a file on disk.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Error;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    /// HTTP/UDS URL of the dispatcher API. Designer dispatches scratch
    /// builds through this endpoint; the URL is per-clone because
    /// dispatcher's socket lives in `/run/dispatcher/`.
    pub dispatcher_socket: String,

    /// Default stage repo to publish scratch builds against.
    /// Promotion later moves outputs to whatever the registry
    /// configures.
    pub scratch_stage_repo: String,

    /// On-disk root of `scratch_stage_repo`. When set, the runner
    /// scans each successful build's published `pkg-meta` files for
    /// `[deps.requires]` entries and seeds a ClosureExpand suggestion
    /// per unique transitive-dep name. Absent means the manifest-
    /// driven suggestion path is disabled (build still proceeds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_stage_repo_root: Option<String>,

    /// Authorization token used when calling the dispatcher API.
    /// Either an inline PASETO token or a path to a file containing
    /// one.
    pub dispatcher_token: TokenSource,

    /// Maximum number of targets to keep "building" at once.
    /// Independent of dispatcher's worker pool; designer rate-limits
    /// itself on top of that so a runaway closure doesn't drown the
    /// daemon in scratch jobs.
    pub max_parallel_targets: u32,

    /// Per-attempt budget knobs by failure class. See
    /// `docs/components/designer.md` for the meaning of each.
    pub explore_budget: ExploreBudget,

    /// When the runner auto-retires curated rules whose failure
    /// counter has outpaced their success counter. Defaults are
    /// deliberately conservative so a rule needs both *some*
    /// firings AND a clear-loss ratio before designer pulls the
    /// trigger.
    #[serde(default)]
    pub rule_retirement: RuleRetirement,

    /// Probation / maturity policy: how a freshly-authored rule
    /// fires on probation and matures by score, plus the budget
    /// guardrail that bounds an unproven rule's compute. See
    /// [`RuleLifecycle`].
    #[serde(default)]
    pub rule_lifecycle: RuleLifecycle,

    /// Root of the canonical recipe registry the TUI / MCP
    /// approve flow promotes winning candidates into. Must contain
    /// a `registry.toml` and a `recipes/` subdirectory; the
    /// promotion helper writes a recipe directory at
    /// `<root>/recipes/<target.name>` and appends a registry
    /// entry if it isn't already listed. Relative paths resolve
    /// against the caller's cwd, matching the other paths above.
    /// Also read at every startup by `reconcile_and_log` to
    /// advance any target the canonical tree already lists from
    /// `proposed` to `promoted`.
    /// When unset, the TUI and the MCP `proposal_decide` tool
    /// both refuse to approve -- approve is all-or-nothing.
    /// Reject / withdraw work either way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_recipes_root: Option<String>,

    /// Registry name the post-promotion *landing dispatch* targets.
    /// After a proposal is approved, designer asks the dispatcher
    /// for a registry build (not a scratch build) of the promoted
    /// recipe so its signed binary lands in the stage repo and any
    /// downstream consumer can find it via `autobuilder-deps`.
    ///
    /// When unset, defaults to the basename of
    /// `canonical_recipes_root` -- so the typical layout
    /// `/var/lib/dispatcher/recipes/dev` resolves to the dispatcher's `dev`
    /// registry without an explicit config bump.
    /// When `canonical_recipes_root` is also unset, the field
    /// stays None and the landing dispatch is skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_registry_name: Option<String>,

    /// license-api's Unix socket (license-mcp's scan-session
    /// surface). When set, the runner refuses to dispatch the
    /// first build of any recipe whose (name, source sha-set) has
    /// no license_scans record: it fetches the sources itself,
    /// streams them through license-mcp, and records the verdict
    /// before the build -- the submitting agent never holds the
    /// pen (see docs/components/designer.md "license scan gate").
    /// Scan-infrastructure failures block the target (fail
    /// closed). When unset, the pre-build scan is skipped; the
    /// promotion gate still refuses unscanned candidates.
    /// Authenticates with `dispatcher_token` (needs Operator).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_api_socket: Option<String>,

    /// Malware journal directory (the fourth ingest criterion).
    /// Set it to enable; unset means the criterion is off, exactly
    /// like `license_api_socket` above. The directory must already
    /// exist -- the gate stays inert otherwise.
    ///
    /// Deliberately explicit rather than resolved from the
    /// environment. An earlier version fell back to deploy-env inside
    /// the gate, which meant library code reached the real data root:
    /// designer's own tests then wrote fixtures into the live journal.
    /// Binaries may resolve a default via
    /// `malware_scan::resolve_from_deploy_env` at startup.
    ///
    /// Findings never block a build; only the scan failing to run
    /// does. Promotion refuses a candidate whose scan is unresolved.
    /// See docs/design/malware.md.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malware_journal_dir: Option<String>,

    /// Multi-registry map. Each entry names a canonical recipe
    /// registry and its on-disk root (same shape a single
    /// `canonical_recipes_root` points at: a dir holding
    /// `registry.toml` + `recipes/`). A closure's `registry` column
    /// selects among these by name; an unset closure registry uses
    /// `default_registry`. When this list is empty, the legacy
    /// `canonical_recipes_root`/`canonical_registry_name` pair is
    /// synthesized into a single-entry set, so existing
    /// single-registry deployments are unchanged. Setting both this
    /// list and `canonical_recipes_root` is rejected as ambiguous.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registries: Vec<RegistryRoot>,

    /// Registry name a closure with no explicit `registry` promotes
    /// into. Only meaningful alongside `registries`; defaults to the
    /// first `registries` entry when unset. Must name one of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_registry: Option<String>,

    /// Whether an accepted promotion also becomes a git commit, and who
    /// commits it. Defaults to off, which is designer's pre-existing
    /// behaviour byte for byte.
    #[serde(default)]
    pub git: GitConfig,
}

/// One entry in the [`Config::registries`] map: a registry name and
/// the on-disk canonical root it promotes into. Floor layering between
/// registries is no longer modelled here -- the designer folds a closure's
/// floor chain in from the dispatcher topology, not a designer-local consume
/// graph.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistryRoot {
    pub name: String,
    pub root: String,
    /// Stage repo scratch/closure builds in this registry publish to
    /// (the dispatcher `[[stage_repos]].name`). When set, a build for a
    /// closure in this registry uses it instead of the global
    /// `scratch_stage_repo`, so the dispatcher can recover the build's
    /// registry from its publish target and layer the consumed overlays.
    /// Falls back to the global when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_repo: Option<String>,
    /// On-disk root of [`Self::stage_repo`], for the review diff's baseline.
    ///
    /// Without it the root is guessed as a sibling of the default stage repo
    /// -- `<scratch_stage_repo_root>/../<stage_repo>` -- which holds only
    /// while a repo's directory leaf equals its dispatcher name. It stops
    /// holding the moment repos are grouped: a repo named `Sandcastle-Common`
    /// living at `repos/Sandcastle/Common` guesses
    /// `repos/Sandcastle/Sandcastle-Common`, finds nothing, and every diff in
    /// that registry renders as a brand-new package with every file added.
    ///
    /// Unset keeps the sibling guess, which is correct for a flat layout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_repo_root: Option<String>,
    /// Commit mode for this registry alone. Unset means the instance
    /// `[git] mode`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<GitMode>,
}

/// Whether a promotion into a registry also becomes a git commit.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GitMode {
    /// Write the tree and stop, as designer did before commits existed.
    Off,
    /// Commit when the registry root is inside a repository, and write
    /// the tree and stop when it is not. The default: a registry that
    /// is a checkout gets its history, and one that is not -- like
    /// `buildroot` -- keeps working with no opt-out to remember.
    #[default]
    Auto,
    /// Commit, and refuse the promotion when there is no repository to
    /// commit into. For a registry whose history must not have gaps.
    Required,
}

/// How this designer instance commits promotions.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitConfig {
    /// Instance-wide default, overridable per registry.
    #[serde(default)]
    pub mode: GitMode,
    /// The committer every promotion commit carries. The AUTHOR is the
    /// approver, from their token; the committer is the machine that
    /// wrote the tree, and saying so is the honest split. Defaults to
    /// [`GitConfig::DEFAULT_COMMITTER`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committer_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committer_email: Option<String>,
}

impl GitConfig {
    pub const DEFAULT_COMMITTER: (&'static str, &'static str) =
        ("Ur Project designer", "designer@localhost");

    /// Name and email for the commit's committer field.
    pub fn committer(&self) -> (&str, &str) {
        (
            self.committer_name.as_deref().unwrap_or(Self::DEFAULT_COMMITTER.0),
            self.committer_email.as_deref().unwrap_or(Self::DEFAULT_COMMITTER.1),
        )
    }
}

/// Resolved name -> canonical-root map plus the default registry,
/// built from a [`Config`] via [`Config::registry_set`]. Downstream
/// (promote / landing / reconcile) holds this rather than a single
/// `canonical_recipes_root`, and resolves a closure's `registry`
/// column (or `None` -> default) to the root to write into.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistrySet {
    entries: Vec<(String, PathBuf)>,
    default: Option<String>,
    /// Per-registry scratch publish stage repo (name -> stage repo), for
    /// the registries that declare one. Empty means every registry falls
    /// back to the global `scratch_stage_repo`.
    stage_repos: Vec<(String, String)>,
    /// Per-registry on-disk stage repo root, for the registries that state
    /// one. A registry absent here falls back to the sibling guess; see
    /// [`RegistryRoot::stage_repo_root`].
    stage_repo_roots: Vec<(String, String)>,
    /// Per-registry commit mode, already folded with the instance
    /// default. A name missing here is [`GitMode::Off`], which is also
    /// what an unconfigured set answers.
    git_modes: Vec<(String, GitMode)>,
}

impl RegistrySet {
    /// Build a single-registry set -- the common case, and handy in
    /// tests. The one entry is also the default.
    pub fn single(name: impl Into<String>, root: impl Into<PathBuf>) -> Self {
        let name = name.into();
        Self {
            entries: vec![(name.clone(), root.into())],
            default: Some(name),
            stage_repos: Vec::new(),
            stage_repo_roots: Vec::new(),
            git_modes: Vec::new(),
        }
    }

    /// The scratch publish stage repo a closure in `closure_registry`
    /// (`None` -> default) should use, if its registry declares one.
    /// `None` means fall back to the global `scratch_stage_repo`.
    pub fn stage_repo_for(&self, closure_registry: Option<&str>) -> Option<&str> {
        let name = self.name_for(closure_registry)?;
        self.stage_repos
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, s)| s.as_str())
    }

    /// The explicit on-disk stage repo root this registry states, if any.
    /// `None` leaves the caller to guess it as a sibling of the default,
    /// which is only correct while a repo's directory leaf equals its name.
    pub fn stage_repo_root_for(&self, registry: &str) -> Option<&str> {
        self.stage_repo_roots
            .iter()
            .find(|(n, _)| n == registry)
            .map(|(_, p)| p.as_str())
    }

    /// Whether promotions into this closure's registry also commit.
    ///
    /// An unresolvable registry answers [`GitMode::Off`] rather than a
    /// mode it cannot honour; the promote path has already refused such
    /// a closure by the time this is asked.
    pub fn git_mode_for(&self, closure_registry: Option<&str>) -> GitMode {
        let Some(name) = self.name_for(closure_registry) else {
            return GitMode::Off;
        };
        self.git_modes
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, m)| *m)
            .unwrap_or_default()
    }

    /// Build a set that commits, for tests and for the single-registry
    /// path that has no `[[registry]]` entry to carry the mode.
    pub fn with_git_mode(mut self, name: &str, mode: GitMode) -> Self {
        self.git_modes.retain(|(n, _)| n != name);
        self.git_modes.push((name.to_string(), mode));
        self
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Name of the registry a closure with no explicit registry uses.
    pub fn default_name(&self) -> Option<&str> {
        self.default.as_deref()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.entries.iter().any(|(n, _)| n == name)
    }

    pub fn root_by_name(&self, name: &str) -> Option<&Path> {
        self.entries
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, p)| p.as_path())
    }

    /// The canonical recipe root of the registry that publishes to the given
    /// dispatcher stage repo, matched by its declared `stage_repo`. The
    /// closure-pin resolver uses this to map a floor-chain repo name back to a
    /// local recipe root: on the publisher a floor layer (`Base`) is a designer
    /// registry declaring `stage_repo = "Base"`, so its canonical N-V-Rs are
    /// readable; on a floors-only consumer the synced floor repos match no local
    /// registry, so the pin map stays target-only. `None` when no registry
    /// declares that stage repo.
    pub fn recipe_root_by_stage_repo(&self, stage_repo: &str) -> Option<&Path> {
        let name = self
            .stage_repos
            .iter()
            .find(|(_, s)| s == stage_repo)
            .map(|(n, _)| n.as_str())?;
        self.root_by_name(name)
    }

    /// Resolve a closure's `registry` column (`None` -> default) to
    /// the registry name actually used. Returns `None` when the name
    /// is unknown or there is no default to fall back to.
    pub fn name_for(&self, closure_registry: Option<&str>) -> Option<&str> {
        let name = closure_registry.or_else(|| self.default_name())?;
        self.entries
            .iter()
            .find(|(n, _)| n == name)
            .map(|(n, _)| n.as_str())
    }

    /// Resolve a closure's `registry` column (`None` -> default) to
    /// the on-disk canonical root to promote into.
    pub fn root_for(&self, closure_registry: Option<&str>) -> Option<&Path> {
        let name = closure_registry.or_else(|| self.default_name())?;
        self.root_by_name(name)
    }

    /// Every distinct (name, root) pair, for the reconcile sweep.
    pub fn roots(&self) -> impl Iterator<Item = (&str, &Path)> {
        self.entries.iter().map(|(n, p)| (n.as_str(), p.as_path()))
    }

    /// The canonical recipe root of the closure's own target registry (the
    /// default when `None`). The suggestion-noise filter and the closure-pin
    /// resolver use this as the target-registry root; floor layers are folded in
    /// separately from the dispatcher topology, not from a designer-local
    /// consume graph. A dep provided only by a floor layer is available on disk
    /// but not registered here, which at worst emits a redundant, human-reviewed
    /// suggestion.
    pub fn recipe_root_for(&self, closure_registry: Option<&str>) -> Option<&Path> {
        self.name_for(closure_registry).and_then(|n| self.root_by_name(n))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TokenSource {
    Inline { token: String },
    File { path: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExploreBudget {
    pub default: u32,
    pub known_pattern: u32,
    pub known_pattern_2x: u32,
    pub expensive_build: u32,
}

impl Default for ExploreBudget {
    fn default() -> Self {
        Self {
            default: 20,
            known_pattern: 3,
            known_pattern_2x: 6,
            expensive_build: 10,
        }
    }
}

/// All budget class strings recognized by [`ExploreBudget::cap_for`].
/// The journal stores knowledge_rules.budget_class as TEXT; this
/// allowlist gates inserts so we can't accumulate typos that would
/// silently fall back to `default`.
pub const BUDGET_CLASSES: &[&str] =
    &["default", "known_pattern", "known_pattern_2x", "expensive_build"];

impl ExploreBudget {
    /// Look up the per-class cap by string name. Unknown classes
    /// fall back to `default` -- this is a safety net for journals
    /// that survived a schema-rule-validation regression, not the
    /// happy path; callers should validate at write time via
    /// [`is_known_budget_class`].
    pub fn cap_for(&self, class: &str) -> u32 {
        match class {
            "known_pattern" => self.known_pattern,
            "known_pattern_2x" => self.known_pattern_2x,
            "expensive_build" => self.expensive_build,
            _ => self.default,
        }
    }
}

/// True if `class` is one of the four recognized budget classes.
pub fn is_known_budget_class(class: &str) -> bool {
    BUDGET_CLASSES.contains(&class)
}

/// Auto-retirement policy for curated knowledge rules.
///
/// A curated rule is considered "underperforming" and retired
/// when BOTH:
/// - it has fired at least `min_evaluations` times (i.e.
///   `successes + failures >= min_evaluations`), AND
/// - `failures > failure_ratio * successes`.
///
/// The minimum-evaluations gate keeps single-sample noise from
/// retiring a fresh rule; the ratio gate makes the policy
/// scale-invariant (10F/2S behaves the same as 100F/20S).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleRetirement {
    pub min_evaluations: u32,
    pub failure_ratio: f64,
}

impl Default for RuleRetirement {
    fn default() -> Self {
        Self {
            min_evaluations: 5,
            failure_ratio: 2.0,
        }
    }
}

impl Eq for RuleRetirement {}

impl RuleRetirement {
    /// True if a rule with these counters should be auto-retired
    /// per this policy.
    pub fn should_retire(&self, successes: i64, failures: i64) -> bool {
        if successes < 0 || failures < 0 {
            return false; // defensive; counters are NOT NULL i64
        }
        let total = (successes as i128) + (failures as i128);
        if total < self.min_evaluations as i128 {
            return false;
        }
        (failures as f64) > self.failure_ratio * (successes as f64)
    }
}

/// Score weights for the three rule-application outcomes. A rule's
/// lifecycle score is `helped*HELPED + neutral*NEUTRAL +
/// harmful*HARMFUL`. See docs/design/classification-rules.md
/// "Scoring".
pub const SCORE_HELPED: f64 = 1.0;
pub const SCORE_NEUTRAL: f64 = -0.25;
pub const SCORE_HARMFUL: f64 = -1.0;

/// Probation / maturity policy for knowledge rules.
///
/// Rules fire from birth on probation (`state = candidate`) and
/// mature (`state = curated`) automatically once their weighted
/// score reaches `maturity_score`. While probationary, a mutation
/// rule's effective budget class is clamped so an unproven rule
/// never drives an `expensive_build` retry, and at most
/// `probation_max_inflight` targets are driven by probationary
/// rules at once. Full model: docs/design/classification-rules.md
/// "Rule lifecycle".
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleLifecycle {
    pub maturity_score: f64,
    /// Budget classes a probationary mutation rule may spend. A
    /// rule declaring a costlier class is clamped down to the
    /// costliest class in this set (never up).
    pub probation_budget_classes: Vec<String>,
    pub probation_max_inflight: u32,
}

impl Default for RuleLifecycle {
    fn default() -> Self {
        Self {
            maturity_score: 3.0,
            probation_budget_classes: vec![
                "known_pattern".to_string(),
                "known_pattern_2x".to_string(),
            ],
            probation_max_inflight: 1,
        }
    }
}

impl Eq for RuleLifecycle {}

/// Cost ordering of the budget classes, cheapest first. Mirrors the
/// caps in [`ExploreBudget`] (known_pattern 3 < known_pattern_2x 6 <
/// expensive_build 10 < default 20) without needing the live caps.
fn budget_class_rank(class: &str) -> u8 {
    match class {
        "known_pattern" => 0,
        "known_pattern_2x" => 1,
        "expensive_build" => 2,
        _ => 3, // "default" and any unknown
    }
}

impl RuleLifecycle {
    /// Weighted lifecycle score from the three outcome counts.
    pub fn score(&self, helped: i64, neutral: i64, harmful: i64) -> f64 {
        helped as f64 * SCORE_HELPED
            + neutral as f64 * SCORE_NEUTRAL
            + harmful as f64 * SCORE_HARMFUL
    }

    /// True if a probationary rule with these counts has earned
    /// maturity.
    pub fn is_mature(&self, helped: i64, neutral: i64, harmful: i64) -> bool {
        self.score(helped, neutral, harmful) >= self.maturity_score
    }

    /// Effective budget class for a probationary rule declaring
    /// `declared`: keep it if it is no costlier than the costliest
    /// allowed probation class, else clamp down to that ceiling.
    /// Empty `probation_budget_classes` means no clamp (returns
    /// `declared` unchanged) -- an explicit operator opt-out.
    pub fn clamp_budget_class(&self, declared: &str) -> String {
        let Some(ceiling) = self
            .probation_budget_classes
            .iter()
            .max_by_key(|c| budget_class_rank(c))
        else {
            return declared.to_string();
        };
        if budget_class_rank(declared) <= budget_class_rank(ceiling) {
            declared.to_string()
        } else {
            ceiling.clone()
        }
    }
}

impl Config {
    /// The registry name post-promotion landing dispatches target.
    /// Returns the explicit `canonical_registry_name` when set;
    /// otherwise falls back to the basename of
    /// `canonical_recipes_root` (e.g. `/var/lib/dispatcher/recipes/dev` -> `dev`).
    /// Returns `None` when neither is available, in which case
    /// the landing dispatch is skipped at the call site.
    pub fn effective_canonical_registry_name(&self) -> Option<String> {
        if let Some(ref explicit) = self.canonical_registry_name {
            if !explicit.is_empty() {
                return Some(explicit.clone());
            }
        }
        let root = self.canonical_recipes_root.as_deref()?;
        std::path::Path::new(root)
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_string())
    }

    /// Resolve the configured registries into a [`RegistrySet`].
    /// When `registries` is non-empty it is used verbatim, with the
    /// default taken from `default_registry` (falling back to the
    /// first entry). When `registries` is empty, the legacy single
    /// `canonical_recipes_root` (named via
    /// `effective_canonical_registry_name`) is synthesized into a
    /// one-entry set -- so single-registry deployments resolve
    /// exactly as before. Returns an empty set when neither is
    /// configured (promotion / landing then refuse at the call site,
    /// same as the old unset-root contract).
    pub fn registry_set(&self) -> RegistrySet {
        if !self.registries.is_empty() {
            let entries: Vec<(String, PathBuf)> = self
                .registries
                .iter()
                .map(|r| (r.name.clone(), PathBuf::from(&r.root)))
                .collect();
            let default = self
                .default_registry
                .clone()
                .or_else(|| entries.first().map(|(n, _)| n.clone()));
            let stage_repos = self
                .registries
                .iter()
                .filter_map(|r| r.stage_repo.clone().map(|s| (r.name.clone(), s)))
                .collect();
            let stage_repo_roots = self
                .registries
                .iter()
                .filter_map(|r| r.stage_repo_root.clone().map(|p| (r.name.clone(), p)))
                .collect();
            let git_modes = self
                .registries
                .iter()
                .map(|r| (r.name.clone(), r.git.unwrap_or(self.git.mode)))
                .collect();
            return RegistrySet {
                entries,
                default,
                stage_repos,
                stage_repo_roots,
                git_modes,
            };
        }
        match (
            self.effective_canonical_registry_name(),
            self.canonical_recipes_root.as_deref(),
        ) {
            (Some(name), Some(root)) => RegistrySet {
                entries: vec![(name.clone(), PathBuf::from(root))],
                git_modes: vec![(name.clone(), self.git.mode)],
                default: Some(name),
                stage_repos: Vec::new(),
                stage_repo_roots: Vec::new(),
            },
            _ => RegistrySet::default(),
        }
    }

    /// The live registry set: the dispatcher topology's registries, with
    /// the per-registry knobs and the default preference taken from this
    /// config. `None`, or a topology listing no registries (a dispatcher
    /// too old to report them), falls back to [`Self::registry_set`].
    ///
    /// Each registry publishes into its primary realizing repo, so a
    /// registry created in the topology editor needs no config entry.
    ///
    /// A default that names a registry the topology no longer lists is
    /// skipped rather than honoured: routing unscoped closures into a
    /// deleted registry is the failure this exists to prevent. With no
    /// surviving preference and more than one registry there is no
    /// default, so an unscoped closure is refused.
    pub fn registry_set_with(&self, topology: Option<&crate::decision::TopologyView>) -> RegistrySet {
        let fallback = self.registry_set();
        let Some(view) = topology.filter(|v| !v.registries.is_empty()) else {
            return fallback;
        };
        let live = |n: &str| view.registries.iter().any(|r| r.name == n);
        let entries: Vec<(String, PathBuf)> =
            view.registries.iter().map(|r| (r.name.clone(), r.local_path.clone())).collect();
        let default = [self.default_registry.clone(), self.effective_canonical_registry_name()]
            .into_iter()
            .flatten()
            .find(|n| live(n))
            .or_else(|| match entries.as_slice() {
                [(only, _)] => Some(only.clone()),
                _ => None,
            });
        // A registry's primary realizing repo is where its builds publish; the
        // config's `stage_repo` / `stage_repo_root` are the offline mirror.
        let primary = |n: &str| crate::decision::primary_repo_for_registry(view, n);
        let stage_repos = entries
            .iter()
            .filter_map(|(n, _)| {
                let repo = primary(n).map(|r| r.name.clone()).or_else(|| {
                    fallback.stage_repos.iter().find(|(c, _)| c == n).map(|(_, s)| s.clone())
                })?;
                Some((n.clone(), repo))
            })
            .collect();
        let stage_repo_roots = entries
            .iter()
            .filter_map(|(n, _)| {
                let root = primary(n).map(|r| r.root.display().to_string()).or_else(|| {
                    fallback.stage_repo_roots.iter().find(|(c, _)| c == n).map(|(_, p)| p.clone())
                })?;
                Some((n.clone(), root))
            })
            .collect();
        RegistrySet {
            default,
            stage_repos,
            stage_repo_roots,
            git_modes: entries
                .iter()
                .map(|(n, _)| {
                    let mode = fallback
                        .git_modes
                        .iter()
                        .find(|(c, _)| c == n)
                        .map(|(_, m)| *m)
                        .unwrap_or(self.git.mode);
                    (n.clone(), mode)
                })
                .collect(),
            entries,
        }
    }

    /// Suggested defaults for a fresh `designer init`. Operator
    /// overrides afterwards by editing the TOML.
    pub fn default_for_init() -> Self {
        Self::default_for_layout(&deploy_env::Layout::system())
    }

    /// The same defaults against an explicit layout, so a tree created
    /// under the test harness's `--root` points at that tree's sockets and
    /// keys rather than the real system's.
    pub fn default_for_layout(l: &deploy_env::Layout) -> Self {
        Self {
            dispatcher_socket: l.socket("api").display().to_string(),
            scratch_stage_repo: "Dev".to_string(),
            scratch_stage_repo_root: None,
            canonical_recipes_root: Some(l.recipes().join("dev").display().to_string()),
            canonical_registry_name: None,
            registries: Vec::new(),
            default_registry: None,
            git: GitConfig::default(),
            license_api_socket: Some(l.client_socket("license-api").display().to_string()),
            malware_journal_dir: None,
            dispatcher_token: TokenSource::File {
                path: l.key_file("designer.token").display().to_string(),
            },
            max_parallel_targets: 4,
            explore_budget: ExploreBudget::default(),
            rule_retirement: RuleRetirement::default(),
            rule_lifecycle: RuleLifecycle::default(),
        }
    }

    /// Read the config from `path`, parse as TOML, validate ranges.
    pub fn read(path: &Path) -> Result<Self, Error> {
        let bytes = std::fs::read(path)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| Error::ConfigInvalid {
            field: "config_file",
            reason: format!("{} is not UTF-8", path.display()),
        })?;
        let cfg: Config = toml::from_str(text).map_err(|source| Error::TomlParse {
            path: path.to_path_buf(),
            source,
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Serialize to TOML. Used by `designer init` to write the
    /// initial config file. Uses pretty-printed output so an
    /// operator can edit it by hand.
    pub fn to_toml(&self) -> String {
        // toml::to_string_pretty cannot fail for our shape (no
        // raw byte fields, no map keys with non-string types).
        // Unwrap is fine here.
        toml::to_string_pretty(self).unwrap()
    }

    /// Initial config text written by `designer init`. Same
    /// values `default_for_init` produces, but hand-formatted
    /// with comments that explain the non-obvious knobs to a
    /// first-time operator. Parity with `default_for_init` is
    /// locked in by a unit test.
    /// The commented starter config `designer init` writes.
    ///
    /// Built from the same [`deploy_env::Layout`] as
    /// [`Config::default_for_init`] rather than carrying its own copy of
    /// the paths: the two are checked for parity by test, and a second
    /// hardcoded set would drift the moment the layout moved.
    pub fn init_template() -> String {
        Self::init_template_for(&deploy_env::Layout::system())
    }

    /// The starter config for an explicit layout. Parity with
    /// [`Config::default_for_layout`] is checked by test.
    pub fn init_template_for(l: &deploy_env::Layout) -> String {
        Self::DEFAULT_CONFIG_TEMPLATE
            .replace("@API_SOCKET@", &l.socket("api").display().to_string())
            .replace(
                "@LICENSE_API_SOCKET@",
                &l.client_socket("license-api").display().to_string(),
            )
            .replace(
                "@RECIPES_DEV@",
                &l.recipes().join("dev").display().to_string(),
            )
            .replace(
                "@RECIPES_STAGING@",
                &l.recipes().join("staging").display().to_string(),
            )
            .replace("@REPO_DEV@", &l.repos().join("Dev").display().to_string())
            .replace(
                "@DESIGNER_TOKEN@",
                &l.key_file("designer.token").display().to_string(),
            )
    }

    /// Hand-written config template emitted by `designer init`.
    /// Keep parity with `default_for_init` -- the
    /// `init_template_parses_to_default_values` test verifies
    /// they produce equal `Config` values.
    const DEFAULT_CONFIG_TEMPLATE: &'static str = r#"# designer/config.toml
#
# Editable per-deployment knobs for designer + designer-mcp.
# Re-read on every `designer run` / `designer-mcp serve` start;
# changing a value here does not require recompilation.

# --- dispatcher integration ---------------------------------
#
# Designer talks to the dispatcher over its Unix socket. The
# default is where the dispatcher actually binds it, which lives
# OUTSIDE this designer data dir. Override only if you are running
# a dispatcher somewhere else (a staged tree under `--root`, say).
dispatcher_socket = "@API_SOCKET@"

# Stage repo name (declared in the dispatcher's dispatch.toml)
# that designer publishes scratch builds against. The
# operator-driven promotion path later copies winning artifacts
# from this stage repo into the registry.
scratch_stage_repo = "Dev"

# Optional on-disk root of `scratch_stage_repo`. When set, the
# runner scans each successful build's published `pkg-meta`
# files and seeds ClosureExpand suggestions for the deps it
# finds. Leave commented out to disable manifest-driven
# suggestion emission. Typical value: same dispatcher tree,
# e.g. @REPO_DEV@
# scratch_stage_repo_root = "@REPO_DEV@"

# Root of the canonical recipe registry the TUI / MCP approve
# flow promotes winning candidates into, and the registry the
# startup reconcile pass reads to advance already-installed
# recipes' target rows. The directory must contain a
# `registry.toml` and a `recipes/` subdirectory; promotion writes
# `<root>/recipes/<target.name>/` and appends a `[[recipe]]` entry
# to `<root>/registry.toml` if missing. Comment this out (or set
# it empty) and both the TUI's approve action and the MCP
# `proposal_decide` tool with decision="approve" refuse to run --
# approve is all-or-nothing (the previous bare-fallback silently
# desynced the journal from reality). Reject / withdraw work
# either way. No `git` calls; staging / committing the canonical
# tree remains the operator's job. The default below is the
# registry root in the deployment layout.
canonical_recipes_root = "@RECIPES_DEV@"

# Multi-registry (optional). To promote into more than one canonical
# registry from a single designer instance, DROP `canonical_recipes_root`
# above and list the registries here instead -- each names a registry
# and its on-disk root (a dir with `registry.toml` + `recipes/`). A
# closure's `registry` (set at `closure_create`) selects among them;
# targets inherit their closure's registry, so there is no per-seed
# registry knob. `default_registry` is what a closure with no explicit
# registry promotes into; it defaults to the first entry. Setting both
# `canonical_recipes_root` and `[[registry]]` is rejected as ambiguous.
#
#   [[registry]]
#   name = "dev"
#   root = "@RECIPES_DEV@"
#   [[registry]]
#   name = "staging"
#   root = "@RECIPES_STAGING@"
#   default_registry = "dev"

# license-api's Unix socket (license-mcp's scan-session surface).
# When set, the runner refuses to dispatch the FIRST build of any
# recipe whose (name, source sha-set) has no license_scans record:
# it fetches the sources itself, streams them through license-mcp,
# and records the verdict before the build. The agent that crafted
# the recipe never holds the pen -- it can only query status. Scan
# infrastructure failures block the target (fail closed). Comment
# out to skip the pre-build scan; the promotion gate still refuses
# unscanned candidates either way. Authenticates with
# `dispatcher_token` (the token role must be operator or above).
license_api_socket = "@LICENSE_API_SOCKET@"

# Maximum number of targets to keep `building` at once.
# Independent of the dispatcher's worker pool; designer
# rate-limits itself on top of that so a runaway closure
# doesn't drown the daemon in scratch jobs.
max_parallel_targets = 4

# PASETO v4 token for designer's dispatcher calls. Two shapes:
#
# [dispatcher_token]
# kind  = "inline"
# token = "v4.local.<...>"
#
# [dispatcher_token]
# kind = "file"
# path = "@DESIGNER_TOKEN@"
#
# `kind = "file"` is the typical choice; the path points at the
# dispatcher's gated keys dir, OUTSIDE this designer data dir. The
# matching signing key stays offline; designer only needs the
# verifying token written here.
[dispatcher_token]
kind = "file"
path = "@DESIGNER_TOKEN@"

# --- per-class attempt budgets ------------------------------
#
# When a curated knowledge rule fires on a failed attempt, the
# next attempt is tagged with that rule's `budget_class`. Once
# attempts_in_class >= cap, designer opens a BudgetExhausted
# block on the target.
#
#   default            -- operator-provided recipe, no rule fired
#   known_pattern      -- rule says "I know this fix"
#   known_pattern_2x   -- slightly less-known patterns
#   expensive_build    -- long builds; few tries each
#
[explore_budget]
default          = 20
known_pattern    = 3
known_pattern_2x = 6
expensive_build  = 10

# --- auto-retirement of curated rules -----------------------
#
# After each attempt verdict, designer refines the prior
# rule_application's outcome to `helped` / `harmful` and
# bumps `knowledge_rules.successes` / `.failures`. The
# auto-retire pass runs once per `run_once` iteration and
# retires curated rules that have fired at least
# `min_evaluations` times AND have `failures > failure_ratio
# * successes`. The strict-gt is intentional: a borderline
# rule gets one more firing before being retired.
[rule_retirement]
min_evaluations = 5
failure_ratio   = 2.0

# --- rule probation / maturity ------------------------------
#
# A freshly-authored rule fires from birth, on probation
# (state=candidate), and matures (state=curated) automatically
# once its weighted score reaches `maturity_score`. Score weights
# are helped +1.0, neutral/no-op -0.25, harmful -1.0 (so
# maturity_score = 3.0 is roughly three clean fixes, net). There
# is no manual approval gate; `rule_promote` survives only as an
# optional fast-track. Full model: docs/design/classification-rules.md.
#
# Guardrail: while probationary, a mutation rule's effective budget
# class is clamped down to the costliest class listed in
# `probation_budget_classes` (it never drives an expensive_build /
# default retry while unproven), and at most
# `probation_max_inflight` targets are driven by probationary rules
# at once -- bounding the compute a wrong rule can spend before
# auto-retirement culls it. An empty `probation_budget_classes`
# disables the clamp (opt-out).
[rule_lifecycle]
maturity_score           = 3.0
probation_budget_classes = ["known_pattern", "known_pattern_2x"]
probation_max_inflight   = 1

# --- promotion commits --------------------------------------
#
# A registry is normally a git working tree. With `mode` other
# than "off", accepting a proposal also commits the paths the
# promotion wrote -- one commit per accept, one commit for a
# whole staged flush -- authored by the approver named in their
# token and committed by this instance.
#
#   off      write the tree and stop (the default; what designer
#            did before commits existed)
#   auto     commit when the registry root is in a repository,
#            write and stop when it is not
#   required commit, and refuse the promotion when there is no
#            repository to commit into
#
# Per-registry override: `git = "required"` on a [[registry]]
# entry. Note that a promotion refuses while the registry's
# working tree is dirty at the paths it would write, including
# registry.toml -- it cannot tell your edits from its own.
[git]
mode = "auto"
# committer_name  = "Ur Project designer"
# committer_email = "designer@example.org"
"#;

    fn validate(&self) -> Result<(), Error> {
        if self.dispatcher_socket.is_empty() {
            return Err(Error::ConfigInvalid {
                field: "dispatcher_socket",
                reason: "must not be empty".into(),
            });
        }
        if self.scratch_stage_repo.is_empty() {
            return Err(Error::ConfigInvalid {
                field: "scratch_stage_repo",
                reason: "must not be empty".into(),
            });
        }
        if self.max_parallel_targets == 0 {
            return Err(Error::ConfigInvalid {
                field: "max_parallel_targets",
                reason: "must be >= 1".into(),
            });
        }
        if self.explore_budget.default == 0 {
            return Err(Error::ConfigInvalid {
                field: "explore_budget.default",
                reason: "must be >= 1".into(),
            });
        }
        if !self.registries.is_empty() {
            if self.canonical_recipes_root.is_some() {
                return Err(Error::ConfigInvalid {
                    field: "registries",
                    reason: "ambiguous: set either [[registry]] entries or the legacy \
                             canonical_recipes_root, not both"
                        .into(),
                });
            }
            let mut seen = std::collections::HashSet::new();
            for r in &self.registries {
                if r.name.is_empty() {
                    return Err(Error::ConfigInvalid {
                        field: "registries.name",
                        reason: "must not be empty".into(),
                    });
                }
                if r.root.is_empty() {
                    return Err(Error::ConfigInvalid {
                        field: "registries.root",
                        reason: format!("registry {:?} has an empty root", r.name),
                    });
                }
                if !seen.insert(r.name.as_str()) {
                    return Err(Error::ConfigInvalid {
                        field: "registries.name",
                        reason: format!("duplicate registry name {:?}", r.name),
                    });
                }
            }
            if let Some(ref d) = self.default_registry {
                if !self.registries.iter().any(|r| &r.name == d) {
                    return Err(Error::ConfigInvalid {
                        field: "default_registry",
                        reason: format!("{d:?} names no [[registry]] entry"),
                    });
                }
            }
        } else if self.default_registry.is_some() {
            return Err(Error::ConfigInvalid {
                field: "default_registry",
                reason: "set only alongside [[registry]] entries".into(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {

    /// A repo's directory leaf stops equalling its dispatcher name once repos
    /// are grouped: `Sandcastle-Common` lives at `repos/Sandcastle/Common`.
    /// The sibling guess then lands on `repos/Sandcastle/Sandcastle-Common`,
    /// which does not exist, and a missing baseline reads downstream as "new
    /// package" -- every file in every diff shown as added.
    #[test]
    fn an_explicit_stage_repo_root_survives_a_grouped_layout() {
        let mut cfg = Config::default_for_init();
        cfg.canonical_recipes_root = None;
        cfg.canonical_registry_name = None;
        cfg.registries = vec![RegistryRoot {
            name: "common".into(),
            root: "/srv/recipes/common".into(),
            stage_repo: Some("Sandcastle-Common".into()),
            stage_repo_root: Some("/var/lib/dispatcher/repos/Sandcastle/Common".into()),
            ..Default::default()
        }];
        let set = cfg.registry_set();
        assert_eq!(
            set.stage_repo_root_for("common"),
            Some("/var/lib/dispatcher/repos/Sandcastle/Common")
        );
        // The name is still the dispatcher's, which is what the publish target
        // and the recipe-root lookup match on.
        assert_eq!(set.stage_repo_for(Some("common")), Some("Sandcastle-Common"));
    }

    /// A flat layout states no root and keeps the sibling guess, which is
    /// correct there. Answering `None` is what selects that fallback.
    #[test]
    fn a_registry_without_an_explicit_root_falls_back_to_the_guess() {
        let mut cfg = Config::default_for_init();
        cfg.canonical_recipes_root = None;
        cfg.canonical_registry_name = None;
        cfg.registries = vec![RegistryRoot {
            name: "common".into(),
            root: "/srv/recipes/common".into(),
            stage_repo: Some("Common".into()),
            ..Default::default()
        }];
        let set = cfg.registry_set();
        assert_eq!(set.stage_repo_root_for("common"), None);
        assert_eq!(set.stage_repo_for(Some("common")), Some("Common"));
    }
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn default_init_passes_validate() {
        let cfg = Config::default_for_init();
        cfg.validate().unwrap();
    }

    #[test]
    fn write_then_read_round_trips() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        let cfg = Config::default_for_init();
        std::fs::write(&path, cfg.to_toml()).unwrap();
        let got = Config::read(&path).unwrap();
        assert_eq!(got, cfg);
    }

    #[test]
    fn empty_socket_rejected() {
        let mut cfg = Config::default_for_init();
        cfg.dispatcher_socket = String::new();
        let err = cfg.validate().unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("dispatcher_socket"));
    }

    #[test]
    fn zero_parallelism_rejected() {
        let mut cfg = Config::default_for_init();
        cfg.max_parallel_targets = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn init_template_parses_to_default_values() {
        // Designer init writes Config::init_template() verbatim,
        // not the toml::to_string_pretty round-trip. This test
        // locks in parity: the commented template MUST parse
        // back to exactly default_for_init(), otherwise a
        // freshly-init'd config would silently behave
        // differently from the in-code default.
        let parsed: Config = toml::from_str(&Config::init_template()).unwrap();
        assert_eq!(parsed, Config::default_for_init());
        parsed.validate().unwrap();
    }

    #[test]
    fn legacy_canonical_root_synthesizes_single_registry() {
        let mut cfg = Config::default_for_init();
        cfg.canonical_recipes_root = Some("data/recipes/dev".into());
        cfg.canonical_registry_name = None;
        let set = cfg.registry_set();
        assert_eq!(set.default_name(), Some("dev"));
        assert_eq!(set.root_for(None), Some(Path::new("data/recipes/dev")));
        assert_eq!(set.root_for(Some("dev")), Some(Path::new("data/recipes/dev")));
        assert_eq!(set.root_for(Some("nope")), None);
        assert_eq!(set.name_for(None), Some("dev"));
    }

    #[test]
    fn empty_config_yields_empty_registry_set() {
        let mut cfg = Config::default_for_init();
        cfg.canonical_recipes_root = None;
        cfg.canonical_registry_name = None;
        let set = cfg.registry_set();
        assert!(set.is_empty());
        assert_eq!(set.root_for(None), None);
    }

    fn two_registry_config() -> Config {
        let mut cfg = Config::default_for_init();
        cfg.canonical_recipes_root = None;
        cfg.canonical_registry_name = None;
        cfg.registries = vec![
            RegistryRoot {
                name: "dev".into(),
                root: "data/recipes/dev".into(),
                ..Default::default()
            },
            RegistryRoot {
                name: "staging".into(),
                root: "data/recipes/staging".into(),
                ..Default::default()
            },
        ];
        cfg
    }

    #[test]
    fn explicit_registries_resolve_and_default_to_first() {
        let cfg = two_registry_config();
        cfg.validate().unwrap();
        let set = cfg.registry_set();
        assert_eq!(set.default_name(), Some("dev"));
        assert_eq!(set.root_for(None), Some(Path::new("data/recipes/dev")));
        assert_eq!(set.root_for(Some("staging")), Some(Path::new("data/recipes/staging")));
        assert_eq!(set.name_for(Some("staging")), Some("staging"));
        assert_eq!(set.name_for(Some("ghost")), None);
        assert_eq!(set.roots().count(), 2);
    }

    #[test]
    fn recipe_root_by_stage_repo_maps_the_publishing_registry() {
        // The closure-pin resolver maps a floor-chain repo name back to the
        // registry that publishes to it (by declared stage_repo) to read its
        // canonical recipe roots.
        let mut cfg = two_registry_config();
        cfg.registries[0].stage_repo = Some("Dev".into()); // "dev" -> Dev
        cfg.registries[1].stage_repo = Some("Staging".into()); // "staging" -> Staging
        let set = cfg.registry_set();
        assert_eq!(set.recipe_root_by_stage_repo("Dev"), Some(Path::new("data/recipes/dev")));
        assert_eq!(
            set.recipe_root_by_stage_repo("Staging"),
            Some(Path::new("data/recipes/staging"))
        );
        // A stage repo no local registry publishes to (a synced federated floor
        // on a consumer) -> None, so those pins fall through to the build.
        assert_eq!(set.recipe_root_by_stage_repo("Base"), None);
    }

    #[test]
    fn stage_repo_for_uses_declared_else_none() {
        let mut cfg = two_registry_config();
        cfg.registries[1].stage_repo = Some("Staging".into()); // "staging"
        let set = cfg.registry_set();
        assert_eq!(set.stage_repo_for(Some("staging")), Some("Staging"));
        // "dev" declares none -> None (caller falls back to the global).
        assert_eq!(set.stage_repo_for(Some("dev")), None);
        // default (dev) also None; unknown None.
        assert_eq!(set.stage_repo_for(None), None);
        assert_eq!(set.stage_repo_for(Some("ghost")), None);
    }

    #[test]
    fn default_registry_override_picks_named_entry() {
        let mut cfg = two_registry_config();
        cfg.default_registry = Some("staging".into());
        cfg.validate().unwrap();
        let set = cfg.registry_set();
        assert_eq!(set.default_name(), Some("staging"));
        assert_eq!(set.root_for(None), Some(Path::new("data/recipes/staging")));
    }

    #[test]
    fn registries_plus_legacy_root_rejected() {
        let mut cfg = two_registry_config();
        cfg.canonical_recipes_root = Some("data/recipes/dev".into());
        let msg = format!("{}", cfg.validate().unwrap_err());
        assert!(msg.contains("ambiguous"), "{msg}");
    }

    #[test]
    fn duplicate_registry_name_rejected() {
        let mut cfg = two_registry_config();
        cfg.registries[1].name = "dev".into();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn empty_registry_root_rejected() {
        let mut cfg = two_registry_config();
        cfg.registries[0].root = String::new();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn unknown_default_registry_rejected() {
        let mut cfg = two_registry_config();
        cfg.default_registry = Some("nope".into());
        assert!(cfg.validate().is_err());
    }

    fn topology(names: &[(&str, &str)]) -> crate::decision::TopologyView {
        crate::decision::TopologyView {
            repos: Vec::new(),
            registries: names
                .iter()
                .map(|(n, p)| crate::decision::TopologyRegistry {
                    name: n.to_string(),
                    local_path: PathBuf::from(p),
                })
                .collect(),
        }
    }

    #[test]
    fn a_deleted_legacy_default_moves_to_the_only_live_registry() {
        let mut cfg = Config::default_for_init();
        cfg.canonical_recipes_root = Some("/r/recipes/dev".into());
        let set = cfg.registry_set_with(Some(&topology(&[("extras", "/r/recipes/extras")])));
        assert!(!set.contains("dev"));
        assert_eq!(set.default_name(), Some("extras"));
        assert_eq!(set.root_for(None), Some(Path::new("/r/recipes/extras")));
    }

    #[test]
    fn no_surviving_preference_among_several_means_no_default() {
        let mut cfg = Config::default_for_init();
        cfg.canonical_recipes_root = Some("/r/recipes/dev".into());
        let set = cfg.registry_set_with(Some(&topology(&[("a", "/r/a"), ("b", "/r/b")])));
        assert_eq!(set.default_name(), None);
        assert_eq!(set.root_for(None), None);
        assert_eq!(set.root_for(Some("b")), Some(Path::new("/r/b")));
    }

    #[test]
    fn a_live_preference_wins_and_the_topology_path_wins_over_the_config() {
        let mut cfg = two_registry_config();
        cfg.default_registry = Some("staging".into());
        cfg.registries[1].stage_repo = Some("Staging".into());
        cfg.git.mode = GitMode::Required;
        cfg.registries[1].git = Some(GitMode::Off);
        let set = cfg.registry_set_with(Some(&topology(&[
            ("dev", "/live/dev"),
            ("staging", "/live/staging"),
            ("new", "/live/new"),
        ])));
        assert_eq!(set.default_name(), Some("staging"));
        assert_eq!(set.root_for(None), Some(Path::new("/live/staging")));
        assert_eq!(set.stage_repo_for(None), Some("Staging"));
        assert_eq!(set.git_mode_for(Some("staging")), GitMode::Off);
        assert_eq!(set.git_mode_for(Some("new")), GitMode::Required, "instance default");
    }

    #[test]
    fn a_registry_publishes_into_its_primary_repo_not_the_scratch_default() {
        let cfg = Config::default_for_init();
        let mut view = topology(&[("foo", "/r/recipes/foo")]);
        view.repos = serde_json::from_str(
            r#"[{"name":"FooMirror","root":"/r/repos/FooMirror","realizes":"foo"},
                {"name":"Foo","root":"/r/repos/Foo","realizes":"foo","primary":true}]"#,
        )
        .unwrap();
        let set = cfg.registry_set_with(Some(&view));
        assert_eq!(set.stage_repo_for(None), Some("Foo"));
        assert_eq!(set.stage_repo_root_for("foo"), Some("/r/repos/Foo"));
    }

    #[test]
    fn the_primary_repo_wins_over_a_stale_configured_stage_repo() {
        let mut cfg = two_registry_config();
        cfg.registries[0].stage_repo = Some("Dev".into());
        cfg.registries[0].stage_repo_root = Some("/old/Dev".into());
        let mut view = topology(&[("dev", "/live/dev"), ("staging", "/live/staging")]);
        view.repos = serde_json::from_str(
            r#"[{"name":"Dev2","root":"/r/repos/Dev2","realizes":"dev","primary":true}]"#,
        )
        .unwrap();
        let set = cfg.registry_set_with(Some(&view));
        assert_eq!(set.stage_repo_for(Some("dev")), Some("Dev2"));
        assert_eq!(set.stage_repo_root_for("dev"), Some("/r/repos/Dev2"));
        assert_eq!(set.stage_repo_for(Some("staging")), None, "no primary, no config entry");
    }

    #[test]
    fn no_topology_or_no_registries_in_it_falls_back_to_the_config() {
        let cfg = two_registry_config();
        assert_eq!(cfg.registry_set_with(None), cfg.registry_set());
        assert_eq!(cfg.registry_set_with(Some(&topology(&[]))), cfg.registry_set());
    }

    #[test]
    fn default_registry_without_entries_rejected() {
        let mut cfg = Config::default_for_init();
        cfg.default_registry = Some("dev".into());
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn init_defaults_point_at_the_deployment_layout_not_a_relative_tree() {
        // The regression this pins: these are plain strings, not deploy-env
        // calls, so nothing catches a stale `data/state/api.sock` at compile
        // time -- and a designer initialised with one silently cannot reach
        // the dispatcher on an installed system.
        let l = deploy_env::Layout::system();
        let cfg = Config::default_for_init();
        assert_eq!(cfg.dispatcher_socket, l.socket("api").display().to_string());
        assert_eq!(
            cfg.license_api_socket.as_deref(),
            Some(l.client_socket("license-api").display().to_string().as_str()),
        );
        assert_eq!(
            cfg.canonical_recipes_root.as_deref(),
            Some(l.recipes().join("dev").display().to_string().as_str()),
        );
        match &cfg.dispatcher_token {
            TokenSource::File { path } => {
                assert_eq!(path, &l.key_file("designer.token").display().to_string())
            }
            other => panic!("expected a file token source, got {other:?}"),
        }

        let t = Config::init_template();
        assert!(!t.contains("\"data/"), "template still carries a relative data/ path:\n{t}");
    }

    #[test]
    fn a_test_root_reroots_the_generated_config_too() {
        // A designer initialised under --root must point at that tree's
        // sockets, not the real system's, or the harness silently talks to
        // whatever is running on the host.
        let l = deploy_env::Layout::under("/stage");
        let cfg = Config::default_for_layout(&l);
        assert_eq!(cfg.dispatcher_socket, "/stage/run/dispatcher/api.sock");

        let parsed: Config = toml::from_str(&Config::init_template_for(&l)).unwrap();
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn init_template_mentions_dispatcher_paths_are_external() {
        // Anti-papercut: the comment block should make it
        // obvious that dispatcher_socket / dispatcher_token
        // typically point OUTSIDE this data dir.
        let t = Config::init_template();
        assert!(t.contains("OUTSIDE"), "template lost the external-path warning");
        assert!(t.contains("dispatcher_socket"));
        assert!(t.contains("dispatcher_token"));
    }

    #[test]
    fn rule_retirement_policy_respects_min_evaluations() {
        let p = RuleRetirement {
            min_evaluations: 5,
            failure_ratio: 2.0,
        };
        // Below the evaluation floor -> keep regardless of ratio.
        assert!(!p.should_retire(0, 4));
        assert!(!p.should_retire(1, 3));
        // At the floor + ratio not breached -> keep.
        assert!(!p.should_retire(3, 2));   // 2/3 < 2 * 3
        // At the floor + ratio breached -> retire.
        assert!(p.should_retire(1, 4));    // 4 > 2 * 1
        assert!(p.should_retire(0, 5));    // 5 > 2 * 0
        // Scale invariance.
        assert!(p.should_retire(10, 25));  // 25 > 2 * 10
        assert!(!p.should_retire(10, 20)); // 20 = 2 * 10 (strict gt)
    }

    #[test]
    fn rule_retirement_round_trips_through_toml() {
        let cfg = Config::default_for_init();
        let s = cfg.to_toml();
        let back: Config = toml::from_str(&s).unwrap();
        assert_eq!(back.rule_retirement, cfg.rule_retirement);
    }

    #[test]
    fn lifecycle_score_uses_the_documented_weights() {
        let l = RuleLifecycle::default();
        // helped +1, neutral -0.25, harmful -1.
        assert_eq!(l.score(3, 0, 0), 3.0);
        assert_eq!(l.score(0, 4, 0), -1.0);
        assert_eq!(l.score(0, 0, 2), -2.0);
        assert_eq!(l.score(4, 2, 1), 4.0 - 0.5 - 1.0);
    }

    #[test]
    fn lifecycle_matures_at_threshold() {
        let l = RuleLifecycle::default(); // maturity_score 3.0
        assert!(!l.is_mature(2, 0, 0)); // 2.0 < 3.0
        assert!(l.is_mature(3, 0, 0)); // 3.0 >= 3.0
        // A neutral firing in the mix pushes maturity out by one.
        assert!(!l.is_mature(3, 1, 0)); // 2.75 < 3.0
        assert!(l.is_mature(4, 1, 0)); // 3.75 >= 3.0
    }

    #[test]
    fn probation_clamps_costlier_classes_to_the_ceiling() {
        let l = RuleLifecycle::default(); // [known_pattern, known_pattern_2x]
        // Within the allowed set -> unchanged.
        assert_eq!(l.clamp_budget_class("known_pattern"), "known_pattern");
        assert_eq!(l.clamp_budget_class("known_pattern_2x"), "known_pattern_2x");
        // Costlier than the ceiling (known_pattern_2x) -> clamped down.
        assert_eq!(l.clamp_budget_class("expensive_build"), "known_pattern_2x");
        assert_eq!(l.clamp_budget_class("default"), "known_pattern_2x");
    }

    #[test]
    fn empty_probation_classes_disables_the_clamp() {
        let l = RuleLifecycle {
            maturity_score: 3.0,
            probation_budget_classes: vec![],
            probation_max_inflight: 1,
        };
        assert_eq!(l.clamp_budget_class("default"), "default");
    }

    #[test]
    fn rule_lifecycle_round_trips_through_toml() {
        let cfg = Config::default_for_init();
        let s = cfg.to_toml();
        let back: Config = toml::from_str(&s).unwrap();
        assert_eq!(back.rule_lifecycle, cfg.rule_lifecycle);
    }

    #[test]
    fn git_mode_defaults_to_auto_and_off_is_an_explicit_opt_out() {
        let cfg = Config::default_for_init();
        assert_eq!(cfg.git.mode, GitMode::Auto);
        assert_eq!(cfg.registry_set().git_mode_for(None), GitMode::Auto);

        let mut off = Config::default_for_init();
        off.git.mode = GitMode::Off;
        assert_eq!(off.registry_set().git_mode_for(None), GitMode::Off);
    }

    #[test]
    fn git_config_round_trips_through_toml() {
        let mut cfg = Config::default_for_init();
        cfg.git = GitConfig {
            mode: GitMode::Required,
            committer_name: Some("Ur Project designer".into()),
            committer_email: Some("designer@ur-build.lan".into()),
        };
        let back: Config = toml::from_str(&cfg.to_toml()).unwrap();
        assert_eq!(back.git, cfg.git);
        assert_eq!(back.git.committer(), ("Ur Project designer", "designer@ur-build.lan"));
    }

    #[test]
    fn a_registry_overrides_the_instance_mode_and_the_others_inherit_it() {
        let mut cfg = Config::default_for_init();
        cfg.canonical_recipes_root = None;
        cfg.git.mode = GitMode::Auto;
        cfg.registries = vec![
            RegistryRoot {
                name: "common".into(),
                root: "/r/common".into(),
                git: Some(GitMode::Required),
                ..Default::default()
            },
            RegistryRoot {
                name: "buildroot".into(),
                root: "/r/buildroot".into(),
                ..Default::default()
            },
        ];
        let set = cfg.registry_set();
        assert_eq!(set.git_mode_for(Some("common")), GitMode::Required);
        assert_eq!(set.git_mode_for(Some("buildroot")), GitMode::Auto);
        assert_eq!(set.git_mode_for(None), GitMode::Required, "the default registry");
        assert_eq!(set.git_mode_for(Some("nope")), GitMode::Off);
    }

    #[test]
    fn the_committer_falls_back_to_the_service_identity() {
        let g = GitConfig::default();
        assert_eq!(g.committer(), GitConfig::DEFAULT_COMMITTER);
    }

    #[test]
    fn effective_registry_uses_explicit_value_when_set() {
        let mut cfg = Config::default_for_init();
        cfg.canonical_recipes_root = Some("data/recipes/dev".into());
        cfg.canonical_registry_name = Some("staging".into());
        assert_eq!(cfg.effective_canonical_registry_name().as_deref(), Some("staging"));
    }

    #[test]
    fn effective_registry_falls_back_to_recipes_root_basename() {
        // Typical layout: data/recipes/dev -> "dev". Lets operators
        // skip the explicit canonical_registry_name knob for the
        // common case.
        let mut cfg = Config::default_for_init();
        cfg.canonical_recipes_root = Some("data/recipes/dev".into());
        cfg.canonical_registry_name = None;
        assert_eq!(cfg.effective_canonical_registry_name().as_deref(), Some("dev"));
    }

    #[test]
    fn effective_registry_returns_none_when_neither_configured() {
        let mut cfg = Config::default_for_init();
        cfg.canonical_recipes_root = None;
        cfg.canonical_registry_name = None;
        assert!(cfg.effective_canonical_registry_name().is_none());
    }

    #[test]
    fn effective_registry_treats_empty_explicit_as_unset() {
        // An explicit empty string is a config typo; fall back to
        // the basename rather than dispatching against "".
        let mut cfg = Config::default_for_init();
        cfg.canonical_recipes_root = Some("data/recipes/dev".into());
        cfg.canonical_registry_name = Some(String::new());
        assert_eq!(cfg.effective_canonical_registry_name().as_deref(), Some("dev"));
    }

    #[test]
    fn malformed_toml_surfaces_path() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, "this is = not [ valid toml").unwrap();
        let err = Config::read(&path).unwrap_err();
        match err {
            Error::TomlParse { path: got, .. } => assert_eq!(got, path),
            other => panic!("expected TomlParse, got {other:?}"),
        }
    }
}
