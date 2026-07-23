//! `data/designer/config.toml` -- per-deployment tunables.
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
    /// dispatcher's socket lives in `data/state/`.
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
    /// `data/recipes/dev` resolves to the dispatcher's `dev`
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
}

/// One entry in the [`Config::registries`] map: a registry name and
/// the on-disk canonical root it promotes into. `consumes` names the
/// registries whose published packages also satisfy this registry's
/// build_deps (see `registry-graph`); empty for a root registry.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistryRoot {
    pub name: String,
    pub root: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consumes: registry_graph::Consumes,
    /// Stage repo scratch/closure builds in this registry publish to
    /// (the dispatcher `[[stage_repos]].name`). When set, a build for a
    /// closure in this registry uses it instead of the global
    /// `scratch_stage_repo`, so the dispatcher can recover the build's
    /// registry from its publish target and layer the consumed overlays.
    /// Falls back to the global when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_repo: Option<String>,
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
    /// Consume DAG over the entry names; `resolve_stack` walks it to
    /// return a closure's full build-input registry stack. Empty for
    /// legacy single-registry deployments (no consume edges).
    graph: registry_graph::ConsumeGraph,
    /// Per-registry scratch publish stage repo (name -> stage repo), for
    /// the registries that declare one. Empty means every registry falls
    /// back to the global `scratch_stage_repo`.
    stage_repos: Vec<(String, String)>,
}

impl RegistrySet {
    /// Build a single-registry set -- the common case, and handy in
    /// tests. The one entry is also the default.
    pub fn single(name: impl Into<String>, root: impl Into<PathBuf>) -> Self {
        let name = name.into();
        let graph = registry_graph::ConsumeGraph::build([registry_graph::RegistryNode::new(
            name.clone(),
            Vec::new(),
        )])
        .unwrap_or_default();
        Self {
            entries: vec![(name.clone(), root.into())],
            default: Some(name),
            graph,
            stage_repos: Vec::new(),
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

    /// Ordered stack of canonical roots a closure's build_deps resolve
    /// against: the closure's own registry first, then the registries
    /// it consumes (transitively), in consuming-first precedence, as
    /// modelled by the shared `registry-graph` consume DAG
    /// (docs/design/catalog.md). A legacy single-registry set (no
    /// consume edges) resolves to just the target root. Empty when the
    /// registry name is unknown and there is no default to fall back to.
    pub fn resolve_stack(&self, closure_registry: Option<&str>) -> Vec<PathBuf> {
        let Some(name) = self.name_for(closure_registry) else {
            return Vec::new();
        };
        // A legacy set (no consume edges) resolves to just the target
        // registry; a graph miss (name not modelled) degrades the same
        // way rather than erroring, preserving the single-root contract.
        let order = self
            .graph
            .resolve_stack(name)
            .unwrap_or_else(|_| vec![name.to_string()]);
        order
            .iter()
            .filter_map(|n| self.root_by_name(n).map(Path::to_path_buf))
            .collect()
    }

    /// The canonical recipe root of the closure's own target registry (the
    /// default when `None`), without the consumed-registry stack. The
    /// suggestion-noise filter uses this now that the registry consume graph
    /// is being retired -- a dep provided only by a floor layer is available on
    /// disk but not registered here, which at worst emits a redundant,
    /// human-reviewed suggestion.
    pub fn recipe_root_for(&self, closure_registry: Option<&str>) -> Option<&Path> {
        self.name_for(closure_registry).and_then(|n| self.root_by_name(n))
    }

    /// Ordered stage-repo overlay roots the soname-abi promotion gate reads
    /// for a closure in `closure_registry`: the registry's own stage repo
    /// first, then each consumed registry's stage repo (consuming-first),
    /// deduped, each resolved as `repo_dir/<stage_repo_name>`. This mirrors
    /// `resolve_stack` (which layers canonical *recipe* roots) but yields the
    /// *stage* roots where built pkg-meta lives, so the gate checks the full
    /// build-input overlay -- e.g. a `common` target's `libglib` floor is
    /// satisfied by the Common stage repo, and its base-provided floors by
    /// Base underneath it. Registries with no declared `stage_repo` are
    /// skipped. Empty when the registry is unknown, has no default to fall
    /// back to, or nothing in the stack declares a stage repo (a legacy
    /// single-registry deployment -- the caller then falls back to the global
    /// `scratch_stage_repo_root`).
    pub fn stage_repo_stack_roots(
        &self,
        closure_registry: Option<&str>,
        repo_dir: &Path,
    ) -> Vec<PathBuf> {
        let Some(name) = self.name_for(closure_registry) else {
            return Vec::new();
        };
        let order = self
            .graph
            .resolve_stack(name)
            .unwrap_or_else(|_| vec![name.to_string()]);
        let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for reg in order {
            if let Some(stage_repo) =
                self.stage_repos.iter().find(|(n, _)| *n == reg).map(|(_, s)| s.as_str())
            {
                if seen.insert(stage_repo.to_string()) {
                    out.push(repo_dir.join(stage_repo));
                }
            }
        }
        out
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
    /// `canonical_recipes_root` (e.g. `data/recipes/dev` -> `dev`).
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
            // `validate` already gated the edges, so an invalid graph
            // here degrades to no-consume resolution rather than panics.
            let graph = registry_graph::ConsumeGraph::build(self.registries.iter().map(|r| {
                registry_graph::RegistryNode::new(r.name.clone(), r.consumes.clone())
            }))
            .unwrap_or_default();
            let stage_repos = self
                .registries
                .iter()
                .filter_map(|r| r.stage_repo.clone().map(|s| (r.name.clone(), s)))
                .collect();
            return RegistrySet { entries, default, graph, stage_repos };
        }
        match (
            self.effective_canonical_registry_name(),
            self.canonical_recipes_root.as_deref(),
        ) {
            (Some(name), Some(root)) => {
                let graph = registry_graph::ConsumeGraph::build([
                    registry_graph::RegistryNode::new(name.clone(), Vec::new()),
                ])
                .unwrap_or_default();
                RegistrySet {
                    entries: vec![(name.clone(), PathBuf::from(root))],
                    default: Some(name),
                    graph,
                    stage_repos: Vec::new(),
                }
            }
            _ => RegistrySet::default(),
        }
    }

    /// Suggested defaults for a fresh `designer init`. Operator
    /// overrides afterwards by editing the TOML.
    pub fn default_for_init() -> Self {
        Self {
            dispatcher_socket: "data/state/api.sock".to_string(),
            scratch_stage_repo: "stage-dev".to_string(),
            scratch_stage_repo_root: None,
            canonical_recipes_root: Some("data/recipes/dev".to_string()),
            canonical_registry_name: None,
            registries: Vec::new(),
            default_registry: None,
            license_api_socket: Some("data/state/license-api.sock".to_string()),
            dispatcher_token: TokenSource::File {
                path: "data/keys/designer.token".to_string(),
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
    pub fn init_template() -> &'static str {
        Self::DEFAULT_CONFIG_TEMPLATE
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
# path below is RELATIVE to the current working directory of
# whoever invokes designer; in practice you almost always want
# this to point at the dispatcher's `data/state/api.sock`,
# which lives OUTSIDE this designer data dir. Adjust to taste:
#
#   /home/auke/git/urlinux/data/state/api.sock
#   ../dispatcher/data/state/api.sock
#
dispatcher_socket = "data/state/api.sock"

# Stage repo name (declared in the dispatcher's dispatch.toml)
# that designer publishes scratch builds against. The
# operator-driven promotion path later copies winning artifacts
# from this stage repo into the registry.
scratch_stage_repo = "stage-dev"

# Optional on-disk root of `scratch_stage_repo`. When set, the
# runner scans each successful build's published `pkg-meta`
# files and seeds ClosureExpand suggestions for the deps it
# finds. Leave commented out to disable manifest-driven
# suggestion emission. Typical value: same dispatcher tree,
# e.g. /home/auke/git/urlinux/data/repo/stage-dev
# scratch_stage_repo_root = "data/repo/stage-dev"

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
# tree remains the operator's job. The default below matches the
# tree the Makefile lays out and primes.
canonical_recipes_root = "data/recipes/dev"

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
#   root = "data/recipes/dev"
#   [[registry]]
#   name = "staging"
#   root = "data/recipes/staging"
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
license_api_socket = "data/state/license-api.sock"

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
# path = "data/keys/designer.token"
#
# `kind = "file"` is the typical choice; the path is again
# RELATIVE to the invoking cwd and almost always points at the
# dispatcher's keys/ tree, not this designer data dir. The
# matching signing key stays offline; designer only needs the
# verifying token written here.
[dispatcher_token]
kind = "file"
path = "data/keys/designer.token"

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
            // Consume-edge validation (self/dangling/cycle) is owned by
            // registry-graph; delegate rather than re-derive it here.
            if let Err(e) = registry_graph::ConsumeGraph::build(self.registries.iter().map(|r| {
                registry_graph::RegistryNode::new(r.name.clone(), r.consumes.clone())
            })) {
                return Err(Error::ConfigInvalid {
                    field: "registries.consumes",
                    reason: e.to_string(),
                });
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
        let parsed: Config = toml::from_str(Config::init_template()).unwrap();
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

    /// A two-registry config where `staging` consumes `dev` -- a build
    /// in staging resolves against `[staging, dev]`.
    fn consume_registry_config() -> Config {
        let mut cfg = two_registry_config();
        cfg.registries[1].consumes = vec!["dev".into()];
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
    fn resolve_stack_without_consumes_is_the_single_target_registry() {
        let set = two_registry_config().registry_set();
        // No consume edges: the stack is exactly the resolved root.
        assert_eq!(set.resolve_stack(None), vec![PathBuf::from("data/recipes/dev")]);
        assert_eq!(
            set.resolve_stack(Some("staging")),
            vec![PathBuf::from("data/recipes/staging")]
        );
        // Unknown registry resolves to nothing to scan.
        assert!(set.resolve_stack(Some("ghost")).is_empty());
        assert!(RegistrySet::default().resolve_stack(None).is_empty());
    }

    #[test]
    fn resolve_stack_includes_consumed_registries() {
        let set = consume_registry_config().registry_set();
        // staging consumes dev: consuming-first, own root then consumed.
        assert_eq!(
            set.resolve_stack(Some("staging")),
            vec![PathBuf::from("data/recipes/staging"), PathBuf::from("data/recipes/dev")]
        );
        // A root registry (dev) still resolves to just itself.
        assert_eq!(set.resolve_stack(Some("dev")), vec![PathBuf::from("data/recipes/dev")]);
        // The legacy single-root set is unchanged.
        assert_eq!(
            RegistrySet::single("base", "/r/base").resolve_stack(None),
            vec![PathBuf::from("/r/base")]
        );
    }

    #[test]
    fn stage_repo_for_uses_declared_else_none() {
        let mut cfg = consume_registry_config();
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
    fn stage_repo_stack_roots_layers_overlay_stage_repos() {
        // staging consumes dev; each declares a stage repo. The ABI gate's
        // overlay stack is [Staging, Dev] rooted under repo_dir, consuming
        // first -- mirroring resolve_stack but over stage repos.
        let mut cfg = consume_registry_config();
        cfg.registries[0].stage_repo = Some("Dev".into()); // "dev"
        cfg.registries[1].stage_repo = Some("Staging".into()); // "staging"
        let set = cfg.registry_set();
        let repo_dir = Path::new("/data/repo");
        assert_eq!(
            set.stage_repo_stack_roots(Some("staging"), repo_dir),
            vec![PathBuf::from("/data/repo/Staging"), PathBuf::from("/data/repo/Dev")]
        );
        // A root registry resolves to just its own stage repo.
        assert_eq!(
            set.stage_repo_stack_roots(Some("dev"), repo_dir),
            vec![PathBuf::from("/data/repo/Dev")]
        );
        // Unknown registry -> empty (caller falls back to the global root).
        assert!(set.stage_repo_stack_roots(Some("ghost"), repo_dir).is_empty());
    }

    #[test]
    fn stage_repo_stack_roots_empty_when_no_stage_repo_declared() {
        // No registry in the stack declares a stage_repo -> empty, so the
        // caller falls back to the single global scratch_stage_repo_root.
        let set = consume_registry_config().registry_set();
        assert!(set
            .stage_repo_stack_roots(Some("staging"), Path::new("/data/repo"))
            .is_empty());
    }

    #[test]
    fn validate_rejects_dangling_consume() {
        let mut cfg = two_registry_config();
        cfg.registries[0].consumes = vec!["ghost".into()];
        let msg = format!("{}", cfg.validate().unwrap_err());
        assert!(msg.contains("not a declared registry"), "{msg}");
    }

    #[test]
    fn validate_rejects_self_consume() {
        let mut cfg = two_registry_config();
        cfg.registries[0].consumes = vec!["dev".into()];
        let msg = format!("{}", cfg.validate().unwrap_err());
        assert!(msg.contains("consumes itself"), "{msg}");
    }

    #[test]
    fn validate_rejects_consume_cycle() {
        let mut cfg = two_registry_config();
        cfg.registries[0].consumes = vec!["staging".into()];
        cfg.registries[1].consumes = vec!["dev".into()];
        let msg = format!("{}", cfg.validate().unwrap_err());
        assert!(msg.contains("cycle"), "{msg}");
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

    #[test]
    fn default_registry_without_entries_rejected() {
        let mut cfg = Config::default_for_init();
        cfg.default_registry = Some("dev".into());
        assert!(cfg.validate().is_err());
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
