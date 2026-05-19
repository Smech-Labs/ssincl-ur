//! `data/designer/config.toml` -- per-deployment tunables.
//!
//! Kept TOML-only (no env-var overrides) so reproducibility is
//! always traceable to a file on disk.

use std::path::Path;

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

    /// Operator-curated trust source for upstream GPG signature
    /// verification. `None` means `seed_attach_upstream verify=gpg`
    /// is disabled (the tool returns a clearly-named error
    /// rather than silently downgrading to `auto`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_trust: Option<UpstreamTrust>,
}

/// `[upstream_trust]` section. The only piece pkg-fetch needs is
/// the keyring directory; per the design conversation a per-
/// package fingerprint map adds defense-in-depth that isn't
/// worth the curation cost in v0 -- the recipe's recorded sha256
/// is the long-term integrity guarantee and the GPG signature
/// only matters at first-fetch.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamTrust {
    /// Path (relative to the cwd that invoked designer-mcp) to
    /// the directory holding ASCII-armored or binary public-key
    /// files. Every regular file under it is loaded by pkg-fetch;
    /// non-key files are silently skipped, so dropping README /
    /// .gitkeep into the dir is harmless.
    pub keyring_dir: String,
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

impl Config {
    /// Suggested defaults for a fresh `designer init`. Operator
    /// overrides afterwards by editing the TOML.
    pub fn default_for_init() -> Self {
        Self {
            dispatcher_socket: "data/state/api.sock".to_string(),
            scratch_stage_repo: "stage-dev".to_string(),
            scratch_stage_repo_root: None,
            dispatcher_token: TokenSource::File {
                path: "data/keys/designer.token".to_string(),
            },
            max_parallel_targets: 4,
            explore_budget: ExploreBudget::default(),
            rule_retirement: RuleRetirement::default(),
            upstream_trust: None,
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

# --- upstream signature verification ------------------------
#
# Optional. When set, the `seed_attach_upstream` MCP tool
# accepts `verify = "gpg"`: pkg-fetch fetches the detached
# signature (typically `<url>.sig`) and verifies it against
# any key in `keyring_dir`. On success the tarball's sha256 is
# recorded in the stub recipe, which is what every future
# rebuild verifies against -- the signature only matters at
# first-fetch trust establishment.
#
# Drop ASCII-armored `.asc` files into `keyring_dir`; designer
# never writes here. Typical operator workflow:
#
#   gpg --recv-keys <fingerprint>
#   gpg --export --armor <fingerprint> \
#       > data/keys/upstream/<fingerprint>.asc
#
# Leave commented out to disable; `verify = "gpg"` then returns
# a clearly-named tool error instead of silently downgrading.
#
# [upstream_trust]
# keyring_dir = "data/keys/upstream"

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
