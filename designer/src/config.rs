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
