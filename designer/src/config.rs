//! `/var/lib/dispatcher/designer/config.toml` -- per-deployment tunables.
//!
//! Kept TOML-only (no env-var overrides) so reproducibility is
//! always traceable to a file on disk.
//!
//! Registries and repos are not configured here. The dispatcher topology
//! (`GET /api/v1/layout`) is the only authority on which exist and where
//! they live; see [`Config::registry_set_with`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Error;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    /// HTTP/UDS URL of the dispatcher API. Designer dispatches scratch
    /// builds through this endpoint; the URL is per-clone because
    /// dispatcher's socket lives in `/run/dispatcher/`.
    pub dispatcher_socket: String,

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

    /// Malware journal directory; unset (or absent on disk) turns the gate off. Binaries resolve
    /// a deploy-env default at startup so library code never reaches the real data root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malware_journal_dir: Option<String>,

    /// Where closure image stores are served over HTTP, one closure per
    /// path segment (`<url>/<closure>/<composition>/builds/<id>/`). When
    /// set, the closure-image tools answer download URLs beside each
    /// file's sha256; designer cannot work out its host's public name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_images_url: Option<String>,

    /// Largest source artifact the license and malware scans download
    /// before failing the scan closed, so a huge or endless response
    /// cannot fill the work dir. No host allowlist goes with it: the
    /// recipe's sha256 pins the bytes, and internal mirrors must stay
    /// reachable.
    #[serde(default = "default_source_fetch_max_bytes")]
    pub source_fetch_max_bytes: u64,

    /// Preferred registry for a closure with no explicit `registry`.
    /// A preference, not a definition: a name the topology no longer
    /// lists is skipped, never routed to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_registry: Option<String>,

    /// Whether an accepted promotion also becomes a git commit, and who
    /// commits it.
    #[serde(default)]
    pub git: GitConfig,
}

/// Default for [`Config::source_fetch_max_bytes`]: 4 GiB.
pub const DEFAULT_SOURCE_FETCH_MAX_BYTES: u64 = 4 << 30;

fn default_source_fetch_max_bytes() -> u64 {
    DEFAULT_SOURCE_FETCH_MAX_BYTES
}

/// Keys that once defined registries here: still parsed so an old config
/// starts, never read, so a deleted registry cannot live on in this file.
pub const RETIRED_KEYS: &[&str] = &[
    "scratch_stage_repo",
    "scratch_stage_repo_root",
    "canonical_recipes_root",
    "canonical_registry_name",
    "registries",
];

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
    /// Per-registry mode overrides, by registry name. A name the
    /// topology does not list is inert.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub registries: BTreeMap<String, GitMode>,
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

    fn mode_for(&self, registry: &str) -> GitMode {
        self.registries.get(registry).copied().unwrap_or(self.mode)
    }
}

/// The live registries: name -> canonical recipe root, the default, and
/// each registry's publish repo, all from the dispatcher topology via
/// [`Config::registry_set_with`]. Downstream (promote / landing /
/// reconcile / runner) holds this and resolves a closure's `registry`
/// column (or `None` -> default) through it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistrySet {
    entries: Vec<(String, PathBuf)>,
    default: Option<String>,
    /// Registry name -> the stage repo its builds publish into (its
    /// primary realizing repo). A registry with no primary repo is absent.
    stage_repos: Vec<(String, String)>,
    /// Registry name -> on-disk root of that stage repo.
    stage_repo_roots: Vec<(String, String)>,
    /// Per-registry commit mode, already folded with the instance
    /// default. A name missing here is [`GitMode::Off`], which is also
    /// what an empty set answers.
    git_modes: Vec<(String, GitMode)>,
}

impl RegistrySet {
    /// Build a single-registry set -- handy in tests. The one entry is
    /// also the default.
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

    /// Add a registry, for tests that need more than [`Self::single`].
    pub fn with_registry(mut self, name: &str, root: impl Into<PathBuf>) -> Self {
        self.entries.retain(|(n, _)| n != name);
        self.entries.push((name.to_string(), root.into()));
        self
    }

    /// Bind `registry` to the stage repo `repo` at `root`, as the
    /// topology's primary realizer would.
    pub fn with_stage_repo(mut self, registry: &str, repo: &str, root: impl Into<PathBuf>) -> Self {
        self.stage_repos.retain(|(n, _)| n != registry);
        self.stage_repo_roots.retain(|(n, _)| n != registry);
        self.stage_repos.push((registry.to_string(), repo.to_string()));
        self.stage_repo_roots
            .push((registry.to_string(), root.into().display().to_string()));
        self
    }

    pub fn with_default(mut self, name: Option<&str>) -> Self {
        self.default = name.map(str::to_string);
        self
    }

    /// Every registry's stage repo root on disk, each once.
    pub fn stage_repo_root_paths(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = Vec::new();
        for (_, root) in &self.stage_repo_roots {
            let root = PathBuf::from(root);
            if !out.contains(&root) {
                out.push(root);
            }
        }
        out
    }

    /// The stage repo a closure in `closure_registry` (`None` -> default)
    /// publishes into. `None` when the registry has no primary repo.
    pub fn stage_repo_for(&self, closure_registry: Option<&str>) -> Option<&str> {
        let name = self.name_for(closure_registry)?;
        self.stage_repos
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, s)| s.as_str())
    }

    /// The on-disk root of the stage repo `registry` publishes into.
    pub fn stage_repo_root_for(&self, registry: &str) -> Option<&str> {
        self.stage_repo_roots
            .iter()
            .find(|(n, _)| n == registry)
            .map(|(_, p)| p.as_str())
    }

    /// The default registry's stage repo root: the baseline a review
    /// diff falls back to when it cannot resolve a closure's registry.
    pub fn default_stage_root(&self) -> Option<&Path> {
        self.default_name()
            .and_then(|n| self.stage_repo_root_for(n))
            .map(Path::new)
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

    /// Build a set that commits, for tests.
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
    /// dispatcher stage repo. The closure-pin resolver uses this to map a
    /// floor-chain repo name back to a local recipe root: on the publisher a
    /// floor layer (`Base`) is the repo a registry primarily realizes, so its
    /// canonical N-V-Rs are readable; on a floors-only consumer the synced
    /// floor repos match no local registry, so the pin map stays target-only.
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
    /// default when `None`). The closure-pin resolver uses this as the
    /// target-registry root; floor layers are folded in separately from the
    /// dispatcher topology.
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
}

impl Default for ExploreBudget {
    fn default() -> Self {
        Self { default: 20 }
    }
}

impl Config {
    /// The live registry set, from the dispatcher topology alone; `None` is
    /// empty. The default is a still-listed `default_registry`, else the
    /// only registry; with several and no preference an unscoped closure
    /// is refused.
    pub fn registry_set_with(&self, topology: Option<&crate::decision::TopologyView>) -> RegistrySet {
        let Some(view) = topology else {
            return RegistrySet::default();
        };
        let entries: Vec<(String, PathBuf)> =
            view.registries.iter().map(|r| (r.name.clone(), r.local_path.clone())).collect();
        let default = self
            .default_registry
            .clone()
            .filter(|d| entries.iter().any(|(n, _)| n == d))
            .or_else(|| match entries.as_slice() {
                [(only, _)] => Some(only.clone()),
                _ => None,
            });
        let primaries: Vec<(&str, &crate::decision::TopologyRepo)> = entries
            .iter()
            .filter_map(|(n, _)| {
                crate::decision::primary_repo_for_registry(view, n).map(|r| (n.as_str(), r))
            })
            .collect();
        RegistrySet {
            default,
            stage_repos: primaries.iter().map(|(n, r)| (n.to_string(), r.name.clone())).collect(),
            stage_repo_roots: primaries
                .iter()
                .map(|(n, r)| (n.to_string(), r.root.display().to_string()))
                .collect(),
            git_modes: entries.iter().map(|(n, _)| (n.clone(), self.git.mode_for(n))).collect(),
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
            default_registry: None,
            git: GitConfig::default(),
            license_api_socket: Some(l.client_socket("license-api").display().to_string()),
            malware_journal_dir: None,
            closure_images_url: None,
            source_fetch_max_bytes: DEFAULT_SOURCE_FETCH_MAX_BYTES,
            dispatcher_token: TokenSource::File {
                path: l.key_file("designer.token").display().to_string(),
            },
            max_parallel_targets: 4,
            explore_budget: ExploreBudget::default(),
        }
    }

    /// Read the config from `path`, parse as TOML, validate ranges.
    /// A retired registry/repo key is reported on stderr and ignored.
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
        let retired = Self::retired_keys_in(text);
        if !retired.is_empty() {
            eprintln!(
                "designer: {} sets {}; ignored -- registries and repos come from the \
                 dispatcher topology",
                path.display(),
                retired.join(", ")
            );
        }
        Ok(cfg)
    }

    /// Which of [`RETIRED_KEYS`] a config text still sets.
    pub fn retired_keys_in(text: &str) -> Vec<&'static str> {
        let Ok(table) = text.parse::<toml::Table>() else {
            return Vec::new();
        };
        RETIRED_KEYS.iter().copied().filter(|k| table.contains_key(*k)).collect()
    }

    /// Serialize to TOML. Used by `designer init` to write the
    /// initial config file. Uses pretty-printed output so an
    /// operator can edit it by hand.
    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).expect("Config has only string keys and no float or byte fields")
    }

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
#
# Registries and stage repos are NOT configured here. Designer asks
# the dispatcher (GET /api/v1/layout) for them while it runs, so a
# registry or repo added or deleted in the topology editor takes
# effect without touching this file or restarting designer.

# --- dispatcher integration ---------------------------------
#
# Designer talks to the dispatcher over its Unix socket. The
# default is where the dispatcher actually binds it, which lives
# OUTSIDE this designer data dir. Override only if you are running
# a dispatcher somewhere else (a staged tree under `--root`, say).
dispatcher_socket = "@API_SOCKET@"

# Registry a closure created without one is filed into. Optional:
# with a single registry in the topology that one is the default;
# with several and no (live) preference here, closure_create must
# name a registry.
# default_registry = "base"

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

# Where the closure image stores are served over HTTP: nginx aliases
# <url>/<closure>/ to closures/<closure>/images/. When set, the
# closure-image tools return download URLs beside each sha256.
# closure_images_url = "http://ur-build.lan/closure-images"

# Largest source tarball the license and malware scans will
# download; a bigger or endless response fails the scan closed.
# There is deliberately no host allowlist -- the recipe's sha256
# pins the bytes. Default 4 GiB.
# source_fetch_max_bytes = 4294967296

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

# --- attempt budget -----------------------------------------
#
# Once a target has used `default` attempts, designer opens a
# BudgetExhausted block on it.
[explore_budget]
default = 20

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
# Per-registry override, by registry name:
#
#   [git.registries]
#   common = "required"
#
# Note that a promotion refuses while the registry's working tree
# is dirty at the paths it would write, including registry.toml --
# it cannot tell your edits from its own.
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
        if self.source_fetch_max_bytes == 0 {
            return Err(Error::ConfigInvalid {
                field: "source_fetch_max_bytes",
                reason: "must be >= 1".into(),
            });
        }
        if self.default_registry.as_deref() == Some("") {
            return Err(Error::ConfigInvalid {
                field: "default_registry",
                reason: "must not be empty; omit it instead".into(),
            });
        }
        Ok(())
    }
}

/// A registry as a test fixture declares it, for building a
/// [`RegistrySet`] without a topology snapshot.
#[cfg(test)]
#[derive(Debug, Clone, Default)]
pub(crate) struct TestRegistry {
    pub name: String,
    pub root: String,
    pub stage_repo: Option<String>,
    pub stage_repo_root: Option<String>,
    pub git: Option<GitMode>,
}

/// The set `regs` describes, defaulting to `default` or else the first
/// entry; commit modes fall back to `Auto`.
#[cfg(test)]
pub(crate) fn test_set(regs: &[TestRegistry], default: Option<&str>) -> RegistrySet {
    RegistrySet {
        entries: regs.iter().map(|r| (r.name.clone(), PathBuf::from(&r.root))).collect(),
        default: default
            .map(str::to_string)
            .or_else(|| regs.first().map(|r| r.name.clone())),
        stage_repos: regs
            .iter()
            .filter_map(|r| Some((r.name.clone(), r.stage_repo.clone()?)))
            .collect(),
        stage_repo_roots: regs
            .iter()
            .filter_map(|r| Some((r.name.clone(), r.stage_repo_root.clone()?)))
            .collect(),
        git_modes: regs
            .iter()
            .map(|r| (r.name.clone(), r.git.unwrap_or_default()))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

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
    fn source_fetch_max_bytes_defaults_to_4_gib_and_rejects_zero() {
        let mut cfg = Config::default_for_init();
        assert_eq!(cfg.source_fetch_max_bytes, 4_294_967_296);
        let set: Config =
            toml::from_str(&format!("source_fetch_max_bytes = 1024\n{}", Config::init_template()))
                .unwrap();
        assert_eq!(set.source_fetch_max_bytes, 1024);
        cfg.source_fetch_max_bytes = 0;
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("source_fetch_max_bytes"), "{err}");
    }

    #[test]
    fn an_empty_default_registry_is_rejected() {
        let mut cfg = Config::default_for_init();
        cfg.default_registry = Some(String::new());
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
        assert!(Config::retired_keys_in(&Config::init_template()).is_empty());
    }

    /// The deployed config predates the topology: it still lists its
    /// registries and stage repos. It must keep starting, and none of it
    /// may reach the registry set.
    #[test]
    fn a_config_still_listing_registries_parses_and_none_of_it_is_used() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        let text = r#"
dispatcher_socket = "/run/dispatcher/api.sock"
scratch_stage_repo = "Sandcastle-Base"
scratch_stage_repo_root = "/r/repos/Base"
canonical_recipes_root = "/r/recipes/dev"
license_api_socket = "/run/license-api/license-api.sock"
max_parallel_targets = 4

[dispatcher_token]
kind = "file"
path = "/var/lib/dispatcher/keys/designer.token"

[explore_budget]
default = 20

[git]
mode = "auto"

[[registries]]
name = "gone"
root = "/r/recipes/gone"
stage_repo = "Gone"
"#;
        std::fs::write(&path, text).unwrap();
        let cfg = Config::read(&path).unwrap();
        assert_eq!(cfg, Config::default_for_init());
        assert_eq!(
            Config::retired_keys_in(text),
            ["scratch_stage_repo", "scratch_stage_repo_root", "canonical_recipes_root", "registries"]
        );
        let set = cfg.registry_set_with(Some(&topology(&[("base", "/r/recipes/base")])));
        assert!(!set.contains("gone"));
        assert_eq!(set.stage_repo_for(None), None);
    }

    #[test]
    fn no_topology_is_an_empty_set() {
        let cfg = Config::default_for_init();
        let set = cfg.registry_set_with(None);
        assert!(set.is_empty());
        assert_eq!(set.root_for(None), None);
        assert!(cfg.registry_set_with(Some(&topology(&[]))).is_empty());
    }

    #[test]
    fn the_only_registry_is_the_default() {
        let cfg = Config::default_for_init();
        let set = cfg.registry_set_with(Some(&topology(&[("extras", "/r/recipes/extras")])));
        assert_eq!(set.default_name(), Some("extras"));
        assert_eq!(set.root_for(None), Some(Path::new("/r/recipes/extras")));
    }

    #[test]
    fn several_registries_and_no_preference_means_no_default() {
        let cfg = Config::default_for_init();
        let set = cfg.registry_set_with(Some(&topology(&[("a", "/r/a"), ("b", "/r/b")])));
        assert_eq!(set.default_name(), None);
        assert_eq!(set.root_for(None), None);
        assert_eq!(set.root_for(Some("b")), Some(Path::new("/r/b")));
        assert_eq!(set.name_for(Some("ghost")), None);
        assert_eq!(set.roots().count(), 2);
    }

    #[test]
    fn a_live_preference_is_the_default_and_a_deleted_one_is_skipped() {
        let mut cfg = Config::default_for_init();
        cfg.default_registry = Some("b".into());
        let view = topology(&[("a", "/r/a"), ("b", "/r/b")]);
        assert_eq!(cfg.registry_set_with(Some(&view)).default_name(), Some("b"));

        cfg.default_registry = Some("deleted".into());
        assert_eq!(cfg.registry_set_with(Some(&view)).default_name(), None);
        let one = topology(&[("a", "/r/a")]);
        assert_eq!(cfg.registry_set_with(Some(&one)).default_name(), Some("a"));
    }

    #[test]
    fn a_registry_publishes_into_its_primary_repo() {
        let cfg = Config::default_for_init();
        let mut view = topology(&[("foo", "/r/recipes/foo"), ("bar", "/r/recipes/bar")]);
        view.repos = serde_json::from_str(
            r#"[{"name":"FooMirror","root":"/r/repos/FooMirror","realizes":"foo"},
                {"name":"Foo","root":"/r/repos/Foo","realizes":"foo","primary":true}]"#,
        )
        .unwrap();
        let set = cfg.registry_set_with(Some(&view));
        assert_eq!(set.stage_repo_for(Some("foo")), Some("Foo"));
        assert_eq!(set.stage_repo_root_for("foo"), Some("/r/repos/Foo"));
        assert_eq!(set.recipe_root_by_stage_repo("Foo"), Some(Path::new("/r/recipes/foo")));
        assert_eq!(set.recipe_root_by_stage_repo("FooMirror"), None);
        assert_eq!(set.stage_repo_for(Some("bar")), None, "no primary repo");
    }

    #[test]
    fn the_default_stage_root_is_the_default_registrys_primary_repo() {
        let mut cfg = Config::default_for_init();
        cfg.default_registry = Some("foo".into());
        let mut view = topology(&[("foo", "/r/recipes/foo"), ("bar", "/r/recipes/bar")]);
        view.repos = serde_json::from_str(
            r#"[{"name":"Foo","root":"/r/repos/Foo","realizes":"foo","primary":true}]"#,
        )
        .unwrap();
        let set = cfg.registry_set_with(Some(&view));
        assert_eq!(set.default_stage_root(), Some(Path::new("/r/repos/Foo")));
        assert_eq!(set.stage_repo_for(None), Some("Foo"));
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
    fn git_mode_defaults_to_auto_and_off_is_an_explicit_opt_out() {
        let view = topology(&[("dev", "/r/dev")]);
        let cfg = Config::default_for_init();
        assert_eq!(cfg.git.mode, GitMode::Auto);
        assert_eq!(cfg.registry_set_with(Some(&view)).git_mode_for(None), GitMode::Auto);

        let mut off = Config::default_for_init();
        off.git.mode = GitMode::Off;
        assert_eq!(off.registry_set_with(Some(&view)).git_mode_for(None), GitMode::Off);
    }

    #[test]
    fn git_config_round_trips_through_toml() {
        let mut cfg = Config::default_for_init();
        cfg.git = GitConfig {
            mode: GitMode::Required,
            committer_name: Some("Ur Project designer".into()),
            committer_email: Some("designer@ur-build.lan".into()),
            registries: BTreeMap::from([("common".to_string(), GitMode::Off)]),
        };
        let back: Config = toml::from_str(&cfg.to_toml()).unwrap();
        assert_eq!(back.git, cfg.git);
        assert_eq!(back.git.committer(), ("Ur Project designer", "designer@ur-build.lan"));
    }

    #[test]
    fn a_registry_overrides_the_instance_mode_and_the_others_inherit_it() {
        let mut cfg = Config::default_for_init();
        cfg.git.mode = GitMode::Auto;
        cfg.git.registries.insert("common".into(), GitMode::Required);
        cfg.default_registry = Some("common".into());
        let set = cfg.registry_set_with(Some(&topology(&[
            ("common", "/r/common"),
            ("buildroot", "/r/buildroot"),
        ])));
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
