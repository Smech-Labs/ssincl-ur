use std::path::{Path, PathBuf};

use autobuilder_api::BuildMode;
use serde::{Deserialize, Serialize};

use crate::Error;

/// Which [`WorkerHarness`] backing the daemon should construct at
/// startup.
///
/// - `Subprocess` (default): [`SubprocessWorkerHarness`] spawning
///   the daemon's own binary in `worker --job <id>` mode. The
///   worker subcommand drives the full
///   [`autobuilder_core::pipeline::run`] (fetch + unpack + patches
///   + probes + build + classify + license + manifest emit +
///   signing) gated by the reproducibility check, then publishes
///   via [`FilesystemPublisher`].
/// - `Noop`: [`NoopWorkerHarness`]. Returns Ok immediately. Useful
///   for dev mode (drive the orchestrator end-to-end without
///   spawning workers) and for tests.
///
/// [`WorkerHarness`]: crate::worker::WorkerHarness
/// [`NoopWorkerHarness`]: crate::worker::NoopWorkerHarness
/// [`SubprocessWorkerHarness`]: crate::worker_subprocess::SubprocessWorkerHarness
/// [`FilesystemPublisher`]: crate::publisher_fs::FilesystemPublisher
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkerMode {
    Noop,
    Subprocess,
}

impl Default for WorkerMode {
    /// Default to Subprocess: the real worker pipeline (fetch +
    /// unpack + probes + build + reproducibility gate + publish)
    /// is wired and tested.
    fn default() -> Self {
        WorkerMode::Subprocess
    }
}

/// Top-level daemon configuration, loaded from TOML at startup.
///
/// Field shapes are stable as part of the operator-facing surface;
/// adding optional fields is permitted, removing or renaming requires
/// a documented config migration.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct Config {
    /// Unix domain socket path the HTTP API binds to.
    pub socket_path: PathBuf,
    /// Per-daemon state directory. Holds the SQLite store, log files,
    /// per-job event files, and the audit log.
    pub state_dir: PathBuf,
    /// Maximum number of concurrent worker subprocesses across all
    /// in-flight layers.
    #[serde(default = "default_max_parallel_builds")]
    pub max_parallel_builds: usize,
    /// Hex-encoded PASETO v4 public verification key. The matching
    /// secret stays offline; the daemon only verifies tokens.
    pub auth_verify_key_hex: String,
    /// Which [`WorkerHarness`] the daemon constructs. See
    /// [`WorkerMode`] for the trade-offs.
    ///
    /// [`WorkerHarness`]: crate::worker::WorkerHarness
    #[serde(default)]
    pub worker_mode: WorkerMode,
    /// Whether the worker invokes
    /// [`autobuilder_core::pipeline::run`] for real (fetch +
    /// unpack + patches + probes + build + classify + manifest
    /// emit + signing, gated by the reproducibility check) or
    /// falls through to the demo's `synthesize_artifact`.
    ///
    /// Default `true`: production. The escape hatch (`false`)
    /// exists so operators and tests can exercise the worker
    /// supervision, IPC, and publish plumbing without a real
    /// fetch+build -- useful when validating queue, audit, and
    /// stage-repo behaviour against a recipe whose sources are
    /// unreachable or expensive.
    #[serde(default = "default_worker_run_pipeline")]
    pub worker_run_pipeline: bool,
    /// One entry per recipe registry the daemon knows about.
    #[serde(default)]
    pub registries: Vec<RegistryConfig>,
    /// One entry per stage repo. Names referenced from
    /// [`RegistryConfig::default_stage_repo`] must resolve here.
    #[serde(default)]
    pub stage_repos: Vec<StageRepoConfig>,
    /// Where scratch (designer / `_scratch`) builds publish their
    /// pkg-meta + payload artefacts. Each scratch job writes under
    /// `<scratch_repo_root>/<job-id>/...`. No TUF metadata is rolled
    /// for scratch artefacts; they exist purely for the developer
    /// to inspect a designer attempt's output. `None` means derive
    /// from `state_dir` (sibling `repo/scratch/` directory); see
    /// [`Config::resolved_scratch_repo_root`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_repo_root: Option<PathBuf>,
}

impl Config {
    /// Resolve the scratch-publish root. Returns
    /// [`Config::scratch_repo_root`] when set, otherwise derives a
    /// default sibling of `state_dir` (`<state_dir>/../repo/scratch`).
    /// Falls back to `<state_dir>/scratch-repo` if `state_dir` has no
    /// parent (effectively only the filesystem root).
    pub fn resolved_scratch_repo_root(&self) -> PathBuf {
        if let Some(p) = &self.scratch_repo_root {
            return p.clone();
        }
        self.state_dir
            .parent()
            .map(|p| p.join("repo").join("scratch"))
            .unwrap_or_else(|| self.state_dir.join("scratch-repo"))
    }
}

fn default_worker_run_pipeline() -> bool {
    true
}

fn default_max_parallel_builds() -> usize {
    // Sane single-machine default. Operators tune up or down.
    let n = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    (n / 2).max(1)
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegistryConfig {
    pub name: String,
    pub git_url: String,
    pub local_path: PathBuf,
    pub default_stage_repo: String,
    #[serde(default = "default_mode")]
    pub default_mode: BuildMode,
}

fn default_mode() -> BuildMode {
    BuildMode::Release
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct StageRepoConfig {
    pub name: String,
    pub root: PathBuf,
    pub trust_root_path: PathBuf,
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    /// Hex-encoded 32-byte Ed25519 seed for the stage-hot signing key.
    ///
    /// When present, the publisher rolls TUF metadata
    /// (targets/snapshot/timestamp) forward on every publish_layer
    /// and writes a self-signed `metadata/1.root.json` on first use.
    /// When absent, no TUF metadata is emitted; consumers depending
    /// on the stage repo's TUF chain need another route.
    ///
    /// **v0 dev-mode only.** Production must NOT carry signing-key
    /// material in the config file. Real production loads keys from
    /// an HSM, an offline-only mount, or a separate signing service.
    /// The runner reads this field as a temporary on-ramp; the
    /// signer interface ([`SigningService`]) is already factored to
    /// swap in a remote backend.
    ///
    /// [`SigningService`]: crate::signing::SigningService
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key_seed_hex: Option<String>,
}

fn default_retention_days() -> u32 {
    30
}

/// Read and parse a runner TOML config from disk.
///
/// Scaffold: reads, parses, returns the deserialised [`Config`]. No
/// cross-field validation yet (e.g., that every registry's
/// `default_stage_repo` resolves to a configured stage repo); that
/// lands in the implementing phase.
pub fn load_config(path: &Path) -> Result<Config, Error> {
    let bytes = std::fs::read(path).map_err(|source| Error::ConfigRead {
        path: path.display().to_string(),
        source,
    })?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::ConfigInvalid {
        message: format!("config {} is not valid UTF-8", path.display()),
    })?;
    let cfg: Config = toml::from_str(text).map_err(|source| Error::ConfigParse {
        path: path.display().to_string(),
        source,
    })?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with(state_dir: PathBuf, scratch: Option<PathBuf>) -> Config {
        Config {
            socket_path: PathBuf::from("/x/api.sock"),
            state_dir,
            max_parallel_builds: 1,
            worker_mode: WorkerMode::Noop,
            auth_verify_key_hex: "00".repeat(32),
            worker_run_pipeline: false,
            registries: vec![],
            stage_repos: vec![],
            scratch_repo_root: scratch,
        }
    }

    #[test]
    fn resolved_scratch_repo_root_uses_explicit_config_when_set() {
        let cfg = cfg_with(
            PathBuf::from("/var/lib/dispatcher/state"),
            Some(PathBuf::from("/srv/scratch")),
        );
        assert_eq!(cfg.resolved_scratch_repo_root(), PathBuf::from("/srv/scratch"));
    }

    #[test]
    fn resolved_scratch_repo_root_defaults_to_repo_scratch_sibling_of_state_dir() {
        let cfg = cfg_with(PathBuf::from("/var/lib/dispatcher/state"), None);
        assert_eq!(
            cfg.resolved_scratch_repo_root(),
            PathBuf::from("/var/lib/dispatcher/repo/scratch"),
        );
    }

    #[test]
    fn resolved_scratch_repo_root_falls_back_when_state_dir_has_no_parent() {
        let cfg = cfg_with(PathBuf::from("/"), None);
        assert_eq!(
            cfg.resolved_scratch_repo_root(),
            PathBuf::from("/scratch-repo"),
        );
    }

    #[test]
    fn scratch_repo_root_omitted_serialisation_round_trips() {
        let cfg = cfg_with(PathBuf::from("/x/state"), None);
        let serialised = toml::to_string(&cfg).expect("toml serialise");
        assert!(
            !serialised.contains("scratch_repo_root"),
            "default None must not be emitted: {serialised}",
        );
        let parsed: Config = toml::from_str(&serialised).expect("toml parse");
        assert_eq!(parsed.scratch_repo_root, None);
    }
}
