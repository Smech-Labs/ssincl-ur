use std::path::{Path, PathBuf};

use autobuilder_api::BuildMode;
use serde::{Deserialize, Serialize};

use crate::Error;

/// Which [`WorkerHarness`] backing the daemon should construct at
/// startup.
///
/// - `Noop`: [`NoopWorkerHarness`]. Returns Ok immediately; useful
///   for dev mode (you can drive the orchestrator end-to-end without
///   real builds) and for tests.
/// - `Subprocess`: [`SubprocessWorkerHarness`] spawning the daemon's
///   own binary in `worker --job <id>` mode. Production-shaped, but
///   the worker subcommand body itself is still a v0 stub until the
///   full build pipeline lands.
///
/// [`WorkerHarness`]: crate::worker::WorkerHarness
/// [`NoopWorkerHarness`]: crate::worker::NoopWorkerHarness
/// [`SubprocessWorkerHarness`]: crate::worker_subprocess::SubprocessWorkerHarness
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkerMode {
    Noop,
    Subprocess,
}

impl Default for WorkerMode {
    /// Default to Noop until the full worker build pipeline lands.
    /// Once subprocess workers can actually build packages, this
    /// flips to Subprocess.
    fn default() -> Self {
        WorkerMode::Noop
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
    /// One entry per recipe registry the daemon knows about.
    #[serde(default)]
    pub registries: Vec<RegistryConfig>,
    /// One entry per stage repo. Names referenced from
    /// [`RegistryConfig::default_stage_repo`] must resolve here.
    #[serde(default)]
    pub stage_repos: Vec<StageRepoConfig>,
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
