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
    /// Buildroot stage repo for builds that don't name one: scratch /
    /// closure designer attempts, and registries without an explicit
    /// `buildroot_repo`. Defaults to `stage0` (the seed) for back-compat;
    /// after the seed transition this is set to the native base.
    #[serde(default = "default_buildroot_repo")]
    pub default_buildroot_repo: String,
    /// Hex-encoded 32-byte Ed25519 seed for the bootstrap fixed-point
    /// attestation key (`SigningKeyRole::Attestation`). Distinct from
    /// any per-stage hot key. Consumed only by `POST /api/v1/round` to
    /// sign a passing round's attestation; a round still reports
    /// progress / divergence without it, only the attestation write
    /// fails. **v0 dev-mode only**, same caveat as
    /// [`StageRepoConfig::signing_key_seed_hex`]: production loads the
    /// attestation key from an offline/HSM-backed signer, never the
    /// config file. Attestation key custody is an open question in
    /// `docs/design/bootstrap-rebuild.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_key_seed_hex: Option<String>,
    /// Where scratch (designer / `_scratch`) builds publish their
    /// pkg-meta + payload artefacts. Each scratch job writes under
    /// `<scratch_repo_root>/<job-id>/...`. No TUF metadata is rolled
    /// for scratch artefacts; they exist purely for the developer
    /// to inspect a designer attempt's output. `None` means derive
    /// from `state_dir` (sibling `repo/scratch/` directory); see
    /// [`Config::resolved_scratch_repo_root`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_repo_root: Option<PathBuf>,
    /// Optional directory of SPDX reference texts (`<id>.txt`, the
    /// operator-seeded `make license-corpus` set -- the same one
    /// license-api loads) that extends the bundled license-template
    /// corpus during the pipeline's license discovery. Omitted =
    /// bundled corpus only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_reference_dir: Option<PathBuf>,
    /// Fleet-default seccomp deny action for every build sandbox:
    /// `"fatal"` (the default -- a blocked syscall kills the child with
    /// SIGSYS and the kernel writes a coredump), `"softgap"` (dangerous
    /// syscalls still die, but the unclassified gap tail returns ENOSYS
    /// with no coredump), or `"errno"` (every blocked syscall returns
    /// ENOSYS; no seccomp coredumps at all). A recipe's `[build] seccomp`
    /// overrides this per package. Dial it to `softgap`/`errno` to stop
    /// the coredump churn from `make check` suites that poke
    /// un-allowlisted syscalls. See `pkg_build::SeccompDenyAction`.
    #[serde(default)]
    pub seccomp_deny_action: pkg_build::SeccompDenyAction,
    /// Builder garbage-collection policy for `<state_dir>/work/` and
    /// `<state_dir>/logs/`. Defaults are sane for a single dev host;
    /// the section may be omitted entirely.
    #[serde(default)]
    pub gc: GcConfig,
    /// Maximum number of times a job interrupted by a daemon death
    /// (mid-`Running` restart, crash, SIGKILL, reboot) is returned to
    /// `Pending` and resumed on startup before reconciliation gives
    /// up and marks it `Failed` with `failure_kind = Interrupted`.
    /// Guards against a job that crashes the daemon on every boot
    /// wedging the autobuilder in a restart loop. See
    /// `docs/components/dispatcher.md`, "Job lifecycle and restart
    /// recovery".
    #[serde(default = "default_interrupt_retry_cap")]
    pub interrupt_retry_cap: u32,
    /// Registry -> stage-repo convergence policy. The daemon drives
    /// each registry toward its stage repo, building recipes missing
    /// at their current N-V-R whose build-deps are present. Enabled by
    /// default; the section may be omitted entirely. See
    /// `docs/design/rebuilds.md` "Convergence".
    #[serde(default)]
    pub converge: ConvergeConfig,
}

/// Autonomous registry -> stage-repo convergence policy. See
/// `docs/design/rebuilds.md` "Convergence". The driver runs a planner
/// pass per registry on `interval_secs`, dispatching buildable recipes
/// up to `max_in_flight` concurrent builds.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ConvergeConfig {
    /// Master switch. Enabled by default; set false to disable the
    /// background driver entirely (the `dispatch-cli converge` verb
    /// still works as a one-shot).
    #[serde(default = "default_converge_enabled")]
    pub enabled: bool,
    /// How often, in seconds, the driver runs a convergence pass.
    #[serde(default = "default_converge_interval_secs")]
    pub interval_secs: u64,
    /// Cap on convergence-driven builds in flight at once. A pass
    /// dispatches at most `max_in_flight - (current in-flight jobs)`
    /// recipes, so the loop fills toward the cap rather than firing
    /// the whole buildable frontier at once.
    #[serde(default = "default_converge_max_in_flight")]
    pub max_in_flight: usize,
    /// Target architecture the built-state check matches against
    /// (`pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`).
    #[serde(default = "default_converge_arch")]
    pub arch: String,
    /// Failure-backoff timed retry (see `docs/design/rebuilds.md`
    /// "Failure backoff"): base delay, in seconds, before the first
    /// retry of a same-input failure. Doubles with each subsequent
    /// consecutive failure. Wide by default -- a stuck bootstrap should
    /// not re-burn the box.
    #[serde(default = "default_converge_retry_base_secs")]
    pub retry_base_secs: u64,
    /// Consecutive same-input failures after which a recipe is
    /// suppressed permanently (no further auto-retry) until its inputs
    /// change or an operator rebuilds. Low by default -- "self-healing"
    /// must not decay into "silently retrying forever".
    #[serde(default = "default_converge_max_auto_retries")]
    pub max_auto_retries: u32,
}

impl Default for ConvergeConfig {
    fn default() -> Self {
        ConvergeConfig {
            enabled: default_converge_enabled(),
            interval_secs: default_converge_interval_secs(),
            max_in_flight: default_converge_max_in_flight(),
            arch: default_converge_arch(),
            retry_base_secs: default_converge_retry_base_secs(),
            max_auto_retries: default_converge_max_auto_retries(),
        }
    }
}

fn default_converge_retry_base_secs() -> u64 {
    3600
}

fn default_converge_max_auto_retries() -> u32 {
    3
}

fn default_converge_enabled() -> bool {
    true
}

fn default_converge_interval_secs() -> u64 {
    120
}

fn default_converge_max_in_flight() -> usize {
    4
}

fn default_converge_arch() -> String {
    "x86_64".to_string()
}

/// Reclamation policy for per-job builder work directories and logs.
///
/// Succeeded jobs are pure derived output (their artefacts are already
/// published), so their `work/<job-id>/` tree is reaped eagerly the
/// moment the job finishes and again by the sweep. Failed jobs are the
/// novel-failure debugging trees: a failed `work/<job-id>/` survives
/// only while it is BOTH within the most-recent `max_kept_failures`
/// failures AND younger than `work_retention_days`; whichever bound
/// trips first makes it reapable. Per-job logs in `<state_dir>/logs/`
/// have their own independent `log_retention_days` window, so a
/// succeeded job's log outlives its (eagerly-reaped) work dir.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct GcConfig {
    /// Master switch. When false the daemon runs no eager reap and no
    /// periodic sweep; the `dispatch gc` subcommand still works.
    #[serde(default = "default_gc_enabled")]
    pub enabled: bool,
    /// Max age (days, from a job's `finished_at`, else the dir mtime)
    /// a terminal work dir survives before the sweep reaps it.
    #[serde(default = "default_work_retention_days")]
    pub work_retention_days: u32,
    /// Cap on retained failed-job work dirs. Failures beyond the
    /// most-recent N (by `finished_at`) are reapable regardless of age.
    #[serde(default = "default_max_kept_failures")]
    pub max_kept_failures: usize,
    /// Max age (days) a per-job log file survives, independent of its
    /// work dir's lifecycle.
    #[serde(default = "default_log_retention_days")]
    pub log_retention_days: u32,
    /// How often the daemon's background sweep runs, in seconds.
    #[serde(default = "default_gc_sweep_interval_secs")]
    pub sweep_interval_secs: u64,
    /// Disk-pressure floor in bytes. When free space on the filesystem
    /// holding `work/` drops below this, the sweep escalates: it reaps
    /// the oldest non-live failed/cancelled/orphan work dirs the
    /// time+count policy would otherwise keep, oldest first, until
    /// projected free space clears the floor. A burst of crashed
    /// scratch compiles can fill the disk long before the 7-day /
    /// most-recent-N bounds trip; this is the backstop. `0` disables.
    #[serde(default = "default_min_free_bytes")]
    pub min_free_bytes: u64,
    /// How often the daemon's disk-pressure watchdog checks free space,
    /// in seconds. The check is a single `statvfs` (near-free when
    /// healthy) and only escalates to a sweep below the floor, so it
    /// runs far more often than the housekeeping sweep.
    #[serde(default = "default_pressure_check_interval_secs")]
    pub pressure_check_interval_secs: u64,
}

impl Default for GcConfig {
    fn default() -> Self {
        GcConfig {
            enabled: default_gc_enabled(),
            work_retention_days: default_work_retention_days(),
            max_kept_failures: default_max_kept_failures(),
            log_retention_days: default_log_retention_days(),
            sweep_interval_secs: default_gc_sweep_interval_secs(),
            min_free_bytes: default_min_free_bytes(),
            pressure_check_interval_secs: default_pressure_check_interval_secs(),
        }
    }
}

fn default_gc_enabled() -> bool {
    true
}

fn default_work_retention_days() -> u32 {
    7
}

fn default_max_kept_failures() -> usize {
    20
}

fn default_log_retention_days() -> u32 {
    5
}

fn default_gc_sweep_interval_secs() -> u64 {
    3600
}

fn default_min_free_bytes() -> u64 {
    50 * 1024 * 1024 * 1024
}

fn default_pressure_check_interval_secs() -> u64 {
    60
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

    /// The published-repo root for a registry name, via its
    /// `default_stage_repo` (the one-to-one publish invariant). `None`
    /// if the registry or its stage repo is not configured.
    pub fn repo_root_for_registry(&self, registry: &str) -> Option<&Path> {
        let rc = self.registries.iter().find(|r| r.name == registry)?;
        self.stage_repos
            .iter()
            .find(|s| s.name == rc.default_stage_repo)
            .map(|s| s.root.as_path())
    }

    /// The registry a stage repo realizes: its own `realizes` when set,
    /// else the registry whose `default_stage_repo` is `stage_repo`.
    /// Scratch/closure runs carry no registry name; this recovers it
    /// from the publish target so their consume stack can be resolved.
    pub fn registry_for_stage_repo(&self, stage_repo: &str) -> Option<&str> {
        if let Some(realizes) = self
            .stage_repos
            .iter()
            .find(|s| s.name == stage_repo)
            .and_then(|s| s.realizes.as_deref())
        {
            return Some(realizes);
        }
        self.registries
            .iter()
            .find(|r| r.default_stage_repo == stage_repo)
            .map(|r| r.name.as_str())
    }

    /// Every stage repo that realizes `registry`: its `default_stage_repo`
    /// (the primary target) plus any repo declaring `realizes = registry`.
    /// The convergence driver and the status endpoint iterate this set so
    /// a registry realized by several repos converges each independently.
    pub fn repos_realizing(&self, registry: &str) -> Vec<&StageRepoConfig> {
        repos_realizing_for(&self.registries, &self.stage_repos, registry)
    }

    /// The consume DAG over the configured registries. A malformed graph
    /// degrades to empty (no overlay layering) rather than erroring a
    /// build; operator config is validated out of band.
    pub fn consume_graph(&self) -> registry_graph::ConsumeGraph {
        registry_graph::ConsumeGraph::build(
            self.registries
                .iter()
                .map(|r| registry_graph::RegistryNode::new(r.name.clone(), r.consumes.clone())),
        )
        .unwrap_or_default()
    }

    /// Ordered published-repo roots a build in `registry` reads as
    /// overlays from the registries it consumes -- the resolve stack
    /// minus the build's own registry (already the closure store /
    /// stage-dev), highest precedence first.
    pub fn consumed_repo_roots(&self, registry: &str) -> Vec<PathBuf> {
        consumed_repo_roots_for(&self.registries, &self.stage_repos, registry)
    }
}

/// Ordered published-repo roots the registries `registry` consumes,
/// highest precedence first, resolved from bare config slices (so both
/// [`Config`] and the API layer's `AppState`, which holds the slices
/// but not a whole `Config`, share one implementation). The build's own
/// registry is dropped -- callers already have its stage-dev / store.
pub fn consumed_repo_roots_for(
    registries: &[RegistryConfig],
    stage_repos: &[StageRepoConfig],
    registry: &str,
) -> Vec<PathBuf> {
    let graph = registry_graph::ConsumeGraph::build(
        registries
            .iter()
            .map(|r| registry_graph::RegistryNode::new(r.name.clone(), r.consumes.clone())),
    )
    .unwrap_or_default();
    graph
        .resolve_stack(registry)
        .unwrap_or_default()
        .into_iter()
        .skip(1)
        .filter_map(|n| {
            let rc = registries.iter().find(|r| r.name == n)?;
            stage_repos
                .iter()
                .find(|s| s.name == rc.default_stage_repo)
                .map(|s| s.root.clone())
        })
        .collect()
}

/// Every stage repo that realizes `registry`, from bare config slices
/// (so both [`Config`] and the API's `AppState`, which holds the slices
/// but not a whole `Config`, share one implementation). The set is the
/// registry's `default_stage_repo` (primary target) plus any repo whose
/// `realizes` names this registry. Config order is preserved; a repo is
/// never returned twice. Empty when the registry is unknown and no repo
/// names it.
pub fn repos_realizing_for<'a>(
    registries: &[RegistryConfig],
    stage_repos: &'a [StageRepoConfig],
    registry: &str,
) -> Vec<&'a StageRepoConfig> {
    let default = registries
        .iter()
        .find(|r| r.name == registry)
        .map(|r| r.default_stage_repo.as_str());
    stage_repos
        .iter()
        .filter(|s| s.realizes.as_deref() == Some(registry) || Some(s.name.as_str()) == default)
        .collect()
}

fn default_worker_run_pipeline() -> bool {
    true
}

fn default_interrupt_retry_cap() -> u32 {
    3
}

fn default_max_parallel_builds() -> usize {
    // Sane single-machine default. Operators tune up or down.
    let n = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    parallel_builds_for(n)
}

fn parallel_builds_for(cpus: usize) -> usize {
    (cpus / 2).max(1)
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegistryConfig {
    pub name: String,
    pub git_url: String,
    pub local_path: PathBuf,
    /// The registry's **primary** stage repo: the default publish
    /// target when a caller names none (ad-hoc jobs, the closed-check
    /// default, the consume-stack root), and always a member of the
    /// registry's realizing set. A registry may be realized by further
    /// repos that declare `realizes = <this registry>` (see
    /// [`StageRepoConfig::realizes`] / [`repos_realizing_for`]); those
    /// converge independently, but this one is the primary.
    pub default_stage_repo: String,
    #[serde(default = "default_mode")]
    pub default_mode: BuildMode,
    /// For a bootstrap registry (`default_mode = "bootstrap"`): the name
    /// of the stage repo that seeds stage1 (typically `bootstrap-stage0`).
    /// This is the round-driver's stage1 buildroot pointer. It is NOT the
    /// closed-set check's input -- that check resolves against the
    /// registry's own `default_stage_repo` (native outputs), per the
    /// faithful stage2 model. `None` for release registries.
    #[serde(default)]
    pub buildroot_repo: Option<String>,
    /// Registries this one reads build inputs from, in consuming-first
    /// precedence (see `registry-graph`). Their published stage repos
    /// are layered into the build's overlay chain above the buildroot
    /// floor, so a recipe here can resolve build_deps provided by a
    /// registry it sits on top of. Empty for a root registry.
    #[serde(default)]
    pub consumes: registry_graph::Consumes,
}

fn default_mode() -> BuildMode {
    BuildMode::Release
}

/// How a stage repo is floored against when used as a build's buildroot.
/// Replaces the historical magic on the name `"stage0"`.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StageRepoKind {
    /// Externally-imported seed (Fedora-named): floored WHOLESALE -- the
    /// entire repo becomes the floor, because an our-named `[floor].base`
    /// resolves incompletely against Fedora package names.
    Seed,
    /// Our-built native repo: floored CURATED -- the floor is the
    /// `[floor].base` set, resolved against our package names.
    #[default]
    Native,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct StageRepoConfig {
    pub name: String,
    pub root: PathBuf,
    pub trust_root_path: PathBuf,
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    /// Floor discipline when this repo is the buildroot: `seed`
    /// (wholesale) or `native` (curated `[floor].base`). Defaults to
    /// `native`; only the imported Fedora seed sets `seed`.
    #[serde(default)]
    pub kind: StageRepoKind,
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
    /// The registry this repo is a realization of. A registry may be
    /// realized by more than one repo (e.g. successive buildroot legs
    /// flooring on one another); each such repo converges independently
    /// against its own outputs. `None` means this repo is not an
    /// additional realization -- it is reached only as some registry's
    /// `default_stage_repo` (the primary target) or is a seed/scratch
    /// repo not driven by convergence. See [`repos_realizing_for`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realizes: Option<String>,
    /// The stage repo this one floors on when it is a build target,
    /// overriding the realized registry's `buildroot_repo`. This is what
    /// lets the legs of one registry floor differently: `Buildroot-2.1`
    /// floors on `Buildroot-1.5` while `Buildroot-2.2` floors on
    /// `Buildroot-2.1`, both realizing the one `buildroot` registry.
    /// `None` means fall back to the registry's `buildroot_repo` (the
    /// single-leg case). See [`crate::worker_pipeline`] `resolve_buildroot`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buildroot_repo: Option<String>,
}

fn default_retention_days() -> u32 {
    30
}

fn default_buildroot_repo() -> String {
    "stage0".to_string()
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
            default_buildroot_repo: "stage0".into(),
            attestation_key_seed_hex: None,
            scratch_repo_root: scratch,
            license_reference_dir: None,
            seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
            gc: GcConfig::default(),
            interrupt_retry_cap: default_interrupt_retry_cap(),
            converge: ConvergeConfig::default(),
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

    fn reg(name: &str, stage_repo: &str, consumes: &[&str]) -> RegistryConfig {
        RegistryConfig {
            name: name.into(),
            git_url: "https://example.invalid/r".into(),
            local_path: PathBuf::from("/tmp").join(name),
            default_stage_repo: stage_repo.into(),
            default_mode: default_mode(),
            buildroot_repo: None,
            consumes: consumes.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn stage(name: &str, root: &str) -> StageRepoConfig {
        StageRepoConfig {
            name: name.into(),
            root: PathBuf::from(root),
            trust_root_path: PathBuf::from("/tmp/trust"),
            retention_days: default_retention_days(),
            kind: StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: None,
            buildroot_repo: None,
        }
    }

    fn stage_realizing(name: &str, root: &str, realizes: &str) -> StageRepoConfig {
        let mut s = stage(name, root);
        s.realizes = Some(realizes.into());
        s
    }

    fn layered_config() -> Config {
        let mut c = cfg_with(PathBuf::from("/x/state"), None);
        c.registries = vec![reg("base", "Base", &[]), reg("common", "Common", &["base"])];
        c.stage_repos = vec![stage("Base", "/data/repo/Base"), stage("Common", "/data/repo/Common")];
        c
    }

    #[test]
    fn repo_root_for_registry_maps_via_default_stage_repo() {
        let c = layered_config();
        assert_eq!(c.repo_root_for_registry("base"), Some(Path::new("/data/repo/Base")));
        assert_eq!(c.repo_root_for_registry("common"), Some(Path::new("/data/repo/Common")));
        assert_eq!(c.repo_root_for_registry("ghost"), None);
    }

    #[test]
    fn registry_for_stage_repo_recovers_scratch_registry() {
        let c = layered_config();
        assert_eq!(c.registry_for_stage_repo("Common"), Some("common"));
        assert_eq!(c.registry_for_stage_repo("Base"), Some("base"));
        assert_eq!(c.registry_for_stage_repo("Nope"), None);
    }

    #[test]
    fn consumed_repo_roots_are_the_stack_minus_self() {
        let c = layered_config();
        // common consumes base: its own repo is omitted (that is the
        // closure store / stage-dev), only the consumed repo remains.
        assert_eq!(c.consumed_repo_roots("common"), vec![PathBuf::from("/data/repo/Base")]);
        // base is a root registry: nothing consumed.
        assert!(c.consumed_repo_roots("base").is_empty());
        // an unknown registry contributes no overlays.
        assert!(c.consumed_repo_roots("ghost").is_empty());
    }

    #[test]
    fn repos_realizing_includes_primary_and_extra_realizers() {
        let mut c = layered_config();
        // buildroot registry, primary repo Buildroot-2.1, plus a second
        // leg Buildroot-2.2 that declares `realizes = "buildroot"`.
        c.registries.push(reg("buildroot", "Buildroot-2.1", &[]));
        c.stage_repos.push(stage("Buildroot-2.1", "/data/repo/Buildroot-2.1"));
        c.stage_repos
            .push(stage_realizing("Buildroot-2.2", "/data/repo/Buildroot-2.2", "buildroot"));

        let names: Vec<&str> = c.repos_realizing("buildroot").iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["Buildroot-2.1", "Buildroot-2.2"]);
        // A single-repo registry still returns exactly its primary.
        let base: Vec<&str> = c.repos_realizing("base").iter().map(|s| s.name.as_str()).collect();
        assert_eq!(base, vec!["Base"]);
        // The extra leg resolves back to the registry it realizes.
        assert_eq!(c.registry_for_stage_repo("Buildroot-2.2"), Some("buildroot"));
        // Unknown registry: no realizing repos.
        assert!(c.repos_realizing("ghost").is_empty());
    }

    #[test]
    fn consume_graph_reflects_declared_edges() {
        let g = layered_config().consume_graph();
        assert_eq!(g.resolve_stack("common").unwrap(), vec!["common", "base"]);
    }

    #[test]
    fn converge_config_default_values() {
        let c = ConvergeConfig::default();
        assert!(c.enabled);
        assert_eq!(c.interval_secs, 120);
        assert_eq!(c.max_in_flight, 4);
        assert_eq!(c.arch, "x86_64");
        assert_eq!(c.retry_base_secs, 3600);
        assert_eq!(c.max_auto_retries, 3);
    }

    #[test]
    fn gc_config_default_values() {
        let g = GcConfig::default();
        assert!(g.enabled);
        assert_eq!(g.work_retention_days, 7);
        assert_eq!(g.max_kept_failures, 20);
        assert_eq!(g.log_retention_days, 5);
        assert_eq!(g.sweep_interval_secs, 3600);
        assert_eq!(g.min_free_bytes, 50 * 1024 * 1024 * 1024);
        assert_eq!(g.min_free_bytes, 53_687_091_200);
        assert_eq!(g.pressure_check_interval_secs, 60);
    }

    #[test]
    fn parallel_builds_for_is_half_the_cpus_floored_at_one() {
        assert_eq!(parallel_builds_for(16), 8);
        assert_eq!(parallel_builds_for(8), 4);
        assert_eq!(parallel_builds_for(3), 1);
        assert_eq!(parallel_builds_for(2), 1);
        assert_eq!(parallel_builds_for(1), 1);
    }

    #[test]
    fn default_max_parallel_builds_tracks_the_detected_cpu_count() {
        let detected = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        assert!(default_max_parallel_builds() >= 1);
        assert_eq!(default_max_parallel_builds(), parallel_builds_for(detected));
    }

    #[test]
    fn config_fills_scalar_defaults_when_omitted() {
        let toml_src = r#"
            socket_path = "/x/api.sock"
            state_dir = "/x/state"
            auth_verify_key_hex = "00"
        "#;
        let c: Config = toml::from_str(toml_src).expect("parse");
        assert_eq!(c.interrupt_retry_cap, 3);
        assert!(c.worker_run_pipeline);
        assert!(c.max_parallel_builds >= 1);
        assert_eq!(c.worker_mode, WorkerMode::Subprocess);
        // Omitted [converge] / [gc] sections fall back to their defaults.
        assert_eq!(c.converge, ConvergeConfig::default());
        assert_eq!(c.gc, GcConfig::default());
        // Omitted seccomp_deny_action defaults to Fatal (today's behavior).
        assert_eq!(
            c.seccomp_deny_action,
            pkg_build::SeccompDenyAction::Fatal
        );
    }

    #[test]
    fn config_parses_seccomp_deny_action_by_name() {
        let toml_src = r#"
            socket_path = "/x/api.sock"
            state_dir = "/x/state"
            auth_verify_key_hex = "00"
            seccomp_deny_action = "softgap"
        "#;
        let c: Config = toml::from_str(toml_src).expect("parse");
        assert_eq!(c.seccomp_deny_action, pkg_build::SeccompDenyAction::SoftGap);
        // An unknown spelling is a hard parse error, not a silent default.
        let bad = r#"
            socket_path = "/x/api.sock"
            state_dir = "/x/state"
            auth_verify_key_hex = "00"
            seccomp_deny_action = "loud"
        "#;
        assert!(toml::from_str::<Config>(bad).is_err());
    }

    #[test]
    fn registry_and_stage_repo_fill_their_defaults() {
        let reg: RegistryConfig = toml::from_str(
            r#"
            name = "dev"
            git_url = "https://example/x.git"
            local_path = "/x/recipes"
            default_stage_repo = "stage-dev"
        "#,
        )
        .expect("parse registry");
        assert_eq!(reg.default_mode, BuildMode::Release);
        assert_eq!(reg.buildroot_repo, None);

        let boot: RegistryConfig = toml::from_str(
            r#"
            name = "bootstrap"
            git_url = "https://example/b.git"
            local_path = "/x/bootstrap"
            default_stage_repo = "bootstrap-stage1"
            default_mode = "bootstrap"
            buildroot_repo = "bootstrap-stage0"
        "#,
        )
        .expect("parse bootstrap registry");
        assert_eq!(boot.default_mode, BuildMode::Bootstrap);
        assert_eq!(boot.buildroot_repo.as_deref(), Some("bootstrap-stage0"));

        let stage: StageRepoConfig = toml::from_str(
            r#"
            name = "stage-dev"
            root = "/x/repo"
            trust_root_path = "/x/trust"
        "#,
        )
        .expect("parse stage repo");
        assert_eq!(stage.retention_days, 30);
    }
}
