use std::path::{Path, PathBuf};

use autobuilder_api::BuildMode;
use serde::{Deserialize, Serialize};

use crate::Error;

/// Which [`WorkerHarness`] backing the daemon should construct at
/// startup.
///
/// - `Subprocess` (default): [`SubprocessWorkerHarness`] runs the daemon's own
///   binary as `worker --job <id>`, which drives
///   [`autobuilder_core::run`] behind the reproducibility gate and
///   publishes via [`FilesystemPublisher`].
/// - `Noop`: [`NoopWorkerHarness`] returns Ok immediately, for dev mode and
///   tests.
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
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct Config {
    /// Unix domain socket path the HTTP API binds to. Derived from the
    /// deployment layout (`/run/dispatcher/api.sock`), never read from
    /// the file: paths are not configurable.
    #[serde(skip)]
    pub socket_path: PathBuf,
    /// Per-daemon state directory. Holds the SQLite store, per-job event
    /// files, and the audit log. Derived from the deployment layout.
    #[serde(skip)]
    pub state_dir: PathBuf,
    /// Regenerable cache root (`/var/cache/dispatcher`). Derived from the
    /// deployment layout. Per-job build trees live under
    /// [`Config::work_root`]; see docs/design/deployment-layout.md.
    #[serde(skip)]
    pub cache_dir: PathBuf,
    /// Maximum number of concurrent worker subprocesses across all
    /// in-flight runs.
    #[serde(default = "default_max_parallel_builds")]
    pub max_parallel_builds: usize,
    /// Hex-encoded PASETO v4 public verification key. The matching
    /// secret stays offline; the daemon only verifies tokens.
    ///
    /// Read from `/var/lib/dispatcher/keys/auth.pub.hex`, never from this
    /// file: no key material is ever written into a TOML.
    #[serde(skip)]
    pub auth_verify_key_hex: String,
    /// Which [`WorkerHarness`] the daemon constructs. See
    /// [`WorkerMode`] for the trade-offs.
    ///
    /// [`WorkerHarness`]: crate::worker::WorkerHarness
    #[serde(default)]
    pub worker_mode: WorkerMode,
    /// Whether the worker runs [`autobuilder_core::run`] (fetch,
    /// build, repro gate, sign, publish). Default true. false makes every
    /// build job fail with 'worker pipeline disabled (worker_run_pipeline =
    /// false)' without building or publishing anything; compose jobs are
    /// unaffected.
    #[serde(default = "default_worker_run_pipeline")]
    pub worker_run_pipeline: bool,
    /// One entry per recipe registry the daemon knows about.
    ///
    /// Loaded from `/var/lib/dispatcher/topology.toml`, not from this
    /// file. The layout API rewrites the topology at runtime, so it lives
    /// where the daemon may write; see `docs/design/topology-store.md`.
    #[serde(skip)]
    pub registries: Vec<RegistryConfig>,
    /// One entry per stage repo. A repo's `realizes` names the registry
    /// it converges; exactly one realizer per registry is `primary`.
    /// Loaded from the topology, same as [`Config::registries`].
    #[serde(skip)]
    pub stage_repos: Vec<StageRepoConfig>,
    /// Buildroot stage repo for a scratch / closure-designer build, which
    /// names no target repo of its own. Registry builds no longer fall
    /// through here -- each resolves its own repo's floor (see
    /// `worker_pipeline::resolve_buildroot`, which dropped the registry
    /// tier when the inherited floor collapsed) -- so this is now purely the
    /// scratch floor, named accordingly. Defaults to `stage0` (the seed) for
    /// back-compat; after the seed transition this is the native base.
    /// Accepts the legacy key `default_buildroot_repo` on load.
    #[serde(default = "default_scratch_buildroot_repo", alias = "default_buildroot_repo")]
    pub scratch_buildroot_repo: String,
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
    /// to inspect a designer attempt's output. `None` means
    /// `<cache_dir>/scratch-repos`; see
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
    /// Builder garbage-collection policy for `<cache_dir>/work/` and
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
    /// Federated-upstream polling + cache-GC policy. Enabled by default;
    /// the section may be omitted entirely. See [`FederationConfig`].
    #[serde(default)]
    pub federation: FederationConfig,
    /// Composition drift sweep + image-store retention policy. Enabled by
    /// default; the section may be omitted entirely. See [`ComposeConfig`].
    #[serde(default)]
    pub compose: ComposeConfig,
    /// Public-repo TTLs and the heartbeat that keeps them fresh. The section
    /// may be omitted. See [`TrustConfig`].
    #[serde(default)]
    pub trust: TrustConfig,
    /// Where alerts go. The section may be omitted. See [`AlertsConfig`].
    #[serde(default)]
    pub alerts: AlertsConfig,
    /// What test hosts are told to rebuild. The section may be omitted.
    /// See [`ReproTestsConfig`].
    #[serde(default)]
    pub repro_tests: ReproTestsConfig,
    /// The test library and what package test hosts are handed. The section
    /// may be omitted. See [`PackageTestsConfig`].
    #[serde(default)]
    pub package_tests: PackageTestsConfig,
    /// The standing payload-eviction policy for published repos. Off unless
    /// enabled; the section may be omitted. See [`RetentionConfig`].
    #[serde(default)]
    pub retention: RetentionConfig,
    /// Gated directory holding one `<repo-name>.seed` file per publishing
    /// stage repo -- the hex Ed25519 seed that repo signs with.
    ///
    /// When set, this directory is **authoritative**: every native repo's
    /// [`StageRepoConfig::signing_key_seed_hex`] is resolved from it, and
    /// whatever the topology store or config file carried is discarded.
    /// That is what keeps trust material off the layout API's write path --
    /// installing or revoking a key is a filesystem act under whatever
    /// review the deployment imposes, never an API call. See
    /// `docs/design/topology-store.md`, "Trust material -- gated".
    ///
    /// Unset = legacy behaviour: keys come inline from the config file or
    /// the topology store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_key_dir: Option<PathBuf>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            socket_path,
            state_dir,
            cache_dir,
            max_parallel_builds,
            auth_verify_key_hex,
            worker_mode,
            worker_run_pipeline,
            registries,
            stage_repos,
            scratch_buildroot_repo,
            attestation_key_seed_hex,
            scratch_repo_root,
            license_reference_dir,
            seccomp_deny_action,
            gc,
            interrupt_retry_cap,
            converge,
            federation,
            compose,
            trust,
            alerts,
            repro_tests,
            package_tests,
            retention,
            trust_key_dir,
        } = self;
        f.debug_struct("Config")
            .field("socket_path", socket_path)
            .field("state_dir", state_dir)
            .field("cache_dir", cache_dir)
            .field("max_parallel_builds", max_parallel_builds)
            .field("auth_verify_key_hex", auth_verify_key_hex)
            .field("worker_mode", worker_mode)
            .field("worker_run_pipeline", worker_run_pipeline)
            .field("registries", registries)
            .field("stage_repos", stage_repos)
            .field("scratch_buildroot_repo", scratch_buildroot_repo)
            .field("attestation_key_seed_hex", &redacted(attestation_key_seed_hex))
            .field("scratch_repo_root", scratch_repo_root)
            .field("license_reference_dir", license_reference_dir)
            .field("seccomp_deny_action", seccomp_deny_action)
            .field("gc", gc)
            .field("interrupt_retry_cap", interrupt_retry_cap)
            .field("converge", converge)
            .field("federation", federation)
            .field("compose", compose)
            .field("trust", trust)
            .field("alerts", alerts)
            .field("repro_tests", repro_tests)
            .field("package_tests", package_tests)
            .field("retention", retention)
            .field("trust_key_dir", trust_key_dir)
            .finish()
    }
}

/// Where `repo`'s signing seed lives under a gated trust key directory.
pub fn signing_key_path(trust_key_dir: &Path, repo: &str) -> PathBuf {
    trust_key_dir.join(format!("{repo}.seed"))
}

/// Resolve every native repo's signing seed from `dir`, replacing whatever
/// the caller parsed. A repo with no seed file becomes keyless -- deleting
/// the file is how a key is revoked. Remote mirrors are never touched:
/// they are read-only and must not carry a key at all.
pub fn overlay_trust_keys(
    repos: &mut [StageRepoConfig],
    dir: Option<&Path>,
) -> Result<(), Error> {
    let Some(dir) = dir else { return Ok(()) };
    for s in repos.iter_mut().filter(|s| s.url.is_none()) {
        s.signing_key_seed_hex = read_trust_key(dir, &s.name)?;
    }
    Ok(())
}

/// The inverse of [`overlay_trust_keys`]: drop every seed a gated directory
/// would supply, so neither the topology store nor the generated
/// worker-facing config file ends up holding a second copy of the key.
/// Without this a revoked key would live on in the store.
pub fn strip_trust_keys(repos: &mut [StageRepoConfig], dir: Option<&Path>) {
    if dir.is_none() {
        return;
    }
    for s in repos.iter_mut().filter(|s| s.url.is_none()) {
        s.signing_key_seed_hex = None;
    }
}

fn read_trust_key(dir: &Path, repo: &str) -> Result<Option<String>, Error> {
    let path = signing_key_path(dir, repo);
    let meta = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Error::ConfigInvalid {
                message: format!("signing key {}: {e}", path.display()),
            });
        }
    };
    // Key material readable by anyone but the owner is a deployment bug, and
    // silently signing with it would hide that. Fail loud instead.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o077;
        if mode != 0 {
            return Err(Error::ConfigInvalid {
                message: format!(
                    "signing key {} is group/world accessible (mode {:04o}); chmod 600 it",
                    path.display(),
                    meta.permissions().mode() & 0o7777
                ),
            });
        }
    }
    let text = std::fs::read_to_string(&path).map_err(|e| Error::ConfigInvalid {
        message: format!("signing key {}: {e}", path.display()),
    })?;
    let seed = text.trim().to_ascii_lowercase();
    if seed.len() != 64 || !seed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::ConfigInvalid {
            message: format!(
                "signing key {} must be 64 hex characters (a 32-byte Ed25519 seed), got {} characters",
                path.display(),
                seed.len()
            ),
        });
    }
    Ok(Some(seed))
}

/// Read the image-store signing seed from the gated trust-key directory.
///
/// `<trust_key_dir>/images.seed`, under the same rules every repo seed
/// obeys: 0600, 64 hex characters, absent means no key. Deleting the file
/// is how the key is revoked -- installing or revoking is a filesystem act,
/// never an API call. See docs/design/topology-store.md, "Trust material
/// -- gated", and docs/design/image-store.md.
///
/// The name is deliberately not a repo name: images are not published into
/// a repo, and a repo called `images` must not end up signing them.
pub fn image_signing_seed(trust_key_dir: Option<&Path>) -> Result<Option<String>, Error> {
    match trust_key_dir {
        None => Ok(None),
        Some(dir) => read_trust_key(dir, IMAGE_SIGNING_KEY),
    }
}

/// Basename (minus `.seed`) of the image-store signing key.
pub const IMAGE_SIGNING_KEY: &str = "images";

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
    /// dispatches at most `max_in_flight - (convergence jobs in flight)`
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
    /// Automatic retries after the first attempt: a recipe gets 1 + N
    /// same-input attempts, then is suppressed (no further auto-retry)
    /// until its inputs change or an operator rebuilds. Low by default --
    /// "self-healing" must not decay into "silently retrying forever".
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

/// Composition-side scheduler policy: how often the daemon looks for
/// drifted compositions, how many it composes at once, how often it is
/// willing to recompose one, and how many builds of each it keeps.
///
/// This is *policy about composing*, which is why it lives in the
/// operator's `/etc/dispatcher/dispatch.toml` and not in a
/// `composition.toml`. A descriptor says what to compose; how often the
/// machine is willing to is a property of the machine, and burying it in
/// the descriptor would mean retuning the fleet's cadence by editing files
/// a maintainer archives in git. See docs/design/deployment-layout.md,
/// "/etc vs /var/lib -- who may write".
///
/// Every field defaults, so the `[compose]` section may be omitted whole.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ComposeConfig {
    /// Master switch for the background drift sweep. A manual
    /// `POST /api/v1/compositions/{name}/compose` still works when false;
    /// this only governs the automatic driver.
    #[serde(default = "default_compose_enabled")]
    pub enabled: bool,
    /// How often, in seconds, the sweep runs. The sweep also wakes on the
    /// event bus when a build completes, since a publish may have moved a
    /// closure -- so this is the floor on how stale a drift check can get,
    /// not the only time one happens.
    #[serde(default = "default_compose_interval_secs")]
    pub interval_secs: u64,
    /// Cap on compose jobs in flight at once. Low by default: a disk
    /// composition writes gigabytes and two at once mostly contend.
    #[serde(default = "default_compose_max_in_flight")]
    pub max_in_flight: usize,
    /// Minimum seconds between two builds of one composition.
    ///
    /// Drift seen inside the window is suppressed, never forgotten: the
    /// sweep is level-triggered, so the next pass past the window
    /// dispatches it. Without this a busy repo would recompose an image on
    /// every package publish that touches its closure, which for a 4 GiB
    /// disk image is most of a build host's day.
    #[serde(default = "default_compose_hold_off_secs")]
    pub hold_off_secs: u64,
    /// Seconds before retrying a composition whose last compose FAILED,
    /// doubling with each consecutive failure.
    ///
    /// Separate from `hold_off_secs` because they rate-limit opposite
    /// things: the hold-off spaces out *successful* republishes, and is
    /// keyed on the last published build -- which a failure never produces.
    /// Without this a composition that cannot compose has no brake at all.
    #[serde(default = "default_compose_retry_base_secs")]
    pub retry_base_secs: u64,
    /// Automatic retries after the first attempt: a composition gets 1 + N
    /// attempts against the same descriptor, then the sweep stops until the
    /// descriptor changes or an operator composes by hand. Low, because
    /// "self-healing" must not decay into "retrying forever".
    #[serde(default = "default_compose_max_auto_retries")]
    pub max_auto_retries: u32,
    /// Builds kept per composition before the sweep reaps the oldest.
    /// Per composition rather than global because artifacts differ by two
    /// orders of magnitude in size, and a global count would let one
    /// composition's cadence silently evict another's history.
    #[serde(default = "default_compose_keep_builds")]
    pub keep_builds: usize,
    /// Builds per composition whose test results are kept. A reaped build's
    /// runs stay, without their artifacts, so a composition's test history
    /// reaches back past the builds still on disk; never fewer than
    /// `keep_builds`.
    #[serde(default = "default_compose_keep_test_history")]
    pub keep_test_history: usize,
    /// The `pkg` binary a compose job execs.
    ///
    /// The daemon does not link the compose-* backends: it runs
    /// `pkg compose --composition=<file>`, which owns the authoritative
    /// descriptor parser and enters its own user namespace as uid 0. See
    /// docs/components/dispatcher.md, "Composition worker".
    #[serde(default = "default_pkg_binary")]
    pub pkg_binary: PathBuf,
    /// Wall-clock limit, in seconds, on `pkg compose --dry-run` (the sweep's
    /// closure resolve) and the `pkg --version` / `compose --help` probes.
    /// On expiry the process group is killed and the composition reads
    /// Unresolvable, so a stalled repo fetch cannot pin the sweep. 0 means
    /// no limit.
    #[serde(default = "default_compose_resolve_timeout_secs")]
    pub resolve_timeout_secs: u64,
    /// Wall-clock limit, in seconds, on one real `pkg compose`. On expiry
    /// the process group is killed and the job fails. 0 means no limit.
    #[serde(default = "default_compose_timeout_secs")]
    pub timeout_secs: u64,
    /// SBOM formats every image build emits beside its artifact: `spdx`,
    /// `cyclonedx`, or both. Empty emits none.
    ///
    /// Policy about publishing rather than about one image, so it lives here
    /// and not in a `composition.toml`: whether this machine ships a bill of
    /// materials with what it publishes is a property of the machine.
    #[serde(default = "default_compose_sbom")]
    pub sbom: Vec<String>,
    /// Whether every image build emits a licence report beside its artifact.
    #[serde(default = "default_compose_licenses")]
    pub licenses: bool,
    /// Whether each SBOM names every component's builder and links its
    /// signed provenance record: one record fetch per component.
    #[serde(default = "default_compose_sbom_provenance")]
    pub sbom_provenance: bool,
    /// The topology as `/etc/pkg/repos.d` drop-ins, `(file name, body)`, for a
    /// descriptor that names its repos. Filled by [`load_config`], never read
    /// from dispatch.toml.
    #[serde(skip)]
    pub topology_drop_ins: Vec<(String, String)>,
    /// Where those drop-ins are written, one directory per distinct set.
    #[serde(skip)]
    pub repos_dir_root: PathBuf,
}

impl Default for ComposeConfig {
    fn default() -> Self {
        ComposeConfig {
            enabled: default_compose_enabled(),
            interval_secs: default_compose_interval_secs(),
            max_in_flight: default_compose_max_in_flight(),
            hold_off_secs: default_compose_hold_off_secs(),
            retry_base_secs: default_compose_retry_base_secs(),
            max_auto_retries: default_compose_max_auto_retries(),
            keep_builds: default_compose_keep_builds(),
            keep_test_history: default_compose_keep_test_history(),
            pkg_binary: default_pkg_binary(),
            resolve_timeout_secs: default_compose_resolve_timeout_secs(),
            timeout_secs: default_compose_timeout_secs(),
            sbom: default_compose_sbom(),
            licenses: default_compose_licenses(),
            sbom_provenance: default_compose_sbom_provenance(),
            topology_drop_ins: Vec::new(),
            repos_dir_root: PathBuf::new(),
        }
    }
}

fn default_compose_enabled() -> bool {
    true
}

fn default_compose_interval_secs() -> u64 {
    300
}

fn default_compose_max_in_flight() -> usize {
    1
}

fn default_compose_hold_off_secs() -> u64 {
    3600
}

fn default_compose_retry_base_secs() -> u64 {
    3600
}

fn default_compose_max_auto_retries() -> u32 {
    3
}

fn default_compose_resolve_timeout_secs() -> u64 {
    600
}

fn default_compose_timeout_secs() -> u64 {
    7200
}

fn default_compose_keep_builds() -> usize {
    5
}

fn default_compose_keep_test_history() -> usize {
    100
}

/// Both, by default. They answer different asks -- SPDX is the procurement
/// and regulatory one, CycloneDX is what vulnerability tooling reads -- and
/// an image published without either cannot be audited after the fact.
fn default_compose_sbom() -> Vec<String> {
    vec!["spdx".to_string(), "cyclonedx".to_string()]
}

fn default_compose_licenses() -> bool {
    true
}

fn default_compose_sbom_provenance() -> bool {
    true
}

fn default_pkg_binary() -> PathBuf {
    PathBuf::from("/usr/bin/pkg")
}

/// Federated-upstream polling + cache policy. The daemon periodically
/// fetches each remote `[[stage_repos]]` (those with a `url`) into the
/// content-addressed upstream cache + its per-upstream view, and GCs blobs
/// no upstream references. Enabled by default; the whole `[federation]`
/// section may be omitted. See `dispatcher/src/base_sync.rs` and the
/// federation poll/GC loops.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct FederationConfig {
    /// Master switch. When false the daemon runs no upstream poll and no
    /// cache GC (the `dispatch base-sync` CLI still works as a one-shot).
    #[serde(default = "default_federation_enabled")]
    pub enabled: bool,
    /// How often, in seconds, to poll each remote upstream for updates
    /// (a cheap `timestamp.json` version check; a full fetch only when it
    /// advanced). Default hourly.
    #[serde(default = "default_federation_poll_interval_secs")]
    pub poll_interval_secs: u64,
    /// How often, in seconds, to sweep the upstream cache for blobs no
    /// current upstream references. Default daily.
    #[serde(default = "default_federation_gc_interval_secs")]
    pub gc_interval_secs: u64,
    /// Grace period, in days, before an unreferenced cache blob is reaped
    /// (an upstream that briefly drops then re-adds a package should not
    /// pay a re-download). Default 14.
    #[serde(default = "default_federation_retention_days")]
    pub retention_days: u32,
    /// Disk-pressure floor for the cache, in bytes: when free space on the
    /// cache filesystem is below this, unreferenced blobs are reaped ahead
    /// of the retention grace, oldest first. `0` disables the backstop.
    /// Default 20 GiB.
    #[serde(default = "default_federation_min_free_bytes")]
    pub min_free_bytes: u64,
}

impl Default for FederationConfig {
    fn default() -> Self {
        FederationConfig {
            enabled: default_federation_enabled(),
            poll_interval_secs: default_federation_poll_interval_secs(),
            gc_interval_secs: default_federation_gc_interval_secs(),
            retention_days: default_federation_retention_days(),
            min_free_bytes: default_federation_min_free_bytes(),
        }
    }
}

fn default_federation_enabled() -> bool {
    true
}

fn default_federation_poll_interval_secs() -> u64 {
    3600
}

fn default_federation_gc_interval_secs() -> u64 {
    86400
}

fn default_federation_retention_days() -> u32 {
    14
}

fn default_federation_min_free_bytes() -> u64 {
    20 * 1024 * 1024 * 1024
}

/// docs/design/trust.md, "Freshness". The TTLs apply to every repo the
/// dispatcher signs, so a publish and the heartbeat never disagree.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrustConfig {
    #[serde(default = "default_timestamp_ttl_secs")]
    pub timestamp_ttl_secs: u64,
    #[serde(default = "default_metadata_ttl_secs")]
    pub metadata_ttl_secs: u64,
    /// `0` disables the heartbeat loop.
    #[serde(default = "default_heartbeat_interval_secs")]
    pub heartbeat_interval_secs: u64,
    #[serde(default = "default_root_expiry_warn_days")]
    pub root_expiry_warn_days: u64,
    /// Public repo base URLs whose published `metadata/timestamp.json` is probed.
    #[serde(default)]
    pub probe_urls: Vec<String>,
    #[serde(default = "default_probe_interval_secs")]
    pub probe_interval_secs: u64,
}

impl Default for TrustConfig {
    fn default() -> Self {
        TrustConfig {
            timestamp_ttl_secs: default_timestamp_ttl_secs(),
            metadata_ttl_secs: default_metadata_ttl_secs(),
            heartbeat_interval_secs: default_heartbeat_interval_secs(),
            root_expiry_warn_days: default_root_expiry_warn_days(),
            probe_urls: Vec::new(),
            probe_interval_secs: default_probe_interval_secs(),
        }
    }
}

/// Ten years: past this a TTL or warning window is a typo, and the
/// `SystemTime` arithmetic on it can overflow.
const TRUST_SPAN_CAP_SECS: u64 = 10 * 365 * 86_400;

impl TrustConfig {
    /// A zero TTL signs already-expired metadata, and a heartbeat at half
    /// the timestamp TTL or slower trips the probe every cycle.
    pub fn validate(&self) -> Result<(), Error> {
        let bad = |message: String| Err(Error::ConfigInvalid { message: format!("[trust] {message}") });
        for (key, v) in [("timestamp_ttl_secs", self.timestamp_ttl_secs), ("metadata_ttl_secs", self.metadata_ttl_secs)] {
            if v == 0 || v > TRUST_SPAN_CAP_SECS {
                return bad(format!("{key} = {v} must be 1..={TRUST_SPAN_CAP_SECS}"));
            }
        }
        if self.root_expiry_warn_days > TRUST_SPAN_CAP_SECS / 86_400 {
            return bad(format!(
                "root_expiry_warn_days = {} must be at most {}",
                self.root_expiry_warn_days,
                TRUST_SPAN_CAP_SECS / 86_400
            ));
        }
        if self.heartbeat_interval_secs != 0 && self.heartbeat_interval_secs >= self.timestamp_ttl_secs / 2 {
            return bad(format!(
                "heartbeat_interval_secs = {} must be under half of timestamp_ttl_secs ({}), or 0",
                self.heartbeat_interval_secs, self.timestamp_ttl_secs
            ));
        }
        Ok(())
    }

    pub fn freshness(&self) -> repo_server::Freshness {
        repo_server::Freshness {
            timestamp_ttl: std::time::Duration::from_secs(self.timestamp_ttl_secs),
            metadata_ttl: std::time::Duration::from_secs(self.metadata_ttl_secs),
        }
    }
}

fn default_timestamp_ttl_secs() -> u64 {
    4 * 86_400
}

fn default_metadata_ttl_secs() -> u64 {
    365 * 86_400
}

fn default_heartbeat_interval_secs() -> u64 {
    6 * 3600
}

fn default_root_expiry_warn_days() -> u64 {
    90
}

fn default_probe_interval_secs() -> u64 {
    3600
}

/// Alert delivery. Unset `ntfy_url` means alerts are logged only.
#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AlertsConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ntfy_url: Option<String>,
    /// A file holding a bearer token, kept out of this TOML like every secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ntfy_token_file: Option<PathBuf>,
}

/// What `GET /api/v1/repro-tests/next` hands test hosts, and when.
/// docs/design/repro-testing.md, "Choosing what to rebuild". Every field
/// defaults, so the section may be omitted.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReproTestsConfig {
    /// First retest delay after a non-reproduced result; doubles per
    /// consecutive one.
    #[serde(default = "default_repro_retest_after_secs")]
    pub retest_after_secs: u64,
    #[serde(default = "default_repro_retest_max_secs")]
    pub retest_max_secs: u64,
    /// Most of one answer that may be retests, 0.0 to 1.0.
    #[serde(default)]
    pub retest_share: Share,
    /// Builds estimated to take longer are never handed out.
    #[serde(default = "default_repro_max_build_secs")]
    pub max_build_secs: u64,
    /// Package names never handed out.
    #[serde(default)]
    pub exclude: Vec<String>,
}

impl Default for ReproTestsConfig {
    fn default() -> Self {
        ReproTestsConfig {
            retest_after_secs: default_repro_retest_after_secs(),
            retest_max_secs: default_repro_retest_max_secs(),
            retest_share: Share::default(),
            max_build_secs: default_repro_max_build_secs(),
            exclude: Vec::new(),
        }
    }
}

/// A fraction in a config that must stay `Eq`: compared by its bits, and
/// clamped to 0.0..=1.0 where it is read.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Share(pub f64);

impl Share {
    pub fn get(self) -> f64 {
        if self.0.is_nan() { 0.0 } else { self.0.clamp(0.0, 1.0) }
    }
}

impl Default for Share {
    fn default() -> Self {
        Share(0.5)
    }
}

impl PartialEq for Share {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

impl Eq for Share {}

fn default_repro_retest_after_secs() -> u64 {
    6 * 3600
}

fn default_repro_retest_max_secs() -> u64 {
    7 * 86400
}

fn default_repro_max_build_secs() -> u64 {
    3600
}

/// The test library the dispatcher reads `index.json` from, and what
/// `GET /api/v1/package-tests/next` hands test hosts.
/// docs/design/package-test-results.md. Every field defaults; without
/// `library_url` and `library_key` `next` answers 503.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTestsConfig {
    /// The library's base URL; `index.json` and `index.json.sig` are read
    /// from under it. Empty is unset.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub library_url: String,
    /// The library's ed25519 public key, 64 hex. Empty is unset.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub library_key: String,
    #[serde(default = "default_library_refresh_secs")]
    pub library_refresh_secs: u64,
    /// Where closure stores are served. Empty: no closure classes.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub closure_stores_url: String,
    /// Where stage repos are served, a repo at `<repos>/<path>` under
    /// `<repos_url><path>/`. Empty: the library URL's origin.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repos_url: String,
    #[serde(default = "default_rdep_cap")]
    pub rdep_cap: u32,
    /// Most of one answer that may be inputs-changed or recheck, 0.0 to 1.0.
    #[serde(default = "default_recheck_share")]
    pub recheck_share: Share,
    #[serde(default = "default_recheck_hours_per_day")]
    pub recheck_hours_per_day: u64,
    #[serde(default = "default_recheck_base_days")]
    pub recheck_base_days: u64,
    #[serde(default = "default_recheck_common_days")]
    pub recheck_common_days: u64,
    #[serde(default = "default_confirm_after_secs")]
    pub confirm_after_secs: u64,
    #[serde(default = "default_confirm_max_secs")]
    pub confirm_max_secs: u64,
    /// Subjects estimated to take longer are never handed out.
    #[serde(default = "default_package_max_secs")]
    pub max_secs: u64,
    /// Package names never handed out.
    #[serde(default)]
    pub exclude: Vec<String>,
}

impl Default for PackageTestsConfig {
    fn default() -> Self {
        PackageTestsConfig {
            library_url: String::new(),
            library_key: String::new(),
            library_refresh_secs: default_library_refresh_secs(),
            closure_stores_url: String::new(),
            repos_url: String::new(),
            rdep_cap: default_rdep_cap(),
            recheck_share: default_recheck_share(),
            recheck_hours_per_day: default_recheck_hours_per_day(),
            recheck_base_days: default_recheck_base_days(),
            recheck_common_days: default_recheck_common_days(),
            confirm_after_secs: default_confirm_after_secs(),
            confirm_max_secs: default_confirm_max_secs(),
            max_secs: default_package_max_secs(),
            exclude: Vec::new(),
        }
    }
}

impl PackageTestsConfig {
    /// The keys `next` needs that are not set, in the order the doc names them.
    pub fn missing_library_keys(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.library_url.is_empty() {
            out.push("library_url");
        }
        if self.library_key.is_empty() {
            out.push("library_key");
        }
        out
    }

    pub fn validate(&self) -> Result<(), Error> {
        let bad = |message: String| Err(Error::ConfigInvalid { message: format!("[package_tests] {message}") });
        if !self.library_key.is_empty()
            && (self.library_key.len() != 64 || hex::decode(&self.library_key).is_err())
        {
            return bad("library_key must be the library's ed25519 public key, 64 hex".into());
        }
        if !self.library_url.is_empty() && !self.library_url.starts_with("http://") && !self.library_url.starts_with("https://") {
            return bad(format!("library_url '{}' must be an http(s) URL", self.library_url));
        }
        if self.library_refresh_secs == 0 {
            return bad("library_refresh_secs must be at least 1".into());
        }
        if self.confirm_after_secs == 0 || self.confirm_max_secs < self.confirm_after_secs {
            return bad("confirm_after_secs must be at least 1 and at most confirm_max_secs".into());
        }
        Ok(())
    }
}

/// docs/components/dispatcher.md, "Repo retention". The timer is off unless
/// `enabled`; `dry_run` plans and gc-plans without writing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default = "default_retention_interval_secs")]
    pub interval_secs: u64,
    #[serde(default = "default_retention_interval_secs")]
    pub gc_min_age_secs: u64,
    #[serde(default, rename = "repo")]
    pub repos: Vec<RetentionRepoConfig>,
    /// Set by `load_config`: `blessed-bases.list` in the config directory.
    #[serde(skip)]
    pub blessed_list: Option<PathBuf>,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        RetentionConfig {
            enabled: false,
            dry_run: false,
            interval_secs: default_retention_interval_secs(),
            gc_min_age_secs: default_retention_interval_secs(),
            repos: Vec::new(),
            blessed_list: None,
        }
    }
}

/// One repo the timer manages: the selectors of `dispatch-tui retain`, with
/// the age relative to each pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionRepoConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_before_root: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub older_than_days: Option<u64>,
    #[serde(default)]
    pub no_provenance: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buildroot_below: Option<u32>,
    #[serde(default)]
    pub superseded: bool,
    #[serde(default = "default_retention_keep")]
    pub keep: usize,
    #[serde(default = "default_retention_budget")]
    pub budget: String,
}

impl RetentionRepoConfig {
    fn selects(&self) -> bool {
        self.signed_before_root.is_some()
            || self.older_than_days.is_some()
            || self.no_provenance
            || self.buildroot_below.is_some()
    }

    /// The policy as one line, for the log and the TUI.
    pub fn describe(&self) -> String {
        let mut what = Vec::new();
        if let Some(n) = self.signed_before_root {
            what.push(format!("signed by a key only roots before {n} enroll"));
        }
        if let Some(d) = self.older_than_days {
            what.push(format!("published over {d} days ago"));
        }
        if self.no_provenance {
            what.push("no provenance".to_string());
        }
        if let Some(g) = self.buildroot_below {
            what.push(format!("built below Buildroot-{g}"));
        }
        if what.is_empty() {
            what.push("every superseded build".to_string());
        }
        format!("{}; keep {}, budget {} per pass", what.join(" and "), self.keep, self.budget)
    }
}

impl RetentionConfig {
    pub fn validate(&self) -> Result<(), Error> {
        let bad = |message: String| Err(Error::ConfigInvalid { message: format!("[retention] {message}") });
        if self.interval_secs == 0 {
            return bad("interval_secs must be at least 1".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for r in &self.repos {
            if !seen.insert(r.name.as_str()) {
                return bad(format!("{} is named twice", r.name));
            }
            if !r.selects() && !r.superseded {
                return bad(format!(
                    "{}: name a selector (signed_before_root, older_than_days, no_provenance, \
                     buildroot_below), or superseded = true",
                    r.name
                ));
            }
            if r.signed_before_root.is_some_and(|n| n < 2) {
                return bad(format!("{}: signed_before_root must be at least 2", r.name));
            }
            if let Err(e) = repo_server::parse_budget(&r.budget) {
                return bad(format!("{}: {e}", r.name));
            }
        }
        Ok(())
    }
}

fn default_retention_interval_secs() -> u64 {
    86_400
}

fn default_retention_keep() -> usize {
    2
}

fn default_retention_budget() -> String {
    "50G".to_string()
}

fn default_library_refresh_secs() -> u64 {
    300
}

fn default_rdep_cap() -> u32 {
    20
}

fn default_recheck_share() -> Share {
    Share(0.25)
}

fn default_recheck_hours_per_day() -> u64 {
    4
}

fn default_recheck_base_days() -> u64 {
    7
}

fn default_recheck_common_days() -> u64 {
    30
}

fn default_confirm_after_secs() -> u64 {
    3600
}

fn default_confirm_max_secs() -> u64 {
    7 * 86_400
}

fn default_package_max_secs() -> u64 {
    3600
}

/// Reclamation policy for per-job builder work directories and logs.
///
/// Succeeded jobs are pure derived output (their artefacts are already
/// published), so their `work/<job-id>/` tree is reaped eagerly the
/// moment the job finishes and again by the sweep. Failed jobs are the
/// novel-failure debugging trees: a failed `work/<job-id>/` survives
/// only while it is BOTH within the most-recent `max_kept_failures`
/// failures AND younger than `work_retention_days`; whichever bound
/// trips first makes it reapable. A scratch-class run's Succeeded tree is
/// kept for review on the same two bounds, with `max_kept_scratch` as its
/// count. Per-job logs in `<state_dir>/logs/`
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
    /// Cap on retained Succeeded scratch-class work dirs (designer closure
    /// members, scratch dispatches). Beyond the most-recent N, by
    /// `finished_at`, they are reapable regardless of age.
    #[serde(default = "default_max_kept_scratch")]
    pub max_kept_scratch: usize,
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
            max_kept_scratch: default_max_kept_scratch(),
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

fn default_max_kept_scratch() -> usize {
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
    /// Per-job build trees: `<cache_dir>/work`. Regenerable, so it sits on
    /// the cache filesystem and not next to the SQLite store -- a build tree
    /// is ~1 GB and `rm -rf`ing the cache root must cost only rebuild time.
    pub fn work_root(&self) -> PathBuf {
        self.cache_dir.join("work")
    }

    /// Composition descriptors: `<state_dir>/../compositions`, i.e.
    /// `/var/lib/dispatcher/compositions`.
    ///
    /// Derived the same way [`Self::scratch_repo_root`] derives the scratch
    /// repo root, because `state_dir` is `<data-root>/state` and the
    /// descriptors are a sibling of it, not a child. Falls back to a child
    /// when `state_dir` has no parent, which only a test path produces.
    pub fn compositions_root(&self) -> PathBuf {
        self.sibling_of_state("compositions")
    }

    /// The published image store: `/var/lib/dispatcher/images`. Sibling of
    /// `repos/`, deliberately not inside it -- see
    /// docs/design/image-store.md, "Why not inside the repo".
    pub fn images_root(&self) -> PathBuf {
        self.sibling_of_state("images")
    }

    /// Image test results: `/var/lib/dispatcher/test-results`, beside the
    /// image store and, unlike it, never web-served. See
    /// docs/design/image-testing.md.
    pub fn test_results_root(&self) -> PathBuf {
        self.sibling_of_state(crate::image_tests::RESULTS_DIR)
    }

    /// Reproducibility test results: `/var/lib/dispatcher/repro-results`,
    /// never web-served. See docs/design/repro-testing.md.
    pub fn repro_results_root(&self) -> PathBuf {
        self.sibling_of_state(crate::repro_tests::RESULTS_DIR)
    }

    /// Package test results: `/var/lib/dispatcher/package-results`, never
    /// web-served. See docs/design/package-test-results.md.
    pub fn package_results_root(&self) -> PathBuf {
        self.sibling_of_state(crate::package_tests::RESULTS_DIR)
    }

    fn sibling_of_state(&self, name: &str) -> PathBuf {
        self.state_dir
            .parent()
            .map(|p| p.join(name))
            .unwrap_or_else(|| self.state_dir.join(name))
    }

    /// Where sandbox launches create their `pivot_root` scratch
    /// mountpoint: `<cache_dir>/sandbox`.
    ///
    /// Deliberately a sibling of `work/`, not a child. The mountpoint is
    /// live for the duration of a build, and the GC treats every entry in
    /// the work root as a job id -- an orphan there is reapable, so a
    /// sweep under disk pressure could pull a running build's new root out
    /// from under it. It also must not be left on `/tmp`: that is a tmpfs
    /// with a fixed inode cap, and exhausting it fails every concurrent
    /// sandbox launch with ENOSPC while the volume reports free bytes.
    pub fn sandbox_scratch_root(&self) -> PathBuf {
        self.cache_dir.join("sandbox")
    }

    /// Resolve the scratch-publish root: [`Config::scratch_repo_root`]
    /// when set, else `<cache_dir>/scratch-repos`. Never under the published
    /// repos tree, which has to mirror without per-job debris appearing in it.
    pub fn resolved_scratch_repo_root(&self) -> PathBuf {
        self.scratch_repo_root
            .clone()
            .unwrap_or_else(|| self.cache_dir.join("scratch-repos"))
    }

    /// The stage repo scratch / closure-designer builds floor on: the repo
    /// flagged [`StageRepoConfig::scratch_floor`], else the legacy
    /// `scratch_buildroot_repo` scalar. [`normalize_scratch_floor`] seeds the
    /// flag from the scalar at load, so after load the two agree; a graph-editor
    /// move then repoints the flag alone. See `worker_pipeline::resolve_buildroot`.
    pub fn scratch_floor_repo(&self) -> &str {
        self.stage_repos
            .iter()
            .find(|s| s.scratch_floor)
            .map(|s| s.name.as_str())
            .unwrap_or(&self.scratch_buildroot_repo)
    }

    /// The primary realizing repo of `registry` (the one with
    /// `primary = true`). The target when a caller names no repo.
    pub fn primary_repo(&self, registry: &str) -> Option<&StageRepoConfig> {
        primary_repo_for(&self.stage_repos, registry)
    }

    /// Cross-field validation run after parse. Every registry must have
    /// exactly one realizing repo marked `primary` (the target for
    /// callers that name no repo). Zero is a footgun (no default target,
    /// nothing to resolve the floor chain against); more than one is ambiguous.
    /// A repo whose `realizes` names an unknown registry is also flagged
    /// -- it would silently never converge.
    pub fn validate(&self) -> Result<(), Error> {
        self.trust.validate()?;
        self.package_tests.validate()?;
        self.retention.validate()?;
        validate_topology(&self.registries, &self.stage_repos)
    }

}

/// The transitive floor chain of `target_repo`: the repo it floors on
/// (`buildroot_repo`), then that repo's floor, down to a floorless
/// foundation -- returned nearest-floor-first as repo roots. This is the
/// available-package closure a build resolves its deps against on a
/// floors-only node, where the lower layers are federated floor repos reached
/// by walking `buildroot_repo` edges transitively -- no registries are needed
/// on the consumer.
///
/// `target_repo`'s own root is excluded (the build has its own stage/store).
/// Cycle-guarded: a self/loop floor stops the walk rather than spinning.
pub fn floor_chain_roots(stage_repos: &[StageRepoConfig], target_repo: &str) -> Vec<PathBuf> {
    floor_chain(stage_repos, target_repo).into_iter().map(|r| r.root.clone()).collect()
}

fn floor_chain<'a>(stage_repos: &'a [StageRepoConfig], target_repo: &str) -> Vec<&'a StageRepoConfig> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut cur = stage_repos
        .iter()
        .find(|s| s.name == target_repo)
        .and_then(|s| s.buildroot_repo.as_deref());
    while let Some(name) = cur {
        if !seen.insert(name) {
            break;
        }
        let Some(repo) = stage_repos.iter().find(|s| s.name == name) else {
            break;
        };
        out.push(repo);
        cur = repo.buildroot_repo.as_deref();
    }
    out
}

/// The transitive floor chain of `target_repo` as repo NAMES, nearest-first --
/// the same walk as [`floor_chain_roots`], for callers that publish the chain
/// order by name (a repo's pins pointer lists its floor chain so a client can
/// order its own layering from the repos rather than being told it out of
/// band). Empty for a floorless foundation repo.
pub fn floor_chain_names(stage_repos: &[StageRepoConfig], target_repo: &str) -> Vec<String> {
    floor_chain(stage_repos, target_repo).into_iter().map(|r| r.name.clone()).collect()
}

/// Every stage repo that realizes `registry` (its `realizes` field), from
/// bare config slices (so both [`Config`] and the API's `AppState`, which
/// holds the slices but not a whole `Config`, share one implementation).
/// Config order is preserved. Empty when no repo realizes the registry.
pub fn repos_realizing_for<'a>(
    stage_repos: &'a [StageRepoConfig],
    registry: &str,
) -> Vec<&'a StageRepoConfig> {
    stage_repos
        .iter()
        .filter(|s| s.realizes.as_deref() == Some(registry))
        .collect()
}

/// The primary realizing repo of `registry`: the one that both realizes
/// it and sets `primary = true`. `None` when no such repo is configured
/// (a state [`Config::validate`] rejects at load). If more than one is
/// marked primary the first in config order wins here; validation flags
/// the ambiguity separately.
pub fn primary_repo_for<'a>(
    stage_repos: &'a [StageRepoConfig],
    registry: &str,
) -> Option<&'a StageRepoConfig> {
    stage_repos
        .iter()
        .find(|s| s.primary && s.realizes.as_deref() == Some(registry))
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

/// The mutable slice of a [`Config`]: the registry/repo topology. Held
/// behind an `RwLock` at runtime (see [`SharedTopology`]) so the layout
/// API can hot-swap it without a restart. Registries and stage repos are
/// swapped as one unit so a reader never sees a torn (registries,
/// stage_repos) pair -- e.g. a new realizer without its registry.
#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Topology {
    #[serde(default)]
    pub registries: Vec<RegistryConfig>,
    #[serde(default)]
    pub stage_repos: Vec<StageRepoConfig>,
}

impl Topology {
    pub fn from_config(config: &Config) -> Self {
        Topology {
            registries: config.registries.clone(),
            stage_repos: config.stage_repos.clone(),
        }
    }

    /// Same invariants as [`Config::validate`], checked on the topology
    /// alone -- the layout mutation API validates a candidate `Topology`
    /// before swapping it in.
    pub fn validate(&self) -> Result<(), Error> {
        validate_topology(&self.registries, &self.stage_repos)
    }
}

/// Names become key-file names (`<keys>/<repo>.seed`) and lookup keys, so
/// they are a plain charset, unique, and never the image key's own name.
fn validate_names(registries: &[RegistryConfig], stage_repos: &[StageRepoConfig]) -> Result<(), Error> {
    fn check(kind: &str, name: &str) -> Result<(), Error> {
        let ok = name.len() <= 64
            && name.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if ok {
            return Ok(());
        }
        Err(Error::ConfigInvalid {
            message: format!(
                "{kind} name '{name}' must be 1-64 of [A-Za-z0-9._-], starting with a letter or digit"
            ),
        })
    }
    let mut seen = std::collections::BTreeSet::new();
    for s in stage_repos {
        check("stage repo", &s.name)?;
        if s.name == IMAGE_SIGNING_KEY {
            return Err(Error::ConfigInvalid {
                message: format!("stage repo name '{IMAGE_SIGNING_KEY}' is reserved for the image-signing key"),
            });
        }
        if !seen.insert(s.name.as_str()) {
            return Err(Error::ConfigInvalid { message: format!("duplicate stage repo name '{}'", s.name) });
        }
        for (field, path) in [("root", &s.root), ("trust_root_path", &s.trust_root_path)] {
            if !path.is_absolute() {
                return Err(Error::ConfigInvalid {
                    message: format!("stage repo '{}': {field} {} is not absolute", s.name, path.display()),
                });
            }
        }
    }
    for r in registries {
        check("registry", &r.name)?;
    }
    Ok(())
}

/// The topology invariants, shared by load-time [`Config::validate`] and
/// the layout API's write-time check: the floor chain is acyclic and
/// registry names are unique, every registry has exactly
/// one primary realizer, every `realizes` resolves, and a remote federated
/// mirror (`url`) is floors-only -- it carries no signing key, no `realizes`,
/// and is never a `primary` realizer (it is read-only, so it can be neither a
/// publish target nor a registry's realization; its only edge is the floor it
/// stands on and the repos that floor on it).
pub fn validate_topology(
    registries: &[RegistryConfig],
    stage_repos: &[StageRepoConfig],
) -> Result<(), Error> {
    validate_names(registries, stage_repos)?;

    // Floor edges (`buildroot_repo`) form the dependency substrate: a build's
    // overlay closure is the transitive floor chain, so the edges must be
    // acyclic, and every edge must land on a repo that exists (a dangling one
    // would silently truncate the floor convergence computes against).
    for s in stage_repos {
        if let Some(floor) = s.buildroot_repo.as_deref() {
            if !stage_repos.iter().any(|o| o.name == floor) {
                return Err(Error::ConfigInvalid {
                    message: format!("stage repo '{}' floors on unknown repo '{floor}'", s.name),
                });
            }
        }
    }
    for s in stage_repos {
        let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        seen.insert(s.name.as_str());
        let mut cur = s.buildroot_repo.as_deref();
        while let Some(name) = cur {
            if !seen.insert(name) {
                return Err(Error::ConfigInvalid {
                    message: format!(
                        "stage repo '{}' has a cyclic floor chain (revisits '{name}')",
                        s.name
                    ),
                });
            }
            cur = stage_repos
                .iter()
                .find(|o| o.name == name)
                .and_then(|o| o.buildroot_repo.as_deref());
        }
    }

    // A floor chain may not cross between two different streams. Crossing into
    // a STREAM-LESS repo is normal and permanent: a fork stays rooted at
    // whatever buildroot generation was active when it forked, and buildroot
    // repos belong to no stream. Crossing between two streams is not, for two
    // reasons that compound. One product line's reproducibility would ride on
    // another's churn, so a GC in the rolling stream breaks an LTS rebuild.
    // And the floor chain is what `with_floor_chain_edges` publishes as the
    // consume edge, so the mistake would ship as a SIGNED cross-stream
    // layering claim -- which clients obey in preference to their own
    // configuration. Refusing here is the last point where a human is present.
    for s in stage_repos {
        let Some(stream) = s.stream.as_deref() else {
            continue;
        };
        for floor in floor_chain_names(stage_repos, &s.name) {
            let other = stage_repos.iter().find(|o| o.name == floor);
            let Some(other_stream) = other.and_then(|o| o.stream.as_deref()) else {
                continue;
            };
            if other_stream != stream {
                return Err(Error::ConfigInvalid {
                    message: format!(
                        "stage repo '{}' (stream '{stream}') floors on '{floor}' \
                         (stream '{other_stream}'): a floor chain must not cross \
                         between two streams. Fork the floor into '{stream}' and \
                         repoint `buildroot_repo`, or clear the stream on one of them \
                         if it is meant to be shared infrastructure.",
                        s.name
                    ),
                });
            }
        }
    }

    // Registry names are unique. (The consume-graph gate used to catch this;
    // with the graph gone, check it directly.)
    let mut seen_reg: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for r in registries {
        if !seen_reg.insert(r.name.as_str()) {
            return Err(Error::ConfigInvalid {
                message: format!("duplicate registry name '{}'", r.name),
            });
        }
    }

    for reg in registries {
        let realizers = repos_realizing_for(stage_repos, &reg.name);
        // A registry with no realizers is a draft -- inert (nothing realizes
        // it, so nothing builds or resolves against it) until a repo is
        // created to realize it. A *realized* registry must have exactly one
        // primary. This is what lets a registry be created standalone before
        // its first realizing repo exists.
        if realizers.is_empty() {
            continue;
        }
        let primaries = realizers.iter().filter(|s| s.primary).count();
        if primaries != 1 {
            return Err(Error::ConfigInvalid {
                message: format!(
                    "realized registry '{}' must have exactly one realizing stage repo with `primary = true`, found {} (of {} realizing repos)",
                    reg.name,
                    primaries,
                    realizers.len()
                ),
            });
        }
    }
    for s in stage_repos {
        if let Some(reg) = s.realizes.as_deref() {
            if !registries.iter().any(|r| r.name == reg) {
                return Err(Error::ConfigInvalid {
                    message: format!(
                        "stage repo '{}' realizes unknown registry '{}'",
                        s.name, reg
                    ),
                });
            }
            // A repo that realizes a registry is a build TARGET, and every
            // build needs a floor to stand on. Without this, a missing floor
            // silently falls through to the global `scratch_buildroot_repo`
            // -- builds succeed against a floor nobody named, which is the
            // hardest kind of wrong to notice. Floorlessness is meaningful
            // only for a foundation repo (Seed, a blessed native base): it
            // realizes nothing, so nothing is ever built into it.
            if s.buildroot_repo.is_none() {
                return Err(Error::ConfigInvalid {
                    message: format!(
                        "stage repo '{}' realizes registry '{}' but has no `buildroot_repo`: \
                         only a repo that realizes nothing may be floorless",
                        s.name, reg
                    ),
                });
            }
        }
        if s.url.is_none() && s.payloads == PayloadSync::OnDemand {
            return Err(Error::ConfigInvalid {
                message: format!(
                    "stage repo '{}' sets `payloads = \"on-demand\"` but has no `url`: only a \
                     federated repo has a peer to fetch payloads from",
                    s.name
                ),
            });
        }
        if let Some(url) = s.url.as_deref() {
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err(Error::ConfigInvalid {
                    message: format!(
                        "stage repo '{}' url must be http:// or https:// (got '{}')",
                        s.name, url
                    ),
                });
            }
            // A url-backed repo is a REMOTE federated mirror: read-only, its
            // TUF metadata rolled by the upstream peer, synced locally and
            // used only as a floor. It is floors-only -- a local signing key,
            // a `realizes` binding, or `primary` all imply it is a publish
            // target or a registry's realization, which a read-only mirror
            // can never be.
            if s.signing_key_seed_hex.is_some() {
                return Err(Error::ConfigInvalid {
                    message: format!(
                        "stage repo '{}' is a remote federated mirror (has `url`) but also \
                         carries `signing_key_seed_hex`: a remote mirror is read-only and \
                         must never be a publish target. Drop the signing key (to keep it a \
                         consumed base) or the url (to make it a local publish repo).",
                        s.name
                    ),
                });
            }
            // realizes / primary / watch on a url repo are not rejected here:
            // they are COERCED off by `normalize_federated_repos` at every
            // load and apply, so a live store carrying the pre-floors-only
            // shape self-heals instead of failing to boot. The layout API
            // refuses new attempts to set them (`federated_floors_only`).
        }
    }

    // At most one repo is the scratch floor -- the single default floor for
    // scratch/designer builds that name no target repo. Zero is valid (the
    // resolver falls back to the `scratch_buildroot_repo` scalar); two or more
    // is ambiguous. `normalize_scratch_floor` seeds exactly one from the scalar
    // at load, and the set-scratch-floor layout op moves it atomically.
    let scratch_floors: Vec<&str> =
        stage_repos.iter().filter(|s| s.scratch_floor).map(|s| s.name.as_str()).collect();
    if scratch_floors.len() > 1 {
        return Err(Error::ConfigInvalid {
            message: format!(
                "at most one stage repo may be the scratch floor (`scratch_floor = true`), found {}: {}",
                scratch_floors.len(),
                scratch_floors.join(", ")
            ),
        });
    }
    Ok(())
}

/// Shared, hot-swappable [`Topology`] handle. `std::sync::RwLock` (not
/// tokio): every reader clones out or finishes under the guard within a
/// single statement -- the guard is never held across an `.await`.
pub type SharedTopology = std::sync::Arc<std::sync::RwLock<Topology>>;

/// The registry references no stage repo directly. Which repos
/// realize it is declared repo-side (`StageRepoConfig::realizes`),
/// and exactly one of those is the primary (`StageRepoConfig::primary`)
/// -- the target when a caller names none (ad-hoc jobs, closed-check
/// default, the floor-chain root). See [`primary_repo_for`] /
/// [`repos_realizing_for`] and the load-time validation in
/// [`Config::validate`].
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegistryConfig {
    pub name: String,
    pub git_url: String,
    pub local_path: PathBuf,
    /// The build mode convergence dispatches this registry's recipes in;
    /// `Bootstrap` also turns on the closed-set preflight.
    #[serde(default = "default_mode")]
    pub default_mode: BuildMode,
    /// The designer closure that watcher-filed candidates for THIS registry
    /// route into -- upstream bumps, CVE bumps, ABI rebuilds. A bump for a
    /// recipe in this registry lands here, never in a floored registry's
    /// closure (a `common` recipe's bump must target `common`, not `base`).
    /// A watcher resolves it via the watched repo's `realizes` edge:
    /// repo -> registry -> this closure. Absent means the default
    /// `<name>-bumps`, so a fresh registry routes out of the box; set it
    /// explicitly to match an existing closure name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure: Option<String>,
}

impl RegistryConfig {
    /// The closure watcher-filed candidates for this registry route into:
    /// the explicit [`closure`](Self::closure) or the default `<name>-bumps`.
    pub fn closure(&self) -> String {
        self.closure.clone().unwrap_or_else(|| format!("{}-bumps", self.name))
    }
}

pub(crate) fn default_mode() -> BuildMode {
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

/// How much of a federated (`url`) repo `base-sync` copies into its view.
/// See docs/design/deployment-layout.md, "Bringing one up".
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PayloadSync {
    /// Every build-relevant manifest and its payload, at sync.
    #[default]
    Mirror,
    /// Every build-relevant manifest at sync; a payload only when a build
    /// installs its package (`crate::floor_fetch`).
    OnDemand,
}

fn is_mirror(p: &PayloadSync) -> bool {
    *p == PayloadSync::Mirror
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct StageRepoConfig {
    pub name: String,
    pub root: PathBuf,
    /// Upstream URL when this repo is a REMOTE base consumed from a
    /// federated peer (e.g. `http://pc-dad.lan:8082/Buildroot-2.5/`).
    /// When set, `root` is the local mirror directory that
    /// [`crate::sync_all`] (the `dispatch base-sync` subcommand)
    /// populates by TUF-verifying the upstream and copying its signed
    /// `pkgs/`+`data/` verbatim; `trust_root_path` pins the upstream's
    /// `1.root.json`. When `None`, this is a local repo written by the
    /// publisher, unchanged from the pre-federation behavior. The build
    /// path never distinguishes the two: it reads `root` as a local
    /// repo either way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// With `url`: whether `base-sync` mirrors payloads or leaves each to be
    /// fetched when a build installs it. Meaningless without a `url`.
    #[serde(default, skip_serializing_if = "is_mirror")]
    pub payloads: PayloadSync,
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
    /// Whether this repo is the **primary** realization of the registry
    /// it `realizes`: the target chosen when a caller names no repo (ad-hoc
    /// jobs, closed-check default, floor-chain resolution). Exactly one
    /// realizing repo per registry must set this; the load-time check in
    /// [`Config::validate`] enforces it. A repo that realizes nothing
    /// leaves it `false`.
    #[serde(default)]
    pub primary: bool,
    /// The stage repo this one floors on when it is a build target,
    /// overriding the realized registry's `buildroot_repo`. This is what
    /// lets the legs of one registry floor differently: `Buildroot-2.1`
    /// floors on `Buildroot-1.5` while `Buildroot-2.2` floors on
    /// `Buildroot-2.1`, both realizing the one `buildroot` registry.
    /// `None` means fall back to the registry's `buildroot_repo` (the
    /// single-leg case). See [`crate::worker_pipeline`] `resolve_buildroot`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buildroot_repo: Option<String>,
    /// The product line this repo belongs to (`Sandcastle`, `Khufu`). `None`
    /// is shared infrastructure -- a buildroot generation, the imported seed,
    /// a scratch repo -- and is neutral: it never conflicts with any stream.
    ///
    /// Routing, not trust, so it lives in the live topology store. What it
    /// gates is which repos may share a floor chain, and which of them reach
    /// a client in the published consume edge. Repo names stay globally
    /// unique (`Sandcastle-Base`, not `Base`) because the topology is a flat
    /// map keyed by name; this field is the fact a consumer checks a chain
    /// against, and is not derived from the name -- `Buildroot-3.2` is not a
    /// repo in a stream called `Buildroot`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
    /// Per-watcher opt-out flags. Default `true`: the repo is watched
    /// (subject to each watcher's own eligibility -- these AND onto it, so
    /// a seed/floor repo that a watcher already skips stays skipped). Set a
    /// flag `false` to exclude this repo from that watcher explicitly.
    /// upstream-watcher gates recipes whose registry's primary realizer is
    /// this repo; cve/bump-watcher gate this repo directly. See
    /// docs/design/topology-layout-api.md.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub watch_upstream: bool,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub watch_cve: bool,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub watch_bump: bool,
    /// Malware scanning (the fourth ingest criterion). Unlike the three
    /// above -- which gate *watchers* -- this gates designer's malware
    /// scan and promotion gate for recipes whose registry this repo
    /// primarily realizes. `false` opts the repo out of the criterion
    /// entirely: no pre-build scan, and promotion is not blocked on one.
    /// See docs/design/malware.md.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub watch_malware: bool,
    /// The single repo that scratch / closure-designer builds -- which name no
    /// target repo of their own -- floor on. At most one repo across the
    /// topology carries this; the graph editor moves it during a buildroot
    /// generation rollover, live, replacing a hand-edit + restart of the
    /// top-level `scratch_buildroot_repo` scalar. Legacy configs seed it from
    /// that scalar via [`normalize_scratch_floor`]. When no repo carries it,
    /// `resolve_buildroot` falls back to the scalar. See
    /// docs/design/topology-store.md.
    #[serde(default, skip_serializing_if = "is_false")]
    pub scratch_floor: bool,
}

impl std::fmt::Debug for StageRepoConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            name,
            root,
            url,
            payloads,
            trust_root_path,
            retention_days,
            kind,
            signing_key_seed_hex,
            realizes,
            primary,
            buildroot_repo,
            stream,
            watch_upstream,
            watch_cve,
            watch_bump,
            watch_malware,
            scratch_floor,
        } = self;
        f.debug_struct("StageRepoConfig")
            .field("name", name)
            .field("root", root)
            .field("url", url)
            .field("payloads", payloads)
            .field("trust_root_path", trust_root_path)
            .field("retention_days", retention_days)
            .field("kind", kind)
            .field("signing_key_seed_hex", &redacted(signing_key_seed_hex))
            .field("realizes", realizes)
            .field("primary", primary)
            .field("buildroot_repo", buildroot_repo)
            .field("stream", stream)
            .field("watch_upstream", watch_upstream)
            .field("watch_cve", watch_cve)
            .field("watch_bump", watch_bump)
            .field("watch_malware", watch_malware)
            .field("scratch_floor", scratch_floor)
            .finish()
    }
}

fn redacted(seed: &Option<String>) -> Option<&'static str> {
    seed.as_ref().map(|_| "<redacted>")
}

/// Hand-written rather than derived so `..Default::default()` means what a
/// config file omitting those keys means. A derived `Default` would give
/// `retention_days = 0` and every `watch_*` false, silently disagreeing with
/// the `serde(default = ..)` on the same fields.
impl Default for StageRepoConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            root: PathBuf::new(),
            url: None,
            payloads: PayloadSync::Mirror,
            trust_root_path: PathBuf::new(),
            retention_days: default_retention_days(),
            kind: StageRepoKind::default(),
            signing_key_seed_hex: None,
            realizes: None,
            primary: false,
            buildroot_repo: None,
            stream: None,
            watch_upstream: true,
            watch_cve: true,
            watch_bump: true,
            watch_malware: true,
            scratch_floor: false,
        }
    }
}

fn default_true() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_true(b: &bool) -> bool {
    *b
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(b: &bool) -> bool {
    !*b
}

fn default_retention_days() -> u32 {
    30
}

/// No default. It used to be `"stage0"`, which pointed every deployment
/// without a bootstrap seed -- every federated consumer node -- at a repo
/// that does not exist. An unset fallback now surfaces as a hard error
/// naming the missing repo rather than a silently floorless build.
fn default_scratch_buildroot_repo() -> String {
    String::new()
}

/// Read the daemon's configuration for a deployment layout.
///
/// Three sources, each owning what it should:
///
///   - `/etc/dispatcher/dispatch.toml` -- operator policy. Read-only to
///     the daemon; carries no paths, no topology and no key material.
///   - `/var/lib/dispatcher/topology.toml` -- registries and stage repos.
///     Machine-written; absent means an empty topology, which is what a
///     freshly installed system has until `dispatch init` seeds one.
///   - `/var/lib/dispatcher/keys/` -- trust material, as files.
///
/// Every path in the returned [`Config`] comes from `layout`.
pub fn load_config(layout: &deploy_env::Layout) -> Result<Config, Error> {
    let path = layout.config_file("dispatch.toml");
    let mut cfg = parse_config_file(&path)?;

    cfg.socket_path = layout.socket("api");
    cfg.state_dir = layout.state();
    cfg.cache_dir = layout.cache();
    cfg.trust_key_dir = Some(layout.keys());

    let topology_path = layout.topology();
    let topology = load_topology(&topology_path)?;
    cfg.registries = topology.registries;
    cfg.stage_repos = topology.stage_repos;

    cfg.auth_verify_key_hex = dispatch_token::keyfile::resolve_verify_key(&layout.keys())
        .map_err(|message| Error::ConfigInvalid { message })?;

    // Both the daemon and every subprocess worker come through here, so the
    // gated trust directory wins over whatever the topology carried.
    overlay_trust_keys(&mut cfg.stage_repos, cfg.trust_key_dir.as_deref())?;
    normalize_federated_repos(&mut cfg.stage_repos);
    let scratch = cfg.scratch_buildroot_repo.clone();
    normalize_scratch_floor(&mut cfg.stage_repos, &scratch);
    cfg.compose.topology_drop_ins = crate::worker_compose::render_drop_ins(&cfg.stage_repos);
    cfg.compose.repos_dir_root = layout.state().join("compose-repos.d");
    cfg.retention.blessed_list = Some(layout.config_file("blessed-bases.list"));
    cfg.validate()?;
    Ok(cfg)
}

fn parse_config_file(path: &Path) -> Result<Config, Error> {
    let bytes = std::fs::read(path).map_err(|source| Error::ConfigRead {
        path: path.display().to_string(),
        source,
    })?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::ConfigInvalid {
        message: format!("config {} is not valid UTF-8", path.display()),
    })?;
    toml::from_str(text).map_err(|source| Error::ConfigParse {
        path: path.display().to_string(),
        source: Box::new(source),
    })
}

/// Read the machine-written topology. An absent file is an empty
/// topology, not an error: that is a freshly installed system before
/// `dispatch init` has seeded one.
pub fn load_topology(path: &Path) -> Result<Topology, Error> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Topology::default()),
        Err(source) => {
            return Err(Error::ConfigRead {
                path: path.display().to_string(),
                source,
            });
        }
    };
    toml::from_str(&text).map_err(|source| Error::ConfigParse {
        path: path.display().to_string(),
        source: Box::new(source),
    })
}

/// Coerce every remote federated mirror (a repo carrying a `url`) to its
/// floors-only shape: read-only, synced from an upstream peer, a floor for
/// others and nothing more. It realizes no registry, is no registry's
/// primary, and is never watched. This is coercion, not rejection, on
/// purpose: a live store may already carry `realizes`/`primary`/watch on a
/// federated node (the pre-floors-only shape), and the daemon must boot and
/// self-heal against it rather than fail `validate()` at startup. The layout
/// API refuses *new* attempts to set these on a url-bearing repo
/// (`federated_floors_only`), so the editor gets a clear error; existing
/// state is cleaned here. Watch flags default `true`, so omitting them reads
/// as watched -- forcing them off makes the model match regardless of what
/// the config file or store carried.
pub fn normalize_federated_repos(stage_repos: &mut [StageRepoConfig]) {
    for s in stage_repos.iter_mut().filter(|s| s.url.is_some()) {
        s.realizes = None;
        s.primary = false;
        s.watch_upstream = false;
        s.watch_cve = false;
        s.watch_bump = false;
    }
}

/// Seed the per-repo scratch-floor flag from the legacy top-level
/// `scratch_buildroot_repo` scalar: if no repo carries `scratch_floor` and the
/// scalar names a repo present here, flag it. Idempotent, and returns `true`
/// only when it changed something so a caller can persist the one-time seed.
/// Once any repo carries the flag -- set here or moved via the graph editor --
/// the scalar is vestigial; `resolve_buildroot` reads the flag first and only
/// falls back to the scalar when nothing carries it.
pub fn normalize_scratch_floor(stage_repos: &mut [StageRepoConfig], scalar: &str) -> bool {
    if stage_repos.iter().any(|s| s.scratch_floor) {
        return false;
    }
    if let Some(s) = stage_repos.iter_mut().find(|s| s.name == scalar) {
        s.scratch_floor = true;
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with(state_dir: PathBuf, scratch: Option<PathBuf>) -> Config {
        Config {
            socket_path: PathBuf::from("/x/api.sock"),
            state_dir,
            cache_dir: PathBuf::from("/x/cache"),
            max_parallel_builds: 1,
            worker_mode: WorkerMode::Noop,
            auth_verify_key_hex: "00".repeat(32),
            worker_run_pipeline: false,
            registries: vec![],
            stage_repos: vec![],
            scratch_buildroot_repo: "stage0".into(),
            attestation_key_seed_hex: None,
            scratch_repo_root: scratch,
            license_reference_dir: None,
            seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
            gc: GcConfig::default(),
            interrupt_retry_cap: default_interrupt_retry_cap(),
            trust: Default::default(),
            alerts: Default::default(),
            repro_tests: Default::default(),
            package_tests: Default::default(),
            retention: Default::default(),
            converge: ConvergeConfig::default(),
            compose: crate::config::ComposeConfig::default(),
            federation: FederationConfig::default(),
            trust_key_dir: None,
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

    /// Per-job build trees are ~1 GB and regenerable, so they belong on the
    /// cache filesystem. They were built under `state_dir` for long enough
    /// to fill the durable volume while the cache volume sat idle, and
    /// nothing caught it because both roots resolved from the same field.
    /// Pin the split: `work_root` tracks `cache_dir` and never `state_dir`.
    #[test]
    fn work_root_is_under_cache_dir_not_state_dir() {
        let mut cfg = cfg_with(PathBuf::from("/var/lib/dispatcher/state"), None);
        cfg.cache_dir = PathBuf::from("/var/cache/dispatcher");
        assert_eq!(cfg.work_root(), PathBuf::from("/var/cache/dispatcher/work"));
        assert!(!cfg.work_root().starts_with(&cfg.state_dir));
    }

    /// The sandbox pivot scratch must leave /tmp: it is a tmpfs with a
    /// fixed inode cap, and a build floor that exhausts it fails every
    /// concurrent sandbox launch with ENOSPC on a volume reporting free
    /// bytes. It must also stay out of the work root, whose entries the
    /// GC reads as job ids and reaps.
    /// The federated-base blob cache is re-fetchable, so it is regenerable
    /// and belongs on the cache volume -- `rm -rf /var/cache/dispatcher` has
    /// to cost only refetch time, per docs/design/deployment-layout.md. It
    /// also has to match `deploy_env::Layout::upstream_cache`, which
    /// dispatch-web resolves independently to find the same tree.
    #[test]
    fn upstream_blob_cache_is_on_the_cache_volume() {
        let cache = PathBuf::from("/var/cache/dispatcher");
        assert_eq!(
            crate::base_sync::cache_root_for(&cache),
            deploy_env::Layout::system().upstream_cache(),
        );
    }

    #[test]
    fn sandbox_scratch_root_is_in_cache_and_outside_the_work_root() {
        let mut cfg = cfg_with(PathBuf::from("/var/lib/dispatcher/state"), None);
        cfg.cache_dir = PathBuf::from("/var/cache/dispatcher");
        assert_eq!(
            cfg.sandbox_scratch_root(),
            PathBuf::from("/var/cache/dispatcher/sandbox"),
        );
        assert!(!cfg.sandbox_scratch_root().starts_with(cfg.work_root()));
        assert!(!cfg.sandbox_scratch_root().starts_with(std::env::temp_dir()));
    }

    #[test]
    fn resolved_scratch_repo_root_defaults_to_cache_and_outside_the_repos_tree() {
        let mut cfg = cfg_with(PathBuf::from("/var/lib/dispatcher/state"), None);
        cfg.cache_dir = PathBuf::from("/var/cache/dispatcher");
        assert_eq!(
            cfg.resolved_scratch_repo_root(),
            deploy_env::Layout::system().scratch_repos(),
        );
        assert!(!cfg
            .resolved_scratch_repo_root()
            .starts_with(deploy_env::Layout::system().repos()));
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

    fn reg(name: &str) -> RegistryConfig {
        RegistryConfig {
            name: name.into(),
            git_url: "https://example.invalid/r".into(),
            local_path: PathBuf::from("/tmp").join(name),
            default_mode: default_mode(),
            closure: None,
        }
    }

    fn stage(name: &str, root: &str) -> StageRepoConfig {
        StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false,
            name: name.into(),
            root: PathBuf::from(root),
            url: None,
            trust_root_path: PathBuf::from("/tmp/trust"),
            retention_days: default_retention_days(),
            kind: StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: None,
            primary: false,
            buildroot_repo: None,
            ..Default::default()
        }
    }

    fn write_key(dir: &Path, repo: &str, body: &str) -> PathBuf {
        let p = signing_key_path(dir, repo);
        std::fs::write(&p, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        p
    }

    #[test]
    fn a_gated_key_dir_overrides_whatever_the_caller_parsed() {
        let dir = tempfile::tempdir().unwrap();
        let seed = "ab".repeat(32);
        write_key(dir.path(), "Base", &format!("{seed}\n"));

        let mut repos = vec![stage("Base", "/r/Base"), stage("Common", "/r/Common")];
        // A stale inline key must not survive: the directory is authoritative,
        // so a repo with no key file there is keyless, full stop.
        repos[1].signing_key_seed_hex = Some("cd".repeat(32));

        overlay_trust_keys(&mut repos, Some(dir.path())).expect("overlay");

        assert_eq!(repos[0].signing_key_seed_hex.as_deref(), Some(seed.as_str()));
        assert_eq!(repos[1].signing_key_seed_hex, None);
    }

    #[test]
    fn no_key_dir_leaves_inline_keys_alone() {
        let mut repos = vec![stage("Base", "/r/Base")];
        repos[0].signing_key_seed_hex = Some("ab".repeat(32));
        overlay_trust_keys(&mut repos, None).expect("overlay");
        assert!(repos[0].signing_key_seed_hex.is_some());
    }

    #[test]
    fn a_remote_mirror_is_never_given_a_key() {
        let dir = tempfile::tempdir().unwrap();
        write_key(dir.path(), "Mirror", &"ab".repeat(32));

        let mut repos = vec![stage("Mirror", "/r/Mirror")];
        repos[0].url = Some("https://example.invalid/repo".into());
        overlay_trust_keys(&mut repos, Some(dir.path())).expect("overlay");

        // A mirror carrying a key is a validation error elsewhere; the overlay
        // must not be the thing that creates that state.
        assert_eq!(repos[0].signing_key_seed_hex, None);
    }

    #[test]
    fn a_malformed_key_file_fails_loud_rather_than_publishing_unsigned() {
        let dir = tempfile::tempdir().unwrap();
        write_key(dir.path(), "Base", "not-hex\n");
        let mut repos = vec![stage("Base", "/r/Base")];
        let err = overlay_trust_keys(&mut repos, Some(dir.path())).unwrap_err();
        assert!(err.to_string().contains("64 hex characters"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_world_readable_key_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = write_key(dir.path(), "Base", &"ab".repeat(32));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();

        let mut repos = vec![stage("Base", "/r/Base")];
        let err = overlay_trust_keys(&mut repos, Some(dir.path())).unwrap_err();
        assert!(err.to_string().contains("group/world accessible"), "{err}");
    }

    #[test]
    fn strip_clears_only_when_a_key_dir_is_configured() {
        let mut repos = vec![stage("Base", "/r/Base")];
        repos[0].signing_key_seed_hex = Some("ab".repeat(32));

        strip_trust_keys(&mut repos, None);
        assert!(repos[0].signing_key_seed_hex.is_some());

        strip_trust_keys(&mut repos, Some(Path::new("/t/keys")));
        assert_eq!(repos[0].signing_key_seed_hex, None);
    }

    #[test]
    fn watch_flags_default_true_and_a_false_survives_a_toml_round_trip() {
        // Absent flags parse as true (watch-by-default).
        let parsed: StageRepoConfig =
            toml::from_str("name = \"R\"\nroot = \"/r\"\ntrust_root_path = \"/t\"\n")
                .expect("parse minimal");
        assert!(parsed.watch_upstream && parsed.watch_cve && parsed.watch_bump);

        // A false flag is emitted (skip_serializing_if only skips the true
        // default) and parses back to false.
        let mut s = stage("R", "/r");
        s.watch_bump = false;
        let toml = toml::to_string(&s).expect("serialize");
        assert!(toml.contains("watch_bump = false"), "{toml}");
        assert!(!toml.contains("watch_upstream"), "true flags omitted: {toml}");
        let back: StageRepoConfig = toml::from_str(&toml).expect("reparse");
        assert!(!back.watch_bump && back.watch_upstream && back.watch_cve);
    }

    /// A stage repo realizing `realizes`; `primary` marks it the primary.
    /// Carries a floor because validation requires one of any repo that
    /// realizes a registry -- only a foundation repo may be floorless.
    fn stage_realizing(name: &str, root: &str, realizes: &str, primary: bool) -> StageRepoConfig {
        let mut s = stage(name, root);
        s.realizes = Some(realizes.into());
        s.primary = primary;
        s.buildroot_repo = Some("Buildroot-1.5".into());
        s
    }

    fn layered_config() -> Config {
        let mut c = cfg_with(PathBuf::from("/x/state"), None);
        c.registries = vec![reg("base"), reg("common")];
        c.stage_repos = vec![
            stage_realizing("Base", "/data/repo/Base", "base", true),
            stage_realizing("Common", "/data/repo/Common", "common", true),
            // The floor stage_realizing names; a floor must land on a repo.
            stage("Buildroot-1.5", "/data/repo/Buildroot-1.5"),
        ];
        c
    }

    #[test]
    fn realizing_set_is_realizes_only_primary_selects_one() {
        let mut c = layered_config();
        // buildroot registry realized by two legs: 2.1 (primary) + 2.2.
        c.registries.push(reg("buildroot"));
        c.stage_repos
            .push(stage_realizing("Buildroot-2.1", "/data/repo/Buildroot-2.1", "buildroot", true));
        c.stage_repos
            .push(stage_realizing("Buildroot-2.2", "/data/repo/Buildroot-2.2", "buildroot", false));

        let names: Vec<&str> =
            repos_realizing_for(&c.stage_repos, "buildroot").iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["Buildroot-2.1", "Buildroot-2.2"]);
        // The primary is the one flagged, not merely the first realizer.
        assert_eq!(c.primary_repo("buildroot").map(|s| s.name.as_str()), Some("Buildroot-2.1"));
        // A single-repo registry's realizing set is just its one repo.
        let base: Vec<&str> =
            repos_realizing_for(&c.stage_repos, "base").iter().map(|s| s.name.as_str()).collect();
        assert_eq!(base, vec!["Base"]);
        // Unknown registry: no realizing repos, no primary.
        assert!(repos_realizing_for(&c.stage_repos, "ghost").is_empty());
        assert!(c.primary_repo("ghost").is_none());
        // The whole thing validates: one primary per registry.
        assert!(c.validate().is_ok(), "{:?}", c.validate());
    }

    #[test]
    fn validate_rejects_zero_or_multiple_primaries() {
        let mut c = layered_config();
        c.registries.push(reg("buildroot"));
        // No primary among buildroot's realizers -> rejected.
        c.stage_repos
            .push(stage_realizing("Buildroot-2.1", "/r/2.1", "buildroot", false));
        c.stage_repos
            .push(stage_realizing("Buildroot-2.2", "/r/2.2", "buildroot", false));
        assert!(c.validate().is_err(), "zero primaries must fail");

        // Two primaries -> also rejected.
        c.stage_repos[3].primary = true;
        c.stage_repos[4].primary = true;
        assert!(c.validate().is_err(), "two primaries must fail");

        // Exactly one -> ok.
        c.stage_repos[4].primary = false;
        assert!(c.validate().is_ok(), "{:?}", c.validate());
    }

    #[test]
    fn validate_allows_a_draft_registry_then_requires_a_primary_once_realized() {
        let mut c = layered_config();
        // A brand-new registry with no realizing repo yet is a valid draft.
        c.registries.push(reg("extras"));
        assert!(
            c.validate().is_ok(),
            "draft registry (0 realizers) must be valid: {:?}",
            c.validate()
        );
        // Add a realizer but leave it non-primary: now it must have a primary.
        c.stage_repos
            .push(stage_realizing("Extras", "/r/extras", "extras", false));
        assert!(
            c.validate().is_err(),
            "a realized registry with no primary must fail"
        );
        // Promote it -> valid again.
        c.stage_repos.last_mut().unwrap().primary = true;
        assert!(c.validate().is_ok(), "{:?}", c.validate());
    }

    /// Turn `layered_config`'s Base into a floors-only remote mirror: url set,
    /// realizes/primary cleared (so `base` becomes an inert draft registry).
    fn make_base_a_mirror(c: &mut Config) {
        c.stage_repos[0].url = Some("http://peer.example/Base/".into());
        c.stage_repos[0].realizes = None;
        c.stage_repos[0].primary = false;
    }

    #[test]
    fn validate_rejects_remote_mirror_carrying_a_signing_key() {
        let mut c = layered_config();
        // Base becomes a remote federated mirror (url set, no signing key):
        // a legitimate consumed base -- validates.
        make_base_a_mirror(&mut c);
        assert!(
            c.validate().is_ok(),
            "remote mirror without a signing key is a valid consumed base: {:?}",
            c.validate()
        );
        // A signing key on a remote mirror configures it as a publish target
        // (read-only repo) -- contradictory, rejected.
        c.stage_repos[0].signing_key_seed_hex = Some("ab".repeat(32));
        assert!(
            c.validate().is_err(),
            "remote mirror carrying a signing key must be rejected"
        );
    }

    #[test]
    fn normalize_coerces_a_federated_mirror_to_floors_only() {
        // layered_config's Base realizes `base` as primary. Give it a url (the
        // pre-floors-only shape a live store may carry) and normalize: realizes,
        // primary, and watch flags all come off, and the result validates.
        let mut c = layered_config();
        c.stage_repos[0].url = Some("http://peer.example/Base/".into());
        normalize_federated_repos(&mut c.stage_repos);
        assert_eq!(c.stage_repos[0].realizes, None);
        assert!(!c.stage_repos[0].primary);
        assert!(
            !c.stage_repos[0].watch_upstream
                && !c.stage_repos[0].watch_cve
                && !c.stage_repos[0].watch_bump
        );
        assert!(c.validate().is_ok(), "{:?}", c.validate());
    }

    #[test]
    fn registry_closure_defaults_to_name_bumps_and_honors_explicit() {
        let mut r = reg("dev");
        assert_eq!(r.closure(), "dev-bumps", "default is <name>-bumps");
        r.closure = Some("dev-custom".into());
        assert_eq!(r.closure(), "dev-custom", "explicit wins");
    }

    #[test]
    fn floor_chain_walks_buildroot_edges_nearest_first() {
        let mut repos = vec![
            stage("stage-dev", "/r/stage-dev"),
            stage("Common", "/r/Common"),
            stage("Base", "/r/Base"),
            stage("Buildroot-2.5", "/r/Buildroot-2.5"),
        ];
        repos[0].buildroot_repo = Some("Common".into());
        repos[1].buildroot_repo = Some("Base".into());
        repos[2].buildroot_repo = Some("Buildroot-2.5".into());
        // Buildroot-2.5 is floorless (the foundation).
        let roots = floor_chain_roots(&repos, "stage-dev");
        assert_eq!(
            roots,
            vec![
                PathBuf::from("/r/Common"),
                PathBuf::from("/r/Base"),
                PathBuf::from("/r/Buildroot-2.5"),
            ]
        );
        // A floorless target has an empty closure.
        assert!(floor_chain_roots(&repos, "Buildroot-2.5").is_empty());
    }

    #[test]
    fn floor_chain_names_mirrors_roots_nearest_first() {
        let mut repos = vec![
            stage("stage-dev", "/r/stage-dev"),
            stage("Common", "/r/Common"),
            stage("Base", "/r/Base"),
        ];
        repos[0].buildroot_repo = Some("Common".into());
        repos[1].buildroot_repo = Some("Base".into());
        assert_eq!(floor_chain_names(&repos, "stage-dev"), vec!["Common", "Base"]);
        assert!(floor_chain_names(&repos, "Base").is_empty(), "a floorless repo has no chain");
    }

    #[test]
    fn debug_redacts_signing_and_attestation_seeds() {
        let mut c = layered_config();
        c.attestation_key_seed_hex = Some("aa11".repeat(16));
        c.stage_repos[0].signing_key_seed_hex = Some("bb22".repeat(16));
        let topo = Topology { registries: c.registries.clone(), stage_repos: c.stage_repos.clone() };
        for out in [format!("{c:?}"), format!("{topo:?}")] {
            assert!(!out.contains("aa11aa11") && !out.contains("bb22bb22"), "{out}");
            assert!(out.contains("<redacted>") && out.contains("Base"), "{out}");
        }
    }

    #[test]
    fn floor_chain_stops_at_a_missing_floor() {
        let mut repos = vec![stage("A", "/r/A"), stage("B", "/r/B")];
        repos[0].buildroot_repo = Some("B".into());
        repos[1].buildroot_repo = Some("Gone".into());
        assert_eq!(floor_chain_roots(&repos, "A"), vec![PathBuf::from("/r/B")]);
        assert_eq!(floor_chain_names(&repos, "A"), vec!["B"]);
        assert!(floor_chain_names(&repos, "Unknown").is_empty());
    }

    #[test]
    fn floor_chain_is_cycle_guarded() {
        let mut repos = vec![stage("A", "/r/A"), stage("B", "/r/B")];
        repos[0].buildroot_repo = Some("B".into());
        repos[1].buildroot_repo = Some("A".into());
        // A -> B -> A: the guard stops after visiting each once.
        let roots = floor_chain_roots(&repos, "A");
        assert_eq!(roots, vec![PathBuf::from("/r/B"), PathBuf::from("/r/A")]);
    }

    #[test]
    fn normalize_leaves_local_repos_untouched() {
        // A local (no-url) realizer keeps its realizes/primary/watch.
        let mut repos = vec![stage("Base", "/r/Base"), stage_realizing("Local", "/r/Local", "dev", true)];
        repos[0].url = Some("http://peer.example/Base/".into());
        normalize_federated_repos(&mut repos);
        assert!(!repos[0].watch_upstream && repos[0].realizes.is_none() && !repos[0].primary);
        assert_eq!(repos[1].realizes.as_deref(), Some("dev"));
        assert!(repos[1].primary && repos[1].watch_upstream);
    }

    /// A repo that realizes a registry is a build target, so it must name a
    /// floor. Floorlessness means "foundation": nothing is built into it.
    /// Without this rule a missing floor silently falls through to the global
    /// `scratch_buildroot_repo` and builds succeed against a floor nobody
    /// named.
    #[test]
    fn validate_requires_a_floor_of_any_repo_that_realizes() {
        let mut c = layered_config();
        // Base realizes `base`; drop its floor -> rejected.
        c.stage_repos[0].buildroot_repo = None;
        let err = c.validate().expect_err("realizing repo must have a floor");
        assert!(
            err.to_string().contains("no `buildroot_repo`"),
            "unexpected error: {err}"
        );

        // Detach it and the same floorless repo is fine: it realizes nothing,
        // so nothing is ever built into it.
        c.stage_repos[0].realizes = None;
        c.stage_repos[0].primary = false;
        assert!(c.validate().is_ok(), "{:?}", c.validate());
    }

    #[test]
    fn validate_rejects_realizes_unknown_registry() {
        let mut c = layered_config();
        c.stage_repos
            .push(stage_realizing("Ghostly", "/r/ghost", "no-such-registry", false));
        assert!(c.validate().is_err(), "realizing an unknown registry must fail");
    }

    #[test]
    fn validate_rejects_unsafe_reserved_and_duplicate_names() {
        for bad in ["images", "../x", "a/b", "", ".hidden", "sp ace"] {
            let mut c = layered_config();
            c.stage_repos[1].name = bad.into();
            assert!(c.validate().is_err(), "stage repo name {bad:?} must be refused");
        }
        let mut c = layered_config();
        c.stage_repos[1].name = "Base".into();
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("duplicate stage repo name 'Base'"), "{err}");

        let mut c = layered_config();
        c.registries.push(reg("bad/name"));
        assert!(c.validate().is_err(), "registry names take the same charset");
    }

    #[test]
    fn validate_rejects_a_dangling_floor_and_relative_paths() {
        let mut c = layered_config();
        c.stage_repos[0].buildroot_repo = Some("Typo-1.0".into());
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("floors on unknown repo 'Typo-1.0'"), "{err}");

        let mut c = layered_config();
        c.stage_repos[0].root = PathBuf::from("repo/Base");
        assert!(c.validate().unwrap_err().to_string().contains("root repo/Base is not absolute"));
        let mut c = layered_config();
        c.stage_repos[0].trust_root_path = PathBuf::from("Base.root.json");
        assert!(c.validate().unwrap_err().to_string().contains("trust_root_path"));
    }

    #[test]
    fn validate_rejects_a_cyclic_floor_chain() {
        let mut c = layered_config();
        // Base floors on Buildroot-1.5 (see stage_realizing); make Buildroot-1.5
        // floor back on Base -> a cycle.
        c.stage_repos.last_mut().unwrap().buildroot_repo = Some("Base".into());
        let err = c.validate().expect_err("a cyclic floor chain must be rejected");
        assert!(format!("{err:?}").contains("cyclic floor chain"), "{err:?}");
    }


    // Two product lines must not share a floor chain: one stream's GC would
    // break the other's rebuild, and the mistake would ship as a signed
    // cross-stream consume edge that clients obey over their own config.
    #[test]
    fn validate_rejects_a_floor_chain_that_crosses_two_streams() {
        let mut khufu = stage("Khufu-Common", "/data/repo/Khufu-Common");
        khufu.stream = Some("Khufu".into());
        khufu.buildroot_repo = Some("Sandcastle-Base".into());
        let mut sandcastle = stage("Sandcastle-Base", "/data/repo/Sandcastle-Base");
        sandcastle.stream = Some("Sandcastle".into());

        let err = validate_topology(&[], &[khufu, sandcastle])
            .expect_err("a floor chain across two streams must be rejected");
        let msg = format!("{err:?}");
        assert!(msg.contains("must not cross"), "{msg}");
        assert!(msg.contains("Khufu") && msg.contains("Sandcastle"), "{msg}");
    }

    // A fork stays rooted at whatever buildroot generation was active when it
    // forked, and buildroot repos belong to no stream. That crossing is the
    // normal, permanent shape -- rejecting it would make a fork unexpressible.
    #[test]
    fn validate_allows_a_streamed_repo_to_floor_on_a_streamless_one() {
        let mut base = stage("Khufu-Base", "/data/repo/Khufu-Base");
        base.stream = Some("Khufu".into());
        base.buildroot_repo = Some("Buildroot-3.2".into());
        let buildroot = stage("Buildroot-3.2", "/data/repo/Buildroot-3.2");
        assert!(buildroot.stream.is_none());

        validate_topology(&[], &[base, buildroot]).expect("a stream-less floor is shared infra");
    }

    // The guard walks the TRANSITIVE chain, not just the immediate floor --
    // otherwise one intermediate hop hides the crossing.
    #[test]
    fn validate_rejects_a_cross_stream_floor_two_hops_down() {
        let mut top = stage("Khufu-Common", "/data/repo/Khufu-Common");
        top.stream = Some("Khufu".into());
        top.buildroot_repo = Some("Khufu-Base".into());
        let mut mid = stage("Khufu-Base", "/data/repo/Khufu-Base");
        mid.stream = Some("Khufu".into());
        mid.buildroot_repo = Some("Sandcastle-Base".into());
        let mut far = stage("Sandcastle-Base", "/data/repo/Sandcastle-Base");
        far.stream = Some("Sandcastle".into());

        let err = validate_topology(&[], &[top, mid, far])
            .expect_err("a crossing two hops down must still be rejected");
        assert!(format!("{err:?}").contains("must not cross"), "{err:?}");
    }

    // Every topology in existence today sets no stream anywhere. It must keep
    // validating exactly as it did.
    #[test]
    fn validate_is_unchanged_for_a_topology_with_no_streams() {
        let c = layered_config();
        assert!(c.stage_repos.iter().all(|s| s.stream.is_none()));
        c.validate()
            .expect("a stream-less topology validates as before");
    }

    #[test]
    fn validate_rejects_duplicate_registry() {
        let mut c = layered_config();
        // A duplicate name passes the per-registry primary check (each sees
        // the same realizer set) but must be caught by the graph gate.
        c.registries.push(reg("base"));
        assert!(c.validate().is_err(), "duplicate registry names must be rejected");
    }

    #[test]
    fn compose_timeouts_default_and_parse() {
        let c = ComposeConfig::default();
        assert_eq!(c.resolve_timeout_secs, 600);
        assert_eq!(c.timeout_secs, 7200);
        let c: ComposeConfig = toml::from_str("resolve_timeout_secs = 5\ntimeout_secs = 0\n").unwrap();
        assert_eq!((c.resolve_timeout_secs, c.timeout_secs), (5, 0));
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
        assert_eq!(g.max_kept_scratch, 20);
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
    fn trust_and_alerts_default_and_parse() {
        let base = "socket_path = \"/x/api.sock\"\nstate_dir = \"/x/state\"\nauth_verify_key_hex = \"00\"\n";
        let c: Config = toml::from_str(base).expect("parse");
        assert_eq!(c.trust, TrustConfig::default());
        assert_eq!(c.trust.freshness(), repo_server::Freshness::default());
        assert_eq!(c.trust.heartbeat_interval_secs, 21_600);
        assert_eq!(c.trust.root_expiry_warn_days, 90);
        assert_eq!(c.alerts, AlertsConfig::default());
        let src = format!(
            "{base}[trust]\ntimestamp_ttl_secs = 3600\nheartbeat_interval_secs = 0\n\
             [alerts]\nntfy_url = \"https://cloud.foo-projects.org:444/ur\"\n"
        );
        let c: Config = toml::from_str(&src).expect("parse");
        assert_eq!(c.trust.freshness().timestamp_ttl, std::time::Duration::from_secs(3600));
        assert_eq!(c.trust.metadata_ttl_secs, 365 * 86_400);
        assert_eq!(c.trust.heartbeat_interval_secs, 0);
        assert_eq!(c.alerts.ntfy_url.as_deref(), Some("https://cloud.foo-projects.org:444/ur"));
        let back: Config = toml::from_str(&toml::to_string(&c).unwrap()).unwrap();
        assert_eq!(back.trust, c.trust);
        assert_eq!(back.alerts, c.alerts);
    }

    #[test]
    fn trust_values_that_stall_or_overflow_the_heartbeat_are_refused() {
        assert!(TrustConfig::default().validate().is_ok());
        let with = |f: fn(&mut TrustConfig)| {
            let mut t = TrustConfig::default();
            f(&mut t);
            t.validate()
        };
        assert!(with(|t| t.heartbeat_interval_secs = 0).is_ok());
        assert!(with(|t| t.heartbeat_interval_secs = t.timestamp_ttl_secs / 2 - 1).is_ok());
        assert!(with(|t| t.root_expiry_warn_days = 3650).is_ok());
        for refused in [
            with(|t| t.timestamp_ttl_secs = 0),
            with(|t| t.metadata_ttl_secs = 0),
            with(|t| t.timestamp_ttl_secs = TRUST_SPAN_CAP_SECS + 1),
            with(|t| t.metadata_ttl_secs = u64::MAX),
            with(|t| t.root_expiry_warn_days = 3651),
            with(|t| t.heartbeat_interval_secs = t.timestamp_ttl_secs / 2),
        ] {
            let e = refused.expect_err("refused").to_string();
            assert!(e.contains("[trust]"), "{e}");
        }
        let base = "socket_path = \"/x/api.sock\"\nstate_dir = \"/x/state\"\nauth_verify_key_hex = \"00\"\n";
        let c: Config = toml::from_str(&format!("{base}[trust]\ntimestamp_ttl_secs = 0\n")).unwrap();
        assert!(c.validate().is_err());
    }

    #[test]
    fn repro_tests_defaults_parse_and_clamp_its_share() {
        let base = "socket_path = \"/x/api.sock\"\nstate_dir = \"/x/state\"\nauth_verify_key_hex = \"00\"\n";
        let c: Config = toml::from_str(base).expect("parse");
        assert_eq!(c.repro_tests, ReproTestsConfig::default());
        assert_eq!(c.repro_tests.retest_after_secs, 21_600);
        assert_eq!(c.repro_tests.max_build_secs, 3600);
        assert_eq!(c.repro_tests.retest_share.get(), 0.5);
        let src = format!(
            "{base}[repro_tests]\nretest_share = 1.5\nmax_build_secs = 600\nexclude = [\"browser\"]\n"
        );
        let c: Config = toml::from_str(&src).expect("parse");
        assert_eq!(c.repro_tests.retest_share.get(), 1.0);
        assert_eq!(c.repro_tests.max_build_secs, 600);
        assert_eq!(c.repro_tests.exclude, ["browser"]);
        let back: Config = toml::from_str(&toml::to_string(&c).unwrap()).unwrap();
        assert_eq!(back.repro_tests, c.repro_tests);
        // Retired by the round robin; a deployed config may still set it.
        let stale: Config = toml::from_str(&format!("{base}[repro_tests]\nrecheck_after_secs = 2592000\n")).expect("parse");
        assert_eq!(stale.repro_tests, ReproTestsConfig::default());
    }

    #[test]
    fn package_tests_defaults_parse_and_bad_keys_are_refused() {
        let base = "socket_path = \"/x/api.sock\"\nstate_dir = \"/x/state\"\nauth_verify_key_hex = \"00\"\n";
        let c: Config = toml::from_str(base).expect("parse");
        assert_eq!(c.package_tests, PackageTestsConfig::default());
        assert_eq!(c.package_tests.missing_library_keys(), ["library_url", "library_key"]);
        assert_eq!(c.package_tests.recheck_share.get(), 0.25);
        assert_eq!(c.package_tests.confirm_max_secs, 604_800);
        c.validate().unwrap();
        let key = "ab".repeat(32);
        let src = format!(
            "{base}[package_tests]\nlibrary_url = \"http://ur-build.lan/test-library/\"\nlibrary_key = \"{key}\"\n\
             recheck_hours_per_day = 2\nexclude = [\"firefox\"]\n"
        );
        let c: Config = toml::from_str(&src).expect("parse");
        assert!(c.package_tests.missing_library_keys().is_empty());
        assert_eq!(c.package_tests.recheck_hours_per_day, 2);
        c.validate().unwrap();
        let back: Config = toml::from_str(&toml::to_string(&c).unwrap()).unwrap();
        assert_eq!(back.package_tests, c.package_tests);
        for bad in [
            "library_key = \"00\"",
            "library_url = \"ftp://x/\"",
            "library_refresh_secs = 0",
            "confirm_after_secs = 10\nconfirm_max_secs = 5",
        ] {
            let c: Config = toml::from_str(&format!("{base}[package_tests]\n{bad}\n")).expect("parse");
            let e = c.validate().expect_err(bad).to_string();
            assert!(e.contains("[package_tests]"), "{bad}: {e}");
        }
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
    fn scratch_buildroot_repo_accepts_the_legacy_key_and_serializes_the_new_one() {
        // A live config file still carries `default_buildroot_repo`; it must
        // load into the renamed field.
        let legacy = r#"
            socket_path = "/x/api.sock"
            state_dir = "/x/state"
            auth_verify_key_hex = "00"
            default_buildroot_repo = "Buildroot-1.5"
        "#;
        let c: Config = toml::from_str(legacy).expect("legacy key parses");
        assert_eq!(c.scratch_buildroot_repo, "Buildroot-1.5");

        // The new key parses too, and is what a regenerated file emits.
        let new = r#"
            socket_path = "/x/api.sock"
            state_dir = "/x/state"
            auth_verify_key_hex = "00"
            scratch_buildroot_repo = "Buildroot-2.5"
        "#;
        let c2: Config = toml::from_str(new).expect("new key parses");
        assert_eq!(c2.scratch_buildroot_repo, "Buildroot-2.5");
        let emitted = toml::to_string(&c2).expect("serialize");
        assert!(emitted.contains("scratch_buildroot_repo"), "{emitted}");
        assert!(!emitted.contains("default_buildroot_repo"), "{emitted}");
    }

    #[test]
    fn normalize_scratch_floor_seeds_the_named_repo_once() {
        let mut repos = vec![stage("Buildroot-2.5", "/r/b25"), stage("stage-dev", "/r/dev")];
        assert!(normalize_scratch_floor(&mut repos, "Buildroot-2.5"));
        assert!(repos.iter().find(|s| s.name == "Buildroot-2.5").unwrap().scratch_floor);
        assert!(!repos.iter().find(|s| s.name == "stage-dev").unwrap().scratch_floor);
        // Idempotent: once a repo carries the flag, re-seeding changes nothing.
        assert!(!normalize_scratch_floor(&mut repos, "Buildroot-2.5"));
        // A scalar naming no present repo seeds nothing (resolver keeps the scalar).
        let mut none = vec![stage("stage-dev", "/r/dev")];
        assert!(!normalize_scratch_floor(&mut none, "ghost"));
        assert!(none.iter().all(|s| !s.scratch_floor));
    }

    #[test]
    fn scratch_floor_repo_prefers_the_flag_over_the_scalar() {
        let mut cfg = cfg_with(PathBuf::from("/x/state"), None);
        cfg.scratch_buildroot_repo = "Buildroot-2.5".into();
        cfg.stage_repos = vec![stage("Buildroot-2.5", "/r/b25"), stage("Buildroot-3.5", "/r/b35")];
        // No flag: the scalar is the fallback.
        assert_eq!(cfg.scratch_floor_repo(), "Buildroot-2.5");
        // The rollover gesture -- move the flag -- wins over the scalar, live.
        cfg.stage_repos[1].scratch_floor = true;
        assert_eq!(cfg.scratch_floor_repo(), "Buildroot-3.5");
    }

    #[test]
    fn validate_rejects_two_scratch_floors() {
        let mut a = stage("A", "/r/a");
        a.scratch_floor = true;
        let mut b = stage("B", "/r/b");
        b.scratch_floor = true;
        let err = validate_topology(&[], &[a, b]).unwrap_err();
        assert!(
            format!("{err}").contains("at most one stage repo may be the scratch floor"),
            "{err}"
        );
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

        let boot: RegistryConfig = toml::from_str(
            r#"
            name = "bootstrap"
            git_url = "https://example/b.git"
            local_path = "/x/bootstrap"
            default_stage_repo = "bootstrap-stage1"
            default_mode = "bootstrap"
        "#,
        )
        .expect("parse bootstrap registry");
        assert_eq!(boot.default_mode, BuildMode::Bootstrap);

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
