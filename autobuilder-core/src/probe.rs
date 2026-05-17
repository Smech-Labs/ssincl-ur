use std::path::{Path, PathBuf};

use pkg_build::BuildPlan;

/// A glob-shaped owned-file claim. Pattern shape mirrors the
/// `autobuilder-classify` glob alphabet (`*`, `**`, literal segments)
/// so probe claims and classify rules are written in the same
/// language. autobuilder-core uses these only for non-overlap checks
/// across applying probes -- it does not classify with them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPattern(pub String);

impl PathPattern {
    pub fn new<S: Into<String>>(p: S) -> Self {
        PathPattern(p.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Environment a probe gets to inspect when it builds its plan.
///
/// Intentionally small. autobuilder-core fills this from the
/// `UpstreamTree` (overrides supply extra env / extra deps) and the
/// host toolchain inventory. Probes treat it as read-only.
#[derive(Debug, Clone, Default)]
pub struct BuildEnv {
    /// Extra environment variables the overrides asked for. Layered
    /// after probe defaults; reproducibility-reserved keys (LANG, TZ,
    /// PATH, DESTDIR, SOURCE_DATE_EPOCH) are rejected at override-
    /// parse time, not here.
    pub extra_env: Vec<(String, String)>,

    /// Source-date-epoch the autobuilder pins for this run. Probes
    /// must propagate this verbatim into their `BuildPlan::env`.
    pub source_date_epoch: u64,

    /// Target architecture (e.g. `"x86_64"`). Authoritative; probes
    /// must not infer from the host.
    pub arch: String,

    /// Absolute path to the staging root that the install phase
    /// populates (`DESTDIR=<staging>`). The pipeline owns the
    /// directory; probes only need to know the path to emit
    /// install-phase commands.
    pub staging: PathBuf,

    /// Optional pre-assembled sysroot. When `Some(path)`, probes
    /// thread it into the `BuildPlan::sysroot` field they emit so
    /// `pkg-sandbox` bind-mounts `<sysroot>/usr` and `<sysroot>/etc`
    /// into the sandbox. `None` means "use the host's toolchain"
    /// (only valid in stage0 / dev / scratch contexts).
    pub sysroot: Option<PathBuf>,

    /// Probe-specific extra arguments from `overrides.toml`
    /// `[probe_args].<this-probe>`. Already filtered to this
    /// probe's name by the pipeline. Probes append these verbatim
    /// to their Configure phase command (cmake: `-D...`,
    /// autotools: `--enable-...`, meson: `-D...`, etc.) so
    /// real-world packages can be tuned without forking the probe
    /// crate. Empty by default.
    pub probe_args: Vec<String>,
}

/// Build-system detector. Each `autobuilder-probe-*` crate exposes
/// `pub fn probe() -> impl Probe`. Implementors hand back a value
/// (typically a unit struct or small config struct) that the
/// pipeline keeps for the duration of one autobuilder run.
pub trait Probe: Send + Sync {
    /// Stable identifier (e.g. `"autotools"`). Appears in error
    /// messages, manifest provenance, and overlap diagnostics.
    fn name(&self) -> &str;

    /// Does this probe apply to the unpacked source tree?
    /// Implementations MUST be precise: returning `true` is a
    /// commitment that `build_plan` will succeed (modulo upstream
    /// bugs).
    fn applies(&self, source_tree: &Path) -> bool;

    /// Files this probe claims responsibility for in the staging
    /// tree after `build_plan` runs. Used for the cross-probe
    /// non-overlap check; the pipeline rejects multi-probe overlap
    /// unless an override resolves it.
    fn owned_files(&self, source_tree: &Path) -> Vec<PathPattern>;

    /// Build plan for this source tree under the given environment.
    /// Must be deterministic: identical inputs -> identical output
    /// bytes when serialized.
    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan;
}
